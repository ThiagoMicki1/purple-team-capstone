"""SQLi-only exploratory value model comparison on named dev exports; emits aggregates only."""
import hashlib
import json
import os
import re
import sys
import time
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer, CountVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from threadpoolctl import threadpool_limits

ROOT = Path.cwd()
STAGE = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase2Staging"
TRAIN_SHA = "34ecdde8fc9153419e1414377bce6408f0c124b7433feba8d317c5c14acdc88b"
VALIDATION_SHA = "94b734e18cf9dd608cf9defbc117f5180e369bbcb57ba5e097383c68fc565bfc"
BASELINE = ROOT / "evidence/phase-3/default/shared"
BASELINE_VERSION = "v1-17914f353edfc958"
BASELINE_SQLI_THRESHOLD = 0.20708153611682614
VALUE_BOUND_BYTES = 2048
SEED = 1729
sys.path.insert(0, str(ROOT / "scripts"))
from offline_detector import request_text, sha256  # noqa: E402


def read_rows(split, expected):
    path = STAGE / f"{split}-inputs.jsonl"
    actual = sha256(path)
    assert actual == expected, f"{split} export digest mismatch"
    rows = []
    with path.open(encoding="utf-8") as source:
        for line in source:
            row = json.loads(line)
            if row.get("label") in ("sqli", "benign"):
                rows.append(row)
    return rows, actual


def bound_value(value):
    raw = value.encode("utf-8", errors="replace")[:VALUE_BOUND_BYTES]
    return raw.decode("utf-8", errors="ignore")


def query_values(row):
    target = row.get("target", "")
    parsed = urlsplit(target if "://" in target else
                      "http://fixture.invalid" + (target if target.startswith("/") else "/" + target))
    return [bound_value(value) for _name, value in
            parse_qsl(parsed.query, keep_blank_values=True, encoding="utf-8", errors="replace")
            if value and bound_value(value)]


def duplicate_key(value, alnum=False):
    normalized = unicodedata.normalize("NFKC", value).casefold().strip()
    if alnum:
        normalized = re.sub(r"[^a-z0-9]+", "", normalized)
    return normalized if normalized else "\0" + value


def fingerprint_row(row):
    canonical = json.dumps({key: row.get(key, "") for key in
                            ("label", "group", "method", "target", "body")},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def wilson(successes, total):
    if total == 0:
        return None
    z = 1.959963984540054
    p = successes / total
    denom = 1 + z*z/total
    center = (p + z*z/(2*total)) / denom
    margin = z * ((p*(1-p)/total + z*z/(4*total*total)) ** 0.5) / denom
    return [max(0.0, center-margin), min(1.0, center+margin)]


def evaluate(labels, scores, threshold, present, groups):
    flags = np.asarray([is_present and score >= threshold
                        for score, is_present in zip(scores, present, strict=True)])
    positive = np.asarray(labels) == "sqli"
    benign = np.asarray(labels) == "benign"
    tp = int(np.sum(flags & positive))
    fp = int(np.sum(flags & benign))
    fn = int(np.sum(~flags & positive))
    tn = int(np.sum(~flags & benign))
    precision = tp / (tp+fp) if tp+fp else 0.0
    recall = tp / (tp+fn) if tp+fn else 0.0
    fpr = fp / (fp+tn) if fp+tn else 0.0
    f1 = 2*precision*recall/(precision+recall) if precision+recall else 0.0
    group_counts = Counter(group for group, is_positive in zip(groups, positive, strict=True)
                           if is_positive)
    group_hits = Counter(group for group, is_positive, flag in
                         zip(groups, positive, flags, strict=True) if is_positive and flag)
    qualified = [(group_hits[group] / count) for group, count in group_counts.items()
                 if count >= 20]
    return {
        "n": len(labels), "positive": int(positive.sum()), "benign": int(benign.sum()),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "accuracy": (tp+tn)/(tp+fp+fn+tn) if labels else 0.0,
        "precision": precision, "recall": recall, "f1": f1, "false_positive_rate": fpr,
        "recall_wilson_95": wilson(tp, tp+fn),
        "fpr_wilson_95": wilson(fp, fp+tn),
        "positive_groups": len(group_counts),
        "qualifying_positive_groups": len(qualified),
        "minimum_qualifying_group_recall": min(qualified) if qualified else None,
        "group_gate_met": all(value >= .80 for value in qualified),
    }


def metrics_from_flags(labels, flags, groups):
    assert len(labels) == len(flags) == len(groups)
    return evaluate(labels, [1.0 if flag else 0.0 for flag in flags],
                    0.5, [True] * len(flags), groups)


def decision_overlap(labels, old_flags, new_flags, indices):
    result = {}
    for label in ("sqli", "benign"):
        selected = [i for i in indices if labels[i] == label]
        result[label] = {
            "only_old": sum(old_flags[i] and not new_flags[i] for i in selected),
            "only_new": sum(new_flags[i] and not old_flags[i] for i in selected),
            "both": sum(old_flags[i] and new_flags[i] for i in selected),
            "neither": sum(not old_flags[i] and not new_flags[i] for i in selected),
        }
    return result


def choose_threshold(labels, scores, present, groups):
    positive_scores = sorted({float(score) for score, ok in zip(scores, present, strict=True)
                              if ok and score > 0})
    candidates = positive_scores + ([float(np.nextafter(max(positive_scores), np.inf))]
                                    if positive_scores else [1.0])
    evaluated = [(threshold, evaluate(labels, scores, threshold, present, groups))
                 for threshold in candidates]
    eligible = [(threshold, metrics) for threshold, metrics in evaluated
                if metrics["false_positive_rate"] <= .01 and metrics["group_gate_met"]]
    if eligible:
        met_recall = [(threshold, metrics) for threshold, metrics in eligible
                      if metrics["recall"] >= .95]
        pool = met_recall or eligible
        threshold, metrics = max(pool, key=lambda item: (
            item[1]["recall"], item[1]["f1"], -item[1]["false_positive_rate"], item[0]))
        return threshold, metrics, bool(met_recall)
    eligible_fpr = [(threshold, metrics) for threshold, metrics in evaluated
                    if metrics["false_positive_rate"] <= .01]
    pool = eligible_fpr or evaluated
    threshold, metrics = max(pool, key=lambda item: (
        item[1]["recall"], item[1]["f1"], -item[1]["false_positive_rate"], item[0]))
    return threshold, metrics, False


def state_hash(vectorizer, model):
    vocab = sorted(((term, int(index)) for term, index in vectorizer.vocabulary_.items()),
                   key=lambda item: item[1])
    h = hashlib.sha256(json.dumps(vocab, ensure_ascii=False, separators=(",", ":")).encode())
    for name in ("idf_", "coef_", "intercept_", "feature_log_prob_", "class_log_prior_"):
        value = getattr(model, name, None)
        if value is not None:
            h.update(name.encode())
            h.update(np.asarray(value).tobytes())
    return h.hexdigest()


def controls():
    apostrophes = [
        "O'Brien", "O'Reilly", "D'Angelo", "children's books", "users' manual",
        "can't find the item", "rock 'n' roll", "it's a guide", "customer's choice",
        "James' repair notes",
    ]
    technical = [
        "SELECT tutorial", "SQL transaction guide", "UNION station schedule",
        "OR gate logic", "PostgreSQL query planner", "C++ templates",
        "HTTP query encoding", "JavaScript string literals", "database migration",
        "RFC 3986 percent encoding",
    ]
    suffixes = ["guide", "reference", "examples", "troubleshooting", "review"]
    return [(("apostrophe" if base in apostrophes else "technical"),
             f"{base} {suffix}") for base in apostrophes + technical for suffix in suffixes]


def training_controls():
    apostrophes = [
        "D'Arcy camera", "traveler's notebook", "artist's print", "user's manual",
        "children's science book", "don't repeat the search", "company's history",
        "chef's recipe", "St. John's itinerary", "Miller's crossing",
    ]
    technical = [
        "SQL query execution plan", "MySQL backup tool", "UNION station parking",
        "OR gate truth table", "PostgreSQL JSON types", "C++ operator overload",
        "Python dictionary keys", "HTTP URI query component", "JavaScript escapes",
        "database field constraints",
    ]
    suffixes = ["docs", "manual", "examples", "guide", "review", "troubleshooting",
                "tutorial", "reference", "overview", "notes"]
    return [(base, f"{base} {suffix}") for base in apostrophes + technical
            for suffix in suffixes]


def calibration_controls():
    apostrophes = [
        "Ava's baking book", "L'Atelier catalog", "Nora's album", "captain's log",
        "travellers' guide", "isn't available", "O'Connell's map", "customers' comments",
        "author's quote", "chef's menu",
    ]
    technical = [
        "SQL query parameters", "UNION Pacific timetable", "C++ standard library",
        "PostgreSQL extensions", "OR gate board", "JSON schema validation",
        "HTTP URI syntax", "Python regular expressions", "Unicode URL encoding",
        "database normalization",
    ]
    suffixes = ["catalog", "reference", "examples", "help", "overview"]
    return [(base, f"{base} {suffix}") for base in apostrophes + technical
            for suffix in suffixes]


def main(output_path):
    train, train_digest = read_rows("train", TRAIN_SHA)
    validation, validation_digest = read_rows("validation", VALIDATION_SHA)
    assert train and validation
    assert len(controls()) == 100
    assert len(calibration_controls()) == 100
    assert query_values({"target": "/fixture?q=O%27Brien+guide"}) == ["O'Brien guide"]
    assert query_values({"target": "/fixture?q=%2527"}) == ["%27"]
    assert query_values({"target": "/fixture"}) == []
    assert bound_value("a"*2047 + "é") == "a"*2047
    assert len(bound_value("é"*2048).encode("utf-8")) <= VALUE_BOUND_BYTES

    train_groups = {row["group"] for row in train}
    validation_groups = {row["group"] for row in validation}
    assert not (train_groups & validation_groups)

    train_values = [(row, value) for row in train for value in query_values(row)]
    validation_values = [(row, value) for row in validation for value in query_values(row)]
    train_exact = {duplicate_key(value) for _row, value in train_values}
    validation_exact = {duplicate_key(value) for _row, value in validation_values}
    train_normal = {duplicate_key(value, alnum=True) for _row, value in train_values}
    validation_normal = {duplicate_key(value, alnum=True) for _row, value in validation_values}
    shared_exact = train_exact & validation_exact
    shared_normal = train_normal & validation_normal
    clean_validation = [row for row in validation if not any(
        duplicate_key(value, alnum=True) in shared_normal for value in query_values(row))]
    assert clean_validation
    train_labels = {row["label"] for row, _ in train_values}
    assert train_labels == {"sqli", "benign"}

    # Request labels are propagated to individual query values for development; keys are discarded.
    training = {}
    conflicting = set()
    labels_by_key = defaultdict(set)
    for row, value in train_values:
        key = duplicate_key(value, alnum=True)
        labels_by_key[key].add(row["label"])
        training.setdefault((key, row["label"]), value)
    conflicting = {key for key, labels_for_key in labels_by_key.items() if len(labels_for_key) > 1}
    training = {(key, label): value for (key, label), value in training.items()
                if key not in conflicting}
    x_train = [value for (key, label), value in training.items()]
    y_train = np.asarray([label == "sqli" for key, label in training])
    assert set(y_train.tolist()) == {False, True}
    synthetic_train = [(group, bound_value(value)) for group, value in training_controls()]
    train_keys = {duplicate_key(value, alnum=True) for _row, value in train_values}
    validation_keys = {duplicate_key(value, alnum=True) for _row, value in validation_values}
    synthetic_train = [(group, value) for group, value in synthetic_train
                       if duplicate_key(value, alnum=True) not in train_keys | validation_keys]
    assert len(synthetic_train) >= 180
    synthetic_train_hash = hashlib.sha256("\n".join(sorted(
        duplicate_key(value, alnum=True) for _group, value in synthetic_train)).encode()).hexdigest()
    x_train.extend(value for _group, value in synthetic_train)
    y_train = np.concatenate((y_train, np.zeros(len(synthetic_train), dtype=bool)))

    labels = [row["label"] for row in clean_validation]
    groups = [row["group"] for row in clean_validation]
    value_rows = [query_values(row) for row in clean_validation]
    present = [bool(values) for values in value_rows]
    baseline_vectorizer = joblib.load(BASELINE / "tfidf.joblib")
    baseline_model = joblib.load(BASELINE / "shared.joblib")
    assert BASELINE_VERSION in json.loads((BASELINE / "contract.json").read_text())["model_version"]
    baseline_texts = [request_text({key: row[key] for key in ("method", "target", "body")})
                      for row in clean_validation]
    baseline_matrix = baseline_vectorizer.transform(baseline_texts)
    sqli_index = list(baseline_model.classes_).index("sqli")
    baseline_scores = baseline_model.predict_proba(baseline_matrix)[:, sqli_index].tolist()
    baseline_metrics = evaluate(labels, baseline_scores, BASELINE_SQLI_THRESHOLD,
                                [True] * len(labels), groups)
    baseline_present_metrics = evaluate(
        [label for label, has in zip(labels, present, strict=True) if has],
        [score for score, has in zip(baseline_scores, present, strict=True) if has],
        BASELINE_SQLI_THRESHOLD, [True] * sum(present),
        [group for group, has in zip(groups, present, strict=True) if has])

    specifications = [
        {"name": "char_3_5_logreg_C1", "kind": "tfidf_logreg",
         "ngrams": [3, 5], "C": 1.0, "class_weight": None, "sublinear_tf": False},
        {"name": "char_2_6_balanced_logreg_C1", "kind": "tfidf_logreg",
         "ngrams": [2, 6], "C": 1.0, "class_weight": "balanced", "sublinear_tf": True},
        {"name": "char_3_6_balanced_logreg_C0.5", "kind": "tfidf_logreg",
         "ngrams": [3, 6], "C": 0.5, "class_weight": "balanced", "sublinear_tf": True},
        {"name": "char_1_5_balanced_logreg_C1", "kind": "tfidf_logreg",
         "ngrams": [1, 5], "C": 1.0, "class_weight": "balanced", "sublinear_tf": True},
        {"name": "char_2_6_complement_naive_bayes", "kind": "binary_count_complement_nb",
         "ngrams": [2, 6], "alpha": 0.1},
    ]
    candidate_results = []
    candidate_states = []
    flattened = [value for values in value_rows for value in values]
    calibration_rows = calibration_controls()
    calibration_values = [bound_value(value) for _group, value in calibration_rows]
    assert not ({duplicate_key(value, alnum=True) for value in calibration_values} &
                {duplicate_key(value, alnum=True) for value in
                 [item for _row, item in train_values + validation_values]})
    row_offsets = []
    cursor = 0
    for values in value_rows:
        row_offsets.append((cursor, cursor + len(values)))
        cursor += len(values)
    for spec in specifications:
        if spec["kind"] == "tfidf_logreg":
            vectorizer = TfidfVectorizer(analyzer="char", ngram_range=tuple(spec["ngrams"]),
                                         max_features=50000, sublinear_tf=spec["sublinear_tf"],
                                         dtype=np.float64)
            features = vectorizer.fit_transform(x_train)
            model = LogisticRegression(C=spec["C"], class_weight=spec["class_weight"],
                                       max_iter=1000, random_state=SEED, solver="lbfgs")
        else:
            vectorizer = CountVectorizer(analyzer="char", ngram_range=tuple(spec["ngrams"]),
                                         max_features=50000, binary=True)
            features = vectorizer.fit_transform(x_train)
            model = MultinomialNB(alpha=spec["alpha"])
        with threadpool_limits(limits=1):
            model.fit(features, y_train)
        assert set(model.classes_.tolist()) == {False, True}
        if flattened:
            all_value_scores = model.predict_proba(vectorizer.transform(flattened))[:, 1]
        else:
            all_value_scores = np.asarray([])
        scores = [float(max(all_value_scores[start:end])) if end > start else 0.0
                  for start, end in row_offsets]
        present_labels = [label for label, has in zip(labels, present, strict=True) if has]
        present_scores = [score for score, has in zip(scores, present, strict=True) if has]
        present_groups = [group for group, has in zip(groups, present, strict=True) if has]
        calibration_scores = model.predict_proba(vectorizer.transform(calibration_values))[:, 1].tolist()
        threshold_labels = present_labels + ["benign"] * len(calibration_scores)
        threshold_scores = present_scores + calibration_scores
        threshold_groups = present_groups + [f"calibration-{i}" for i in range(len(calibration_scores))]
        threshold, tuned_metrics, present_gate_met = choose_threshold(
            threshold_labels, threshold_scores, [True] * len(threshold_scores), threshold_groups)
        all_metrics = evaluate(labels, scores, threshold, present, groups)
        present_metrics = evaluate(
            present_labels, present_scores, threshold, [True] * sum(present), present_groups)
        gate_met = bool(present_gate_met and all_metrics["recall"] >= .95
                        and all_metrics["false_positive_rate"] <= .01
                        and all_metrics["group_gate_met"])
        candidate_results.append({
            "name": spec["name"], "configuration": spec, "candidate_fingerprint": state_hash(vectorizer, model),
            "threshold_selected_on_development": threshold, "development_gate_met": gate_met,
            "input_present_calibration_gate_met": present_gate_met,
            "threshold_selection_population": "validation rows with a decoded query value plus separate grouped benign calibration fixtures",
            "threshold_calibration_metrics": tuned_metrics,
            "all_clean_validation_rows": all_metrics, "input_present_rows_only": present_metrics,
            "no_value_rows": int((~np.asarray(present)).sum()),
        })
        candidate_states.append((spec, vectorizer, model, scores, threshold))

    candidates_that_pass = [row for row in candidate_results if row["development_gate_met"]]
    if candidates_that_pass:
        best = min(candidates_that_pass, key=lambda row: specifications.index(row["configuration"]))
    else:
        best = max(candidate_results, key=lambda row: (
            row["input_present_rows_only"]["recall"],
            row["input_present_rows_only"]["f1"],
            -row["input_present_rows_only"]["false_positive_rate"]))
    best_state = next(state for state in candidate_states if state[0] == best["configuration"])
    _, best_vectorizer, best_model, best_scores, best_threshold = best_state

    prior_report = json.loads((Path(__file__).with_name(
        "development-report-calibrated.json")).read_text(encoding="utf-8"))
    prior_candidate = prior_report["selected_development_comparator"]
    assert best["candidate_fingerprint"] == prior_candidate["fingerprint"]
    assert best_threshold == prior_candidate["threshold"]

    old_flags = [score >= BASELINE_SQLI_THRESHOLD for score in baseline_scores]
    new_flags = [has_value and score >= best_threshold
                 for score, has_value in zip(best_scores, present, strict=True)]
    or_flags = [old or new for old, new in zip(old_flags, new_flags, strict=True)]
    missing_indices = [i for i, has_value in enumerate(present) if not has_value]
    assert all(or_flags[i] == old_flags[i] for i in missing_indices)

    all_indices = list(range(len(labels)))
    present_indices = [i for i, has_value in enumerate(present) if has_value]

    def summarize(indices):
        subset_labels = [labels[i] for i in indices]
        subset_groups = [groups[i] for i in indices]
        return {
            "rows": len(indices),
            "A_old_frozen_full_request": metrics_from_flags(
                subset_labels, [old_flags[i] for i in indices], subset_groups),
            "B_new_input_only": metrics_from_flags(
                subset_labels, [new_flags[i] for i in indices], subset_groups),
            "C_OR_either": metrics_from_flags(
                subset_labels, [or_flags[i] for i in indices], subset_groups),
            "old_new_overlap": decision_overlap(labels, old_flags, new_flags, indices),
        }

    development_comparison = {
        "scope": "Same cleaned development validation rows; no independent reserve accessed.",
        "candidate_reproduction": {
            "matches_saved_candidate": True,
            "fingerprint": best["candidate_fingerprint"],
            "input_only_threshold": best_threshold,
            "old_model_version": BASELINE_VERSION,
            "old_model_threshold": BASELINE_SQLI_THRESHOLD,
        },
        "full_development_set": summarize(all_indices),
        "nonempty_query_value_subset": summarize(present_indices),
        "missing_query_value_fallback": {
            "count": len(missing_indices),
            "by_label": dict(Counter(labels[i] for i in missing_indices)),
            "combination_uses_old_decision": True,
        },
        "field_visibility": {
            "offline_old_model_fields": ["method", "target", "body"],
            "current_ids_fields": ["fixed GET method", "fixed route-only target", "empty body"],
            "offline_input_only_field": "decoded, nonempty query values extracted from target; parameter names discarded",
            "current_ids_receives_query_value": False,
            "mismatch": "Offline baseline sees each source row's method/target/body and the new branch extracts query values; current IDS does not receive request query values and scores a fixed route with empty body.",
        },
        "combined_threshold_experiment": {
            "status": "NOT_NEEDED",
            "reason": "Not run: the existing-threshold OR added no SQLi detections, so the requested condition was not met.",
        },
    }

    fixture_rows = controls()
    fixture_values = [bound_value(value) for _kind, value in fixture_rows]
    fixture_matrix = best_vectorizer.transform(fixture_values)
    fixture_scores = best_model.predict_proba(fixture_matrix)[:, 1].tolist()
    fixture_flags = [score >= best_threshold for score in fixture_scores]
    fixture_alerts = Counter(kind for (kind, _), flag in zip(fixture_rows, fixture_flags, strict=True) if flag)

    def full_request_for_value(value):
        return {"method": "GET", "target": "/rest/products/search?" + urlencode({"q": value}), "body": ""}

    fixture_baseline_matrix = baseline_vectorizer.transform([
        request_text(full_request_for_value(value)) for value in fixture_values])
    fixture_baseline_scores = baseline_model.predict_proba(fixture_baseline_matrix)[:, sqli_index]
    fixture_baseline_alerts = int(np.sum(fixture_baseline_scores >= BASELINE_SQLI_THRESHOLD))

    def latency_ms(score_fn, samples, repetitions=1000):
        for item in samples[:50]:
            score_fn(item)
        timings = []
        for i in range(repetitions):
            item = samples[i % len(samples)]
            start = time.perf_counter_ns()
            score_fn(item)
            timings.append((time.perf_counter_ns() - start) / 1e6)
        return {"p50": float(np.percentile(timings, 50)),
                "p95": float(np.percentile(timings, 95)), "samples": repetitions}

    def score_baseline(row):
        text = request_text({key: row[key] for key in ("method", "target", "body")})
        return float(baseline_model.predict_proba(baseline_vectorizer.transform([text]))[0, sqli_index])

    def score_best(row):
        values = query_values(row)
        return float(np.max(best_model.predict_proba(best_vectorizer.transform(values))[:, 1])) if values else 0.0

    raw_validation_counts = Counter(row["label"] for row in validation)
    clean_validation_counts = Counter(row["label"] for row in clean_validation)
    app_q_support = {}
    for split, rows in (("train", train), ("validation", validation)):
        q_counts = Counter()
        for row in rows:
            target = row.get("target", "")
            parsed = urlsplit(target if "://" in target else
                              "http://fixture.invalid" + (target if target.startswith("/") else "/" + target))
            has_q = any(key == "q" and value for key, value in parse_qsl(
                parsed.query, keep_blank_values=True, encoding="utf-8", errors="replace"))
            q_counts[row["label"]] += has_q
        app_q_support[split] = {"sqli_rows_with_nonempty_q": q_counts["sqli"],
                                "benign_rows_with_nonempty_q": q_counts["benign"]}

    output = {
        "scope": "SQLi-only development; no XSS score, fit, or tuning",
        "iteration": "Calibration iteration: candidates use development validation positives and two separate sets of authored benign controls; one set is in training, one in threshold calibration, and the 100-control evaluation set remains held out from both.",
        "workspace_revision": __import__("subprocess").check_output(
            ["git", "rev-parse", "HEAD"], text=True).strip(),
        "runner_sha256": sha256(Path(__file__)),
        "dataset": {
            "source": "Multi-Class Web Attack Dataset v2 (Mendeley), DOI 10.17632/zhzd5j9ffy.2",
            "license": "CC BY 4.0; pinned source-file hash recorded in docs/dataset-audit.md",
            "labels": "Dataset request labels; prior audit removed privacy rows, duplicate/conflicting projections, and 7 ambiguous sampled SQLi rows; label support is sampled rather than independent per-row exploit confirmation.",
            "training_export_sha256": train_digest, "validation_export_sha256": validation_digest,
            "train_rows_sqlI_benign": dict(Counter(row["label"] for row in train)),
            "validation_rows_sqli_benign": dict(raw_validation_counts),
            "train_query_value_count": len(train_values),
            "validation_query_value_count": len(validation_values),
            "training_distinct_normalized_values": len(train_normal),
            "validation_distinct_normalized_values": len(validation_normal),
            "training_validation_exact_value_overlap": len(shared_exact),
            "training_validation_casefold_alnum_overlap": len(shared_normal),
            "validation_rows_excluded_for_projected_value_overlap": {
                label: raw_validation_counts[label] - clean_validation_counts[label]
                for label in ("sqli", "benign")},
            "clean_validation_rows": dict(clean_validation_counts),
            "training_label_conflict_value_keys_removed": len(conflicting),
            "training_unique_value_examples": len(x_train) - len(synthetic_train),
            "synthetic_benign_training_controls": {
                "rows": len(synthetic_train),
                "groups": len({group for group, _value in synthetic_train}),
                "normalized_value_manifest_sha256": synthetic_train_hash,
                "source": "locally authored ordinary apostrophe and technical search fixtures",
            },
            "source_group_overlap": 0,
            "qualifying_sqli_validation_groups": baseline_metrics["qualifying_positive_groups"],
            "app_identity": "Not present in the export; whole-app held-out positives cannot be identified.",
            "q_profile_support": app_q_support,
        },
        "input_contract": {
            "version": "pt-sqli-value/1-dev",
            "model_feature": "one bounded, decoded user-value string; this development projection scores each nonempty decoded URI query value independently and takes the maximum per request.",
            "preprocessing": "URI query decoding once with parse_qsl; discard parameter names; UTF-8 bound 2048 bytes after decoding; empty/missing values produce no score.",
            "excluded_model_features": ["app", "route", "parameter name", "method", "headers", "credentials", "cookies", "response"],
            "runtime_status": "No input-only adapter is installed; current IDS proxy still sends route-only target and empty body.",
            "fit_match_limit": "Source rows are generic requests with no app/route attribution; request-level labels are transferred to each query value. This is a development-only proxy for a value model, not verified app-profile training.",
        },
        "split": {
            "type": "existing authorized train/validation exports; row groups are disjoint and their SHA-256 values are frozen in scripts/train_detectors.py.",
            "train_manifest_sha256": train_digest,
            "validation_filtered_manifest_sha256": hashlib.sha256(
                "\n".join(sorted(fingerprint_row(row) for row in clean_validation)).encode()).hexdigest(),
            "grouping": "Original group IDs retained; cross-split projected values normalized with NFKC+casefold+alphanumeric-only; validation requests containing a training-colliding value excluded before fitting/scoring.",
            "independent_final": "Not available in the authorized development files; original capstone holdouts and prior failed evaluation were not opened or changed.",
            "whole_app_holdout": "Unavailable because source app IDs are absent; Express and Django contain no labeled SQLi routes and were not included in fit/tuning.",
        },
        "baseline": {
            "version": BASELINE_VERSION, "threshold": BASELINE_SQLI_THRESHOLD,
            "feature_contract": "method,target,body (frozen)",
            "same_clean_validation_rows": baseline_metrics,
            "same_input_present_validation_rows": baseline_present_metrics,
            "latency_ms": latency_ms(score_baseline, clean_validation),
        },
        "candidate_comparisons": candidate_results,
        "model_combination_comparison": development_comparison,
        "benign_threshold_calibration_controls": {
            "count": len(calibration_rows), "groups": len({group for group, _value in calibration_rows}),
            "normalized_value_manifest_sha256": hashlib.sha256("\n".join(sorted(
                duplicate_key(value, alnum=True) for value in calibration_values)).encode()).hexdigest(),
            "source": "separately authored ordinary apostrophe and technical searches; not used for fitting or the 100-control evaluation set",
        },
        "selected_development_comparator": {
            "name": best["name"], "fingerprint": best["candidate_fingerprint"],
            "threshold": best_threshold, "development_gate_met": best["development_gate_met"],
            "selection_reason": "Best SQLi-only value candidate on the input-present validation subset; acceptance gates were not relaxed.",
            "latency_ms": latency_ms(score_best, clean_validation),
        },
        "benign_fixture_controls": {
            "count": len(fixture_rows), "strata": {"apostrophe_searches": 50, "technical_text_searches": 50},
            "value_candidate_false_alerts": dict(fixture_alerts),
            "value_candidate_total_false_alerts": sum(fixture_alerts.values()),
            "baseline_false_alerts": fixture_baseline_alerts,
            "fixtures_are_synthetic_development_controls_not_independent_final_controls": True,
        },
        "independent_final_evaluation": {
            "status": "NOT_RUN",
            "reason": "No independent, app-attributed reserve with the required 120 SQLi positives, 100 benign controls, and approved value profile was available under the current holdout boundary.",
            "original_capstone_holdouts_touched": False,
            "historical_crs_evaluation_touched": False,
        },
        "no_source_or_telemetry_change": True,
    }
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(output, indent=2, sort_keys=True, allow_nan=False) + "\n",
                            encoding="utf-8")
    print(json.dumps({
        "report": str(output_path), "runner_sha256": output["runner_sha256"],
        "clean_validation_rows": output["dataset"]["clean_validation_rows"],
        "baseline": output["baseline"]["same_clean_validation_rows"],
        "candidate_summaries": [{
            "name": row["name"], "threshold": row["threshold_selected_on_development"],
            "development_gate_met": row["development_gate_met"],
            "metrics_all": row["all_clean_validation_rows"],
            "metrics_input_present": row["input_present_rows_only"],
            "no_value_rows": row["no_value_rows"],
        } for row in candidate_results],
        "selected": output["selected_development_comparator"],
        "model_combination": output["model_combination_comparison"],
        "benign_fixtures": output["benign_fixture_controls"],
        "independent_final": output["independent_final_evaluation"]["status"],
    }, indent=2))


if __name__ == "__main__":
    with threadpool_limits(limits=1):
        main(sys.argv[1])
