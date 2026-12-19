"""SQLi-only development comparison; hashes approved exports and emits aggregates only."""
import hashlib
import json
import sys
import time
import os
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

import joblib
import numpy as np
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import ComplementNB
from threadpoolctl import threadpool_limits

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
BASE_DIR = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-value-dev-20261120"
STAGING_DIR = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-ids-staging-20261121/candidate-model"
MANIFEST = HERE / f"development-split-manifest{os.environ.get('P5_SPLIT_VERSION', '')}.json"
OLD_MODEL_DIR = ROOT / "evidence/phase-3/default/shared"
OLD_VERSION = "v1-17914f353edfc958"
OLD_THRESHOLD = 0.20708153611682614
PREVIOUS_FINGERPRINT = "0f846003ef78f75fdf808ecbc5bf7f8c3c3065e51ca7526ddcb4dfe6e7d895a6"
PREVIOUS_THRESHOLD = 0.5692707254805902
SPLIT_SEED = "phase5-sqli-dev-calibration-evaluation-v1"
sys.path.insert(0, str(BASE_DIR))
import run_sqli_dev_calibrated as prior  # noqa: E402
from offline_detector import request_text  # noqa: E402


SYNTHETIC_BASES = {
    "train": {
        "product_search": ["blue linen tote", "trail running shoes", "ceramic coffee mug", "wireless desk lamp", "garden hand tools", "canvas travel pouch", "bamboo serving board", "waterproof hiking jacket", "leather notebook cover", "compact bike pump"],
        "apostrophe": ["O'Brien cookbook", "D'Arcy camera bag", "L'Atelier candle", "traveler's journal", "children's science kit", "chef's apron", "St. John's map", "artist's sketchbook", "captain's logbook", "customers' guide"],
        "unicode": ["café table", "crème brûlée torch", "東京 travel guide", "München bicycle bell", "jalapeño seeds", "naïve art print", "São Paulo atlas", "façade repair book", "über lightweight pack", "Ångström lab notebook"],
        "technical": ["SQL query planner guide", "C++ reference manual", "PostgreSQL backup notes", "HTTP URI encoding examples", "Unicode normalization reference", "JavaScript string guide", "database migration checklist", "JSON schema tutorial", "RFC 3986 overview", "Python regular expression manual"],
        "long": ["field-tested canvas daypack", "recycled glass water bottle", "stainless steel tea infuser", "lightweight camping blanket", "adjustable reading lamp", "wooden kitchen timer", "weatherproof garden gloves", "portable audio recorder", "folding bicycle helmet", "insulated lunch container"],
    },
    "calibration": {
        "product_search": ["red wool scarf", "portable tea infuser", "maple cutting board", "reusable shopping basket", "ceramic plant pot", "folding camp chair", "linen table runner", "blue enamel kettle", "bike repair stand", "soft cotton bath towel"],
        "apostrophe": ["Nora's album case", "O'Connell travel mug", "L'Herbier garden book", "isn't a problem guide", "Miller's recipe cards", "authors' quote collection", "D'Angelo desk clock", "travellers' phrasebook", "James' repair kit", "company's history book"],
        "unicode": ["piñata party supplies", "café crème cup", "東京 stationery", "Zürich walking map", "niño's picture book", "façade design cards", "Łódź city guide", "smörgås recipe book", "Montréal cycling map", "naïve painting album"],
        "technical": ["SQL transaction guide", "C++ template examples", "PostgreSQL query planner", "HTTP header reference", "Unicode code point chart", "JavaScript modules guide", "database index manual", "JSON parser tutorial", "RFC 3986 reference", "Python typing examples"],
        "long": ["soft merino travel blanket", "compact stainless lunch box", "rechargeable reading light", "handmade ceramic serving bowl", "weatherproof hiking compass", "recycled cotton storage bag", "portable digital kitchen scale", "adjustable garden hose nozzle", "folding music stand", "bamboo desk organizer"],
    },
    "evaluation": {
        "product_search": ["amber glass bottle", "mountain bike gloves", "soft cotton pillowcase", "rechargeable lantern", "wooden puzzle set", "travel coffee grinder", "ceramic baking dish", "compact binoculars", "wool hiking socks", "small herb planter"],
        "apostrophe": ["O'Neill's field notebook", "D'Amico recipe book", "L'Occitane travel pouch", "reader's desk lamp", "artists' paint set", "isn't lost map", "Baker's bread tin", "St. Mary's garden guide", "O'Brien's coffee beans", "drivers' road atlas"],
        "unicode": ["crème fraîche bowl", "café racer gloves", "東京 art poster", "Málaga walking shoes", "smörgåsbord recipe", "façade restoration guide", "Łódź photo album", "niño's rain jacket", "São Tomé map", "Zürich tram guide"],
        "technical": ["SQL query examples", "C++ standard library", "PostgreSQL JSON manual", "HTTP query string guide", "Unicode UTF-8 reference", "JavaScript escape notes", "database schema guide", "JSON validation examples", "RFC 3986 tutorial", "Python iterator reference"],
        "long": ["lightweight aluminum water bottle", "reusable cotton produce bags", "weatherproof compact binoculars", "handcrafted maple serving tray", "rechargeable motion sensor light", "portable stainless coffee press", "adjustable ergonomic book stand", "folding outdoor picnic table", "insulated stainless travel cup", "soft merino hiking blanket"],
    },
}
VARIANTS = {
    "train": ["catalog", "price", "reviews", "details"],
    "calibration": ["catalog", "size", "reviews", "details"],
    "evaluation": ["catalog", "color", "reviews", "details"],
}


def sha_text(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def js_slice_200(value):
    return value.encode("utf-16-le", errors="surrogatepass")[:400].decode(
        "utf-16-le", errors="surrogatepass")


def runtime_value(value):
    return prior.bound_value(js_slice_200(value))


def decoded_values(row):
    target = row.get("target", "")
    parsed = urlsplit(target if "://" in target else
                      "http://fixture.invalid" + (target if target.startswith("/") else "/" + target))
    return [runtime_value(value) for _name, value in parse_qsl(
        parsed.query, keep_blank_values=True, encoding="utf-8", errors="replace") if value and runtime_value(value)]


def nonempty_q(row):
    target = row.get("target", "")
    parsed = urlsplit(target if "://" in target else
                      "http://fixture.invalid" + (target if target.startswith("/") else "/" + target))
    return [runtime_value(value) for name, value in parse_qsl(
        parsed.query, keep_blank_values=True, encoding="utf-8", errors="replace")
            if name == "q" and value and runtime_value(value)]


def synthetic_values(split):
    per_family = 4 if split == "train" else 2
    rows = []
    for family, bases in SYNTHETIC_BASES[split].items():
        for index, base in enumerate(bases):
            for variant in VARIANTS[split][:per_family]:
                if family == "long":
                    value = runtime_value(
                        f"{base} {variant} search for everyday use. Compare available sizes, colors, material, care instructions, dimensions, warranty, shipping options, and customer reviews before choosing this item for home or travel.")
                    assert len(js_slice_200(value)) == 200
                else:
                    value = runtime_value(f"{base} {variant}")
                rows.append({"group": f"synthetic-{split}-{family}-{index:02d}",
                             "family": family, "value": value})
    return rows


def group_phase(group):
    return "calibration" if int(sha_text(f"{SPLIT_SEED}:{group}")[:8], 16) % 5 == 0 else "evaluation"


def row_manifest(rows):
    return sha_text("\n".join(sorted(prior.fingerprint_row(row) for row in rows)))


def value_manifest(values):
    return sha_text("\n".join(sorted(prior.duplicate_key(value, alnum=True) for value in values)))


def load_development():
    train, train_hash = prior.read_rows("train", prior.TRAIN_SHA)
    validation, validation_hash = prior.read_rows("validation", prior.VALIDATION_SHA)
    assert train and validation
    train_groups = {row["group"] for row in train}
    validation_groups = {row["group"] for row in validation}
    assert not (train_groups & validation_groups)
    train_pairs = [(row, value) for row in train for value in decoded_values(row)]
    val_pairs = [(row, value) for row in validation for value in decoded_values(row)]
    train_keys = {prior.duplicate_key(value, alnum=True) for _row, value in train_pairs}
    val_keys = {prior.duplicate_key(value, alnum=True) for _row, value in val_pairs}
    clean_validation = [row for row in validation if not any(
        prior.duplicate_key(value, alnum=True) in train_keys for value in decoded_values(row))]
    training_by_key = {}
    labels_by_key = defaultdict(set)
    for row, value in train_pairs:
        key = prior.duplicate_key(value, alnum=True)
        labels_by_key[key].add(row["label"])
        training_by_key.setdefault((key, row["label"]), value)
    conflicts = {key for key, labels in labels_by_key.items() if len(labels) > 1}
    training_by_key = {key: value for key, value in training_by_key.items()
                       if key[0] not in conflicts}
    base_x = [value for (_key, _label), value in training_by_key.items()]
    base_y = np.asarray([label == "sqli" for (_key, label) in training_by_key], dtype=bool)
    assert set(base_y.tolist()) == {False, True}
    cal_groups = {row["group"] for row in clean_validation if group_phase(row["group"]) == "calibration"}
    cal_rows = [row for row in clean_validation if row["group"] in cal_groups]
    eval_rows = [row for row in clean_validation if row["group"] not in cal_groups]
    assert cal_rows and eval_rows
    assert not ({row["group"] for row in cal_rows} & {row["group"] for row in eval_rows})
    assert {row["label"] for row in cal_rows} == {"sqli", "benign"}
    assert {row["label"] for row in eval_rows} == {"sqli", "benign"}
    synthetic = {split: synthetic_values(split) for split in SYNTHETIC_BASES}
    generated_groups = {split: {row["group"] for row in rows} for split, rows in synthetic.items()}
    assert not (generated_groups["train"] & generated_groups["calibration"])
    assert not (generated_groups["train"] & generated_groups["evaluation"])
    assert not (generated_groups["calibration"] & generated_groups["evaluation"])
    assert all(len([row for row in synthetic[split] if row["family"] == family]) ==
               (40 if split == "train" else 20)
               for split in synthetic for family in SYNTHETIC_BASES[split])
    source_keys = train_keys | val_keys
    generated_keys = {split: {prior.duplicate_key(row["value"], alnum=True) for row in rows}
                      for split, rows in synthetic.items()}
    assert all(len(keys) == len(synthetic[split]) for split, keys in generated_keys.items())
    assert all(not (keys & source_keys) for keys in generated_keys.values())
    assert not (generated_keys["train"] & generated_keys["calibration"])
    assert not (generated_keys["train"] & generated_keys["evaluation"])
    assert not (generated_keys["calibration"] & generated_keys["evaluation"])
    return {
        "train": train, "validation": validation, "clean_validation": clean_validation,
        "calibration_rows": cal_rows, "evaluation_rows": eval_rows,
        "train_hash": train_hash, "validation_hash": validation_hash,
        "train_pairs": train_pairs, "validation_pairs": val_pairs,
        "train_keys": train_keys, "val_keys": val_keys,
        "training_by_key": training_by_key, "training_conflicts": conflicts,
        "base_x": base_x, "base_y": base_y, "synthetic": synthetic,
        "train_groups": train_groups, "validation_groups": validation_groups,
    }


def split_manifest(data):
    synthetic = data["synthetic"]
    cal_groups = {row["group"] for row in data["calibration_rows"]}
    eval_groups = {row["group"] for row in data["evaluation_rows"]}
    q_support = {}
    for split, rows in (("train", data["train"]), ("validation", data["validation"])):
        counts = Counter(row["label"] for row in rows for _value in nonempty_q(row))
        q_support[split] = {"sqli_q_values": counts["sqli"], "benign_q_values": counts["benign"]}
    return {
        "manifest_version": "phase5-sqli-development-split/" + ("v2" if os.environ.get("P5_SPLIT_VERSION") else "v1"),
        "created_before_fitting": True,
        "named_train_export_sha256": data["train_hash"],
        "named_validation_export_sha256": data["validation_hash"],
        "train_source_request_counts": dict(Counter(row["label"] for row in data["train"])),
        "validation_source_request_counts": dict(Counter(row["label"] for row in data["validation"])),
        "train_original_group_count": len(data["train_groups"]),
        "validation_original_group_count": len(data["validation_groups"]),
        "original_train_validation_group_overlap": 0,
        "train_value_count": len(data["train_pairs"]),
        "validation_value_count": len(data["validation_pairs"]),
        "train_validation_exact_projected_value_overlap": len({prior.duplicate_key(v) for _, v in data["train_pairs"]} &
                                                              {prior.duplicate_key(v) for _, v in data["validation_pairs"]}),
        "train_validation_normalized_projected_value_overlap": len(data["train_keys"] & data["val_keys"]),
        "validation_rows_removed_for_train_near_duplicate": {
            label: sum(row["label"] == label for row in data["validation"]) -
                   sum(row["label"] == label for row in data["clean_validation"])
            for label in ("sqli", "benign")},
        "training_conflicting_value_keys_removed": len(data["training_conflicts"]),
        "calibration_rows": dict(Counter(row["label"] for row in data["calibration_rows"])),
        "evaluation_rows": dict(Counter(row["label"] for row in data["evaluation_rows"])),
        "calibration_group_count": len(cal_groups),
        "evaluation_group_count": len(eval_groups),
        "calibration_group_manifest_sha256": sha_text("\n".join(sorted(map(str, cal_groups)))),
        "evaluation_group_manifest_sha256": sha_text("\n".join(sorted(map(str, eval_groups)))),
        "calibration_row_manifest_sha256": row_manifest(data["calibration_rows"]),
        "evaluation_row_manifest_sha256": row_manifest(data["evaluation_rows"]),
        "filtered_validation_row_manifest_sha256": row_manifest(data["clean_validation"]),
        "approved_exact_q_field_support": q_support,
        "synthetic_control_splits": {
            split: {"rows": len(rows), "families": dict(Counter(row["family"] for row in rows)),
                    "groups": len({row["group"] for row in rows}),
                    "group_manifest_sha256": sha_text("\n".join(sorted(
                        {row["group"] for row in rows}))),
                    "normalized_value_manifest_sha256": value_manifest(
                        [row["value"] for row in rows])}
            for split, rows in synthetic.items()},
        "synthetic_template_groups_cross_split": 0,
        "synthetic_values_cross_split_or_source_overlap": 0,
        "calibration_evaluation_group_overlap": 0,
        "app_identity_available": False,
        "whole_app_holdout_available": False,
        "independent_final_reserve_opened": False,
        "original_capstone_holdouts_opened": False,
    }


def freeze_or_verify_manifest(data, freeze):
    current = split_manifest(data)
    if freeze:
        assert not MANIFEST.exists(), "Refusing to overwrite a frozen development manifest."
        MANIFEST.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        frozen = json.loads(MANIFEST.read_text(encoding="utf-8"))
        assert frozen == current, "Approved exports or deterministic split have changed since freeze."
    return current, prior.sha256(MANIFEST)


def fit_spec(spec, x, y):
    if spec["kind"] == "tfidf_logreg":
        vectorizer = TfidfVectorizer(analyzer="char", ngram_range=tuple(spec["ngrams"]),
                                     max_features=50000, sublinear_tf=True, dtype=np.float64)
        features = vectorizer.fit_transform(x)
        model = LogisticRegression(C=spec["C"], class_weight="balanced", max_iter=1000,
                                   random_state=1729, solver="lbfgs")
    else:
        vectorizer = CountVectorizer(analyzer="char", ngram_range=tuple(spec["ngrams"]),
                                     max_features=50000, binary=True)
        features = vectorizer.fit_transform(x)
        model = ComplementNB(alpha=spec["alpha"])
    with threadpool_limits(limits=1):
        model.fit(features, y)
    return vectorizer, model


def value_score(vectorizer, model, values):
    if not values:
        return 0.0
    return float(np.max(model.predict_proba(vectorizer.transform(values))[:, 1]))


def model_scores(rows, vectorizer, model):
    values = [decoded_values(row) for row in rows]
    return [value_score(vectorizer, model, row_values) for row_values in values], [bool(v) for v in values]


def metrics(rows, scores, present, threshold):
    return prior.evaluate([row["label"] for row in rows], scores, threshold, present,
                          [row["group"] for row in rows])


def score_old(row, vectorizer, model):
    text = request_text({key: row[key] for key in ("method", "target", "body")})
    return float(model.predict_proba(vectorizer.transform([text]))[0, list(model.classes_).index("sqli")])


def synthetic_request(value):
    return {"label": "benign", "group": "synthetic-control", "method": "GET",
            "target": "/rest/products/search?" + urlencode({"q": value}), "body": ""}


def calibrate_or_threshold(labels, groups, old_scores, new_scores, present):
    options = sorted({float(score) for score, has in zip(new_scores, present, strict=True) if has})
    options = [0.0] + options + ([float(np.nextafter(max(options), np.inf))] if options else [1.0])
    feasible = []
    for threshold in options:
        flags = [old >= OLD_THRESHOLD or (has and score >= threshold)
                 for old, score, has in zip(old_scores, new_scores, present, strict=True)]
        result = prior.metrics_from_flags(labels, flags, groups)
        if result["false_positive_rate"] <= 0.01 and result["group_gate_met"]:
            feasible.append((threshold, result))
    return max(feasible, key=lambda item: (
        item[1]["recall"], item[1]["f1"], -item[1]["false_positive_rate"], item[0])) if feasible else (None, None)


def latency_ms(score_fn, rows, repeats=500):
    assert rows
    for row in rows[:20]:
        score_fn(row)
    timings = []
    for index in range(repeats):
        start = time.perf_counter_ns()
        score_fn(rows[index % len(rows)])
        timings.append((time.perf_counter_ns() - start) / 1e6)
    return {"p50": float(np.percentile(timings, 50)),
            "p95": float(np.percentile(timings, 95)), "samples": repeats}


def main(mode, output_path=None):
    data = load_development()
    manifest, manifest_sha = freeze_or_verify_manifest(data, mode == "freeze")
    if mode == "freeze":
        print(json.dumps({"status": "FROZEN_BEFORE_FITTING", "manifest": str(MANIFEST),
                          "manifest_sha256": manifest_sha, "split": manifest}, indent=2))
        return

    evaluation_rows = data["evaluation_rows"]
    calibration_rows = data["calibration_rows"]
    evaluation_values = [decoded_values(row) for row in evaluation_rows]
    evaluation_present = [bool(values) for values in evaluation_values]
    calibration_values = [decoded_values(row) for row in calibration_rows]
    calibration_present = [bool(values) for values in calibration_values]
    assert sum(row["label"] == "sqli" for row in evaluation_rows) >= 20
    assert sum(row["label"] == "sqli" and not has for row, has in
               zip(evaluation_rows, evaluation_present, strict=True)) > 0
    assert len(data["synthetic"]["calibration"]) == len(data["synthetic"]["evaluation"]) == 100

    old_vectorizer = joblib.load(OLD_MODEL_DIR / "tfidf.joblib")
    old_model = joblib.load(OLD_MODEL_DIR / "shared.joblib")
    assert json.loads((OLD_MODEL_DIR / "contract.json").read_text(encoding="utf-8"))["model_version"] == OLD_VERSION
    old_eval_scores = [score_old(row, old_vectorizer, old_model) for row in evaluation_rows]
    old_eval_flags = [score >= OLD_THRESHOLD for score in old_eval_scores]
    old_metrics = metrics(evaluation_rows, old_eval_scores, [True] * len(evaluation_rows), OLD_THRESHOLD)

    previous_contract = json.loads((STAGING_DIR / "contract.json").read_text(encoding="utf-8"))
    previous_vectorizer = joblib.load(STAGING_DIR / "vectorizer.joblib")
    previous_model = joblib.load(STAGING_DIR / "model.joblib")
    assert previous_contract["model_fingerprint"] == PREVIOUS_FINGERPRINT
    assert previous_contract["threshold"] == PREVIOUS_THRESHOLD
    assert prior.sha256(STAGING_DIR / "model.joblib") == previous_contract["model_sha256"]
    assert prior.sha256(STAGING_DIR / "vectorizer.joblib") == previous_contract["vectorizer_sha256"]
    assert prior.state_hash(previous_vectorizer, previous_model) == PREVIOUS_FINGERPRINT
    previous_scores, previous_present = model_scores(
        evaluation_rows, previous_vectorizer, previous_model)
    previous_metrics = metrics(evaluation_rows, previous_scores, previous_present, PREVIOUS_THRESHOLD)
    previous_flags = [has and score >= PREVIOUS_THRESHOLD
                      for score, has in zip(previous_scores, previous_present, strict=True)]

    train_synthetic = data["synthetic"]["train"]
    calibration_synthetic = data["synthetic"]["calibration"]
    evaluation_synthetic = data["synthetic"]["evaluation"]
    calibration_control_values = [row["value"] for row in calibration_synthetic]
    specs = [
        {"name": "char_1_5_balanced_tfidf_logistic", "kind": "tfidf_logreg",
         "ngrams": [1, 5], "C": 1.0},
        {"name": "char_2_6_binary_complement_nb", "kind": "complement_nb",
         "ngrams": [2, 6], "alpha": 0.1},
    ]
    results = []
    trained = {}
    base_x = data["base_x"]
    base_y = data["base_y"]
    for spec in specs:
        for add_synthetic in (False, True):
            x = list(base_x)
            y = list(base_y)
            if add_synthetic:
                x.extend(row["value"] for row in train_synthetic)
                y.extend([False] * len(train_synthetic))
            vectorizer, model = fit_spec(spec, x, np.asarray(y, dtype=bool))
            dev_cal_scores, dev_cal_present = model_scores(calibration_rows, vectorizer, model)
            control_cal_scores = model.predict_proba(
                vectorizer.transform(calibration_control_values))[:, 1].tolist()
            cal_labels = [row["label"] for row, has in zip(
                calibration_rows, dev_cal_present, strict=True) if has]
            cal_groups = [row["group"] for row, has in zip(
                calibration_rows, dev_cal_present, strict=True) if has]
            cal_scores = [score for score, has in zip(dev_cal_scores, dev_cal_present, strict=True) if has]
            cal_labels += ["benign"] * len(control_cal_scores)
            cal_groups += [row["group"] for row in calibration_synthetic]
            cal_scores += control_cal_scores
            threshold, cal_metrics, _ = prior.choose_threshold(
                cal_labels, cal_scores, [True] * len(cal_scores), cal_groups)
            eval_scores, eval_present = model_scores(evaluation_rows, vectorizer, model)
            eval_metrics = metrics(evaluation_rows, eval_scores, eval_present, threshold)
            eval_flags = [has and score >= threshold for score, has in
                          zip(eval_scores, eval_present, strict=True)]
            synthetic_scores = model.predict_proba(vectorizer.transform(
                [row["value"] for row in evaluation_synthetic]))[:, 1].tolist()
            synthetic_flags = [score >= threshold for score in synthetic_scores]
            by_family = {}
            for family in SYNTHETIC_BASES["evaluation"]:
                indexes = [i for i, row in enumerate(evaluation_synthetic) if row["family"] == family]
                by_family[family] = {"controls": len(indexes),
                                     "false_alerts": sum(synthetic_flags[i] for i in indexes)}
            candidate_name = spec["name"] + ("_with_200_synthetic_benign" if add_synthetic else "_no_synthetic_benign")
            candidate = {
                "name": candidate_name, "algorithm": spec, "synthetic_training_rows": len(train_synthetic) if add_synthetic else 0,
                "source_training_rows": len(base_x), "total_training_rows": len(x),
                "threshold_selected_on_calibration_only": float(threshold),
                "calibration_metrics": cal_metrics,
                "development_evaluation_metrics": eval_metrics,
                "no_score_rows": sum(not has for has in eval_present),
                "no_score_by_label": dict(Counter(row["label"] for row, has in
                                                   zip(evaluation_rows, eval_present, strict=True) if not has)),
                "model_fingerprint": prior.state_hash(vectorizer, model),
                "latency_ms_full_value_extraction_and_scoring": latency_ms(
                    lambda row: value_score(vectorizer, model, decoded_values(row)), evaluation_rows),
                "synthetic_evaluation_false_alerts": sum(synthetic_flags),
                "synthetic_evaluation_controls": len(synthetic_flags),
                "synthetic_false_alerts_by_family": by_family,
            }
            trained[candidate_name] = {
                "vectorizer": vectorizer, "model": model, "threshold": float(threshold),
                "eval_scores": eval_scores, "eval_present": eval_present,
                "eval_flags": eval_flags, "synthetic_flags": synthetic_flags,
            }
            old_overlap = prior.decision_overlap(
                [row["label"] for row in evaluation_rows], old_eval_flags, eval_flags,
                list(range(len(evaluation_rows))))
            candidate["overlap_with_frozen_full_request_model"] = old_overlap
            candidate["new_only_sqli_detections_vs_frozen"] = old_overlap["sqli"]["only_new"]
            candidate["extra_benign_alerts_vs_frozen"] = old_overlap["benign"]["only_new"]
            candidate["or_combination_metrics_at_calibrated_input_threshold"] = prior.metrics_from_flags(
                [row["label"] for row in evaluation_rows],
                [old or new for old, new in zip(old_eval_flags, eval_flags, strict=True)],
                [row["group"] for row in evaluation_rows])
            candidate["or_combination_latency_ms"] = latency_ms(
                lambda row: (score_old(row, old_vectorizer, old_model) >= OLD_THRESHOLD) or
                            (value_score(vectorizer, model, decoded_values(row)) >= threshold),
                evaluation_rows)
            results.append(candidate)

    # Tune only the new model threshold against the frozen baseline on calibration rows + held-out calibration controls.
    combined = []
    old_cal_scores = [score_old(row, old_vectorizer, old_model) for row in calibration_rows]
    for candidate in results:
        state = trained[candidate["name"]]
        candidate_vectorizer, candidate_model = state["vectorizer"], state["model"]
        cal_value_scores, cal_has_values = model_scores(calibration_rows, candidate_vectorizer, candidate_model)
        combo_labels = [row["label"] for row in calibration_rows]
        combo_groups = [row["group"] for row in calibration_rows]
        combo_old = list(old_cal_scores)
        combo_new = list(cal_value_scores)
        combo_present = list(cal_has_values)
        synthetic_old_rows = [synthetic_request(row["value"]) for row in calibration_synthetic]
        combo_old += [score_old(row, old_vectorizer, old_model) for row in synthetic_old_rows]
        combo_new += [value_score(candidate_vectorizer, candidate_model, [row["value"]])
                      for row in calibration_synthetic]
        combo_labels += ["benign"] * len(calibration_synthetic)
        combo_groups += [row["group"] for row in calibration_synthetic]
        combo_present += [True] * len(calibration_synthetic)
        baseline_cal_flags = [score >= OLD_THRESHOLD for score in combo_old]
        baseline_cal_metrics = prior.metrics_from_flags(combo_labels, baseline_cal_flags, combo_groups)
        combo_threshold, combo_cal_metrics = calibrate_or_threshold(
            combo_labels, combo_groups, combo_old, combo_new, combo_present)
        state["combined_threshold"] = combo_threshold
        eval_flags = state["eval_flags"]
        if combo_threshold is None:
            combined_flags = list(old_eval_flags)
        else:
            combined_flags = [old or (has and score >= combo_threshold)
                              for old, score, has in zip(old_eval_flags, state["eval_scores"],
                                                         state["eval_present"], strict=True)]
        combo_eval_metrics = prior.metrics_from_flags(
            [row["label"] for row in evaluation_rows], combined_flags,
            [row["group"] for row in evaluation_rows])
        combined.append({
            "candidate": candidate["name"],
            "threshold_selected_on_calibration_only": combo_threshold,
            "calibration_metrics": combo_cal_metrics,
            "frozen_baseline_calibration_metrics": baseline_cal_metrics,
            "threshold_not_selected_reason": (
                "Frozen baseline already exceeds the 1% false-alert cap on the grouped calibration population, so an OR rule cannot satisfy it."
                if combo_threshold is None and baseline_cal_metrics["false_positive_rate"] > 0.01 else
                "No candidate threshold met the 1% false-alert and group-recall calibration constraints."
                if combo_threshold is None else None),
            "development_evaluation_metrics": combo_eval_metrics,
            "overlap_with_frozen_full_request_model": prior.decision_overlap(
                [row["label"] for row in evaluation_rows], old_eval_flags, combined_flags,
                list(range(len(evaluation_rows)))),
            "latency_ms_total_old_plus_new": latency_ms(
                lambda row: (score_old(row, old_vectorizer, old_model) >= OLD_THRESHOLD) or
                            (combo_threshold is not None and
                             value_score(candidate_vectorizer, candidate_model, decoded_values(row)) >= combo_threshold),
                evaluation_rows),
        })

    previous_overlap = prior.decision_overlap(
        [row["label"] for row in evaluation_rows], old_eval_flags, previous_flags,
        list(range(len(evaluation_rows))))
    synthetic_rows = [synthetic_request(row["value"]) for row in evaluation_synthetic]
    old_synthetic_scores = [score_old(row, old_vectorizer, old_model) for row in synthetic_rows]
    previous_synthetic_scores = [value_score(previous_vectorizer, previous_model, [row["value"]])
                                 for row in evaluation_synthetic]
    synthetic_results = {
        "frozen_full_request": {
            "false_alerts": sum(score >= OLD_THRESHOLD for score in old_synthetic_scores),
            "controls": len(old_synthetic_scores),
            "by_family": {family: {"controls": 20, "false_alerts": sum(
                old_synthetic_scores[i] >= OLD_THRESHOLD for i, row in enumerate(evaluation_synthetic)
                if row["family"] == family)} for family in SYNTHETIC_BASES["evaluation"]},
        },
        "previous_input_only": {
            "false_alerts": sum(score >= PREVIOUS_THRESHOLD for score in previous_synthetic_scores),
            "controls": len(previous_synthetic_scores),
            "by_family": {family: {"controls": 20, "false_alerts": sum(
                previous_synthetic_scores[i] >= PREVIOUS_THRESHOLD for i, row in enumerate(evaluation_synthetic)
                if row["family"] == family)} for family in SYNTHETIC_BASES["evaluation"]},
        },
    }
    for name, state in trained.items():
        vectorizer, model, threshold = state["vectorizer"], state["model"], state["threshold"]
        vals = [row["value"] for row in evaluation_synthetic]
        value_scores = model.predict_proba(vectorizer.transform(vals))[:, 1].tolist()
        flags = [score >= threshold for score in value_scores]
        family_metrics = {}
        for family in SYNTHETIC_BASES["evaluation"]:
            indexes = [i for i, row in enumerate(evaluation_synthetic) if row["family"] == family]
            family_metrics[family] = {"controls": len(indexes),
                                      "false_alerts": sum(flags[i] for i in indexes),
                                      "false_alert_rate": sum(flags[i] for i in indexes) / len(indexes)}
        synthetic_results[name] = {"false_alerts": sum(flags), "controls": len(flags),
                                   "false_alert_rate": sum(flags) / len(flags),
                                   "by_family": family_metrics}

    effects = {}
    for spec in specs:
        no_name = spec["name"] + "_no_synthetic_benign"
        yes_name = spec["name"] + "_with_200_synthetic_benign"
        no = next(row for row in results if row["name"] == no_name)
        yes = next(row for row in results if row["name"] == yes_name)
        effects[spec["name"]] = {
            "recall_change_percentage_points": 100 * (yes["development_evaluation_metrics"]["recall"] -
                                                        no["development_evaluation_metrics"]["recall"]),
            "existing_benign_fp_change": yes["development_evaluation_metrics"]["fp"] -
                                          no["development_evaluation_metrics"]["fp"],
            "synthetic_false_alert_change": yes["synthetic_evaluation_false_alerts"] -
                                             no["synthetic_evaluation_false_alerts"],
            "no_synthetic_model": no_name, "with_synthetic_model": yes_name,
        }

    output = {
        "scope": "SQLi only; offline development on approved train/validation exports; no XSS, blocking, or routing activity.",
        "dataset": {
            "source": "Mendeley Multi-Class Web Attack Dataset v2, DOI 10.17632/zhzd5j9ffy.2; CC BY 4.0 as audited in docs/dataset-audit.md.",
            "label_quality_limit": "Dataset request labels; prior sampled label review only, not independent per-row exploit confirmation. App identity is absent.",
            "train_export_sha256": data["train_hash"], "validation_export_sha256": data["validation_hash"],
            "positive_source_audit": {
                "approved_source": "Only the named train/validation exports were read. Train and validation labels inherit the request-level Mendeley class; no source app or parameter-to-app mapping exists.",
                "additional_leads_not_used": [
                    {"name": "Mendeley SQL Injection Attack Dataset v1", "url": "https://data.mendeley.com/datasets/mmc4sdmnrc/1",
                     "license": "CC BY 4.0 on the publisher record; upstream Kaggle/GitHub source terms were not individually verified.",
                     "reported_counts": "47,464 SQL queries: 21,664 malicious and 25,800 normal.",
                     "label_and_lineage": "Binary SQL-query labels; publisher says records were manually gathered from Kaggle and GitHub. No row-level source IDs or outcome adjudication are documented on the record.",
                     "input_fit": "SQL query strings are not documented as decoded web user values and have no HTTP app, route, or parameter mapping.",
                     "overlap_and_disposition": "Exact/near overlap and upstream source overlap with the frozen model are unknown; no raw data opened and no use in this fit."},
                    {"name": "RbSQLi Mendeley v5", "url": "https://data.mendeley.com/datasets/xz4d5zj5yw/5",
                     "license": "CC BY 4.0 according to publisher metadata.",
                     "reported_counts": "2,699,570 malicious and 7,490,880 benign in v4 metadata; v5 is a revised version.",
                     "label_and_lineage": "Publisher describes rule-based labeling; positives include PayloadsAllTheThings SQL payloads and ChatGPT-generated classes, with sanitization/anonymization described but no independent app outcomes.",
                     "input_fit": "String payloads match scalar text shape, but no HTTP route/app mapping or proof the strings were decoded user values; query strings may represent SQL workload rather than user search input.",
                     "overlap_and_disposition": "PayloadsAllTheThings lineage cannot be excluded from earlier public attack-source lineage; raw data was not opened and AGENTS.md permits model development only on the two named exports."},
                    {"name": "Superviz26-SQL v2", "url": "https://zenodo.org/records/21068333",
                     "license": "CC BY 4.0 according to Zenodo datasheet.",
                     "reported_counts": "Publisher reports full workload counts by domain: OurAirports 336,281 attack / 3,352,696 normal; Sakila 1,068,249 / 10,599,527; AdventureWorks 1,315,456 / 13,073,150; OHR 383,338 / 3,785,340. These are SQL-workload rows, not verified nonempty user_inputs counts.",
                     "label_and_lineage": "Binary labels, attack technique, and attack_status success/failure are published. Positives were generated with sqlmap against simulated vulnerable HTTP endpoints; confirm user_inputs-to-label alignment before use.",
                     "input_fit": "Promising scalar lead: Zenodo documents user_inputs as the user input without the SQL template. Exact decoded GET q compatibility, JavaScript truncation behavior, and nonempty per-class/domain counts remain unverified.",
                     "overlap_and_disposition": "query_template_id, attack_id, and domain support related-group separation; LODO leaves one domain out. OurAirports is reused verbatim from Superviz25-SQL. Exact overlap with the approved exports/frozen model is unknown. No archive values were opened; AGENTS.md restricts this Phase 5 fit to the named exports."},
                    {"name": "HttpParamsDataset", "url": "https://github.com/Morzeux/HttpParamsDataset",
                     "license": "Repository lists MIT; upstream rights for CSIC2010, sqlmap, xssya, Vega, and FuzzDB material are not independently resolved.",
                     "reported_counts": "README reports 10,852 SQLi values and 19,304 benign values.",
                     "label_and_lineage": "Attack-family labels identify payload intent/source, not per-app observed outcomes; upstream/source groups and duplicates require row-level audit.",
                     "input_fit": "Parameter-value strings are the closest field-shape match to decoded q, but app, route, encoding, and per-row provenance are absent.",
                     "overlap_and_disposition": "Previously audited as source/rights/lineage unresolved; raw data not opened, not added."}
                ]
            },
        },
        "input_contract": {
            "feature": "one decoded nonempty URI query value at a time; parameter names discarded; request score is max across values as a generic scalar projection.",
            "preprocessing_for_new_model_training_eval_and_staging_shape": "decode once; apply Juice Shop's 200 JavaScript UTF-16 code-unit truncation; then UTF-8 bound to 2048 bytes; empty/missing produces no score.",
            "approved_runtime_profile": "Juice Shop GET /rest/products/search decoded q only; this source has no app or parameter mapping. The all-parameter max is a string-shape diagnostic, not verified Juice Shop q-profile evidence.",
            "metadata_not_features": ["app", "route", "parameter name", "source", "group"],
            "exact_q_field_support": manifest["approved_exact_q_field_support"],
        },
        "split": {
            "manifest_path": str(MANIFEST.relative_to(ROOT)).replace("\\", "/"),
            "manifest_sha256": manifest_sha,
            "manifest": manifest,
            "calibration_and_evaluation_groups_disjoint": True,
            "fit_uses_train_export_only": True,
            "thresholds_use_calibration_groups_and_separate_synthetic_cal_controls_only": True,
            "development_evaluation_is_not_independent_final": True,
            "reason_not_independent": "The validation export and prior selected input-only model have already informed development; no app attribution or independent reserve is available.",
        },
        "acceptance_limits_unchanged": {"positives_detected": "at least 114/120", "benign_false_alerts": "at most 1/100", "qualifying_group_recall": "at least 80% for each positive group with 20 or more examples"},
        "baseline": {
            "name": "unchanged frozen full-request model", "version": OLD_VERSION,
            "threshold": OLD_THRESHOLD, "feature_fields": ["method", "target", "body"],
            "development_evaluation_metrics": old_metrics,
            "latency_ms_full_request_preprocessing_and_scoring": latency_ms(
                lambda row: score_old(row, old_vectorizer, old_model), evaluation_rows),
        },
        "previous_input_only_candidate": {
            "fingerprint": PREVIOUS_FINGERPRINT, "threshold": PREVIOUS_THRESHOLD,
            "model_sha256": previous_contract["model_sha256"],
            "vectorizer_sha256": previous_contract["vectorizer_sha256"],
            "development_evaluation_metrics": previous_metrics,
            "no_score_rows": sum(not has for has in previous_present),
            "no_score_by_label": dict(Counter(row["label"] for row, has in
                                               zip(evaluation_rows, previous_present, strict=True) if not has)),
            "overlap_with_frozen_model": previous_overlap,
            "latency_ms_value_extraction_and_scoring": latency_ms(
                lambda row: value_score(previous_vectorizer, previous_model, decoded_values(row)), evaluation_rows),
        },
        "candidate_comparisons": results,
        "synthetic_training_effects": effects,
        "synthetic_evaluation_by_model": synthetic_results,
        "combined_threshold_experiments": combined,
        "existing_labeled_benign_results_separate_from_synthetic": {
            "population": "Benign request rows in the grouped development evaluation partition after normalized overlap exclusion.",
            "count": sum(row["label"] == "benign" for row in evaluation_rows),
            "model_results": {"frozen": old_metrics["fp"], "previous_input_only": previous_metrics["fp"],
                              **{row["name"]: row["development_evaluation_metrics"]["fp"] for row in results}},
            "app_attribution": "unknown; these controls are not proven ordinary Juice Shop searches.",
        },
        "model_overlap": {
            "frozen_vs_previous_input_only": previous_overlap,
            "per_candidate": {row["name"]: row["overlap_with_frozen_full_request_model"] for row in results},
        },
        "selection": {
            "best_development_candidate": max(results, key=lambda row: (
                row["development_evaluation_metrics"]["recall"],
                -row["development_evaluation_metrics"]["false_positive_rate"],
                row["development_evaluation_metrics"]["f1"]))["name"],
            "acceptance_verdict": "BLOCKED: no independent app-held-out final data; development results do not satisfy the acceptance evidence requirement.",
            "no_threshold_or_acceptance_limit_was_selected_from_final_data": True,
        },
        "independent_final": {"status": "NOT_RUN", "eligible_positives": 0, "eligible_benign_controls": 0,
                              "original_capstone_holdouts_opened": False,
                              "historical_failed_crs_evaluation_changed": False},
        "source_or_telemetry_changes": "None.",
    }
    out = Path(output_path) if output_path else HERE / "development-report.json"
    out.write_text(json.dumps(output, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(out), "manifest_sha256": manifest_sha,
                      "evaluation_rows": manifest["evaluation_rows"],
                      "frozen": old_metrics, "previous": previous_metrics,
                      "candidates": [{"name": row["name"], "threshold": row["threshold_selected_on_calibration_only"],
                                      "metrics": row["development_evaluation_metrics"],
                                      "synthetic_fp": row["synthetic_evaluation_false_alerts"],
                                      "new_only_sqli": row["new_only_sqli_detections_vs_frozen"],
                                      "extra_benign_fp": row["extra_benign_alerts_vs_frozen"]} for row in results],
                      "synthetic_effects": effects,
                      "combined": [{"candidate": row["candidate"], "threshold": row["threshold_selected_on_calibration_only"],
                                    "metrics": row["development_evaluation_metrics"]} for row in combined],
                      "independent_final": output["independent_final"]}, indent=2))


if __name__ == "__main__":
    with threadpool_limits(limits=1):
        mode = sys.argv[1] if len(sys.argv) > 1 else "run"
        assert mode in ("freeze", "run")
        main(mode, sys.argv[2] if len(sys.argv) > 2 else None)
