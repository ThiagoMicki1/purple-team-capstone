"""Compare frozen Phase 3 SQLi/XSS scores with a fixed local syntax baseline.

This reads only the explicitly authorized validation-inputs.jsonl development file.
It does not train, tune thresholds, print inputs, or open any holdout or raw source.
"""

from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))

from offline_detector import BOUNDS, Detector, request_text  # noqa: E402

EXPECTED_VALIDATION_SHA256 = "94b734e18cf9dd608cf9defbc117f5180e369bbcb57ba5e097383c68fc565bfc"
EXPECTED_TRAIN_SHA256 = "34ecdde8fc9153419e1414377bce6408f0c124b7433feba8d317c5c14acdc88b"
EXPECTED_THRESHOLDS = {
    "sqli": 0.20708153611682614,
    "xss": 0.23780463217514838,
}

# Fixed syntax rules are a comparison baseline only; they are not deployed.
RULES = {
    "sqli": {
        "union_select": re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I),
        "tautology": re.compile(
            r"(?:['\"`]|%27|%22)\s*(?:or|and)\s+"
            r"(?:['\"`][^'\"`]{1,32}['\"`]|\d+)\s*=\s*"
            r"(?:['\"`][^'\"`]{1,32}['\"`]|\d+)", re.I
        ),
        "stacked_statement": re.compile(
            r";\s*(?:select|insert|update|delete|drop|alter|create)\b", re.I
        ),
        "time_delay": re.compile(
            r"\b(?:sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b", re.I
        ),
    },
    "xss": {
        "script_element": re.compile(r"<\s*script\b", re.I),
        "event_attribute": re.compile(r"\bon[a-z]{2,}\s*=", re.I),
        "javascript_uri": re.compile(r"\bjavascript\s*:", re.I),
        "active_element": re.compile(r"<\s*(?:svg|iframe|object|embed)\b", re.I),
    },
}


def metrics(labels, flags, family, group_ids):
    positive = [label == family for label in labels]
    benign = [label == "benign" for label in labels]
    tp = sum(flag and truth for flag, truth in zip(flags, positive, strict=True))
    fp = sum(flag and not truth for flag, truth in zip(flags, positive, strict=True))
    fn = sum(not flag and truth for flag, truth in zip(flags, positive, strict=True))
    benign_fp = sum(flag and truth for flag, truth in zip(flags, benign, strict=True))
    positive_total = sum(positive)
    benign_total = sum(benign)
    groups = defaultdict(lambda: [0, 0])
    for flag, truth, group in zip(flags, positive, group_ids, strict=True):
        if truth:
            groups[group][0] += int(flag)
            groups[group][1] += 1
    eligible = [
        detected / total for detected, total in groups.values() if total >= 20
    ]
    return {
        "positives": positive_total,
        "benign_controls": benign_total,
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives_all_negative": fp,
        "benign_false_alerts": benign_fp,
        "recall": tp / positive_total if positive_total else None,
        "benign_false_alert_rate": benign_fp / benign_total if benign_total else None,
        "development_acceptance": (
            "PASS" if positive_total and benign_total
            and tp / positive_total >= 0.95
            and benign_fp / benign_total <= 0.01
            and all(value >= 0.80 for value in eligible)
            else "FAIL"
        ),
        "groups_with_at_least_20_positives": len(eligible),
        "minimum_eligible_group_recall": min(eligible) if eligible else None,
        "eligible_groups_below_80_percent": sum(value < 0.80 for value in eligible),
    }


def target_profile(row):
    parts = urlsplit(row["target"])
    try:
        query = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=256)
    except ValueError:
        query = []
    return parts, len(query) == 1 and query[0][0] == "q" and bool(query[0][1])


def runtime_shape(rows):
    routes = {"sqli": "/rest/products/search", "xss": "/search"}
    counts = Counter()
    for row in rows:
        parts, one_q = target_profile(row)
        base = row["label"]
        counts[f"{base}:rows"] += 1
        counts[f"{base}:get_empty_body"] += row["method"].upper() == "GET" and row["body"] == ""
        counts[f"{base}:one_nonempty_q"] += one_q
        counts[f"{base}:runtime_route_q_profile"] += (
            row["method"].upper() == "GET" and row["body"] == "" and one_q
            and parts.path == routes.get(base)
        )
        if base == "benign":
            counts["benign:either_runtime_route_q_profile"] += (
                row["method"].upper() == "GET" and row["body"] == "" and one_q
                and parts.path in routes.values()
            )
    return {
        "deployed_category_routes": routes,
        "counts_by_label": dict(sorted(counts.items())),
        "compatible_positive_rows": {
            family: counts[f"{family}:runtime_route_q_profile"] for family in routes
        },
        "compatible_benign_controls": counts["benign:either_runtime_route_q_profile"],
        "compatible_benign_controls_by_route": {
            route: sum(
                row["label"] == "benign" and row["method"].upper() == "GET"
                and row["body"] == "" and (parts := target_profile(row))[0].path == route
                and parts[1]
                for row in rows
            )
            for route in routes.values()
        },
        "note": "Counts are shape-only; no target, query value, or body content is emitted.",
    }


def main():
    assert target_profile({"target": "/search?q=inert"})[1]
    assert not target_profile({"target": "/search?q=inert&x=1"})[1]
    stage = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase2Staging"
    train_path = stage / "train-inputs.jsonl"
    train_digest = hashlib.sha256(train_path.read_bytes()).hexdigest()
    assert train_digest == EXPECTED_TRAIN_SHA256, "authorized train export digest changed"
    train_rows = [json.loads(line) for line in train_path.read_text(encoding="utf-8").splitlines()]
    assert train_rows and all(row["label"] in ("benign", "sqli", "xss") for row in train_rows)
    assert all(row["group"] for row in train_rows)
    assert all(all(isinstance(row[field], str) for field in BOUNDS) for row in train_rows)
    validation_path = stage / "validation-inputs.jsonl"
    digest = hashlib.sha256(validation_path.read_bytes()).hexdigest()
    assert digest == EXPECTED_VALIDATION_SHA256, "authorized validation export digest changed"
    rows = [json.loads(line) for line in validation_path.read_text(encoding="utf-8").splitlines()]
    assert rows and all(row["label"] in ("benign", "sqli", "xss") for row in rows)
    assert all(row["group"] for row in rows)
    assert all(all(isinstance(row[field], str) for field in BOUNDS) for row in rows)

    detector = Detector(ROOT / "evidence" / "phase-3" / "default" / "shared")
    assert detector.contract["model_version"] == "v1-17914f353edfc958"
    assert detector.contract["thresholds"] == EXPECTED_THRESHOLDS
    texts = [request_text(row) for row in rows]
    labels = [row["label"] for row in rows]
    group_ids = [row["group"] for row in rows]
    scores = detector.probabilities(texts)

    model_flags = {
        family: [score >= EXPECTED_THRESHOLDS[family] for score in scores[:, index]]
        for index, family in enumerate(("sqli", "xss"))
    }
    false_negative_shape = {}
    for family in RULES:
        missed = [
            row for row, label, flag in zip(rows, labels, model_flags[family], strict=True)
            if label == family and not flag
        ]
        false_negative_shape[family] = {
            "count": len(missed),
            "method_counts": dict(sorted(Counter(row["method"].upper() for row in missed).items())),
            "nonempty_body_count": sum(bool(row["body"]) for row in missed),
            "target_byte_lengths": sorted(len(row["target"].encode("utf-8")) for row in missed),
            "body_byte_lengths": sorted(len(row["body"].encode("utf-8")) for row in missed),
        }
    rule_flags = {
        family: [any(pattern.search(text) for pattern in family_rules.values()) for text in texts]
        for family, family_rules in RULES.items()
    }
    hybrid_flags = {
        family: [model or rule for model, rule in zip(model_flags[family], rule_flags[family], strict=True)]
        for family in RULES
    }

    rule_attribution = {}
    for family, family_rules in RULES.items():
        rule_attribution[family] = {
            name: {
                "positive_matches": sum(
                    pattern.search(text) is not None and label == family
                    for text, label in zip(texts, labels, strict=True)
                ),
                "benign_matches": sum(
                    pattern.search(text) is not None and label == "benign"
                    for text, label in zip(texts, labels, strict=True)
                ),
            }
            for name, pattern in family_rules.items()
        }

    truncation = Counter(
        field for row in rows for field, limit in BOUNDS.items()
        if len(row[field].encode("utf-8")) > limit
    )
    result = {
        "development_only": True,
        "validation_path_basename": validation_path.name,
        "validation_sha256": digest,
        "authorized_train_split_shape": {
            "path_basename": train_path.name,
            "sha256": train_digest,
            "rows": len(train_rows),
            "label_counts": dict(sorted(Counter(row["label"] for row in train_rows).items())),
            "runtime_input_shape": runtime_shape(train_rows),
        },
        "rows": len(rows),
        "label_counts": dict(sorted(Counter(labels).items())),
        "unique_groups": len(set(group_ids)),
        "fields": list(BOUNDS),
        "bounds_utf8_bytes": BOUNDS,
        "rows_over_runtime_bound_by_field": dict(sorted(truncation.items())),
        "runtime_input_shape": runtime_shape(rows),
        "model_false_negative_shape": false_negative_shape,
        "model_version": detector.contract["model_version"],
        "model_thresholds_unchanged": detector.contract["thresholds"],
        "rules_version": "phase5-dev-syntax-baseline-v1",
        "rules": {family: list(family_rules) for family, family_rules in RULES.items()},
        "rule_attribution": rule_attribution,
        "families": {
            family: {
                "model": metrics(labels, model_flags[family], family, group_ids),
                "rules": metrics(labels, rule_flags[family], family, group_ids),
                "model_or_rules": metrics(labels, hybrid_flags[family], family, group_ids),
            }
            for family in RULES
        },
        "diagnostic_limits": [
            "The validation export is development data previously used for model selection and threshold selection.",
            "Development acceptance is not the final independent evaluation.",
            "The syntax baseline is hand-authored for comparison and is not deployed or tuned on the Phase 5 evaluation set.",
            "Group IDs are payload-template groups; CRS rule-group criteria are not equivalent to these groups.",
        ],
        "training_performed": False,
        "holdout_files_opened": False,
        "input_values_or_payloads_printed": False,
    }
    print(json.dumps(result, sort_keys=True, indent=2,
                     default=lambda value: value.item() if hasattr(value, "item") else str(value)))


if __name__ == "__main__":
    main()
