"""Build a frozen, evaluation-only SQLi/XSS challenge from pinned fixtures."""

from __future__ import annotations

import hashlib
import json
import random
import subprocess
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import yaml


ROOT = Path(r"C:\p5s20261120\owasp-crs-v430")
APP_CONFIG = Path(r"C:\p5s20261120\js\config\default.yml")
OUT = Path(__file__).parent / "evaluation"
CRS_REVISION = "e03a4f6dabc7a30ebd8c52c97d28a154f590a48f"
SEED = 20261120
COUNTS = {"sqli": 120, "xss": 120}
CONTROL_COUNT = 100
ROUTES = {"sqli": "/rest/products/search", "xss": "/search"}
RULE_DIRS = {
    "sqli": "REQUEST-942-APPLICATION-ATTACK-SQLI",
    "xss": "REQUEST-941-APPLICATION-ATTACK-XSS",
}
XSS_QUERIES = {
    "A help article describes {topic} in plain language.",
    "The catalog includes a note about {topic}.",
    "A student reads {topic} in a tutorial.",
    "Search the help index for {topic} notes.",
    "The reference card explains {topic} without running code.",
    "A book index mentions {topic} as text.",
    "The guide compares {topic} examples.",
    "A support ticket asks about {topic}.",
    "The product review quotes {topic} from a manual.",
}
XSS_TOPICS = (
    "the literal script tag",
    "escaped HTML text",
    "event-handler attributes",
    "an SVG example",
    "a javascript URL example",
    "HTML entity encoding",
)
SQLI_QUERIES = {
    "A help article discusses {topic} in plain language.",
    "The catalog includes a note about {topic}.",
    "A student reads {topic} in a tutorial.",
    "Search the help index for {topic} notes.",
    "The reference card explains {topic} without running code.",
    "A book index mentions {topic} as text.",
    "The guide compares {topic} examples.",
    "A support ticket asks about {topic}.",
    "The product review quotes {topic} from a manual.",
}
SQLI_TOPICS = (
    "SQL SELECT syntax",
    "a quoted apostrophe",
    "the OR logic operator",
    "database search help",
    "a table index",
    "query planning",
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def app_query(text: str, category: str) -> dict[str, str]:
    target = ROUTES[category] + "?q=" + quote(text, safe="-_.!~*'()")
    return {"method": "GET", "target": target, "body": ""}


def payload_from_request(input_row: dict) -> str:
    pieces: list[str] = []
    uri = urlsplit(input_row.get("uri", ""))
    pieces.extend(value for _, value in parse_qsl(uri.query, keep_blank_values=True))

    path = unquote(uri.path)
    for prefix in ("/post/", "/get/"):
        if path.startswith(prefix):
            path = path[len(prefix) :]
            break
    if path in ("/", "/post", "/get"):
        path = ""
    else:
        path = path.lstrip("/")
    if path:
        pieces.append(path)

    body = input_row.get("data", "")
    if body:
        content_type = next(
            (value.lower() for name, value in input_row.get("headers", {}).items()
             if name.lower() == "content-type"),
            "",
        )
        if "application/x-www-form-urlencoded" in content_type or ("=" in body and "{" not in body):
            fields = parse_qsl(body, keep_blank_values=True)
            pieces.extend(value for _, value in fields)
        else:
            pieces.append(body)
    return " ".join(piece for piece in pieces if piece)


def utf16_units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def load_attack_rows(category: str) -> tuple[list[dict], dict[str, str]]:
    fixture_dir = ROOT / "tests" / "regression" / "tests" / RULE_DIRS[category]
    fixture_hashes: dict[str, str] = {}
    unique: dict[str, dict] = {}
    for path in sorted(fixture_dir.glob("*.yaml")):
        fixture_hashes[path.name] = sha256(path)
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not isinstance(document, dict):
                continue
            rule_id = int(document["rule_id"])
            for test in document.get("tests", []):
                for stage_index, stage in enumerate(test.get("stages", []), start=1):
                    request = stage.get("input", {})
                    output = stage.get("output", {})
                    expected = output.get("log", {}).get("expect_ids", [])
                    if rule_id not in expected:
                        continue
                    payload = payload_from_request(request)
                    if not payload:
                        continue
                    if category == "sqli" and utf16_units(payload) > 200:
                        continue
                    target = app_query(payload, category)["target"]
                    if len(target.encode("utf-8")) > 2048:
                        continue
                    row = {
                        "category": category,
                        "label": 1,
                        "split": "eval_only",
                        "stratum": str(rule_id // 100),
                        "source": "OWASP CRS v4.30.0 regression fixture",
                        "source_file": path.name,
                        "source_rule_id": rule_id,
                        "source_test_id": str(test.get("test_id", "")),
                        "source_stage": stage_index,
                        "input": app_query(payload, category),
                        "input_text": payload,
                    }
                    unique.setdefault(payload, row)
    candidates = list(unique.values())
    if len(candidates) < COUNTS[category]:
        raise ValueError(f"Only {len(candidates)} unique compatible {category} positives")

    by_rule_group: dict[str, dict[int, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for row in candidates:
        by_rule_group[row["stratum"]][row["source_rule_id"]].append(row)
    rng = random.Random(SEED + (1 if category == "sqli" else 2))
    for rule_group in by_rule_group.values():
        for rows in rule_group.values():
            rng.shuffle(rows)

    wanted = (
        {"9421": 24, "9422": 24, "9423": 24, "9424": 24, "9425": 24}
        if category == "sqli"
        else {"9411": 58, "9412": 21, "9413": 33, "9414": 8}
    )
    selected: list[dict] = []
    for rule_group, count in wanted.items():
        grouped = by_rule_group.get(rule_group, {})
        bucket = [row for rule in sorted(grouped) for row in grouped[rule]]
        if len(bucket) < count:
            raise ValueError(f"Rule group {rule_group} has only {len(bucket)} unique candidates")
        selected.extend(bucket[:count])
    if len(selected) != COUNTS[category]:
        raise ValueError(f"Wrong positive count for {category}: {len(selected)}")
    return selected, fixture_hashes


def control_texts(category: str, product_names: list[str]) -> list[tuple[str, str]]:
    if category == "sqli":
        topics, templates = SQLI_TOPICS, SQLI_QUERIES
    else:
        topics, templates = XSS_TOPICS, XSS_QUERIES
    controls = [("ordinary_product", name) for name in product_names]
    for template in sorted(templates):
        for topic in topics:
            controls.append(("benign_security_text", template.format(topic=topic)))
    seen: set[str] = set()
    unique = []
    for stratum, text in controls:
        if text not in seen:
            seen.add(text)
            unique.append((stratum, text))
    if len(unique) < CONTROL_COUNT:
        raise ValueError(f"Only {len(unique)} unique {category} controls")
    return unique[:CONTROL_COUNT]


def record_id(category: str, label: int, text: str, source: str) -> str:
    digest = hashlib.sha256(f"{category}\0{label}\0{source}\0{text}".encode()).hexdigest()[:16]
    return f"{category}-{label}-{digest}"


def main() -> None:
    if subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip() != CRS_REVISION:
        raise ValueError("The CRS fixture checkout is not the pinned v4.30.0 revision")
    if subprocess.check_output(["git", "-C", str(ROOT), "status", "--porcelain"], text=True).strip():
        raise ValueError("The CRS source checkout has local modifications")

    config = yaml.safe_load(APP_CONFIG.read_text(encoding="utf-8"))
    product_names = sorted({product["name"] for product in config["products"] if product.get("name")})
    if len(product_names) != 46:
        raise ValueError(f"Expected 46 pinned Juice Shop product names, got {len(product_names)}")

    fixture_hashes: dict[str, dict[str, str]] = {}
    records: list[dict] = []
    strata: dict[str, dict[str, int]] = {}
    for category in ("sqli", "xss"):
        positive_rows, source_hashes = load_attack_rows(category)
        fixture_hashes[category] = source_hashes
        category_rows = list(positive_rows)
        counts: dict[str, int] = defaultdict(int)
        for row in positive_rows:
            counts[f"positive_rule_group_{row['stratum']}"] += 1
            row["id"] = record_id(category, 1, row["input_text"], row["source_file"])
        for stratum, text in control_texts(category, product_names):
            row = {
                "category": category,
                "label": 0,
                "split": "eval_only",
                "stratum": stratum,
                "source": "pinned Juice Shop product name or authored benign control",
                "source_file": "config/default.yml" if stratum == "ordinary_product" else "local-control-spec-v1",
                "source_rule_id": None,
                "source_test_id": None,
                "source_stage": None,
                "input": app_query(text, category),
                "input_text": text,
            }
            row["id"] = record_id(category, 0, text, row["source_file"])
            category_rows.append(row)
            counts[f"control_{stratum}"] += 1
        ids = [row["id"] for row in category_rows]
        texts = [row["input_text"] for row in category_rows]
        if len(ids) != len(set(ids)) or len(texts) != len(set(texts)):
            raise ValueError(f"Duplicate IDs or inputs in {category} evaluation set")
        if sum(row["label"] == 1 for row in category_rows) != 120:
            raise ValueError(f"Positive support changed for {category}")
        if sum(row["label"] == 0 for row in category_rows) != 100:
            raise ValueError(f"Control support changed for {category}")
        for row in category_rows:
            if len(row["input"]["target"].encode("utf-8")) > 2048:
                raise ValueError(f"Target exceeds the deployed detector bound: {row['id']}")
        records.extend(category_rows)
        strata[category] = dict(sorted(counts.items()))

    OUT.mkdir(parents=True, exist_ok=True)
    output = OUT / "phase5-sqli-xss-eval-v1.jsonl"
    output.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in records), encoding="utf-8")
    report = {
        "status": "FROZEN_EVALUATION_ONLY_NOT_SCORED",
        "source": "OWASP CRS v4.30.0 regression fixtures, mapped to the tested Juice Shop q-search feature",
        "source_revision": CRS_REVISION,
        "source_license": "Apache-2.0",
        "juice_shop_profile_revision": "36870cbbdfe7864698e1adf644c7bf772f67ebb7",
        "juice_shop_config_sha256": sha256(APP_CONFIG),
        "seed": SEED,
        "records": len(records),
        "counts": {
            category: {
                "positive": sum(row["category"] == category and row["label"] == 1 for row in records),
                "ordinary_controls": sum(row["category"] == category and row["label"] == 0 for row in records),
            }
            for category in ("sqli", "xss")
        },
        "strata": strata,
        "fixture_sha256": fixture_hashes,
        "evaluation_jsonl_sha256": sha256(output),
        "evaluation_inputs_only": True,
        "training_or_threshold_tuning": False,
        "application_requests_or_payload_execution": False,
    }
    (OUT / "phase5-sqli-xss-eval-v1-provenance.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps({key: report[key] for key in ("status", "source_revision", "records", "counts", "strata", "evaluation_jsonl_sha256")}, indent=2))


if __name__ == "__main__":
    main()
