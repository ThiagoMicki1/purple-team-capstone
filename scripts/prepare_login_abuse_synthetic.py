"""Create the predeclared, independent PT-LOGIN-RATE-001 synthetic benchmark."""

import hashlib
import hmac
import json
import os
import random
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path


SEED = 20261204
GROUPS = 2400
POSITIVE_GROUPS = int(GROUPS * 0.25)
SPLITS = ("train", "validation", "test")
PROTOCOL = "PT-LOGIN-RATE-001-v2-synthetic"


def split_for(group_id):
    value = int.from_bytes(hashlib.sha256(
        f"{PROTOCOL}-split:{group_id}".encode()).digest()[:8], "big") % 10_000
    return "train" if value < 7000 else "validation" if value < 8500 else "test"


def scenario_for(is_positive, rng):
    value = rng.random()
    if is_positive:
        return "takeover_after_six_failures" if value < 0.70 else \
            "takeover_after_four_failures" if value < 0.90 else "valid_credential_takeover"
    return "ordinary_success" if value < 0.65 else \
        "typo_retries" if value < 0.90 else \
        "benign_failures" if value < 0.99 else "benign_rapid_failure_burst"


def events_for(scenario, rng):
    if scenario == "takeover_after_six_failures":
        offsets = [0]
        for _ in range(5):
            offsets.append(offsets[-1] + rng.randint(6, 18))
        return [(offset, "failure", 0) for offset in offsets] + [(offsets[-1] + rng.randint(5, 12), "success", 1)]
    if scenario == "benign_rapid_failure_burst":
        offsets = [0]
        for _ in range(6):
            offsets.append(offsets[-1] + rng.randint(5, 15))
        return [(offset, "failure", 0) for offset in offsets]
    if scenario == "takeover_after_four_failures":
        offsets = [0]
        for _ in range(3):
            offsets.append(offsets[-1] + rng.randint(12, 30))
        return [(offset, "failure", 0) for offset in offsets] + [(offsets[-1] + rng.randint(8, 20), "success", 1)]
    if scenario == "valid_credential_takeover":
        return [(rng.randint(30, 120), "success", 1)]
    if scenario == "ordinary_success":
        return [(rng.randint(30, 120), "success", 0)]
    if scenario == "typo_retries":
        count = rng.randint(1, 3)
        offsets = [0]
        for _ in range(count - 1):
            offsets.append(offsets[-1] + rng.randint(10, 45))
        return [(offset, "failure", 0) for offset in offsets] + [(offsets[-1] + rng.randint(10, 30), "success", 0)]
    count = rng.randint(4, 5) if scenario == "benign_failures" else 7
    maximum_gap = 45 if scenario == "benign_failures" else 15
    offsets = [0]
    for _ in range(count - 1):
        offsets.append(offsets[-1] + rng.randint(8, maximum_gap))
    return [(offset, "failure", 0) for offset in offsets]


def outside_workspace(path):
    workspace = Path(__file__).resolve().parents[1]
    return os.path.commonpath((str(workspace), str(Path(path).resolve()))).casefold() != str(workspace).casefold()


def prepare(output_dir):
    output_dir = Path(output_dir).resolve()
    if not outside_workspace(output_dir):
        raise ValueError("Sealed partitions must be stored outside the workspace")
    output_dir.mkdir(parents=True, exist_ok=False)
    rng = random.Random(SEED)
    labels = [1] * POSITIVE_GROUPS + [0] * (GROUPS - POSITIVE_GROUPS)
    rng.shuffle(labels)
    salt = secrets.token_bytes(32)
    (output_dir / "subject-key-salt.bin").write_bytes(salt)
    paths = {name: output_dir / f"{name}-inputs.jsonl.partial" for name in SPLITS}
    finals = {name: output_dir / f"{name}-inputs.jsonl" for name in SPLITS}
    hashes = {name: hashlib.sha256() for name in SPLITS}
    counts = {name: {"rows": 0, "groups": 0, "positive_rows": 0,
                     "positive_groups": 0, "benign_groups": 0} for name in SPLITS}
    scenarios = {name: {} for name in SPLITS}
    sealed_test_scenarios = {}
    group_sets = {name: set() for name in SPLITS}
    positive_sets = {name: set() for name in SPLITS}
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ordinal = 0
    with open(paths["train"], "wb") as train, open(paths["validation"], "wb") as validation, \
            open(paths["test"], "wb") as test:
        writers = {"train": train, "validation": validation, "test": test}
        for index, positive in enumerate(labels):
            group_id = f"account-{index:05d}"
            name = split_for(group_id)
            scenario = scenario_for(bool(positive), rng)
            scenarios[name][scenario] = scenarios[name].get(scenario, 0) + 1
            subject_key = hmac.new(salt, group_id.encode(), hashlib.sha256).hexdigest()
            if name == "test":
                sealed_test_scenarios[subject_key] = scenario
            start = base + timedelta(seconds=index * 600)
            group_sets[name].add(subject_key)
            if positive:
                positive_sets[name].add(subject_key)
            for offset, outcome, label in events_for(scenario, rng):
                timestamp = (start + timedelta(seconds=offset)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                event_id = hashlib.sha256(f"{PROTOCOL}-event:{ordinal}".encode()).hexdigest()[:32]
                ordinal += 1
                row = {"event_id": event_id, "subject_key": subject_key,
                       "timestamp": timestamp, "outcome": outcome, "label": label}
                line = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
                writers[name].write(line)
                hashes[name].update(line)
                counts[name]["rows"] += 1
                counts[name]["positive_rows"] += label
    for name in SPLITS:
        paths[name].replace(finals[name])
        counts[name]["groups"] = len(group_sets[name])
        counts[name]["positive_groups"] = len(positive_sets[name])
        counts[name]["benign_groups"] = counts[name]["groups"] - counts[name]["positive_groups"]
        counts[name]["sha256"] = hashes[name].hexdigest()
    support_pass = all(counts[name]["positive_groups"] >= 30 and counts[name]["benign_groups"] >= 100
                       for name in ("validation", "test"))
    scenario_path = output_dir / "sealed-test-scenario-map.json"
    scenario_path.write_text(json.dumps(sealed_test_scenarios, sort_keys=True) + "\n", encoding="utf-8")
    manifest = {
        "dataset": "controlled synthetic authentication scenarios",
        "version": "synthetic-scenarios-v1", "dataset_type": "synthetic",
        "label": "predeclared account-takeover scenario onset",
        "archive_sha256": None, "partitions": counts,
        "seed": SEED, "group_count": GROUPS, "positive_group_fraction": 0.25,
        "labels_assigned_before_event_generation": True,
        "labels_derived_from_rule_or_model": False,
        "window_seconds": 300, "splits": counts,
        "scenario_counts": {name: scenarios[name] for name in ("train", "validation")},
        "salt_sha256": hashlib.sha256(salt).hexdigest(),
        "validation_test_support_pass": support_pass,
    }
    (output_dir / "private-split-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    test = counts["test"]
    seal = {"test_sha256": test["sha256"], "test_rows": test["rows"],
            "test_scenario_map_sha256": hashlib.sha256(scenario_path.read_bytes()).hexdigest(),
            "test_positive_groups": test["positive_groups"],
            "test_benign_groups": test["benign_groups"],
            "validation_test_support_pass": support_pass,
            "dataset_version": manifest["version"]}
    (output_dir / "sealed-test-manifest.json").write_text(
        json.dumps(seal, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"partitions": counts, "development_scenario_counts": manifest["scenario_counts"],
                      "validation_test_support_pass": support_pass}, sort_keys=True))
    return manifest


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("output_dir")
    args = parser.parse_args()
    prepare(args.output_dir)
