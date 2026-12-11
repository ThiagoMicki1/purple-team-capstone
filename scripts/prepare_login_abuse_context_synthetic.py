"""Generate the offline synthetic device-context follow-up cohort."""

import hashlib
import hmac
import json
import os
import random
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path


DEVELOPMENT_SEED = 20261204
GROUPS = 2400
SPLITS = ("train", "validation", "test")
PROTOCOL = "PT-LOGIN-RATE-001-context-v1"
DEVICE_PROBABILITIES = {
    "takeover_after_six_failures": (0.15, 0.65, 0.20),
    "takeover_after_four_failures": (0.10, 0.80, 0.10),
    "valid_credential_takeover": (0.05, 0.85, 0.10),
    "ordinary_success": (0.60, 0.25, 0.15),
    "typo_retries": (0.80, 0.10, 0.10),
    "benign_failures": (0.90, 0.05, 0.05),
    "benign_rapid_failure_burst": (0.75, 0.15, 0.10),
}
DEVICE_STATES = ("recognized", "unfamiliar", "unknown")


def split_for(group_id):
    value = int.from_bytes(hashlib.sha256(
        f"{PROTOCOL}-split:{group_id}".encode()).digest()[:8], "big") % 10_000
    return "train" if value < 7000 else "validation" if value < 8500 else "test"


def assign_labels(group_ids, rng):
    positive_count = round(len(group_ids) * 0.25)
    labels = [1] * positive_count + [0] * (len(group_ids) - positive_count)
    rng.shuffle(labels)
    return dict(zip(group_ids, labels))


def scenario_for(is_positive, rng):
    value = rng.random()
    if is_positive:
        return "takeover_after_six_failures" if value < 0.70 else \
            "takeover_after_four_failures" if value < 0.90 else "valid_credential_takeover"
    return "ordinary_success" if value < 0.65 else \
        "typo_retries" if value < 0.90 else \
        "benign_failures" if value < 0.99 else "benign_rapid_failure_burst"


def device_state_for(scenario, rng):
    recognized, unfamiliar, _unknown = DEVICE_PROBABILITIES[scenario]
    value = rng.random()
    return DEVICE_STATES[0] if value < recognized else \
        DEVICE_STATES[1] if value < recognized + unfamiliar else DEVICE_STATES[2]


def events_for(scenario, rng):
    if scenario == "takeover_after_six_failures":
        offsets = [0]
        for _ in range(5):
            offsets.append(offsets[-1] + rng.randint(6, 18))
        return [(offset, "failure", 0) for offset in offsets] + [(offsets[-1] + rng.randint(5, 12), "success", 1)]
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


def _rng(seed, purpose):
    return random.Random(int.from_bytes(
        hashlib.sha256(seed + purpose.encode()).digest()[:16], "big"))


def outside_workspace(path):
    workspace = Path(__file__).resolve().parents[1]
    return os.path.commonpath((str(workspace), str(Path(path).resolve()))).casefold() != str(workspace).casefold()


def prepare(output_dir):
    output_dir = Path(output_dir).resolve()
    if not outside_workspace(output_dir):
        raise ValueError("Sealed partitions must be stored outside the workspace")
    output_dir.mkdir(parents=True, exist_ok=False)
    test_seed = secrets.token_bytes(32)
    test_seed_hash = hashlib.sha256(test_seed).hexdigest()
    (output_dir / "sealed-test-generation-seed.bin").write_bytes(test_seed)
    salt = secrets.token_bytes(32)
    (output_dir / "subject-key-salt.bin").write_bytes(salt)

    groups = {name: [] for name in SPLITS}
    group_split = {}
    for index in range(GROUPS):
        group_id = f"account-{index:05d}"
        name = split_for(group_id)
        groups[name].append(group_id)
        group_split[group_id] = name

    seed_by_split = {
        "train": DEVELOPMENT_SEED.to_bytes(8, "big") + b"train",
        "validation": DEVELOPMENT_SEED.to_bytes(8, "big") + b"validation",
        "test": test_seed,
    }
    label_rngs = {name: _rng(seed_by_split[name], "labels") for name in SPLITS}
    scenario_rngs = {name: _rng(seed_by_split[name], "scenarios") for name in SPLITS}
    event_rngs = {name: _rng(seed_by_split[name], "event-times") for name in SPLITS}
    device_rngs = {name: _rng(seed_by_split[name], "device-state") for name in SPLITS}
    labels = {group_id: label for name in SPLITS
              for group_id, label in assign_labels(groups[name], label_rngs[name]).items()}

    paths = {name: output_dir / f"{name}-inputs.jsonl.partial" for name in SPLITS}
    finals = {name: output_dir / f"{name}-inputs.jsonl" for name in SPLITS}
    hashes = {name: hashlib.sha256() for name in SPLITS}
    counts = {name: {"rows": 0, "groups": 0, "positive_rows": 0,
                     "positive_groups": 0, "benign_groups": 0} for name in SPLITS}
    scenario_counts = {name: {} for name in SPLITS}
    group_sets = {name: set() for name in SPLITS}
    positive_sets = {name: set() for name in SPLITS}
    sealed_test_scenarios = {}
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ordinal = 0
    with open(paths["train"], "wb") as train, open(paths["validation"], "wb") as validation, \
            open(paths["test"], "wb") as test:
        writers = {"train": train, "validation": validation, "test": test}
        for index in range(GROUPS):
            group_id = f"account-{index:05d}"
            name = group_split[group_id]
            label = labels[group_id]
            scenario = scenario_for(bool(label), scenario_rngs[name])
            device_state = device_state_for(scenario, device_rngs[name])
            scenario_counts[name][scenario] = scenario_counts[name].get(scenario, 0) + 1
            subject_key = hmac.new(salt, group_id.encode(), hashlib.sha256).hexdigest()
            if name == "test":
                sealed_test_scenarios[subject_key] = scenario
            start = base + timedelta(seconds=index * 600)
            group_sets[name].add(subject_key)
            if label:
                positive_sets[name].add(subject_key)
            for offset, outcome, event_label in events_for(scenario, event_rngs[name]):
                timestamp = (start + timedelta(seconds=offset)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                event_id = hashlib.sha256(f"{PROTOCOL}-event:{ordinal}".encode()).hexdigest()[:32]
                ordinal += 1
                row = {"event_id": event_id, "subject_key": subject_key,
                       "timestamp": timestamp, "outcome": outcome, "label": event_label,
                       "device_state": device_state}
                line = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
                writers[name].write(line)
                hashes[name].update(line)
                counts[name]["rows"] += 1
                counts[name]["positive_rows"] += event_label

    for name in SPLITS:
        paths[name].replace(finals[name])
        counts[name]["groups"] = len(group_sets[name])
        counts[name]["positive_groups"] = len(positive_sets[name])
        counts[name]["benign_groups"] = counts[name]["groups"] - counts[name]["positive_groups"]
        counts[name]["sha256"] = hashes[name].hexdigest()
    support_pass = all(counts[name]["positive_groups"] >= 30 and counts[name]["benign_groups"] >= 100
                       for name in ("validation", "test"))
    scenario_path = output_dir / "sealed-test-scenario-map.json"
    scenario_bytes = (json.dumps(sealed_test_scenarios, sort_keys=True) + "\n").encode()
    scenario_path.write_bytes(scenario_bytes)
    development_scenarios = {name: scenario_counts[name] for name in ("train", "validation")}
    manifest = {
        "dataset": "controlled synthetic authentication scenarios with synthetic device-recognition state",
        "version": "synthetic-context-v1-random-test-seed", "dataset_type": "synthetic",
        "context_provenance": "offline synthetic signal; not trusted app telemetry",
        "protocol": PROTOCOL, "label": "predeclared account-takeover scenario onset",
        "partitions": counts, "development_seed": DEVELOPMENT_SEED,
        "test_seed_sha256": test_seed_hash, "group_count": GROUPS,
        "positive_group_fraction_per_split": 0.25,
        "labels_assigned_before_device_state": True,
        "labels_derived_from_rule_or_model": False,
        "device_state_values": list(DEVICE_STATES),
        "window_seconds": 300, "scenario_counts": development_scenarios,
        "salt_sha256": hashlib.sha256(salt).hexdigest(),
        "validation_test_support_pass": support_pass,
    }
    (output_dir / "private-split-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    test_counts = counts["test"]
    seal = {
        "test_sha256": test_counts["sha256"],
        "test_scenario_map_sha256": hashlib.sha256(scenario_bytes).hexdigest(),
        "test_seed_sha256": test_seed_hash, "test_rows": test_counts["rows"],
        "test_positive_groups": test_counts["positive_groups"],
        "test_benign_groups": test_counts["benign_groups"],
        "validation_test_support_pass": support_pass,
        "dataset_version": manifest["version"],
    }
    (output_dir / "sealed-test-manifest.json").write_text(
        json.dumps(seal, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"partitions": counts,
                      "development_scenario_counts": development_scenarios,
                      "validation_test_support_pass": support_pass}, sort_keys=True))
    return manifest


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("output_dir")
    args = parser.parse_args()
    prepare(args.output_dir)
