"""Generate inert service-window summaries with a separately seeded test split."""

import hashlib
import json
import os
import random
import secrets
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "protection"))
from ddos_flow import FEATURES
from ddos_flow_benchmark import sha256_file


PROTOCOL = "ddos-flow-synthetic-v1"
SPLITS = ("train", "validation", "test")
POSITIVE_SCENARIOS = ("distributed_udp", "distributed_syn", "low_rate_multivector")
BENIGN_SCENARIOS = ("ordinary", "flash_crowd", "maintenance_surge")
GROUPS_PER_SPLIT = {"positive": 30, "benign": 120}
DEVELOPMENT_SEEDS = {"train": 2026120517, "validation": 2026120518}
WINDOW_SECONDS = 10


def clipped_normal(rng, mean, sd, upper=None):
    value = max(0.0, rng.gauss(mean, sd))
    return min(value, upper) if upper is not None else value


def profile_for(scenario, rng):
    base = {
        "distributed_udp": (1500, 950_000, 270, 62, .03, .92, .03, 55, 720),
        "distributed_syn": (760, 420_000, 660, 42, .87, .06, .02, 38, 64),
        "low_rate_multivector": (255, 185_000, 330, 38, .43, .42, .14, 70, 230),
        "ordinary": (85, 52_000, 48, 3, .12, .24, .02, 1400, 640),
        "flash_crowd": (680, 590_000, 510, 25, .15, .70, .10, 1600, 820),
        "maintenance_surge": (225, 175_000, 190, 6, .03, .90, .05, 3500, 860),
    }[scenario]
    scale = rng.uniform(.82, 1.18)
    return (base[0] * scale, base[1] * scale, base[2] * rng.uniform(.8, 1.2),
            max(1.0, base[3] * rng.uniform(.75, 1.25)), *base[4:])


def summary_for(profile, rng):
    pps, bps, flows, sources, syn, udp, icmp, duration, bytes_per_packet = profile
    fractions = [clipped_normal(rng, value, .035, 1.0) for value in (syn, udp, icmp)]
    total = sum(fractions)
    if total > 1:
        fractions = [value / total for value in fractions]
    return {
        "packets_per_second": round(clipped_normal(rng, pps, max(12, pps * .12)), 3),
        "bytes_per_second": round(clipped_normal(rng, bps, max(1000, bps * .13)), 3),
        "flows_per_window": int(round(clipped_normal(rng, flows, max(3, flows * .12)))),
        "distinct_source_count_bucket": int(round(clipped_normal(rng, sources, max(1, sources * .12)))),
        "syn_fraction": round(fractions[0], 6), "udp_fraction": round(fractions[1], 6),
        "icmp_fraction": round(fractions[2], 6),
        "mean_flow_duration_ms": round(clipped_normal(rng, duration, max(3, duration * .18), 60_000), 3),
        "bytes_per_packet": round(clipped_normal(rng, bytes_per_packet,
                                                  max(5, bytes_per_packet * .12)), 3),
    }


def rows_for_split(split, split_seed, test_seed=None):
    plan_seed = hashlib.sha256(f"{PROTOCOL}:plan:{split_seed}".encode()).digest()
    feature_seed = hashlib.sha256(f"{PROTOCOL}:features:{split_seed}".encode()).digest()
    id_seed = hashlib.sha256(f"{PROTOCOL}:ids:{split_seed}".encode()).digest()
    plan_rng = random.Random(int.from_bytes(plan_seed, "big"))
    feature_rng = random.Random(int.from_bytes(feature_seed, "big"))
    id_rng = random.Random(int.from_bytes(id_seed, "big"))
    plan = [(scenario, 1) for scenario in POSITIVE_SCENARIOS for _ in range(10)]
    plan += [(scenario, 0) for scenario in BENIGN_SCENARIOS for _ in range(40)]
    plan_rng.shuffle(plan)
    rows = []
    group_counts = Counter()
    scenario_counts = Counter()
    for scenario, positive in plan:
        episode_id = f"{id_rng.getrandbits(128):032x}"
        group_counts["positive" if positive else "benign"] += 1
        scenario_counts[scenario] += 1
        positive_profile = profile_for(scenario, feature_rng) if positive else None
        benign_profile = profile_for(scenario, feature_rng) if not positive else None
        for window_index in range(7):
            is_attack_window = positive and window_index >= 2
            profile = positive_profile if is_attack_window else (
                benign_profile if not positive else profile_for("ordinary", feature_rng))
            rows.append({"episode_id": episode_id, "scenario": scenario,
                         "window_index": window_index, "offset_seconds": window_index * WINDOW_SECONDS,
                         "label": int(is_attack_window), "summary": summary_for(profile, feature_rng)})
    return rows, group_counts, scenario_counts


def write_jsonl(path, rows):
    with Path(path).open("wb") as output:
        for row in rows:
            output.write((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode())


def prepare(output_dir):
    output_dir = Path(output_dir).resolve()
    workspace = ROOT.resolve()
    if os.path.commonpath((str(workspace), str(output_dir))).casefold() == str(workspace).casefold():
        raise ValueError("Synthetic cohort must be outside the workspace")
    output_dir.mkdir(parents=True, exist_ok=False)
    test_seed = secrets.token_bytes(32)
    (output_dir / "sealed-test-seed.bin").write_bytes(test_seed)
    split_rows = {}
    counts = {}
    scenario_counts = {}
    for split in SPLITS:
        seed = (int.from_bytes(test_seed, "big") if split == "test" else DEVELOPMENT_SEEDS[split])
        rows, groups, scenarios = rows_for_split(split, seed)
        path = output_dir / f"{split}-inputs.jsonl"
        write_jsonl(path, rows)
        split_rows[split] = path
        counts[split] = {"rows": len(rows), "groups": dict(groups),
                         "sha256": sha256_file(path)}
        if split in ("train", "validation"):
            scenario_counts[split] = dict(scenarios)
    group_ids = {}
    for split, path in split_rows.items():
        with path.open("r", encoding="utf-8") as source:
            group_ids[split] = {json.loads(line)["episode_id"] for line in source}
    overlaps = {f"{left}_{right}": len(group_ids[left] & group_ids[right])
                for index, left in enumerate(SPLITS) for right in SPLITS[index + 1:]}
    if any(overlaps.values()):
        raise RuntimeError("Synthetic episode IDs overlapped across splits")
    support_pass = all(counts[split]["groups"][key] >= target for split in ("validation", "test")
                       for key, target in GROUPS_PER_SPLIT.items())
    seed_sha256 = hashlib.sha256(test_seed).hexdigest()
    cohort = {"protocol": PROTOCOL, "evidence_class": "controlled synthetic lab",
              "labels_assigned_before_feature_generation": True,
              "labels_derived_from_feature_cutoff_or_model": False,
              "window_seconds": WINDOW_SECONDS, "feature_names": list(FEATURES),
              "partitions": counts, "development_scenario_counts": scenario_counts,
              "test_seed_sha256": seed_sha256, "cross_split_episode_overlap": overlaps,
              "validation_test_support_pass": support_pass}
    (output_dir / "cohort-manifest.json").write_text(
        json.dumps(cohort, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sealed = {"test_sha256": counts["test"]["sha256"],
              "test_seed_sha256": seed_sha256, "test_rows": counts["test"]["rows"],
              "test_positive_groups": counts["test"]["groups"]["positive"],
              "test_benign_groups": counts["test"]["groups"]["benign"],
              "validation_test_support_pass": support_pass,
              "test_scenario_counts_sealed": True}
    (output_dir / "sealed-test-manifest.json").write_text(
        json.dumps(sealed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"protocol": PROTOCOL, "development_partitions": {
        split: {"rows": counts[split]["rows"], "groups": counts[split]["groups"],
                "scenarios": scenario_counts[split]}
        for split in ("train", "validation")},
        "cross_split_episode_overlap": overlaps,
        "validation_test_support_pass": support_pass,
        "test_seed_sha256": seed_sha256,
        "test_scenario_counts_sealed": True}, sort_keys=True))
    return cohort


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("output_dir")
    arguments = parser.parse_args()
    prepare(arguments.output_dir)
