"""Evaluate the frozen candidates after the Phase 6 holdout release."""

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter_ns

import numpy as np
from threadpoolctl import threadpool_limits

from offline_detector import FAMILIES, Detector, request_text, sha256
from train_detectors import DRAWS, METRICS, QUALITY, RUNTIME, SEED, WARMUP
from train_detectors import benchmark, evaluate, interval, load_inputs, write_json


FROZEN_SHA = "4dccb2db1743236d66ca7e191840c63bf04ad69fe87a1301a1f64443607bc137"
HOLDOUTS = {
    "public_test-inputs.jsonl": "0a1c51920368711b3d34cb230655ca8a78ae61f834a8c526a935683917691c55",
    "app-candidate.json": "d110bf90924dafad44dadf55496311e125d2795157789cb00c3b7c4e81269f29",
}


def checked(path, digest):
    if sha256(path) != digest:
        raise ValueError(f"Digest mismatch: {path.name}")


def load_frozen(rebuild):
    path = Path("evidence/phase-3/frozen.json")
    checked(path, FROZEN_SHA)
    manifest = json.loads(path.read_text(encoding="utf-8"))
    for filename, digest in manifest["code_sha256"].items():
        checked(Path("scripts") / filename, digest)
    checked(Path("requirements-detector.lock"), manifest["requirements_sha256"])
    checked(Path(manifest["validation_report"]), manifest["validation_report_sha256"])
    checked(Path("evidence/phase-3/default/validation-scores.json"),
            manifest["validation_scores_sha256"])
    if rebuild["configuration"] != manifest["configuration"]:
        raise ValueError("Rebuild configuration differs")
    if rebuild["validation_scores_sha256"] != manifest["validation_scores_sha256"]:
        raise ValueError("Rebuild validation score digest differs")
    if rebuild["input_sha256"] != manifest["development_inputs_sha256"]:
        raise ValueError("Rebuild development inputs differ")
    detectors = {}
    for organization, candidate in manifest["candidates"].items():
        path = Path(candidate["path"])
        checked(path / "contract.json", candidate["contract_sha256"])
        for filename, digest in candidate["files"].items():
            checked(path / filename, digest)
        if rebuild["organizations"][organization]["contract_sha256"] != candidate["contract_sha256"]:
            raise ValueError(f"Rebuild contract differs: {organization}")
        detector = Detector(path)
        if (detector.contract["thresholds"] != candidate["thresholds"]
                or detector.contract["model_version"] != candidate["model_version"]):
            raise ValueError(f"Frozen runtime metadata differs: {organization}")
        detectors[organization] = detector
    return manifest, detectors


def load_holdouts():
    stage = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase2Staging"
    for name, digest in HOLDOUTS.items():
        print(f"Holdout access {datetime.now(timezone.utc).isoformat()} {name}", flush=True)
        checked(stage / name, digest)
    with (stage / "public_test-inputs.jsonl").open(encoding="utf-8") as file:
        public = [json.loads(line) for line in file]
    app = json.loads((stage / "app-candidate.json").read_text(encoding="utf-8"))
    assert len(public) == 2407 and len(app["rows"]) == 120
    assert {row["label"] for row in public} == {"benign", *FAMILIES}
    assert {row["label"] for row in app["rows"]} == {"benign"}
    return public, app


def grouped(rows):
    labels = np.asarray([row["label"] for row in rows])
    groups, ids = np.unique([row["group"] for row in rows], return_inverse=True)
    draws = np.random.default_rng(SEED).integers(len(groups), size=(DRAWS, len(groups)))
    return labels, ids, draws


def evaluate_app(detector, rows, validation, thresholds):
    order = np.random.default_rng(SEED).permutation(len(validation))[:WARMUP]
    for index in order:
        detector.score(validation[index])
    timed, flags = [], {family: [] for family in FAMILIES}
    for row in rows:
        start = perf_counter_ns()
        result = detector.score(row)
        timed.append((perf_counter_ns() - start) / 1e6)
        for family in FAMILIES:
            flags[family].append(result["scores"][family])
    labels, ids, draws = grouped(rows)
    rates = {}
    for family in FAMILIES:
        metrics, _ = evaluate(np.asarray(flags[family]), labels, ids, draws,
                              family, thresholds[family])
        rates[family] = {
            "benign_false_positives": metrics["benign_false_positives"],
            "benign_fpr": metrics["metrics"]["benign_fpr"],
            "benign_fpr_interval_95": metrics["intervals_95"]["benign_fpr"],
            "support": metrics["support"]["benign"],
            "positive_metrics": "unavailable: benign-only holdout",
        }
    p50, p95 = np.percentile(timed, [50, 95]).tolist()
    return {"families": rates, "latency": {"p50_ms": p50, "p95_ms": p95,
                                          "timed": len(rows), "validation_warmup": len(order)}}


def run(rebuild_path, output, verify_only):
    rebuild = json.loads(rebuild_path.read_text(encoding="utf-8"))
    manifest, detectors = load_frozen(rebuild)
    print("All frozen artifacts, cutoffs and rebuilt validation scores verified", flush=True)
    if verify_only:
        return
    if output is None or output.exists():
        raise ValueError("Use a new final evaluation report path")
    _, validation = load_inputs()
    public, app = load_holdouts()
    labels, ids, draws = grouped(public)
    texts = [request_text(row) for row in public]
    organizations = {}
    sampled = {}
    for organization, detector in detectors.items():
        candidate = manifest["candidates"][organization]
        thresholds = candidate["thresholds"]
        scores = detector.probabilities(texts)
        assert scores.shape == (len(public), 2) and np.isfinite(scores).all()
        families, sampled[organization] = {}, {}
        for col, family in enumerate(FAMILIES):
            families[family], sampled[organization][family] = evaluate(
                scores[:, col], labels, ids, draws, family, thresholds[family],
            )
        public_timing = benchmark(detector, public)
        reference = evaluate_app(detector, app["rows"], validation, thresholds)
        runtime = rebuild["organizations"][organization]["timing"]
        runtime_misses = [name for name, observed in (
            ("rebuilt benchmark p95", runtime["p95_ms"]),
            ("public test p95", public_timing["p95_ms"]),
            ("app p95", reference["latency"]["p95_ms"]),
        ) if observed > RUNTIME["p95_ms"]]
        if runtime["bundle_bytes"] > RUNTIME["bundle_bytes"]:
            runtime_misses.append("bundle size")
        disposition = {}
        for family, result in families.items():
            misses = [*runtime_misses, *result["quality_misses"]]
            if candidate["disposition"][family] == "IDS-only":
                misses.append("validation pilot")
            if reference["families"][family]["benign_fpr"] > QUALITY["benign_fpr"]:
                misses.append("app benign FPR")
            disposition[family] = {"status": "IDS-only" if misses else "measured pilots met",
                                   "misses": misses, "app_blocking_readiness": "unestablished"}
        organizations[organization] = {
            "version": candidate["model_version"], "disposition": disposition,
            "public_families": families, "public_timing": public_timing,
            "reference_app": reference, "rebuilt_validation_timing": runtime,
            "bundle_bytes": runtime["bundle_bytes"],
        }
        print(organization, {name: row["status"] for name, row in disposition.items()}, flush=True)
    paired = {family: {name: interval(sampled["shared"][family][:, i] -
                                     sampled["separate"][family][:, i])
                       for i, name in enumerate(METRICS)} for family in FAMILIES}
    write_json(output, {
        "frozen_sha256": FROZEN_SHA, "dataset": manifest["dataset"],
        "holdout_sha256": HOLDOUTS, "configuration": manifest["configuration"],
        "quality_pilot": QUALITY, "runtime_pilot": RUNTIME,
        "reference_app_provenance": {key: app[key] for key in ("revision", "image", "captured_utc")},
        "selected_organization": manifest["selected_organization"],
        "organizations": organizations, "shared_minus_separate_intervals_95": paired,
        "benchmark_environment": {key: rebuild[key] for key in ("platform", "python", "architecture",
                                  "workers", "native_threads", "dependencies")},
    })
    print("Final metric report SHA256", sha256(output), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rebuild", type=Path)
    parser.add_argument("output", nargs="?", type=Path)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    with threadpool_limits(limits=1):
        run(args.rebuild, args.output, args.verify_only)
