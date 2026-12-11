"""Audit and split the synthetic RBA login cohort by whole account groups."""

import argparse
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


SEED = "PT-LOGIN-RATE-001-v1"
SAMPLE_BUCKETS = 2000
EXPECTED_ARCHIVE_BYTES = 1_093_700_330
EXPECTED_CSV_BYTES = 9_052_907_531
SPLITS = ("train", "validation", "test")


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def bucket(prefix, user_id):
    value = f"{prefix}:{user_id}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(value).digest()[:8], "big") % 10_000


def split_for(user_id):
    value = bucket(f"{SEED}-split", user_id)
    return "train" if value < 7000 else "validation" if value < 8500 else "test"


def sampled(user_id):
    return bucket(f"{SEED}-sample", user_id) < SAMPLE_BUCKETS


def outside_workspace(path):
    workspace = Path(__file__).resolve().parents[1]
    resolved = Path(path).resolve()
    return os.path.commonpath((str(workspace), str(resolved))).casefold() != str(workspace).casefold()


def prepare(archive_path, output_dir):
    archive_path = Path(archive_path).resolve()
    output_dir = Path(output_dir).resolve()
    if not archive_path.is_file() or archive_path.stat().st_size != EXPECTED_ARCHIVE_BYTES:
        raise ValueError("The pinned v1.0.0 RBA archive is missing or has the wrong size")
    if not outside_workspace(output_dir):
        raise ValueError("Raw source and split inputs must stay outside the workspace")
    output_dir.mkdir(parents=True, exist_ok=False)
    archive_sha256 = sha256_file(archive_path)
    salt_path = output_dir / "subject-key-salt.bin"
    salt = secrets.token_bytes(32)
    salt_path.write_bytes(salt)

    partial = {name: output_dir / f"{name}-inputs.jsonl.partial" for name in SPLITS}
    final = {name: output_dir / f"{name}-inputs.jsonl" for name in SPLITS}
    assignment_cache = {}
    positive_users = set()
    selected_groups = {name: set() for name in SPLITS}
    selected_positive_groups = {name: set() for name in SPLITS}
    stats = {name: {"rows": 0, "positive_rows": 0, "failures": 0,
                    "successes": 0, "parse_errors": 0} for name in SPLITS}
    source = {"rows": 0, "positive_rows": 0, "failures": 0, "successes": 0,
              "timestamp_reversals": 0}
    previous_time = None
    output_hashes = {name: hashlib.sha256() for name in SPLITS}

    with zipfile.ZipFile(archive_path) as archive:
        info = archive.getinfo("rba-dataset.csv")
        if info.file_size != EXPECTED_CSV_BYTES:
            raise ValueError("The pinned CSV payload has the wrong uncompressed size")
        with archive.open(info) as raw, io.TextIOWrapper(raw, encoding="utf-8-sig", newline="") as text:
            reader = csv.DictReader(text)
            required = {"Login Timestamp", "User ID", "Login Successful", "Is Account Takeover"}
            if not required.issubset(reader.fieldnames or ()):
                raise ValueError("RBA CSV schema does not match the audited contract")
            with (partial["train"].open("wb") as train, partial["validation"].open("wb") as validation,
                  partial["test"].open("wb") as test):
                writers = {"train": train, "validation": validation, "test": test}
                for row in reader:
                    source["rows"] += 1
                    user_id = row["User ID"].strip()
                    if not user_id:
                        raise ValueError("Blank pseudonymous user ID in the cohort")
                    try:
                        timestamp = datetime.fromisoformat(row["Login Timestamp"].strip())
                    except ValueError as error:
                        raise ValueError("Invalid synthetic login timestamp") from error
                    if timestamp.tzinfo is None:
                        timestamp = timestamp.replace(tzinfo=timezone.utc)
                    timestamp = timestamp.astimezone(timezone.utc)
                    if previous_time is not None and timestamp < previous_time:
                        source["timestamp_reversals"] += 1
                    previous_time = timestamp
                    success = row["Login Successful"].strip().lower()
                    label = row["Is Account Takeover"].strip().lower()
                    if success not in ("true", "false") or label not in ("true", "false"):
                        raise ValueError("Invalid or missing authentication outcome/label")
                    is_success = success == "true"
                    is_positive = label == "true"
                    source["successes" if is_success else "failures"] += 1
                    source["positive_rows"] += is_positive
                    if is_positive:
                        positive_users.add(user_id)

                    assignment = assignment_cache.get(user_id)
                    if assignment is None:
                        name = split_for(user_id)
                        keep = sampled(user_id)
                        subject_key = hmac.new(salt, user_id.encode("utf-8"), hashlib.sha256).hexdigest() if keep else ""
                        assignment = (name, keep, subject_key)
                        assignment_cache[user_id] = assignment
                    name, keep, subject_key = assignment
                    if not keep:
                        continue
                    selected_groups[name].add(subject_key)
                    if is_positive:
                        selected_positive_groups[name].add(subject_key)
                    stat = stats[name]
                    stat["rows"] += 1
                    stat["positive_rows"] += is_positive
                    stat["successes" if is_success else "failures"] += 1
                    timestamp_text = timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z")
                    event_id = hashlib.sha256(f"{SEED}-event:{source['rows']}".encode()).hexdigest()[:32]
                    record = {"event_id": event_id, "subject_key": subject_key,
                              "timestamp": timestamp_text,
                              "outcome": "success" if is_success else "failure",
                              "label": int(is_positive)}
                    line = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
                    writers[name].write(line)
                    output_hashes[name].update(line)

    if source["timestamp_reversals"]:
        raise ValueError("The source rows are not in timestamp order; split artifacts were not sealed")
    for name in SPLITS:
        partial[name].replace(final[name])
        stats[name]["groups"] = len(selected_groups[name])
        stats[name]["positive_groups"] = len(selected_positive_groups[name])
        stats[name]["benign_groups"] = stats[name]["groups"] - stats[name]["positive_groups"]
        stats[name]["sha256"] = output_hashes[name].hexdigest()
    support_pass = all(stats[name]["positive_groups"] >= 30 and stats[name]["benign_groups"] >= 100
                       for name in ("validation", "test"))
    manifest = {
        "dataset": "DAS Group Login Data Set for Risk-Based Authentication",
        "version": "v1.0.0", "archive_sha256": archive_sha256,
        "archive_bytes": archive_path.stat().st_size, "csv_bytes": EXPECTED_CSV_BYTES,
        "source_rows": source["rows"], "source_groups": len(assignment_cache),
        "source_positive_rows": source["positive_rows"],
        "source_positive_groups": len(positive_users),
        "source_failures": source["failures"], "source_successes": source["successes"],
        "timestamp_reversals": source["timestamp_reversals"],
        "split_rule": f"{SEED}-split; whole-user 70/15/15 SHA-256 buckets",
        "sample_rule": f"{SEED}-sample; label-independent 20% whole-user sample",
        "salt_sha256": hashlib.sha256(salt).hexdigest(),
        "partitions": stats, "validation_test_support_pass": support_pass,
    }
    (output_dir / "private-split-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    seal = {key: manifest[key] for key in (
        "dataset", "version", "archive_sha256", "split_rule", "sample_rule", "partitions",
        "validation_test_support_pass")}
    (output_dir / "sealed-test-manifest.json").write_text(
        json.dumps({"test_sha256": stats["test"]["sha256"], "test_rows": stats["test"]["rows"],
                    "test_positive_groups": stats["test"]["positive_groups"],
                    "test_benign_groups": stats["test"]["benign_groups"], **seal},
                   indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"source_rows": source["rows"], "source_groups": len(assignment_cache),
                      "source_positive_rows": source["positive_rows"],
                      "source_positive_groups": len(positive_users),
                      "partitions": stats, "validation_test_support_pass": support_pass},
                     sort_keys=True))
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archive")
    parser.add_argument("output_dir")
    args = parser.parse_args()
    prepare(args.archive, args.output_dir)
