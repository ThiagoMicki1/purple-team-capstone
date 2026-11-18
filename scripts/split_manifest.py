"""Generate and check private, deterministic grouped manifests."""

import hashlib
import json
import random
import sqlite3
import sys
from collections import Counter
from pathlib import Path


MINIMA = {"benign": 100, "sqli": 20, "xss": 20}
PARTS = {"train": 70, "validation": 15, "public_test": 15}


def assign(groups):
    rng = random.Random(1729)
    keys = sorted(groups)
    rng.shuffle(keys)
    keys.sort(key=lambda key: -sum(groups[key].values()))
    totals = Counter()
    for sizes in groups.values():
        totals.update(sizes)
    rows = {part: Counter() for part in PARTS}
    support = {part: Counter() for part in PARTS}
    assignments = {}

    def place(key, part):
        assignments[key] = part
        rows[part].update(groups[key])
        support[part].update(groups[key].keys())

    for part in PARTS:
        for label, minimum in MINIMA.items():
            required = 1 if part == "train" else minimum
            available = (key for key in reversed(keys)
                         if key not in assignments and label in groups[key])
            while support[part][label] < required:
                key = next(available, None)
                if key is None:
                    raise ValueError(f"Insufficient {label} group support for {part}")
                place(key, part)
    for key in keys:
        if key in assignments:
            continue
        part = max(
            PARTS,
            key=lambda candidate: sum(
                size * (1 - rows[candidate][label] / (totals[label] * PARTS[candidate] / 100))
                for label, size in groups[key].items()
            ),
        )
        place(key, part)
    return assignments, rows, support


def manifest(db, groups_file, output):
    grouping = json.loads(groups_file.read_text(encoding="utf-8"))
    assignments, rows, support = assign(grouping["counts"])
    data = {part: [] for part in PARTS}
    seen_exact = {}
    seen_template = {}
    seen_group = {}
    with sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True) as source:
        for row_id, exact, template, label in source.execute(
            "SELECT id, exact, template, label FROM rows ORDER BY exact"
        ):
            group = grouping["membership"][template]
            part = assignments[group]
            assert seen_exact.setdefault(exact, part) == part
            assert seen_template.setdefault(template, part) == part
            assert seen_group.setdefault(group, part) == part
            data[part].append({"id": row_id, "sha256": exact, "group": group, "label": label})
    result = {}
    for part in PARTS:
        assert Counter(row["label"] for row in data[part]) == rows[part]
        content = (json.dumps(data[part], sort_keys=True) + "\n").encode()
        with (output / f"{part}.json").open("xb") as file:
            file.write(content)
        result[part] = {"rows": rows[part], "groups": support[part],
                        "sha256": hashlib.sha256(content).hexdigest()}
    return {"splits": result, "exact_overlap": 0, "template_overlap": 0, "group_overlap": 0}


if __name__ == "__main__":
    db, groups_file, output = map(Path, sys.argv[1:])
    output.mkdir()
    print(json.dumps(manifest(db, groups_file, output), indent=2))
