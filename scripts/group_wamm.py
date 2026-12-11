"""Group normalized WAMM templates with MinHash candidates and exact Jaccard."""

import json
import sqlite3
import sys
import tempfile
import zlib
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

import numpy as np

from audit_wamm import IDENTIFIER


def grams(fields):
    text = json.dumps([IDENTIFIER.sub("#", value.lower()) for value in fields])
    return {text[i:i + 5] for i in range(len(text) - 4)}


def near(left, right):
    return 100 * len(left & right) >= 85 * len(left | right)


def possible_near(left_size, right_size):
    return 100 * min(left_size, right_size) >= 85 * max(left_size, right_size)


def candidate_pair(i, j):
    if i > j:
        i, j = j, i
    return (i << 32) | j


def record_candidate(db, pair):
    return db.execute("INSERT OR IGNORE INTO pairs VALUES (?)", (pair,)).rowcount == 1


def self_check():
    assert grams(("GET", "/cart/1", "")) == grams(("GET", "/cart/2", ""))
    assert near(set("abcdefghijklmnopqrst"), set("abcdefghijklmnopq"))
    assert not near(set("abcdefghij"), set("abcde"))
    assert possible_near(85, 100)
    assert not possible_near(84, 100)
    with sqlite3.connect(":memory:") as seen:
        seen.execute("CREATE TABLE pairs (id INTEGER PRIMARY KEY)")
        assert record_candidate(seen, candidate_pair(1, 0))
        assert not record_candidate(seen, candidate_pair(0, 1))
        assert record_candidate(seen, candidate_pair(2, 0))


def group(db):
    with sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True) as source:
        rows = source.execute(
            "SELECT template,method,target,body FROM rows GROUP BY template ORDER BY template"
        ).fetchall()
        template_counts = source.execute(
            "SELECT template,label,COUNT(*) FROM rows GROUP BY template,label ORDER BY template,label"
        ).fetchall()
    index = {row[0]: i for i, row in enumerate(rows)}
    parent = list(range(len(rows)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    # shortcut: cap cached gram sets at 8k to bound memory; raise it if larger corpora show cache thrash.
    @lru_cache(maxsize=8192)
    def row_grams(i):
        return grams(rows[i][1:])

    rng = np.random.default_rng(1729)
    prime = np.uint64(4294967291)
    a = rng.integers(1, prime, 128, dtype=np.uint64)
    b = rng.integers(0, prime, 128, dtype=np.uint64)
    signatures = np.empty((len(rows), 128), dtype=np.uint32)
    gram_counts = np.empty(len(rows), dtype=np.uint32)
    for i in range(len(rows)):
        row_shingles = row_grams(i)
        gram_counts[i] = len(row_shingles)
        hashes = np.fromiter(
            (zlib.crc32(value.encode()) for value in row_shingles), dtype=np.uint64,
        )
        signatures[i] = ((hashes[:, None] * a + b) % prime).min(axis=0)
    checks = unions = repeated_candidates = cardinality_rejections = candidate_hits = 0
    with tempfile.TemporaryDirectory(prefix=".group-", dir=db.parent) as temp:
        candidates = sqlite3.connect(Path(temp) / "pairs.sqlite")
        try:
            candidates.execute("PRAGMA journal_mode=OFF")
            candidates.execute("PRAGMA synchronous=OFF")
            candidates.execute("PRAGMA cache_size=-8192")
            candidates.execute("CREATE TABLE pairs (id INTEGER PRIMARY KEY)")
            for start in range(0, 128, 4):
                buckets = defaultdict(list)
                for i, keys in enumerate(signatures[:, start:start + 4]):
                    bucket = buckets[keys.tobytes()]
                    for j in bucket:
                        left, right = root(i), root(j)
                        if left == right:
                            continue
                        candidate_hits += 1
                        if not possible_near(gram_counts[i], gram_counts[j]):
                            cardinality_rejections += 1
                            continue
                        if not record_candidate(candidates, candidate_pair(i, j)):
                            repeated_candidates += 1
                            continue
                        checks += 1
                        if near(row_grams(i), row_grams(j)):
                            parent[max(left, right)] = min(left, right)
                            unions += 1
                    bucket.append(i)
            candidates.commit()
        finally:
            candidates.close()

    counts = defaultdict(Counter)
    for key, label, size in template_counts:
        counts[rows[root(index[key])][0]][label] += size
    membership = {key: rows[root(i)][0] for key, i in index.items()}
    summary = {
        "templates": len(rows),
        "candidate_hits": candidate_hits,
        "candidate_checks": checks,
        "cardinality_rejected_candidate_hits": cardinality_rejections,
        "repeated_candidate_pairs_skipped": repeated_candidates,
        "verified_unions": unions,
        "groups": len(counts),
        "class_groups": dict(Counter(label for sizes in counts.values() for label in sizes)),
        "largest_group_rows": max(map(lambda sizes: sum(sizes.values()), counts.values())),
        "numpy_version": np.__version__,
    }
    return membership, dict(counts), summary


if __name__ == "__main__":
    self_check()
    db, output = map(Path, sys.argv[1:])
    membership, counts, summary = group(db)
    with output.open("x", encoding="utf-8") as file:
        json.dump({"membership": membership, "counts": counts}, file, sort_keys=True)
    print(json.dumps(summary, indent=2))
