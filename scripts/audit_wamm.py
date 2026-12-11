"""Audit the WAMM SQLite release as inert text."""

import csv
import hashlib
import json
import random
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit


LABELS = {
    "000 - Normal": "benign",
    "66 - SQL Injection": "sqli",
    "79 - Cross-Site Scripting": "xss",
}
BACKUP_LABELS = {"0": "benign", "1": "xss", "2": "sqli"}
REQUEST_LINE = re.compile(r"([A-Z]+) (/\S*) HTTP/\d(?:\.\d)?")
HEADER_END = re.compile(r"\r\n\r\n|\n\n")
SENSITIVE = re.compile(
    r"[\w.+-]+@[\w.-]+\.[a-z]{2,}"
    r"""|(?:password|passwd|pwd|api[_-]?key|access[_-]?token|secret|sessionid|authorization)["']?\s*[:=]\s*["']?[^&"'\s}],?"""
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b(?:\d[ -]?){13,19}\b"
    r"|\b\d{3}-\d{2}-\d{4}\b"
    r"|\beyJ[\w-]+\.[\w-]+\.[\w-]+\b",
    re.IGNORECASE,
)
IDENTIFIER = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|\d+")


def fields(raw):
    boundary = HEADER_END.search(raw)
    head = raw[:boundary.start()] if boundary else raw
    body = raw[boundary.end():] if boundary else ""
    line, *headers = head.splitlines()
    match = REQUEST_LINE.fullmatch(line)
    if not match or any(":" not in header for header in headers):
        raise ValueError("parse_failure")
    method, target = match.groups()
    if SENSITIVE.search(unquote(target)) or SENSITIVE.search(unquote(body)):
        raise ValueError("privacy_screen")
    full = method, target, body
    bounded = tuple(
        value.encode("utf-8")[:limit].decode("utf-8", errors="ignore")
        for value, limit in zip(full, (32, 2048, 8192), strict=True)
    )
    return bounded, full != bounded


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False).encode()).hexdigest()


def requests(source):
    if source.suffix == ".csv":
        with source.open(encoding="utf-8-sig", newline="") as file:
            for row_id, row in enumerate(csv.DictReader(file), 1):
                label = BACKUP_LABELS.get(row["label"])
                if label is None:
                    continue
                try:
                    url = urlsplit(row["url"])
                    target = url.path or "/"
                    if url.query:
                        target += "?" + url.query
                    method = row["method"]
                    if not url.hostname or url.fragment or not re.fullmatch(r"[A-Z]+", method):
                        raise ValueError("parse_failure")
                    raw = f"{method} {target} HTTP/1.1\r\n\r\n{row['payload']}"
                except ValueError:
                    raw = "\n"
                yield row_id, raw, label
        return
    with sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True) as upstream:
        query = "SELECT rowid,col1,col2 FROM combined_data WHERE col2 IN (?,?,?) ORDER BY rowid"
        for row_id, raw, label in upstream.execute(query, tuple(LABELS)):
            yield row_id, raw, LABELS[label]


def audit(source, output):
    counts = {label: Counter() for label in LABELS.values()}
    first = {}
    conflicts = set()
    with sqlite3.connect(output) as cleaned:
        cleaned.execute(
            "CREATE TABLE rows (id INTEGER PRIMARY KEY, exact TEXT UNIQUE,"
            " template TEXT, label TEXT, method TEXT, target TEXT, body TEXT)"
        )
        for row_id, raw, label in requests(source):
            counts[label]["raw"] += 1
            try:
                values, clipped = fields(raw)
            except ValueError as error:
                counts[label][str(error)] += 1
                continue
            if clipped:
                counts[label]["clipped"] += 1
            exact = digest(values)
            if exact in first:
                counts[label]["exact_duplicate"] += 1
                if first[exact] != label:
                    conflicts.add(exact)
                continue
            first[exact] = label
            template = digest(tuple(IDENTIFIER.sub("#", value.lower()) for value in values))
            cleaned.execute(
                "INSERT INTO rows VALUES (?,?,?,?,?,?,?)",
                (row_id, exact, template, label, *values),
            )
        for exact in sorted(conflicts):
            counts[first[exact]]["conflict_representative_removed"] += 1
        cleaned.executemany("DELETE FROM rows WHERE exact=?", ((key,) for key in sorted(conflicts)))
        for label, total, groups in cleaned.execute(
            "SELECT label,COUNT(*),COUNT(DISTINCT template) FROM rows GROUP BY label"
        ):
            counts[label].update(retained=total, template_groups=groups)
        randomizer = random.Random(1729)
        sample = {}
        for label in counts:
            ids = [item[0] for item in cleaned.execute(
                "SELECT id FROM rows WHERE label=? ORDER BY id", (label,),
            )]
            sample[label] = sorted(randomizer.sample(ids, min(30, len(ids))))
        output.with_suffix(".review.json").write_text(json.dumps(sample), encoding="utf-8")
    return {"classes": counts, "cross_label_keys": len(conflicts),
            "sample_sizes": {label: len(ids) for label, ids in sample.items()}}


if __name__ == "__main__":
    assert fields("GET /cart?id=3 HTTP/1.1\r\nHost: example.test\r\n\r\n")[0] == (
        "GET", "/cart?id=3", "",
    )
    assert fields("POST /cart HTTP/1.1\n\nitem=3")[0][2] == "item=3"
    assert fields("POST /cart HTTP/1.1\r\n\r\nitem=3\r\n")[0][2] == "item=3\r\n"
    assert SENSITIVE.search(unquote("email=name%40example.test"))
    source, output = map(Path, sys.argv[1:])
    if output.exists():
        raise FileExistsError(output)
    print(json.dumps(audit(source, output), indent=2))
