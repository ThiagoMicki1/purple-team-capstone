"""Fetch a pinned public source snapshot for offline auditing only."""

import hashlib
import json
import os
from pathlib import Path
import urllib.request


ROOT = Path(os.environ["LOCALAPPDATA"]) / "CapstonePhase5NewSourceAudit-20261120" / "microdata"
API = "https://huggingface.co/api/datasets/neuroX3/MicroData"
HEADERS = {"User-Agent": "Capstone-Offline-Audit"}


def get_json(url):
    request = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    revision = get_json(API)["sha"]
    (ROOT / "revision.txt").write_text(revision + "\n", encoding="ascii")
    tree = get_json(f"{API}/tree/{revision}?recursive=true&expand=false")
    files = [row for row in tree if row.get("path", "").endswith(".parquet")]
    manifest = []
    for row in files:
        relative = row["path"]
        destination = ROOT / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://huggingface.co/datasets/neuroX3/MicroData/resolve/{revision}/{relative}"
        request = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(request, timeout=120) as response, destination.open("wb") as output:
            while chunk := response.read(1024 * 1024):
                output.write(chunk)
        manifest.append({
            "path": relative,
            "bytes": destination.stat().st_size,
            "sha256": hashlib.sha256(destination.read_bytes()).hexdigest(),
        })
    result = {"revision": revision, "files": manifest,
              "total_bytes": sum(row["bytes"] for row in manifest)}
    (ROOT / "download-manifest.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
