"""Fetch the pinned public Superviz26 archive with checked HTTP byte ranges."""

import concurrent.futures
import hashlib
import json
import os
import tempfile
import time
import urllib.request
from pathlib import Path

URL = "https://zenodo.org/records/21068333/files/superviz26.zip?download=1"
SIZE = 2_378_510_564
MD5 = "9fd0668bd5c229b1e63771d9d50972bd"
SHA256 = "9f19d1bb675a81d3baacc66f7d783c00f626cd5ad2297b049cfefe93ce2a6cc5"
PARTS = 8


def download_part(index, start, end, path):
    expected = end - start + 1
    for attempt in range(3):
        try:
            request = urllib.request.Request(
                URL, headers={"Range": f"bytes={start}-{end}", "Accept-Encoding": "identity"})
            with urllib.request.urlopen(request, timeout=180) as response, path.open("wb") as output:
                if response.status != 206 or response.headers.get("Content-Range") != f"bytes {start}-{end}/{SIZE}":
                    raise RuntimeError(f"Part {index} returned an unexpected range response")
                if int(response.headers.get("Content-Length", "-1")) != expected:
                    raise RuntimeError(f"Part {index} returned an unexpected length")
                total = 0
                while block := response.read(8 * 1024 * 1024):
                    output.write(block)
                    total += len(block)
            if total != expected:
                raise RuntimeError(f"Part {index} was truncated")
            return total
        except Exception:
            if path.exists():
                path.unlink()
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def main():
    temp = Path(tempfile.gettempdir()).resolve()
    archive = temp / "capstone-superviz26-v2-21068333.zip"
    work = temp / "capstone-superviz26-v2-21068333-ranges"
    if archive.exists() or work.exists():
        raise FileExistsError("Refusing to overwrite a pre-existing archive or range directory")
    work.mkdir()
    paths = [work / f"range-{i:02}.part" for i in range(PARTS)]
    partial = temp / "capstone-superviz26-v2-21068333.assembling"
    try:
        width = SIZE // PARTS
        ranges = [(i * width, (i + 1) * width - 1 if i < PARTS - 1 else SIZE - 1)
                  for i in range(PARTS)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=PARTS) as pool:
            sizes = list(pool.map(lambda job: download_part(*job),
                                  [(i, a, b, paths[i]) for i, (a, b) in enumerate(ranges)]))
        if sum(sizes) != SIZE:
            raise RuntimeError("Downloaded ranges do not cover the pinned archive size")
        md5 = hashlib.md5()
        sha = hashlib.sha256()
        with partial.open("xb") as output:
            for path in paths:
                with path.open("rb") as source:
                    while block := source.read(8 * 1024 * 1024):
                        output.write(block)
                        md5.update(block)
                        sha.update(block)
        if partial.stat().st_size != SIZE or md5.hexdigest() != MD5 or sha.hexdigest() != SHA256:
            raise RuntimeError("Assembled archive does not match the audited release checksums")
        os.replace(partial, archive)
        print(json.dumps({"status": "PASS", "size": SIZE, "parts": PARTS,
                          "md5": md5.hexdigest(), "sha256": sha.hexdigest(),
                          "archive": str(archive)}, sort_keys=True))
    finally:
        if partial.exists():
            partial.unlink()
        for path in paths:
            if path.exists():
                path.unlink()
        if work.exists():
            work.rmdir()


if __name__ == "__main__":
    main()
