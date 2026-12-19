#!/usr/bin/env python3
"""Verify and restore post-evaluation follow-up data bundles."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path, PurePosixPath


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = REPOSITORY_ROOT / "research-data" / "follow-up-archive" / "manifest.json"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_relative_path(value: str) -> Path:
    posix_path = PurePosixPath(value)
    if posix_path.is_absolute() or not posix_path.parts or any(part in {"", ".", ".."} for part in posix_path.parts):
        raise ValueError(f"Unsafe path in archive manifest: {value}")
    return Path(*posix_path.parts)


def validate_bundles(manifest: dict) -> list[tuple[dict, Path, dict[str, dict]]]:
    validated = []
    for bundle in manifest.get("bundles", []):
        archive_rel = safe_relative_path(bundle["archive"])
        archive = REPOSITORY_ROOT / archive_rel
        if not archive.is_file():
            raise FileNotFoundError(f"Missing archive {archive_rel.as_posix()}")
        if archive.stat().st_size != bundle["archive_size_bytes"] or sha256_file(archive) != bundle["archive_sha256"]:
            raise ValueError(f"Archive integrity check failed for {archive_rel.as_posix()}")

        expected = {item["path"]: item for item in bundle["files"]}
        with zipfile.ZipFile(archive) as zipped:
            names = set(zipped.namelist())
            if names != set(expected):
                raise ValueError(f"Archive file list does not match manifest for {archive_rel.as_posix()}")
            for name, item in expected.items():
                safe_relative_path(name)
                info = zipped.getinfo(name)
                if info.file_size != item["size_bytes"]:
                    raise ValueError(f"Size mismatch for {name} in {archive_rel.as_posix()}")
                digest = hashlib.sha256()
                with zipped.open(info) as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                if digest.hexdigest() != item["sha256"]:
                    raise ValueError(f"File checksum mismatch for {name} in {archive_rel.as_posix()}")
        validated.append((bundle, archive, expected))
    if not validated:
        raise ValueError("The archive manifest contains no bundles")
    return validated


def restore(destination_root: Path, bundles: list[tuple[dict, Path, dict[str, dict]]], overwrite: bool) -> tuple[int, int]:
    to_write = []
    skipped = 0
    for bundle, archive, expected in bundles:
        restore_root = destination_root / safe_relative_path(bundle["restore_directory"])
        for name, item in expected.items():
            relative = safe_relative_path(name)
            target = restore_root / relative
            if target.exists():
                if target.is_file() and target.stat().st_size == item["size_bytes"] and sha256_file(target) == item["sha256"]:
                    skipped += 1
                    continue
                if not overwrite:
                    raise FileExistsError(
                        f"Existing file differs from archived data. Use --overwrite to replace it. {target}"
                    )
            to_write.append((archive, name, target, item))

    restored = 0
    for archive, name, target, item in to_write:
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".restore-tmp")
        try:
            with zipfile.ZipFile(archive) as zipped:
                with zipped.open(name) as source, temporary.open("wb") as output:
                    for chunk in iter(lambda: source.read(1024 * 1024), b""):
                        output.write(chunk)
            if temporary.stat().st_size != item["size_bytes"] or sha256_file(temporary) != item["sha256"]:
                raise ValueError(f"Restored file integrity check failed for {target}")
            if target.exists() and overwrite:
                target.unlink()
            temporary.replace(target)
            restored += 1
        finally:
            if temporary.exists():
                temporary.unlink()
    return restored, skipped


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--destination-root",
        type=Path,
        default=Path(os.environ["LOCALAPPDATA"]) if os.environ.get("LOCALAPPDATA") else None,
        help="Root directory for the restored study folders. Defaults to %%LOCALAPPDATA%% on Windows.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace existing files when their checksums differ. The default refuses those writes.",
    )
    args = parser.parse_args()
    if args.destination_root is None:
        parser.error("Set LOCALAPPDATA or supply --destination-root")
    destination_root = args.destination_root.expanduser().resolve()
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    bundles = validate_bundles(manifest)
    restored, skipped = restore(destination_root, bundles, args.overwrite)
    print(f"Verified {len(bundles)} archives. Restored {restored} files and skipped {skipped} identical files.")
    print(f"Destination root {destination_root}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FileExistsError, FileNotFoundError, OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print(f"Restore failed. {error}", file=sys.stderr)
        raise SystemExit(1)
