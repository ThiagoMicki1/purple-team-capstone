"""Restore and verify the archived Phase 2 staging files."""

from __future__ import annotations

import argparse
import csv
import hashlib
import lzma
import os
import shutil
import sys
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_ROOT = REPOSITORY_ROOT / "research-data" / "phase2-staging-post-evaluation"
MANIFEST_PATH = ARCHIVE_ROOT / "source-manifest.csv"
BLOCK_SIZE = 8 * 1024 * 1024


def safe_child(root: Path, relative: str) -> Path:
    normalized = relative.replace("\\", "/")
    parts = normalized.split("/")
    if (
        not normalized
        or normalized.startswith("/")
        or ".." in parts
        or ":" in parts[0]
    ):
        raise ValueError(f"Unsafe manifest path: {relative}")
    resolved_root = root.resolve()
    result = (resolved_root / Path(*parts)).resolve()
    if not result.is_relative_to(resolved_root):
        raise ValueError(f"Manifest path escapes its root: {relative}")
    return result


def open_content(path: Path, decompress: bool):
    return lzma.open(path, "rb") if decompress else path.open("rb")


def stream_hash(path: Path, *, decompress: bool = False) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with open_content(path, decompress) as source:
        while block := source.read(BLOCK_SIZE):
            size += len(block)
            digest.update(block)
    return size, digest.hexdigest()


def copy_and_hash(source_path: Path, target_path: Path, *, decompress: bool) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with open_content(source_path, decompress) as source, target_path.open("wb") as target:
        while block := source.read(BLOCK_SIZE):
            target.write(block)
            size += len(block)
            digest.update(block)
    return size, digest.hexdigest()


def verify_archived_file(path: Path, expected_size: int, expected_hash: str) -> None:
    actual_size, actual_hash = stream_hash(path)
    if actual_size != expected_size or actual_hash != expected_hash:
        raise ValueError(f"Archived file failed its manifest check: {path.name}")


def restore_or_verify(*, destination: Path | None, verify_only: bool) -> int:
    if not ARCHIVE_ROOT.is_dir():
        raise FileNotFoundError(f"Archive directory is missing: {ARCHIVE_ROOT}")
    if not MANIFEST_PATH.is_file():
        raise FileNotFoundError(f"Archive manifest is missing: {MANIFEST_PATH}")

    with MANIFEST_PATH.open(encoding="utf-8-sig", newline="") as manifest_file:
        rows = list(csv.DictReader(manifest_file))
    if not rows:
        raise ValueError("The archive manifest contains no entries")

    if not verify_only:
        assert destination is not None
        if destination.exists() and any(destination.iterdir()):
            raise FileExistsError(
                f"Refusing to mix files into a non-empty directory: {destination}"
            )
        destination.mkdir(parents=True, exist_ok=True)

    for row in rows:
        archive_path = safe_child(ARCHIVE_ROOT, row["archive_path"])
        safe_child(ARCHIVE_ROOT, row["source_path"])
        verify_archived_file(
            archive_path,
            int(row["archive_bytes"]),
            row["archive_sha256"],
        )
        decompress = row["archive_path"] != row["source_path"]

        if verify_only:
            restored_size, restored_hash = stream_hash(
                archive_path,
                decompress=decompress,
            )
        else:
            assert destination is not None
            target = safe_child(destination, row["source_path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            temporary = target.with_name(target.name + f".restore-{os.getpid()}.tmp")
            if temporary.exists():
                raise FileExistsError(f"Restore temporary already exists: {temporary.name}")
            try:
                restored_size, restored_hash = copy_and_hash(
                    archive_path,
                    temporary,
                    decompress=decompress,
                )
                if (
                    restored_size != int(row["source_bytes"])
                    or restored_hash != row["source_sha256"]
                ):
                    raise ValueError(
                        f"Restored file failed its manifest check: {row['source_path']}"
                    )
                temporary.replace(target)
            except Exception:
                temporary.unlink(missing_ok=True)
                raise

        if (
            restored_size != int(row["source_bytes"])
            or restored_hash != row["source_sha256"]
        ):
            raise ValueError(f"Restored file failed its manifest check: {row['source_path']}")

    if verify_only:
        print(f"Verified {len(rows)} original staging files. No files were written.")
    else:
        print(f"Restored {len(rows)} staging files to {destination}")
    return len(rows)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify or restore the archived Phase 2 staging files."
    )
    parser.add_argument(
        "--destination",
        type=Path,
        help="Restore directory. Defaults to %%LOCALAPPDATA%%/CapstonePhase2Staging on Windows.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify archive and restored-content hashes without writing files.",
    )
    args = parser.parse_args()

    destination = args.destination
    if destination is None and not args.verify_only:
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            destination = Path(local_app_data) / "CapstonePhase2Staging"
        else:
            destination = Path.home() / ".local" / "share" / "CapstonePhase2Staging"

    try:
        restore_or_verify(destination=destination, verify_only=args.verify_only)
    except (OSError, ValueError, lzma.LZMAError) as error:
        print(f"Restore failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())