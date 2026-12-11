"""Synthetic file-containment boundary for the path-traversal defense check."""

from pathlib import Path
from urllib.parse import unquote


def read_scoped(root, relative_path, reader):
    if not isinstance(relative_path, str) or not relative_path or "\0" in relative_path:
        raise PermissionError("File path is outside the approved root")
    decoded = relative_path
    for _ in range(2):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    normalized = decoded.replace("\\", "/")
    parts = normalized.split("/")
    if (normalized.startswith("/") or ":" in normalized
            or any(part in {"", ".", ".."} for part in parts)):
        raise PermissionError("File path is outside the approved root")
    approved_root = Path(root).resolve(strict=True)
    target = (approved_root / Path(*parts)).resolve(strict=True)
    if approved_root not in target.parents or not target.is_file():
        raise PermissionError("File path is outside the approved root")
    return reader(target)
