#!/usr/bin/env python3
"""Check local evidence links in the controlled benchmark documents."""

import json
import re
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
LINK = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
SECTIONS = {
    ROOT / "docs/ten-category-coverage-matrix.md": "## Controlled DVWA SQLi benchmark — 2026-11-23",
    ROOT / "docs/original-workflow-progress.md": "## Controlled DVWA SQLi final benchmark — 2026-11-23",
    HERE / "dvwa-controlled-benchmark-report.md": "# Controlled DVWA SQL injection benchmark — 2026-11-23",
}


def main():
    failures = []
    checked = []
    output = HERE / "dvwa-document-links-final-check.json"
    for path, marker in SECTIONS.items():
        text = path.read_text(encoding="utf-8")
        section = text[text.index(marker):]
        if path.name != "dvwa-controlled-benchmark-report.md":
            next_heading = section.find("\n## ", len(marker))
            if next_heading >= 0:
                section = section[:next_heading]
        for target in LINK.findall(section):
            if target.startswith(("http://", "https://", "#")):
                continue
            local = target.split("#", 1)[0]
            resolved = (path.parent / local).resolve()
            row = {"document": path.relative_to(ROOT).as_posix(),
                   "target": local, "exists": resolved.exists() or resolved == output}
            checked.append(row)
            if not row["exists"]:
                failures.append(row)
    result = {"status": "PASS" if not failures else "FAIL",
              "local_links_checked": len(checked), "failures": failures,
              "raw_values_emitted": False}
    if output.exists():
        raise FileExistsError("Refusing to overwrite document-link evidence")
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
