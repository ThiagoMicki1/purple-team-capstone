#!/usr/bin/env python3
"""Compare the pinned and source-current Django reference images safely."""

from __future__ import annotations

import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import assess_compose as assessment  # noqa: E402


def image_id(reference: str) -> str | None:
    result = assessment.command(["docker", "image", "inspect", "--format", "{{.Id}}", reference])
    return result.stdout.strip() if result.returncode == 0 else None


def main() -> int:
    app_name = "django"
    app = assessment.APPS[app_name]
    revision = assessment.git_revision()
    source = assessment.snapshot(app)
    source_file = source[f"{app['source']}/app.py"]
    targets = [
        {"reference": "purple-onboarding-django:phase2-input-profiles-20261124",
         "expected_id": "sha256:8108906fd06f1a57bd1a3f03aa854a2a717b0aca1ddcb8f264773757a89f8ee3"},
        {"reference": "purple-onboarding-django:assessment-reviewed-20261125",
         "expected_id": "sha256:a5626236433f698bf01604a3e0bf2dc69e3b9e2b0a9e54785c777ccbb32624e4"},
    ]
    rows = []
    for target in targets:
        actual = image_id(target["reference"])
        embedded = assessment.image_source_hashes(app_name, app, actual, target["reference"])
        checks = assessment.run_image_check(
            app_name, target["reference"], actual, revision,
            source["snapshot_sha256"], secrets.token_hex(24),
        )
        rows.append({
            **target,
            "actual_id": actual,
            "identity_matches": actual == target["expected_id"],
            "embedded_app_sha256": embedded.get("files", {}).get("app.py"),
            "source_matches_workspace": embedded.get("status") == "passed"
            and embedded.get("files", {}).get("app.py") == source_file,
            "checks": checks,
        })
    report = {
        "app": app_name,
        "repository_revision": revision,
        "source_snapshot_sha256": source["snapshot_sha256"],
        "workspace_app_py_sha256": source_file,
        "network_mode": "none",
        "raw_values_or_credentials_recorded": False,
        "images": rows,
    }
    out = Path(__file__).with_name("django-image-review.json")
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(out.relative_to(ROOT)), "images": [
        {"reference": row["reference"], "id": row["actual_id"],
         "identity_matches": row["identity_matches"],
         "source_matches_workspace": row["source_matches_workspace"],
         "checks": [{"id": check["id"], "result": check["result"],
                     "exit_codes": check.get("app_check_exit_codes"),
                     "observed": check.get("observed")} for check in row["checks"]]}
        for row in rows
    ]}, indent=2))
    old, candidate = rows
    expected = (old["identity_matches"] and not old["source_matches_workspace"]
                and candidate["identity_matches"] and candidate["source_matches_workspace"]
                and all(check["result"] == "successful_check" for check in candidate["checks"]))
    return 0 if expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
