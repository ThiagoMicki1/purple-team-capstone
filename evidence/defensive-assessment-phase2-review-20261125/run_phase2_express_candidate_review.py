#!/usr/bin/env python3
"""Compare the pinned and source-current Express images without exposing values."""

from __future__ import annotations

import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import assess_compose as assessment  # noqa: E402


def inspect_id(reference: str) -> str | None:
    result = assessment.command(["docker", "image", "inspect", "--format", "{{.Id}}", reference])
    return result.stdout.strip() if result.returncode == 0 else None


def main() -> int:
    app_name = "express"
    app = assessment.APPS[app_name]
    revision = assessment.git_revision()
    source = assessment.snapshot(app)
    current_sources = {
        name: source[f"{app['source']}/{name}"]
        for name in ("app.mjs", "health.test.mjs")
    }
    candidates = [
        {"reference": app["image"], "expected_id": app["expected_image_id"]},
        {
            "reference": "purple-onboarding-express:phase2-assessment-reviewed-20261125",
            "expected_id": "sha256:b198262b406b1613ac60b6d8e0e518dd39f437521f8648e5414951ec2bdc90b1",
        },
    ]
    rows = []
    for item in candidates:
        actual_id = inspect_id(item["reference"])
        source_result = assessment.image_source_hashes(app_name, app, actual_id, item["reference"])
        checks = assessment.run_image_check(
            app_name,
            item["reference"],
            actual_id,
            revision,
            source["snapshot_sha256"],
            secrets.token_hex(24),
        )
        embedded = source_result.get("files", {})
        rows.append(
            {
                **item,
                "actual_id": actual_id,
                "identity_matches": actual_id == item["expected_id"],
                "embedded_source_sha256": embedded,
                "source_matches_workspace": source_result.get("status") == "passed" and embedded == current_sources,
                "checks": checks,
            }
        )

    report = {
        "app": app_name,
        "repository_revision": revision,
        "workspace_source_sha256": current_sources,
        "snapshot_sha256": source["snapshot_sha256"],
        "network_mode": "none",
        "identities_and_checks": rows,
        "raw_values_or_credentials_recorded": False,
    }
    output = Path(__file__).with_name("express-source-image-review-rerun.json")
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(output.relative_to(ROOT)), "rows": [
        {
            "reference": row["reference"],
            "actual_id": row["actual_id"],
            "identity_matches": row["identity_matches"],
            "source_matches_workspace": row["source_matches_workspace"],
            "check_results": [check["result"] for check in row["checks"]],
            "exit_codes": [check.get("app_check_exit_codes") for check in row["checks"]],
            "observed": [check.get("observed") for check in row["checks"]],
        }
        for row in rows
    ]}, indent=2))

    old, candidate = rows
    intended_comparison = (
        old["identity_matches"]
        and not old["source_matches_workspace"]
        and any(check["result"] != "successful_check" for check in old["checks"])
        and candidate["identity_matches"]
        and candidate["source_matches_workspace"]
        and all(check["result"] == "successful_check" for check in candidate["checks"])
    )
    return 0 if intended_comparison else 1


if __name__ == "__main__":
    raise SystemExit(main())
