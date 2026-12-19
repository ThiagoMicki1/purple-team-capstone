"""Verify downloaded hosted reports for the six new reference apps."""

import json
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "evidence" / "compose-onboarding-matrix"
HOSTED = EVIDENCE / "hosted"
APPS = {
    "nextjs-catalog": (44490367286, 44490459375, "/", ["Sample Catalog", "Notebook", "Desk Lamp", "Water Bottle"]),
    "aspnet-catalog": (44490371116, 44490473306, "/api/products", ["Notebook", "Desk Lamp", "Water Bottle"]),
    "fastapi-catalog": (44490379100, 44490485716, "/api/products", ["Notebook", "Desk Lamp", "Water Bottle"]),
    "flask-catalog": (44490385475, 44490494512, "/", ["Sample Catalog", "Notebook", "Desk Lamp", "Water Bottle"]),
    "springboot-catalog": (44490389662, 44490505959, "/api/products", ["Notebook", "Desk Lamp", "Water Bottle"]),
    "wordpress-catalog": (44490391569, 44490515063,
                          "/wp-json/wp/v2/posts?slug=purple-team-sample",
                          ["purple-team-sample", "Purple Team Sample Catalog", "Notebook", "Desk Lamp", "Water Bottle"]),
}


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def run_record(app, event, run_id, route, expected):
    folder = HOSTED / app / event
    metadata = load_json(folder / "run-metadata.json")
    reports = list(folder.rglob("purple-team.json"))
    assert len(reports) == 1, (app, event, reports)
    report_path = reports[0]
    report = load_json(report_path)
    cleanup = report["cleanup"]
    catalog = report["catalog_response"]
    assert metadata["id"] == run_id and metadata["status"] == "completed" and metadata["conclusion"] == "success"
    assert metadata["event"] == ("push" if event == "push" else "pull_request")
    assert metadata["repository"]["full_name"] == f"ThiagoMicki1/{app}" and metadata["repository"]["private"] is True
    assert report["passed"] is True and report["ci_checkout_verified"] is True
    if event == "push":
        assert report["revision"] == metadata["head_sha"]
    assert report["expected_image_id"] == report["running_image_id"] and report["image_id_verified"] is True
    assert report["isolated_startup"] is True and report["proxy_access"] is True and report["http_status"] == 200
    assert catalog["route"] == route and catalog["http_status"] == 200 and catalog["passed"] is True
    assert catalog["expected_contains"] == expected and catalog["matched_contains"] == expected
    assert report["teardown"] is True and cleanup["passed"] is True
    assert cleanup["containers_remaining"] == [] and cleanup["networks_remaining"] == []
    assert cleanup["volumes_remaining"] == []
    seed = report.get("defensive_image")
    if app == "wordpress-catalog":
        assert seed["image_id"] == seed["expected_image_id"]
        assert seed["image_id_verified"] is True and report["defensive_checks"] == "passed"
        assert len(cleanup["expected_volumes"]) == 2
        assert set(cleanup["expected_volumes"]) == set(cleanup["volumes_before_teardown"])
    pr_head = None
    if event == "pull-request":
        pr_head = metadata["pull_requests"][0]["head"]["sha"]
        assert metadata["pull_requests"][0]["number"] == 1
    return {
        "run_id": run_id,
        "run_url": metadata["html_url"],
        "event": metadata["event"],
        "status": metadata["status"],
        "conclusion": metadata["conclusion"],
        "run_head_sha": metadata["head_sha"],
        "pr_head_sha": pr_head,
        "tested_checkout_sha": report["revision"],
        "expected_image_id": report["expected_image_id"],
        "running_image_id": report["running_image_id"],
        "health_http_status": report["http_status"],
        "catalog_route": catalog["route"],
        "catalog_http_status": catalog["http_status"],
        "catalog_expected_contains": expected,
        "catalog_matched_contains": catalog["matched_contains"],
        "cleanup_passed": cleanup["passed"],
        "volumes_before_teardown": cleanup["volumes_before_teardown"],
        "volumes_remaining": cleanup["volumes_remaining"],
        "defensive_image_id": seed.get("image_id") if seed else None,
        "defensive_image_id_verified": seed.get("image_id_verified") if seed else None,
        "defensive_checks": report.get("defensive_checks"),
        "report_path": report_path.relative_to(ROOT).as_posix(),
        "passed": True,
    }


def main():
    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "six newly onboarded prelaunch reference apps; hosted push and pull-request runs",
        "apps": {},
    }
    for app, (push_id, pr_id, route, expected) in APPS.items():
        local = load_json(EVIDENCE / "hosted-preflight" / app / "prehost-summary.json")
        pr = load_json(HOSTED / app / "pull-request" / "pr-metadata.json")
        assert pr["draft"] is True and pr["state"] == "open"
        push = run_record(app, "push", push_id, route, expected)
        pull_request = run_record(app, "pull-request", pr_id, route, expected)
        pull_request["pull_request_url"] = pr["html_url"]
        pull_request["pull_request_state"] = pr["state"]
        pull_request["pull_request_draft"] = pr["draft"]
        summary["apps"][app] = {
            "repository": f"https://github.com/ThiagoMicki1/{app}",
            "local_revision": local["revision"],
            "local_running_image_id": local["image_id"],
            "local_passed": local["local_passed"],
            "push": push,
            "pull_request": pull_request,
            "verdict": "PASS",
        }
        print(f"PASS {app}: push {push['tested_checkout_sha']} / PR {pull_request['tested_checkout_sha']} "
              f"(PR head {pull_request['pr_head_sha']}); 200/200, matching image IDs, cleanup")
    output = EVIDENCE / "hosted-summary.json"
    output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"PASS: all {len(summary['apps']) * 2} hosted reports verified; summary: {output}")


if __name__ == "__main__":
    main()
