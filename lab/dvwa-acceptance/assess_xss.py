"""Check one DVWA greeting in an isolated container using ordinary text only."""

import argparse
import re
from datetime import datetime, timezone

from verify_lifecycle import ROOT, XSS_CHECK, XSS_FINDING, check_escaping, digest, read, require, save


def assess(run_id):
    evidence = ROOT / "evidence" / "dvwa-acceptance" / run_id
    baselines = sorted(evidence.glob("baseline-proxy-*.json"))
    require(baselines, "Save the DVWA baseline proxy report before assessment.")
    baseline_path = baselines[-1]
    baseline = read(baseline_path)
    require(baseline["run_id"] == run_id and baseline["ordinary_page_status"] == 200,
            "Expected the verified proxy report for this run.")
    result = check_escaping(baseline["image_id"])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    path = evidence / f"xss-escaping-assessment-{stamp}.json"
    save(path, {"run_id": run_id, "app_id": "dvwa-acceptance", "finding_id": XSS_FINDING,
                "source_revision": baseline["source_revision"], "image_id": baseline["image_id"],
                "baseline_report": baseline_path.name, "baseline_report_sha256": digest(baseline_path),
                "check_sha256": digest(XSS_CHECK), "context": "HTML text in reflected greeting",
                **result, "result": "successful_check" if result["assertion_passed"] else "candidate_requires_review"})
    print(f"Encoded {result['escaped_text_cases']} of {result['ordinary_text_cases']} text cases. Report: {path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"\d{8}-\d{6}", args.run_id), "Invalid DVWA run ID.")
    assess(args.run_id)
