import argparse
import hashlib
import json
import subprocess
from pathlib import Path


COMMIT = "b0cc45b33b640dc061aaeda5a47751f678e7c26c"
ARCHIVE_SHA256 = "9126e43da413bee16cb543a8d0b9187819d312303f83c83e57d8bda3b1ecfd86"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    root = args.repo_root.resolve()
    commit = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    assert commit == COMMIT, f"unexpected source commit: {commit}"

    manifests = []
    for path in sorted((root / "docs/corpus/manifests").glob("*.json")):
        row = json.loads(path.read_text(encoding="utf-8"))
        manifests.append(
            {
                "file": path.name,
                "sha256": sha256(path),
                "app": row.get("app"),
                "attack_family": row.get("attack_family"),
                "attack_tool": row.get("attack_tool"),
                "label": row.get("label"),
            }
        )

    sqli = [m for m in manifests if m["attack_family"] == "sqli"]
    vampi_sqli = [m for m in sqli if m["app"] == "vampi"]
    crapi_sqli = [m for m in sqli if m["app"] == "crapi"]
    benign_vampi = [m for m in manifests if m["app"] == "vampi" and m["label"] == "benign"]
    assert len(vampi_sqli) == 4 and not crapi_sqli
    assert len(benign_vampi) == 4
    result = {
        "source": "aziz-abibulaiev/web-attack-detector release v1.0.0",
        "repository_commit": commit,
        "release_archive_sha256_publisher": ARCHIVE_SHA256,
        "release_archive_downloaded_or_opened": False,
        "captured_request_rows_scored": False,
        "training_or_tuning_performed": False,
        "total_rows_publisher_metadata": {"benign": 10908, "attack": 10228},
        "per_app_family_counts_published": False,
        "qualification_review": {
            "repo_code_license": "MIT; applies to code, not expressly to the corpus",
            "corpus_reuse_license": "not stated on the release or in the repository corpus notice",
            "article_license": "CC BY 4.0 for the article; not evidence of a corpus data license",
            "privacy_screening": "no corpus-level privacy-screen evidence found in the public README, paper, or manifests",
            "label_semantics": "app/family/tool are campaign metadata; labels indicate campaign provenance, not that every request contains a content-visible SQLi",
            "known_source_overlap": "ffuf SQLi campaigns use SecLists; the frozen Superviz development source lineage includes SecLists",
            "held_out_app_status": "VAmPI was previously used for synthetic model comparisons; crAPI has no SQLi campaign manifest at this pinned release",
            "row_level_input_compatibility": "not verified because the corpus archive was not opened; publisher describes full HTTP requests, while Superviz requires the app-decoded VAmPI username",
            "disposition": "INELIGIBLE_FOR_FINAL_EVALUATION",
        },
        "published_vampi_support": {
            "sqli_campaign_manifest_count": 4,
            "benign_campaign_manifest_count": 4,
            "app_specific_class_counts": "not published in the README; no corpus rows were opened to derive them",
            "custom_tool_unique_sqli_payloads_in_paper_evasion_probe": 105,
            "custom_tool_count_note": "separate probe count, not a count for the complete corpus",
        },
        "closest_other_sources": [
            {
                "source": "WAMM DS-Augmented-v2",
                "reuse": "CC BY 4.0",
                "audited_eligible_rows": {"sqli": 89665, "benign": 42457},
                "blockers": ["no row-level app identity", "no source/template groups for a whole-app split", "benign sites are reported only in aggregate"],
            },
            {
                "source": "Mendeley Normal & Malicious SQLi v1",
                "reuse": "CC BY 4.0",
                "audited_rows": {"sqli": 38307, "benign": 25865},
                "blockers": ["no per-example app attribution", "no independent source/template groups", "exact overlaps with approved development exports"],
            },
            {
                "source": "OWASP Hunting v1.0.2 VAmPI-compatible subset",
                "reuse": "MIT",
                "normalized_unique_sqli_before_overlap": 69,
                "benign_controls": 0,
                "blockers": ["below 120 positives", "no benign controls", "attack intent only, no app-observed labels"],
            },
            {
                "source": "Enriched CICIDS2017 Web Attacks, Zenodo 22730225",
                "reuse": "no license shown on the record",
                "profile": "DVWA/XAMPP; 78 statistical flow features",
                "blockers": ["incompatible with method/target/body and decoded scalar inputs", "no confirmed request-level SQLi row counts"],
            },
        ],
        "manifest_summary": {
            "sqli_campaign_manifests_by_app": {
                "vampi": len(vampi_sqli),
                "crapi": len(crapi_sqli),
            },
            "benign_manifests_by_app": {"vampi": len(benign_vampi)},
            "sqli_campaign_tools": sorted({m["attack_tool"] for m in vampi_sqli}),
        },
        "manifests": manifests,
    }
    serialized = json.dumps(result)
    assert not any(
        key in serialized for key in ("src_ip", "start_ts", "end_ts", "campaign_id", "extra")
    ), "private campaign details escaped the metadata allowlist"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["manifest_summary"], sort_keys=True))
    print("PASS: pinned metadata and expected VAmPI-only SQLi campaign manifests")


if __name__ == "__main__":
    main()
