"""Verify Phase 2 app findings retire only on their own pinned running-fix evidence."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "lab" / "checks"))
sys.path.insert(0, str(ROOT / "lab" / "protection"))
try:
    import fcntl
except ModuleNotFoundError:
    import types
    sys.modules["fcntl"] = types.SimpleNamespace(LOCK_EX=0, flock=lambda *_args: None)

import gate


class Phase2GateTest(unittest.TestCase):
    def test_each_app_gate_needs_its_own_hash_pinned_running_fix_evidence(self):
        revision = "b" * 40
        image_id = "sha256:" + "c" * 64
        findings = [
            {"finding_id": finding, "category": details["category"], "route": details["route"],
             "operation": details["operation"], "gate_mode": "manual", "passed": True}
            for finding, details in gate.APP_FINDINGS.items()
        ]
        report = {"app_id": "test-app", "environment": "test-env", "source_revision": revision,
                  "image_id": image_id, "passed": True, "proxy_blocking": False,
                  "gate_modes": {finding: "manual" for finding in gate.APP_FINDINGS}, "findings": findings}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / "gate"
            state.mkdir()
            report_path = root / "phase2.json"
            report_path.write_text(json.dumps(report, sort_keys=True), encoding="utf-8")
            digest = hashlib.sha256(report_path.read_bytes()).hexdigest()
            with (patch.object(gate, "STATE", state), patch.object(gate, "APP_REPORT", report_path),
                  patch.object(gate, "APP_REPORT_SHA", digest), patch.object(gate, "APP_CHECKOUT", revision),
                  patch.object(gate, "APP_ID", "test-app"), patch.object(gate, "ENVIRONMENT", "test-env"),
                  patch.object(gate, "running_app", return_value={"source_revision": revision, "image_id": image_id}),
                  contextlib.redirect_stdout(io.StringIO())):
                path, bac = "PT-PATH-TRAVERSAL-001", "PT-BAC-001"
                gate.marker(path, "active").touch()
                gate.marker(bac, "active").touch()
                with patch.object(gate, "running_app", return_value={
                    "source_revision": revision, "image_id": "sha256:" + "d" * 64
                }):
                    with self.assertRaisesRegex(ValueError, "Retest does not verify the running app fix"):
                        gate.operate("retire", [path, "phase2"])
                self.assertEqual(gate.mode(path), "active")
                gate.operate("retire", [path, "phase2"])
                self.assertEqual(gate.mode(path), "retired")
                self.assertEqual(gate.mode(bac), "active")

                report_path.write_text(json.dumps({**report, "findings": [findings[0]]}, sort_keys=True), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "Untrusted or stale Phase 2 retest evidence"):
                    gate.operate("retire", [bac, "phase2"])
                self.assertEqual(gate.mode(bac), "active")

                report_path.write_text(json.dumps(report, sort_keys=True), encoding="utf-8")
                with patch.object(gate, "APP_REPORT_SHA", hashlib.sha256(report_path.read_bytes()).hexdigest()):
                    gate.operate("retire", [bac, "phase2"])
                self.assertEqual(gate.mode(bac), "retired")


    def test_secure_ci_retest_is_bound_to_exact_release_and_only_retires_matching_gate(self):
        revision = "b" * 40
        manifest = "sha256:" + "c" * 64
        config = "sha256:" + "d" * 64
        archive_sha = "e" * 64
        script_bytes = b"// reviewed synthetic owner retest\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            secure = root / "secure-ci"
            secure.mkdir()
            state = root / "gate"
            state.mkdir()
            script_path = secure / "retest.mjs"
            script_path.write_bytes(script_bytes)

            release = {"schema_version": "secure-ci-release/v1", "decision": "eligible",
                       "repository_id": "local:secure-ci-fixture", "source_revision": revision,
                       "release_digest": "", "image": {"manifest_digest": manifest,
                       "config_digest": config, "archive_sha256": archive_sha}}
            release["release_digest"] = gate.secure_ci_release_digest(release)
            approval = {"schema_version": "secure-ci-promotion-approval/v1", "decision": "approve",
                        "approved_by": "fixture owner", "approved_at_utc": "2026-12-04T00:00:00Z",
                        "repository_id": release["repository_id"], "source_revision": revision,
                        "release_digest": release["release_digest"], "image_manifest_digest": manifest,
                        "simulation": False}
            staging = {"schema_version": "secure-ci-staging/v1", "state": "running",
                       "repository_id": release["repository_id"], "source_revision": revision,
                       "release_digest": release["release_digest"], "image_manifest_digest": manifest,
                       "expected_image_manifest_digest": manifest, "running_image_manifest_digest": manifest,
                       "health_check": "passed", "defensive_test": "passed"}
            candidate = gate.APP_FINDINGS["PT-BAC-001"]
            report = {"schema_version": "secure-ci-finding-retest/v1", "finding_id": "PT-BAC-001",
                      "app_id": "test-app", "environment": "test-env", "category": candidate["category"],
                      "route": candidate["route"], "operation": candidate["operation"],
                      "test_identity": "synthetic principals alice and bob",
                      "results": {"alice_own": 200, "alice_other": 403, "bob_own": 200, "bob_other": 403},
                      "passed": True, "gate_mode": "manual", "independent_of_gate": True,
                      "repository_id": release["repository_id"], "source_revision": revision,
                      "release_digest": release["release_digest"], "image_manifest_digest": manifest,
                      "image_config_digest": config, "archive_sha256": archive_sha,
                      "staged_image_manifest_digest": manifest, "retest_container_image_id": manifest,
                      "image_identity_verified": True}

            def write_json(path, value):
                path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")

            def write_bundle(value):
                write_json(secure / "release-record.json", release)
                write_json(secure / "staging-record.json", staging)
                write_json(secure / "promotion-approval.json", approval)
                write_json(secure / "retest.json", value)
                hashes = {name: hashlib.sha256((secure / filename).read_bytes()).hexdigest()
                          for name, filename in (("report", "retest.json"), ("release", "release-record.json"),
                          ("staging", "staging-record.json"), ("promotion", "promotion-approval.json"),
                          ("test", "retest.mjs"))}
                value["release_record_sha256"] = hashes["release"]
                value["staging_record_sha256"] = hashes["staging"]
                value["promotion_approval_sha256"] = hashes["promotion"]
                value["test_script_sha256"] = hashes["test"]
                write_json(secure / "retest.json", value)
                hashes["report"] = hashlib.sha256((secure / "retest.json").read_bytes()).hexdigest()
                write_json(secure / "index.json", {"schema_version": "secure-ci-finding-retest-index/v1",
                          "report_sha256": hashes["report"], "release_record_sha256": hashes["release"],
                          "staging_record_sha256": hashes["staging"],
                          "promotion_approval_sha256": hashes["promotion"], "test_script_sha256": hashes["test"]})

            with (patch.object(gate, "STATE", state), patch.object(gate, "SECURE_CI_RETEST_DIR", secure),
                  patch.object(gate, "APP_ID", "test-app"), patch.object(gate, "ENVIRONMENT", "test-env"),
                  contextlib.redirect_stdout(io.StringIO())):
                gate.marker("PT-BAC-001", "active").touch()
                gate.marker("PT-PATH-TRAVERSAL-001", "active").touch()

                stale = dict(report)
                write_bundle(stale)
                (secure / "retest.json").write_text((secure / "retest.json").read_text() + " ", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    gate.operate("retire", ["PT-BAC-001", "secure-ci"])
                self.assertEqual(gate.mode("PT-BAC-001"), "active")

                wrong_image = dict(report, image_manifest_digest="sha256:" + "f" * 64,
                                   retest_container_image_id="sha256:" + "f" * 64)
                write_bundle(wrong_image)
                with self.assertRaisesRegex(ValueError, "running image"):
                    gate.operate("retire", ["PT-BAC-001", "secure-ci"])
                self.assertEqual(gate.mode("PT-BAC-001"), "active")

                wrong_finding = dict(report, finding_id="PT-PATH-TRAVERSAL-001")
                write_bundle(wrong_finding)
                with self.assertRaisesRegex(ValueError, "approved finding"):
                    gate.operate("retire", ["PT-BAC-001", "secure-ci"])
                self.assertEqual(gate.mode("PT-BAC-001"), "active")

                write_bundle(dict(report))
                gate.operate("retire", ["PT-BAC-001", "secure-ci"])
                self.assertEqual(gate.mode("PT-BAC-001"), "retired")
                self.assertEqual(gate.mode("PT-PATH-TRAVERSAL-001"), "active")


if __name__ == "__main__":
    unittest.main()


if __name__ == "__main__":
    unittest.main()
