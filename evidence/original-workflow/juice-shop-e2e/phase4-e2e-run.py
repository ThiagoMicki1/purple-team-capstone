"""Run the isolated Juice Shop end-to-end proof and retain every command result."""

import argparse
from collections import Counter
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PHASE3 = ROOT / "evidence" / "original-workflow" / "juice-shop-gate-phase-3"
ARCHIVE = PHASE3 / "hosted-push-44443853604" / (
    "juice-shop-image-5960fe0d01019b794858f9d5af58c1f95ecfbf79"
) / "juice-shop-image.tar"
REVISION = "5960fe0d01019b794858f9d5af58c1f95ecfbf79"
OLD_REVISION = "b27525b911b8bbf9f7b83131149197e2461d2964"
SQLI = "JS-LOGIN-SQLI-001"
XSS = "JS-SEARCH-XSS-001"
PREVIOUS_IMAGE = f"purple-team/juice-shop:{OLD_REVISION}"


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def events_from(text):
    rows = []
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict) and "event" in row:
            rows.append(row)
    return rows


class Proof:
    def __init__(self, out):
        self.out = Path(out).resolve()
        self.out.mkdir(parents=True, exist_ok=True)
        self.commands_path = self.out / "commands.jsonl"
        self.commands_path.write_text("", encoding="utf-8")
        self.project = f"purple-juice-e2e-{os.getpid()}-{int(time.time())}"
        self.app_image = f"purple-team/juice-shop:e2e-hosted-{REVISION}"
        self.compose_args = [
            "-p", self.project, "--env-file", "lab/onboarding.env",
            "-f", "lab/compose.yaml",
            "-f", "lab/compose.checks.yaml",
            "-f", "lab/compose.isolated.yaml",
            "-f", "lab/compose.ids.yaml",
            "-f", "lab/compose.gate.yaml",
            "-f", "evidence/original-workflow/juice-shop-e2e/compose.juice-e2e.yaml",
        ]
        self.stage = "prepare"
        self.started = False
        self.old_app_env = os.environ.get("PURPLE_APP_IMAGE")

    def command(self, argv, check=True):
        completed = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True,
                                   env=os.environ.copy())
        row = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "stage": self.stage,
            "argv": [str(part) for part in argv],
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
        with self.commands_path.open("a", encoding="utf-8") as log:
            log.write(json.dumps(row, sort_keys=True) + "\n")
        if check and completed.returncode:
            raise RuntimeError(
                f"Command failed ({completed.returncode}): {' '.join(map(str, argv))}\n"
                f"{completed.stderr}\n{completed.stdout}"
            )
        return completed

    def compose(self, *args, check=True):
        return self.command(["docker", "compose", *self.compose_args, *map(str, args)], check=check)

    def gate(self, *args, check=True):
        return self.compose("exec", "-T", "detector", "python", "-B",
                            "/protection/ids.py", "gate", *args, check=check)

    def gate_status(self):
        return json.loads(self.gate("status").stdout)

    def probe(self, stage, expected=None):
        args = ["run", "--rm", "--no-deps", "-T", "checks",
                "python", "-B", "/juice-probe.py", stage]
        if expected is not None:
            args.append(",".join(map(str, expected)))
        completed = self.compose(*args)
        value = json.loads(completed.stdout)
        write_json(self.out / f"{stage}-http.json", value)
        return value

    def set_signal(self, finding, signal):
        self.gate("signal", finding, signal)

    def service_container(self, service):
        ident = self.compose("ps", "-q", service).stdout.strip()
        if not ident:
            raise RuntimeError(f"No container is running for {service}")
        return ident, json.loads(self.command(["docker", "inspect", ident]).stdout)[0]

    def detector_events(self):
        text = self.compose("logs", "--no-log-prefix", "--no-color", "detector").stdout
        (self.out / "detector-events.log").write_text(text, encoding="utf-8")
        return events_from(text)

    def incidents(self):
        raw = self.compose("exec", "-T", "detector", "python", "-B",
                           "/protection/ids.py", "list").stdout
        return json.loads(raw)

    def close_open_incidents(self):
        incidents = self.incidents()
        lifecycle = []
        for incident in incidents:
            if incident["status"] == "closed":
                continue
            steps = {"id": incident["id"], "finding_id": incident["evidence"].get("finding_id"),
                     "source": incident["evidence"].get("source"),
                     "disposition": incident["evidence"].get("disposition")}
            for action in ("acknowledge", "investigate", "document", "close"):
                response = self.compose(
                    "exec", "-T", "detector", "python", "-B", "/protection/ids.py",
                    action, incident["id"])
                steps[action] = json.loads(response.stdout)
            if steps["close"]["status"] != "closed":
                raise RuntimeError(f"Incident did not close: {incident['id']}")
            lifecycle.append(steps)
        return lifecycle

    def run(self):
        self.stage = "verify hosted artifact and private isolation"
        approved = load_json(HERE / "retests" / "approved.json")
        if approved["checkout_sha"] != REVISION or not ARCHIVE.is_file():
            raise RuntimeError("Approved hosted push report or image archive is missing")

        cached_ref = f"purple-team/juice-shop:{REVISION}"
        cached_before = json.loads(self.command(["docker", "image", "inspect", cached_ref]).stdout)[0]
        backup_ref = f"purple-team/juice-shop:local-cache-before-e2e-{REVISION}"
        backup = self.command(["docker", "image", "inspect", backup_ref], check=False)
        if backup.returncode:
            self.command(["docker", "image", "tag", cached_ref, backup_ref])
        elif json.loads(backup.stdout)[0]["Id"] != cached_before["Id"]:
            raise RuntimeError("Existing local image backup tag points at another image")
        self.command(["docker", "load", "-i", str(ARCHIVE)])
        self.command(["docker", "image", "tag", cached_ref, self.app_image])
        hosted_image = json.loads(self.command(["docker", "image", "inspect", self.app_image]).stdout)[0]
        with tarfile.open(ARCHIVE, "r") as archive:
            manifest = json.load(archive.extractfile("manifest.json"))[0]
            config_bytes = archive.extractfile(manifest["Config"]).read()
        hosted_config = json.loads(config_bytes)
        config_sha = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
        image_load = {
            "checkout_sha": REVISION, "archive": str(ARCHIVE),
            "archive_sha256": approved["image_archive_sha256"],
            "expected_image_id": approved["image_id"],
            "running_candidate_engine_image_id": hosted_image["Id"],
            "image_config_sha256": config_sha,
            "rootfs_diff_ids_match": hosted_image["RootFS"]["Layers"] == hosted_config["rootfs"]["diff_ids"],
            "engine_config_match": hosted_image["Config"] == hosted_config["config"],
            "matched": (config_sha == approved["image_id"]
                        and hosted_image["RootFS"]["Layers"] == hosted_config["rootfs"]["diff_ids"]
                        and hosted_image["Config"] == hosted_config["config"]),
            "previous_local_tag": cached_ref, "previous_local_id": cached_before["Id"],
            "preserved_previous_local_tag": backup_ref,
        }
        write_json(self.out / "hosted-image-import.json", image_load)
        if not image_load["matched"]:
            raise RuntimeError("Imported hosted image config digest does not match the report")

        os.environ["PURPLE_APP_IMAGE"] = PREVIOUS_IMAGE
        config = json.loads(self.compose("config", "--format", "json").stdout)
        published = {name: service.get("ports", []) for name, service in config["services"].items()
                     if service.get("ports")}
        networks = config["networks"]
        if published or not all(network.get("internal") is True for network in networks.values()):
            raise RuntimeError(f"Compose isolation failed: ports={published}, networks={networks}")
        write_json(self.out / "isolation-config.json",
                   {"project": self.project, "published_ports": published,
                    "networks": networks, "credentials": "disposable lab-only values"})

        self.stage = "wrong-image negative control"
        self.started = True
        self.compose("run", "--rm", "--no-deps", "-T", "detector", "gate", "initialize")
        self.compose("up", "-d", "--wait", "--wait-timeout", "60", "app", "proxy", "detector")
        bindings = {}
        for service in ("app", "proxy", "detector"):
            _ident, container = self.service_container(service)
            ports = container["HostConfig"].get("PortBindings") or {}
            if ports:
                raise RuntimeError(f"{service} published a host port: {ports}")
            bindings[service] = ports
        write_json(self.out / "isolation-runtime.json",
                   {"project": self.project, "host_port_bindings": bindings})
        nginx = self.compose("exec", "-T", "proxy", "nginx", "-t")
        (self.out / "nginx-config-test.txt").write_text(
            nginx.stdout + nginx.stderr, encoding="utf-8")

        wrong_http = self.probe("wrong-image")
        old_id, old_container = self.service_container("app")
        old_image = json.loads(self.command(["docker", "image", "inspect", PREVIOUS_IMAGE]).stdout)[0]
        wrong_runtime = {
            "run_id": str(approved["run_id"]), "checkout_sha": approved["checkout_sha"],
            "engine_image_id": old_image["Id"], "container_image_id": old_container["Image"],
            "image_config_sha256": old_image["Id"],
            "revision_label": old_image["Config"]["Labels"].get("org.opencontainers.image.revision"),
            "rootfs_diff_ids_match": False, "image_archive_sha256": "different local build",
            "container_id": old_id,
        }
        write_json(HERE / "retests" / "runtime.json", wrong_runtime)
        before = self.gate_status()
        mismatch = self.gate("retire", SQLI, "push", check=False)
        after = self.gate_status()
        if mismatch.returncode == 0 or before != after or before[SQLI] != "gate":
            raise RuntimeError("HTTP 200 from the wrong image was accepted for gate retirement")
        write_json(self.out / "wrong-image-verification.json", {
            "http": wrong_http, "expected_image_id": approved["image_id"],
            "running_image_id": old_container["Image"],
            "revision_label": wrong_runtime["revision_label"],
            "retirement_rejected": True, "error": mismatch.stderr or mismatch.stdout,
            "gate_before": before, "gate_after": after,
        })

        self.stage = "attest hosted image and verify retest evidence"
        os.environ["PURPLE_APP_IMAGE"] = self.app_image
        self.compose("up", "-d", "--force-recreate", "--wait", "--wait-timeout", "60", "app")
        app_id, _container = self.service_container("app")
        attested = self.command([
            sys.executable, "-B", str(HERE / "juice_runtime_attest.py"),
            self.app_image, app_id, str(ARCHIVE),
        ])
        write_json(self.out / "runtime-attestation.json", json.loads(attested.stdout))
        baseline = self.probe("baseline")
        self.command(["python", "-B", str(HERE / "juice_gate_selfcheck.py")])
        negative = json.loads(self.gate("verify-negative").stdout)
        if (negative["before"] != negative["after"]
                or len(negative["results"]) != 4
                or any(not result["rejected"] for result in negative["results"])):
            raise RuntimeError("PR, failed, stale, or wrong-revision retest changed gate state")
        write_json(self.out / "retest-negative-controls.json", negative)

        self.stage = "score inert fixtures and exercise real model decision path"
        fixture_result = json.loads(self.compose(
            "exec", "-T", "detector", "python", "-B", "/score-inert-fixtures.py").stdout)
        write_json(self.out / "offline-fixture-scores.json", {
            "fixture_sources": {
                "ordinary_read": "lab/protection/demo.py",
                "ordinary_note": "lab/protection/demo.py",
                "juice_catalog": "lab/checks/checks.py and the fixed proxy route in lab/protection/verify_ids.py",
                "juice_search": "lab/checks/checks.py and the fixed proxy route in lab/protection/verify_ids.py",
            },
            **fixture_result,
        })
        catalog = fixture_result["fixtures"]["juice_catalog"]["decision"]
        search = fixture_result["fixtures"]["juice_search"]["decision"]
        self.set_signal(SQLI, "model")
        self.set_signal(XSS, "model")
        model_expected = (
            200,
            403 if catalog["flags"]["sqli"] else 200,
            403 if search["flags"]["xss"] else 200,
        )
        model_http = self.probe("model-decision", model_expected)
        events = self.detector_events()
        model_events = {}
        for route, finding, expected in (
            ("/api/Products", SQLI, catalog),
            ("/rest/products/search", XSS, search),
        ):
            candidates = [row for row in events if row.get("route") == route
                          and row.get("finding_id") == finding
                          and row.get("source") == "offline_model"
                          and "model_decision" in row]
            if not candidates:
                raise RuntimeError(f"No real model decision was logged for {route}")
            event = candidates[-1]
            if (event["model_decision"] != expected
                    or event["classification"] != [
                        name for name, value in expected["flags"].items() if value
                    ]):
                raise RuntimeError(f"Proxy gate changed the detector decision for {route}")
            expected_disposition = "blocked" if expected["flags"][
                "sqli" if finding == SQLI else "xss"
            ] else "forwarded"
            if event["disposition"] != expected_disposition:
                raise RuntimeError(f"Model decision disposition did not reach proxy gate for {route}")
            model_events[route] = event
        model_eligible = {
            SQLI: bool(catalog["flags"]["sqli"]),
            XSS: bool(search["flags"]["xss"]),
        }
        model_status = "PASS" if any(model_eligible.values()) else "UNVERIFIED"
        write_json(self.out / "real-model-proxy.json", {
            "status": model_status,
            "eligible_fixture_by_finding": model_eligible,
            "model_version": fixture_result["model_version"],
            "thresholds": fixture_result["thresholds"],
            "checkout_sha": REVISION, "image_id": approved["image_id"],
            "events": model_events, "http": model_http,
            "ordinary_and_out_of_scope_passed": model_http["actual"]["storefront"]["status"] == 200,
            "unverified_reason": None if any(model_eligible.values()) else
                "No approved inert fixture produced a true finding-family flag at the frozen threshold.",
        })

        self.stage = "controlled policy checks and verified gate transition"
        self.set_signal(SQLI, "eligible")
        self.set_signal(XSS, "benign")
        sqli_gate_http = self.probe("sqli-gated")
        self.set_signal(XSS, "eligible")
        both_gate_http = self.probe("both-gated")
        self.set_signal(SQLI, "eligible")
        self.set_signal(XSS, "eligible")
        self.compose("exec", "-T", "detector", "python", "-B",
                     "/protection/ids.py", "gate", "retire", SQLI, "push")
        retired = self.gate_status()
        if retired.get(SQLI) != "ids" or retired.get(XSS) != "gate":
            raise RuntimeError(f"Verified release changed the wrong finding states: {retired}")
        write_json(self.out / "gate-transition.json", {
            "checkout_sha": REVISION, "hosted_run_id": approved["run_id"],
            "hosted_report_sha256": approved["report_sha256"],
            "expected_image_id": approved["image_id"],
            "running_image_id": load_json(HERE / "retests" / "runtime.json")["engine_image_id"],
            "negative_controls": negative["results"],
            "controlled_gate_http": {"sqli_only": sqli_gate_http, "both": both_gate_http},
            "controlled_gate_decision_label": "controlled_lab; not an ML result",
            "state_after_retirement": retired,
        })
        retired_http = self.probe("sql-retired")
        events = self.detector_events()
        ids_alerts = [event for event in events if event.get("finding_id") == SQLI
                      and event.get("source") == "controlled_lab"
                      and event.get("disposition") == "forwarded"]
        if not ids_alerts:
            raise RuntimeError("Retired SQLi route did not forward and emit its controlled IDS alert")
        incidents_before = self.incidents()
        if not any(item["evidence"] in ids_alerts for item in incidents_before):
            raise RuntimeError("Forwarded SQLi IDS alert did not create an incident")
        write_json(self.out / "incidents-created.json", {
            "http": retired_http, "ids_alert": ids_alerts[-1],
            "incidents": incidents_before,
            "alert_label": "controlled_lab; detector decision controls were set inside the isolated lab",
        })

        self.stage = "incident lifecycle and detector outage/recovery"
        lifecycle = self.close_open_incidents()
        write_json(self.out / "incident-lifecycle.json", lifecycle)
        if any(row["close"]["status"] != "closed" for row in lifecycle):
            raise RuntimeError("An IDS/gate lab incident did not complete its lifecycle")

        before_recovery_events = len([event for event in self.detector_events()
                                      if event.get("source") == "offline_model"])
        proxy_before = self.compose("logs", "--no-log-prefix", "--no-color", "proxy").stdout
        (self.out / "proxy-before-outage.log").write_text(proxy_before, encoding="utf-8")
        before_proxy_events = events_from(proxy_before)
        self.compose("stop", "detector")
        outage_http = self.probe("ids-failure")
        proxy_log = self.compose("logs", "--no-log-prefix", "--no-color", "proxy").stdout
        (self.out / "proxy-outage.log").write_text(proxy_log, encoding="utf-8")
        remaining_before = Counter(json.dumps(event, sort_keys=True) for event in before_proxy_events)
        new_proxy_events = []
        for event in events_from(proxy_log):
            key = json.dumps(event, sort_keys=True)
            if remaining_before[key]:
                remaining_before[key] -= 1
            else:
                new_proxy_events.append(event)
        health_alerts = [event for event in new_proxy_events
                         if event.get("event") == "monitoring_health_alert"
                         and event.get("reason") == "unavailable"]
        write_json(self.out / "detector-outage.json", {
            "http": outage_http, "health_alerts": health_alerts,
            "new_proxy_health_events": new_proxy_events,
            "prior_proxy_health_alert_count": sum(
                event.get("event") == "monitoring_health_alert" for event in before_proxy_events),
            "ordinary_root_and_retired_ids_route_pass": (
                outage_http["actual"]["storefront"]["status"] == 200
                and outage_http["actual"]["catalog"]["status"] == 200
            ),
            "still_gated_search_expected_503": outage_http["actual"]["search"]["status"] == 503,
        })
        if (not health_alerts
                or outage_http["actual"]["storefront"]["status"] != 200
                or outage_http["actual"]["catalog"]["status"] != 200):
            raise RuntimeError("Outage did not preserve ordinary IDS traffic or emit a health alert")
        self.compose("up", "-d", "--wait", "--wait-timeout", "60", "detector")
        detector_container = self.service_container("detector")[1]
        health = detector_container.get("State", {}).get("Health", {}).get("Status")
        self.set_signal(SQLI, "model")
        self.set_signal(XSS, "model")
        recovery_http = self.probe("model-decision", model_expected)
        recovered_events = self.detector_events()
        after_recovery_events = len([event for event in recovered_events
                                     if event.get("source") == "offline_model"])
        if health != "healthy" or after_recovery_events <= before_recovery_events:
            raise RuntimeError("Detector health or model scoring did not recover")
        incidents_after_restart = self.incidents()
        if {row["id"] for row in incidents_after_restart} != {row["id"] for row in incidents_before}:
            raise RuntimeError("Incident records did not persist across detector restart")
        write_json(self.out / "detector-recovery.json", {
            "health": health, "http": recovery_http,
            "model_events_before": before_recovery_events,
            "model_events_after": after_recovery_events,
            "model_scoring_resumed": after_recovery_events > before_recovery_events,
            "incidents_persisted": True,
        })

        self.stage = "rollback and final lab cleanup"
        self.gate("prepare-rollback")
        os.environ["PURPLE_APP_IMAGE"] = PREVIOUS_IMAGE
        self.compose("up", "-d", "--force-recreate", "--wait", "--wait-timeout", "60", "app")
        rollback_id, rollback_container = self.service_container("app")
        rollback_image = json.loads(self.command(["docker", "image", "inspect", PREVIOUS_IMAGE]).stdout)[0]
        write_json(HERE / "retests" / "runtime.json", {
            "run_id": str(approved["run_id"]), "checkout_sha": OLD_REVISION,
            "engine_image_id": rollback_image["Id"],
            "container_image_id": rollback_container["Image"],
            "image_config_sha256": rollback_image["Id"],
            "revision_label": rollback_image["Config"]["Labels"].get(
                "org.opencontainers.image.revision"),
            "rootfs_diff_ids_match": False, "image_archive_sha256": "rollback image",
            "container_id": rollback_id,
        })
        self.gate("finish-rollback")
        rolled_back = self.gate_status()
        if rolled_back.get(SQLI) != "gate" or rolled_back.get(XSS) != "gate":
            raise RuntimeError(f"Rollback did not restore both gates: {rolled_back}")
        self.set_signal(SQLI, "eligible")
        self.set_signal(XSS, "eligible")
        rollback_http = self.probe("rollback")
        self.set_signal(SQLI, "benign")
        self.set_signal(XSS, "benign")
        benign_http = self.probe("rollback-benign")
        if (rollback_http["actual"]["storefront"]["status"] != 200
                or benign_http["actual"]["storefront"]["status"] != 200):
            raise RuntimeError("Rollback changed ordinary storefront behavior")
        final_incident_lifecycle = self.close_open_incidents()
        write_json(self.out / "rollback.json", {
            "running_revision": rollback_image["Config"]["Labels"].get(
                "org.opencontainers.image.revision"),
            "running_image_id": rollback_container["Image"],
            "finding_state": rolled_back,
            "controlled_eligible_http": rollback_http,
            "benign_http": benign_http,
            "post_rollback_incident_lifecycle": final_incident_lifecycle,
        })
        if any(row["close"]["status"] != "closed" for row in final_incident_lifecycle):
            raise RuntimeError("Post-rollback controlled incidents did not close")

        app_image = load_json(self.out / "runtime-attestation.json")
        write_json(self.out / "final-summary.json", {
            "verdict": "Partial; do not claim full end-to-end model-driven blocking",
            "tested_checkout_sha": REVISION, "tested_hosted_image_id": approved["image_id"],
            "local_running_image_id": app_image["engine_image_id"],
            "model_version": fixture_result["model_version"],
            "thresholds": fixture_result["thresholds"],
            "steps": {
                "ml_gate": {
                    "result": model_status, "tested_revision": REVISION,
                    "hosted_image_config_digest": approved["image_id"],
                    "local_engine_container_image_id": app_image["engine_image_id"],
                    "model_version": fixture_result["model_version"],
                    "observed_http": {
                        "real_model": {name: result["status"] for name, result in
                                       model_http["actual"].items()},
                        "controlled_sqli_eligible": {
                            name: result["status"] for name, result in sqli_gate_http["actual"].items()},
                        "controlled_both_eligible": {
                            name: result["status"] for name, result in both_gate_http["actual"].items()},
                    },
                    "evidence": ["offline-fixture-scores.json", "real-model-proxy.json",
                                 "sqli-gated-http.json", "both-gated-http.json"],
                    "reason": "No approved inert fixture produced a true finding-family flag at the frozen threshold."
                    if not any(model_eligible.values()) else None,
                },
                "fix_to_ids": {
                    "result": "PASS", "tested_revision": REVISION,
                    "hosted_image_config_digest": approved["image_id"],
                    "local_engine_container_image_id": app_image["engine_image_id"],
                    "model_version": fixture_result["model_version"],
                    "observed_http": {
                        "wrong_image": {name: result["status"] for name, result in
                                        wrong_http["actual"].items()},
                        "after_retirement": {name: result["status"] for name, result in
                                             retired_http["actual"].items()},
                    },
                    "finding_modes": retired,
                    "evidence": ["wrong-image-verification.json", "retest-negative-controls.json",
                                 "runtime-attestation.json", "gate-transition.json", "sql-retired-http.json"],
                },
                "ids_incident_outage_recovery": {
                    "result": "PASS", "tested_revision": REVISION,
                    "hosted_image_config_digest": approved["image_id"],
                    "local_engine_container_image_id": app_image["engine_image_id"],
                    "model_version": fixture_result["model_version"],
                    "observed_http": {
                        "controlled_ids_alert": {name: result["status"] for name, result in
                                                 retired_http["actual"].items()},
                        "detector_outage": {name: result["status"] for name, result in
                                            outage_http["actual"].items()},
                        "recovery": {name: result["status"] for name, result in
                                     recovery_http["actual"].items()},
                    },
                    "new_unavailable_health_alerts": len(health_alerts),
                    "incident_lifecycle_count": len(lifecycle),
                    "evidence": ["incidents-created.json", "incident-lifecycle.json",
                                 "detector-outage.json", "detector-recovery.json"],
                },
                "rollback_cleanup": {
                    "result": "PENDING_TEARDOWN",
                    "tested_revision": rollback_image["Config"]["Labels"].get(
                        "org.opencontainers.image.revision"),
                    "running_image_id": rollback_container["Image"],
                    "model_version": fixture_result["model_version"],
                    "observed_http": {
                        "controlled_eligible": {name: result["status"] for name, result in
                                                rollback_http["actual"].items()},
                        "benign": {name: result["status"] for name, result in
                                   benign_http["actual"].items()},
                    },
                    "evidence": ["rollback.json", "teardown.json"],
                },
            },
            "evidence_directory": str(self.out),
        })

    def cleanup(self):
        if self.started:
            down = self.compose("down", "--volumes", "--remove-orphans", check=False)
            containers = self.command([
                "docker", "ps", "-aq", "--filter",
                f"label=com.docker.compose.project={self.project}",
            ], check=False).stdout.split()
            networks = self.command([
                "docker", "network", "ls", "-q", "--filter",
                f"label=com.docker.compose.project={self.project}",
            ], check=False).stdout.split()
            volumes = self.command([
                "docker", "volume", "ls", "-q", "--filter",
                f"label=com.docker.compose.project={self.project}",
            ], check=False).stdout.split()
            passed = down.returncode == 0 and not containers and not networks and not volumes
            write_json(self.out / "teardown.json", {
                "compose_down_exit_code": down.returncode,
                "remaining_containers": containers, "remaining_networks": networks,
                "remaining_volumes": volumes, "passed": passed,
            })
            if not passed:
                raise RuntimeError("Isolated proof resources remain after docker compose down --volumes")
        if self.old_app_env is None:
            os.environ.pop("PURPLE_APP_IMAGE", None)
        else:
            os.environ["PURPLE_APP_IMAGE"] = self.old_app_env


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-directory", required=True)
    args = parser.parse_args()
    proof = Proof(args.evidence_directory)
    try:
        proof.run()
    except Exception as error:
        write_json(proof.out / "failure.json", {"stage": proof.stage, "error": str(error)})
        raise
    finally:
        proof.cleanup()
    summary = load_json(proof.out / "final-summary.json")
    teardown = load_json(proof.out / "teardown.json")
    summary["steps"]["rollback_cleanup"]["result"] = "PASS" if teardown["passed"] else "FAIL"
    summary["teardown"] = teardown
    write_json(proof.out / "final-summary.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
