"""Rehearse a reviewed DVWA finding, a recorder gate, and a local MySQLi fix."""

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, build_opener


LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
FINDING = "DVWA-SQLI-001"
BASE_SOURCE = ROOT.parent / "DVWA-Acceptance-Source"
PATCH = LAB / "sqli-mysqli.patch"
HANDLER = "vulnerabilities/sqli/source/low.php"
XSS_FINDING = "DVWA-XSS-001"
XSS_HANDLER = "vulnerabilities/xss_r/source/low.php"
XSS_PATCH = LAB / "xss-html-text.patch"
XSS_CHECK = LAB / "check_xss.php"
URL = "http://127.0.0.1:4280"
HTTP = build_opener(ProxyHandler({}))
sys.path.insert(0, str(ROOT / "lab" / "checks"))
from checks import finding_state


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*command, env=None, input_text=None):
    result = subprocess.run(command, cwd=ROOT, env=env, input=input_text, stdout=subprocess.PIPE, text=True,
                            encoding="utf-8", errors="replace", check=False)
    require(result.returncode == 0, f"Command failed ({result.returncode}): {command[0]} {command[1]}")
    return result.stdout.strip()


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def get_status(path):
    try:
        with HTTP.open(URL + path, timeout=5) as response:
            return response.status
    except HTTPError as error:
        with error:
            return error.code


def git(source, *args):
    return run("git", "-C", str(source), *args)


def php_check(image, check):
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", image), "An immutable DVWA image ID is required.")
    return json.loads(run("docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                          "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                          "--mount", f"type=bind,source={check},target=/{check.name},readonly",
                          "--entrypoint", "php", image, "-n", f"/{check.name}"))


def check_escaping(image):
    result = php_check(image, XSS_CHECK)
    require(result["positive_control_passed"] is True and result["ordinary_text_cases"] == 2
            and result["assertion_passed"] is (result["escaped_text_cases"] == 2),
            "The output-escaping check returned inconsistent evidence.")
    return result


def build_fix(source, patch, patch_hash, handler, parent_revision, parent_image, message):
    require(digest(patch) == patch_hash, "The approved patch changed before application.")
    git(source, "apply", "--check", str(patch))
    git(source, "apply", str(patch))
    git(source, "-c", "core.whitespace=blank-at-eol,blank-at-eof,space-before-tab,cr-at-eol", "diff", "--check")
    require(git(source, "diff", "--name-only") == handler, "Patch changed an unexpected file.")
    git(source, "add", "--", handler)
    git(source, "-c", "user.name=Capstone Lab", "-c", "user.email=capstone-lab@localhost", "commit", "-m", message)
    revision = git(source, "rev-parse", "HEAD")
    parent_tag = f"capstone-lab/dvwa:{parent_revision}"
    require(run("docker", "image", "inspect", "--format", "{{.Id}}", parent_tag) == parent_image,
            "The approved parent tag changed before building the fixed image.")
    # Keep the parent runtime and copy only the reviewed PHP change.
    dockerfile = (f"FROM {parent_tag}\nLABEL org.opencontainers.image.revision={revision}\n"
                  f"COPY --chown=www-data:www-data {handler} /var/www/html/{handler}\n")
    tag = f"capstone-lab/dvwa:{revision}"
    run("docker", "build", "--pull=false", "--network", "none", "-f", "-", "-t", tag,
        str(source), input_text=dockerfile)
    return revision, run("docker", "image", "inspect", "--format", "{{.Id}}", tag)


def run_rehearsal(args):
    evidence = ROOT / "evidence" / "dvwa-acceptance" / args.run_id
    review_path = evidence / "sql-binding-review.json"
    review = read(review_path)
    require(review["finding_id"] == FINDING and review["app_id"] == "dvwa-acceptance"
            and review["run_id"] == args.run_id and review["result"] == "confirmed_defensive_finding",
            "The finding must have an owner review before the rehearsal.")
    report_name = review["assessment_report"]
    require(re.fullmatch(r"sql-binding-assessment-\d{8}-\d{6}-\d{3}\.json", report_name),
            "Unexpected assessment report name.")
    assessment = evidence / report_name
    original = read(assessment)
    base_rev, base_image = review["source_revision"], review["image_id"]
    check = LAB / "check_sqli.php"
    require(digest(assessment) == review["assessment_report_sha256"]
            and original["finding_id"] == FINDING and original["source_revision"] == base_rev
            and original["image_id"] == base_image and original["positive_control_passed"] is True
            and original["assertion_passed"] is False and original["check_sha256"] == digest(check),
            "The review no longer matches the failing baseline check.")
    require(git(BASE_SOURCE, "rev-parse", "HEAD") == base_rev and not git(BASE_SOURCE, "status", "--porcelain"),
            "The baseline checkout must be clean and at the reviewed revision.")
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", base_image), "Expected a pinned baseline image ID.")
    patch_hash = digest(PATCH)
    git(BASE_SOURCE, "apply", "--check", str(PATCH))
    xss_patch_hash = None
    if args.approve_xss_recorder and args.approve_xss_fix:
        xss_review_path = evidence / "xss-escaping-review.json"
        xss_review = read(xss_review_path)
        xss_name = xss_review["assessment_report"]
        require(re.fullmatch(r"xss-escaping-assessment-\d{8}-\d{6}-\d{6}\.json", xss_name),
                "Unexpected XSS assessment report name.")
        xss_report_path = evidence / xss_name
        xss_original = read(xss_report_path)
        xss_patch_hash = digest(XSS_PATCH)
        require(xss_review["run_id"] == args.run_id and xss_review["app_id"] == review["app_id"]
                and xss_review["finding_id"] == XSS_FINDING and xss_review["source_revision"] == base_rev
                and xss_review["image_id"] == base_image and xss_review["result"] == "confirmed_defensive_finding"
                and xss_review["recorder_approved"] is True and xss_review["local_fix_approved"] is True
                and xss_review["assessment_report_sha256"] == digest(xss_report_path)
                and xss_review["patch_sha256"] == xss_patch_hash and xss_original["check_sha256"] == digest(XSS_CHECK)
                and xss_original["finding_id"] == XSS_FINDING and xss_original["source_revision"] == base_rev
                and xss_original["image_id"] == base_image and xss_original["escaped_text_cases"] == 0
                and xss_original["assertion_passed"] is False and xss_original["positive_control_passed"] is True,
                "The XSS approvals do not match the failing check and the reviewed patch.")
        git(BASE_SOURCE, "apply", "--check", str(XSS_PATCH))
    recorder_image = run("docker", "image", "inspect", "--format", "{{.Id}}", args.recorder_image)
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", recorder_image), "Expected a pinned recorder image ID.")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 4280))

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    output = evidence / f"lifecycle-{stamp}"
    output.mkdir()
    fixed_source = ROOT.parent / f"DVWA-Acceptance-Fix-{stamp}"
    project = f"dvwa-rehearsal-{stamp}"
    settings = {**os.environ, "DVWA_ACCEPTANCE_DIR": LAB.as_posix(), "DVWA_CONTROL_DIR": output.as_posix(),
                "DVWA_CHECKS_DIR": (ROOT / "lab" / "checks").as_posix(), "DVWA_RECORDER_IMAGE": recorder_image}
    stage = {"source": BASE_SOURCE, "revision": base_rev}
    rows = []
    save(output / "approvals.json", {
        "finding_id": FINDING, "review_sha256": digest(review_path), "patch_sha256": patch_hash,
        "recorder_approval": "Owner approved the local recorder with a simulated decision",
        "fix_approval": "Owner approved the patch in a separate local DVWA checkout",
        "recorder_image_id": recorder_image,
    })
    if xss_patch_hash:
        save(output / "xss-approvals.json", {"finding_id": XSS_FINDING,
             "review_sha256": digest(xss_review_path), "patch_sha256": xss_patch_hash,
             "recorder_approval": "Owner approved the local XSS recorder with a simulated decision",
             "fix_approval": "Owner approved the XSS patch in a separate local DVWA checkout"})

    def compose(*command):
        return run("docker", "compose", "-p", project, "-f", str(stage["source"] / "compose.yml"),
                   "-f", str(LAB / "compose.yaml"), "-f", str(LAB / "compose.recorder.yaml"), *command,
                   env={**settings, "DVWA_ACCEPTANCE_REVISION": stage["revision"]})

    def control(mode, stimulus="eligible", finding=FINDING):
        path = "state-xss.json" if finding == XSS_FINDING else "state.json"
        save(output / path, {"finding_id": finding, "source_revision": stage["revision"],
                                     "mode": mode, "stimulus": stimulus})

    def snapshot(finding=FINDING):
        path = "/xss/snapshot" if finding == XSS_FINDING else "/snapshot"
        return json.loads(compose("exec", "-T", "recorder", "python", "-c",
                                  f"from urllib.request import urlopen; print(urlopen('http://127.0.0.1:8000{path}', timeout=2).read().decode())"))

    def probe(name, path, expected):
        try:
            status = get_status(path)
        except (TimeoutError, URLError) as error:
            status = type(error).__name__
        rows.append({"check": name, "expected": expected, "observed": status})
        require(status == expected, f"{name}: expected HTTP {expected}, observed {status}.")

    def wait_for_app():
        for _ in range(16):
            try:
                if get_status("/") == 200:
                    return
            except URLError:
                pass
            time.sleep(.25)
        raise RuntimeError("The ordinary DVWA page did not become ready.")

    def running_image():
        container = compose("ps", "-q", "dvwa")
        return run("docker", "inspect", "--format", "{{.Image}}", container)

    def recheck_label(image, expected):
        labels = json.loads(run("docker", "image", "inspect", "--format", "{{json .Config.Labels}}", image))
        require(labels.get("org.opencontainers.image.revision") == expected, "DVWA image revision label differs.")

    recorder_route = "/__capstone/recorder"
    xss_route = "/__capstone/xss-recorder"
    try:
        config = json.loads(compose("config", "--format", "json"))
        services = config["services"]
        ports = services["proxy"]["ports"]
        require(all(not services[name].get("ports") for name in ("dvwa", "db", "recorder"))
                and len(ports) == 1 and ports[0]["host_ip"] == "127.0.0.1"
                and str(ports[0]["published"]) == "4280" and config["networks"]["gate_control"]["internal"]
                and config["networks"]["dvwa"]["internal"], "Unsafe local network configuration.")
        control("monitor")
        if xss_patch_hash:
            control("monitor", finding=XSS_FINDING)
        compose("up", "--no-build", "--wait")
        wait_for_app()
        require(running_image() == base_image, "The reviewed baseline image is not running.")
        recheck_label(base_image, base_rev)
        probe("monitoring recorder forwards", recorder_route, 200)

        control("active")
        before_calls = snapshot()["recorder_calls"]
        probe("approved simulated decision denied at the proxy", recorder_route, 403)
        denied = snapshot()
        require(denied["recorder_calls"] == before_calls and denied["decision"]["reason"] == "simulated_gate_block",
                "The denied case was not stopped before the recorder.")
        control("active", "benign")
        probe("ordinary recorder control forwards with gate active", recorder_route, 200)
        probe("ordinary DVWA page forwards with gate active", "/", 200)
        control("active")
        if xss_patch_hash:
            probe("XSS recorder forwards before its gate is active", xss_route, 200)
            control("active", finding=XSS_FINDING)
            before_xss = snapshot(XSS_FINDING)["recorder_calls"]
            probe("approved simulated XSS decision denied at the proxy", xss_route, 403)
            denied_xss = snapshot(XSS_FINDING)
            require(denied_xss["recorder_calls"] == before_xss and denied_xss["decision"]["reason"] == "simulated_gate_block",
                    "The denied XSS case reached the recorder.")
            control("active", "benign", XSS_FINDING)
            probe("ordinary XSS recorder control forwards with both gates active", xss_route, 200)
            control("active", finding=XSS_FINDING)

        compose("stop", "recorder")
        probe("recorder outage produces scoped unavailability", recorder_route, 503)
        probe("DVWA stays reachable during recorder outage", "/", 200)
        compose("up", "--no-build", "--wait", "recorder")
        probe("gate state survives recorder recovery", recorder_route, 403)
        print("The recorder gate worked, and normal DVWA traffic stayed available.", flush=True)

        run("git", "clone", "--no-hardlinks", "--no-checkout", str(BASE_SOURCE), str(fixed_source))
        git(fixed_source, "switch", "-c", "codex/dvwa-sqli-binding", base_rev)
        fix_rev, fix_image = build_fix(fixed_source, PATCH, patch_hash, HANDLER, base_rev, base_image,
                                       "Bind the DVWA lab lookup ID as a separate integer")
        recheck_label(fix_image, fix_rev)
        require(digest(check) == original["check_sha256"], "The binding check changed since the baseline.")
        binding = php_check(fix_image, check)
        require(binding["assertion_passed"] is True and binding["positive_control_passed"] is True
                and binding["database_api_path"] == "prepared_statement"
                and binding["separately_bound_parameters_per_lookup"] == 1,
                "The fixed image did not pass the original binding check.")
        retest = {"finding_id": FINDING, "revision": fix_rev, "image_id": fix_image,
                  "passed": True, "blocking_disabled": True, "binding": binding}
        save(output / "fixed-binding.json", retest)
        print("The fixed image passed the same check that failed on the original.", flush=True)

        def retire(proof, ordinary_use_passed=False, finding=FINDING, revision=fix_rev, image=fix_image):
            if (finding_state(finding, revision, proof) != "verified" or proof["image_id"] != image
                    or not proof.get("blocking_disabled") or running_image() != image or not ordinary_use_passed):
                return False
            recheck_label(image, revision)
            control("monitor", finding=finding)
            return True

        for name, proof in (("missing retest", None), ("failed retest", {**retest, "passed": False}),
                            ("wrong revision", {**retest, "revision": base_rev}), ("passing retest on old deployment", retest)):
            require(not retire(proof, ordinary_use_passed=True), f"Retirement accepted {name}.")
            probe(f"{name} keeps the gate active", recorder_route, 403)

        stage.update(source=fixed_source, revision=fix_rev)
        compose("up", "--no-build", "--wait", "dvwa")
        compose("restart", "proxy")
        wait_for_app()
        require(not retire(retest), "Retirement was accepted before checking ordinary use on the fix.")
        probe("gate stays active before ordinary-use evidence", recorder_route, 403)
        probe("ordinary DVWA page works on the fixed deployment", "/", 200)
        require(retire(retest, ordinary_use_passed=True), "Retirement rejected the verified running fix.")
        probe("matching running fix retires the gate", recorder_route, 200)
        incident = snapshot()["incident"]
        require(incident and incident["source"] == "simulated" and incident["finding_id"] == FINDING
                and incident["source_revision"] == fix_rev, "Monitoring did not record the expected simulated incident.")
        save(output / "monitoring-incident.json", incident)
        compose("restart", "recorder")
        compose("up", "--no-build", "--wait", "recorder")
        probe("monitoring persists across recorder restart", recorder_route, 200)

        xss_release = None
        if xss_patch_hash:
            still_open = check_escaping(fix_image)
            require(still_open["escaped_text_cases"] == 0, "The SQLi-only image should still fail the XSS check.")
            save(output / "sql-only-escaping.json", {"finding_id": XSS_FINDING, "revision": fix_rev,
                                                      "image_id": fix_image, **still_open})
            probe("retiring SQLi leaves the XSS gate active", xss_route, 403)
            print("The SQL injection gate came off while the XSS gate stayed on.", flush=True)

            both_rev, both_image = build_fix(fixed_source, XSS_PATCH, xss_patch_hash, XSS_HANDLER,
                                             fix_rev, fix_image, "Escape HTML text in the DVWA lab greeting")
            recheck_label(both_image, both_rev)
            require(digest(XSS_CHECK) == xss_original["check_sha256"] and digest(check) == original["check_sha256"],
                    "An offline check changed before the two-finding retest.")
            escaping = check_escaping(both_image)
            require(escaping["assertion_passed"] is True and php_check(both_image, check) == binding,
                    "The combined image failed output escaping or SQL binding.")
            xss_retest = {"finding_id": XSS_FINDING, "revision": both_rev, "image_id": both_image,
                          "passed": True, "blocking_disabled": True, "escaping": escaping,
                          "sql_binding_preserved": True}
            save(output / "fixed-escaping.json", xss_retest)
            require(not retire(xss_retest, ordinary_use_passed=True, finding=XSS_FINDING,
                               revision=both_rev, image=both_image),
                    "The XSS gate retired while the SQLi-only image was running.")
            probe("passing XSS retest keeps gate active on old deployment", xss_route, 403)

            stage["revision"] = both_rev
            compose("up", "--no-build", "--wait", "dvwa")
            compose("restart", "proxy")
            wait_for_app()
            probe("ordinary DVWA page works with both fixes", "/", 200)
            require(retire(xss_retest, ordinary_use_passed=True, finding=XSS_FINDING,
                           revision=both_rev, image=both_image), "Retirement rejected the running XSS fix.")
            probe("matching running XSS fix retires only its gate", xss_route, 200)
            xss_incident = snapshot(XSS_FINDING)["incident"]
            require(xss_incident and xss_incident["source"] == "simulated"
                    and xss_incident["finding_id"] == XSS_FINDING and xss_incident["source_revision"] == both_rev,
                    "XSS monitoring did not record the simulated incident for the fixed image.")
            save(output / "monitoring-xss-incident.json", xss_incident)

            stage["revision"] = fix_rev
            control("active", finding=XSS_FINDING)
            compose("up", "--no-build", "--wait", "dvwa")
            compose("restart", "proxy")
            wait_for_app()
            require(running_image() == fix_image, "XSS-only rollback did not restore the SQLi-fixed image.")
            require(not retire(xss_retest, ordinary_use_passed=True, finding=XSS_FINDING,
                               revision=both_rev, image=both_image), "The XSS fix still verified after rollback.")
            probe("XSS-only rollback restores its gate", xss_route, 403)
            probe("XSS-only rollback leaves SQLi in monitoring", recorder_route, 200)
            probe("ordinary DVWA page works after XSS-only rollback", "/", 200)
            xss_release = {"finding_id": XSS_FINDING, "fixed_revision": both_rev, "fixed_image_id": both_image,
                           "sql_binding_preserved": True}
            print("The combined image passed both checks, and XSS rollback left SQL injection in monitoring.", flush=True)

        stage.update(source=BASE_SOURCE, revision=base_rev)
        control("active")
        if xss_release:
            control("active", finding=XSS_FINDING)
        compose("up", "--no-build", "--wait", "dvwa")
        compose("restart", "proxy")
        wait_for_app()
        require(running_image() == base_image, "Rollback did not restore the original image.")
        require(not retire(retest, ordinary_use_passed=True), "The prior fix still verified after rollback.")
        probe("rollback restores the controlled gate", recorder_route, 403)
        if xss_release:
            probe("full rollback keeps the XSS gate active", xss_route, 403)
        probe("ordinary DVWA page works after rollback", "/", 200)
        require(git(BASE_SOURCE, "rev-parse", "HEAD") == base_rev and not git(BASE_SOURCE, "status", "--porcelain"),
                "The original DVWA checkout changed.")
        release = {"finding_id": FINDING, "baseline": base_rev, "fixed_revision": fix_rev,
                   "fixed_image_id": fix_image, "fix_checkout": str(fixed_source), "passed": True}
        if xss_release:
            release["xss"] = xss_release
        save(output / "release-evidence.json", release)
    finally:
        save(output / "checks.json", rows)
        compose("down", "--volumes", "--remove-orphans")

    print(f"PASS: {len(rows)} HTTP checks and the binding retest. Evidence: {output}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--recorder-image", required=True)
    parser.add_argument("--approve-recorder", action="store_true")
    parser.add_argument("--approve-fix", action="store_true")
    parser.add_argument("--approve-xss-recorder", action="store_true")
    parser.add_argument("--approve-xss-fix", action="store_true")
    options = parser.parse_args()
    if not re.fullmatch(r"\d{8}-\d{6}", options.run_id) or not (options.approve_recorder and options.approve_fix):
        parser.error("A valid run ID and separate recorder and fix approvals are required.")
    if options.approve_xss_recorder != options.approve_xss_fix:
        parser.error("The two-finding rehearsal requires separate XSS recorder and fix approvals.")
    run_rehearsal(options)
