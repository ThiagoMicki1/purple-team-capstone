"""Load and test the Phase 3 package using a disposable network-isolated DIND engine."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time


CONTEXT = "desktop-linux"
CONTAINER = "purple-team-phase3-clean-engine-20261125"
SOCKET_VOLUME = "purple-team-phase3-socket-20261125"
DATA_VOLUME = "purple-team-phase3-data-20261125"


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(name, args, evidence, check=True):
    command = ["docker", "--context", CONTEXT, *args]
    process = subprocess.run(command, text=True, encoding="utf-8", errors="replace",
                             capture_output=True)
    evidence.append({"name": name, "command": command, "exit_code": process.returncode,
                     "stdout": process.stdout, "stderr": process.stderr})
    if check and process.returncode:
        raise RuntimeError(f"{name} failed; see phase3-clean-engine-host-commands.json")
    return process


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    bundle, output = args.bundle.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((bundle / "phase3-package-manifest.json").read_text(encoding="utf-8"))
    evidence = []
    host_cleanup = {"container_removed": False, "socket_volume_removed": False,
                    "data_volume_removed": False, "runner_image_removed": False,
                    "new_base_image_removed": False}
    error = None
    try:
        for name in (CONTAINER,):
            present = run(f"preflight-container-{name}", ["container", "inspect", name], evidence,
                          check=False)
            if present.returncode == 0:
                raise RuntimeError(f"Task container name already exists: {name}")
        for volume in (SOCKET_VOLUME, DATA_VOLUME):
            present = run(f"preflight-volume-{volume}", ["volume", "inspect", volume], evidence,
                          check=False)
            if present.returncode == 0:
                raise RuntimeError(f"Task volume name already exists: {volume}")
        preloaded_runner = run("preflight-runner-image", ["image", "inspect", "--format", "{{.Id}}",
            manifest["clean_runner"]["reference"]], evidence, check=False)
        if preloaded_runner.returncode == 0:
            raise RuntimeError("Clean-runner image is already loaded; test requires the saved package load")

        package_checks = {}
        for name, path, key in (
            ("images_tar", bundle / "images.tar", "images_tar_sha256"),
            ("clean_runner_tar", bundle / "clean-runner.tar", "clean_runner"),
            ("installer_source_zip", bundle / "installer-source.zip", "installer_source_zip_sha256"),
            ("fixture", bundle / "approved-sqli-fixture.json", None),
        ):
            actual = sha256(path)
            expected = (manifest["clean_runner"]["image_tar_sha256"] if key == "clean_runner"
                        else manifest[key] if key else manifest["approved_fixture"]["file_sha256"])
            if actual != expected:
                raise RuntimeError(f"Saved package checksum mismatch for {name}")
            package_checks[name] = {"path": str(path), "sha256": actual,
                                    "bytes": path.stat().st_size, "matches_manifest": True}

        load = run("load-clean-runner-from-saved-tar", ["load", "--input",
                   str(bundle / "clean-runner.tar")], evidence)
        loaded_id = run("verify-clean-runner-id", ["image", "inspect", "--format", "{{.Id}}",
                          manifest["clean_runner"]["reference"]], evidence).stdout.strip()
        if loaded_id != manifest["clean_runner"]["image_id"]:
            raise RuntimeError("Clean-runner image loaded from the saved tar with a different ID")

        run("create-socket-volume", ["volume", "create", SOCKET_VOLUME], evidence)
        run("create-data-volume", ["volume", "create", DATA_VOLUME], evidence)
        bundle_mount = f"type=bind,source={bundle.as_posix()},target=/bundle,readonly"
        output_mount = f"type=bind,source={output.as_posix()},target=/out"
        run("start-network-isolated-clean-engine", ["run", "--detach", "--privileged", "--network", "none",
            "--name", CONTAINER, "--mount", f"type=volume,source={SOCKET_VOLUME},target=/var/run",
            "--mount", f"type=volume,source={DATA_VOLUME},target=/var/lib/docker",
            "--mount", bundle_mount, "--mount", output_mount,
            manifest["clean_runner"]["reference"]], evidence)

        version = None
        for _ in range(90):
            probe = run("wait-inner-engine", ["exec", "--env", "DOCKER_HOST=unix:///var/run/docker.sock",
                CONTAINER, "docker", "info", "--format", "{{.ServerVersion}}"], evidence, check=False)
            if probe.returncode == 0 and probe.stdout.strip():
                version = probe.stdout.strip()
                break
            time.sleep(2)
        if not version:
            logs = run("capture-clean-engine-startup-logs", ["logs", CONTAINER], evidence, check=False)
            raise RuntimeError("The isolated inner Docker Engine did not become ready")

        extract = run("extract-installer-source-from-bundle", ["exec", "--env",
            "DOCKER_HOST=unix:///var/run/docker.sock", CONTAINER, "python3", "-B", "-m",
            "zipfile", "-e", "/bundle/installer-source.zip", "/tmp/phase3-installer-source"], evidence)
        operator = run("run-exact-saved-package", ["exec", "--env", "DOCKER_HOST=unix:///var/run/docker.sock",
            CONTAINER, "python3", "-B", "/tmp/phase3-installer-source/evidence/compose-onboarding-matrix/"
            "phase3-clean-handoff/run_phase3_clean_operator.py", "--bundle", "/bundle", "--out", "/out"],
            evidence)
        result_path = output / "phase3-clean-operator-results.json"
        result = json.loads(result_path.read_text(encoding="utf-8"))
        if result.get("verdict") != "PASS" or not result.get("cleanup", {}).get("passed"):
            raise RuntimeError("Clean-runner phase result or inner-engine cleanup failed")
        if result.get("engine", "").split()[0] != version:
            raise RuntimeError("Inner engine version changed between readiness and clean-runner execution")
        package_checks["old_gate3_archive_sha256_unchanged"] = (
            sha256(Path(r"C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase5-gate3-portable-20261125\images.tar"))
            == manifest["previous_gate3_archive_sha256"])
        if not package_checks["old_gate3_archive_sha256_unchanged"]:
            raise RuntimeError("Prior rollback bundle archive changed")
        package_checks["clean_runner_load_output_bytes"] = len(load.stdout.encode())
        package_checks["source_extraction_exit"] = extract.returncode
        package_checks["operator_exit"] = operator.returncode
        package_checks["inner_engine_version"] = version
    except Exception as exception:
        error = str(exception)
    finally:
        container_present = run("pre-cleanup-container-inspect", ["container", "inspect", CONTAINER],
                                evidence, check=False).returncode == 0
        if container_present:
            run("remove-clean-engine-container", ["rm", "--force", CONTAINER], evidence, check=False)
        host_cleanup["container_removed"] = run("verify-container-absent", ["container", "inspect", CONTAINER],
            evidence, check=False).returncode != 0
        for volume, field in ((SOCKET_VOLUME, "socket_volume_removed"),
                              (DATA_VOLUME, "data_volume_removed")):
            run(f"remove-{volume}", ["volume", "rm", "--force", volume], evidence, check=False)
            host_cleanup[field] = run(f"verify-{volume}-absent", ["volume", "inspect", volume],
                evidence, check=False).returncode != 0

        if not manifest["clean_runner"].get("runner_preexisting_before_build", False):
            run("remove-task-clean-runner-image", ["image", "rm", "--force",
                manifest["clean_runner"]["image_id"]], evidence, check=False)
            host_cleanup["runner_image_removed"] = run("verify-clean-runner-image-absent",
                ["image", "inspect", manifest["clean_runner"]["reference"]], evidence,
                check=False).returncode != 0
        else:
            host_cleanup["runner_image_removed"] = True
        if not manifest["clean_runner"].get("base_preexisting_before_pull", False):
            run("remove-task-dind-base-image", ["image", "rm", "--force",
                manifest["clean_runner"]["base_image_id"]], evidence, check=False)
            host_cleanup["new_base_image_removed"] = run("verify-dind-base-image-absent",
                ["image", "inspect", manifest["clean_runner"]["base_image_id"]], evidence,
                check=False).returncode != 0
        else:
            host_cleanup["new_base_image_removed"] = True

        host_cleanup["passed"] = all(host_cleanup.values())
        (output / "phase3-clean-engine-host-commands.json").write_text(
            json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (output / "phase3-host-cleanup-verification.json").write_text(
            json.dumps(host_cleanup, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        final = {"verdict": "PASS" if error is None and host_cleanup["passed"] else "FAIL",
                 "failure": error, "package_checks": package_checks if "package_checks" in locals() else {},
                 "inner_engine_results": str(output / "phase3-clean-operator-results.json"),
                 "host_cleanup": host_cleanup}
        (output / "phase3-final-verdict.json").write_text(
            json.dumps(final, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if error or not host_cleanup["passed"]:
        raise SystemExit(error or "Host cleanup did not pass")
    print("Phase 3 package clean-engine verification: PASS")


if __name__ == "__main__":
    main()
