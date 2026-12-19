#!/usr/bin/env python3
"""Verify the disposable DVWA Compose project was fully removed."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path


PROJECT = "capstone-p5-controlled-dvwa-sqli-20261123"
HERE = Path(__file__).resolve().parent


def docker_rows(args):
    return subprocess.run(["docker", *args], check=True, capture_output=True,
                          text=True).stdout.splitlines()


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-fixture", type=Path, required=True)
    args = parser.parse_args()

    containers = docker_rows(["ps", "-aq", "--filter", f"label=com.docker.compose.project={PROJECT}"])
    networks = docker_rows(["network", "ls", "-q", "--filter", f"label=com.docker.compose.project={PROJECT}"])
    volumes = docker_rows(["volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={PROJECT}"])
    manifest = json.loads((HERE / "dvwa-benchmark-manifest.json").read_text(encoding="utf-8"))
    checks = {
        "no_project_containers_remain": not containers,
        "no_project_networks_remain": not networks,
        "no_project_volumes_remain": not volumes,
        "offline_fixture_retained_outside_repository": args.raw_fixture.exists()
        and sha256(args.raw_fixture) == manifest["raw_fixture"]["sha256"]
        and HERE not in args.raw_fixture.resolve().parents,
    }
    result = {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "project": PROJECT,
        "checks": checks,
        "remaining_project_resources": {
            "containers": containers, "networks": networks, "volumes": volumes,
        },
        "offline_fixture": {
            "retained_outside_repository": checks["offline_fixture_retained_outside_repository"],
            "sha256": sha256(args.raw_fixture) if args.raw_fixture.exists() else None,
            "raw_values_emitted": False,
        },
    }
    output = HERE / "dvwa-cleanup-verification.json"
    if output.exists():
        raise FileExistsError("Refusing to overwrite cleanup verification evidence")
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
