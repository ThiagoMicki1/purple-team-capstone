"""Create a versioned local bundle with exact installer sources and pinned lab images."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import zipfile


ARTIFACTS = Path(r"C:\Users\Thiago Micki\School\Purple Team Artifacts")
OLD_BUNDLE = ARTIFACTS / "purple-team-phase5-gate3-portable-20261125"
OUTPUT = ARTIFACTS / "purple-team-phase3-input-discovery-20261125-r3"
FIXTURE_FILE_SHA256 = "121f22f1fcc3a900b13f3ef18927f04362856094729901eafc7429fd3aebfdfc"
DIND_BASE = "docker:29-dind@sha256:1c90c08b6c8fc312aa4afd066d19edeb94b0c25384e9e7f2cd9e74a28a670be8"
RUNNER_IMAGE = "purple-team/clean-runner:phase3-input-discovery-20261125"
IMAGES = {
    "purple-team/offline-ids:v1-17914f353edfc958": "sha256:444d5a13e9713bb8885cd6933d6b8c8e03ec23154bcb7da201999d5798093b29",
    "purple-team/offline-ids:juice-shop-sqli-xss-v1-20261124-gate3": "sha256:0a780ec24886b1d1184c0b9705e7566b05cc2ed74c53116db1d5e9b6e3a28528",
    "purple-team/offline-ids:sqli-profile-router-v2-20261124": "sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de",
    "purple-team/offline-ids:configured-input-profiles-v1-20261124": "sha256:35b69258112f35dfc0afa2d0a4126c74cdf95b96ac0b5a9ba4aaa9f6d6a13472",
    "purple-team/juice-shop-phase5-sqli-parameterized-search:ab63d9bf0122": "sha256:bc25927bf367e5163c87efc8c2f90b8c952f0f1d9b1dfe42c58f7809539bb70c",
    "purple-team/vampi-sqli-safe:f16052dce83f": "sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873",
    "purple-team/local/wordpress-catalog:phase5-sqli-json-profile-20261122": "sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246",
    "purple-team/local/wordpress-seed:lab": "sha256:b1af92432bf5c5a306996ea27a9b22d35879e12690f976a3e69331249a18bd15",
    "mariadb:11.8.5": "sha256:345fa26d595e8c7fe298e0c4098ed400356f502458769c8902229b3437d6da2b",
    "purple-team/local/nginx-pinned:0dcc88822d45": "sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3",
    "purple-team/local/python-pinned:05a994d2344e": "sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177",
    "purple-onboarding-express:phase2-input-profiles-20261124": "sha256:bb0ee15dd7a7318cf0d17770320cca978a8ff14f8d2b7792216e01568e8b80f3",
    "purple-onboarding-django:phase2-input-profiles-20261124": "sha256:8108906fd06f1a57bd1a3f03aa854a2a717b0aca1ddcb8f264773757a89f8ee3",
    "postgres:16-alpine": "sha256:81e77a4833487b8132fe4b00bedd39dc3f74b8641e387f19312a48f7de218c2e",
}
SOURCE_FILES = [
    "scripts/onboard_compose.py",
    "scripts/input_discovery.py",
    "lab/protection/input_profiles.py",
    "lab/protection/offline_profile_fixture.py",
    "lab/checks/configured_input_profile_probe.py",
    "docs/compose-onboarding.md",
    "tests/compose-onboarding/express/app.mjs",
    "tests/compose-onboarding/express/compose.yaml",
    "tests/compose-onboarding/express/discovery-routes.json",
    "tests/compose-onboarding/express/Dockerfile",
    "tests/compose-onboarding/express/Dockerfile.phase2",
    "tests/compose-onboarding/express/health.test.mjs",
    "tests/compose-onboarding/django/app.py",
    "tests/compose-onboarding/django/compose.yaml",
    "tests/compose-onboarding/django/discovery-routes.json",
    "tests/compose-onboarding/django/Dockerfile",
    "tests/compose-onboarding/django/Dockerfile.phase2",
    "tests/compose-onboarding/juice-shop/compose.yaml",
    "tests/compose-onboarding/vampi/compose.yaml",
    "tests/compose-onboarding/wordpress/compose.yaml",
    "evidence/compose-onboarding-matrix/phase1-portable-20261124/run_phase1_fresh_runner.py",
    "evidence/compose-onboarding-matrix/phase3-clean-handoff/run_phase3_clean_operator.py",
    "evidence/compose-onboarding-matrix/phase3-clean-handoff/run_phase3_clean_engine.py",
    "evidence/compose-onboarding-matrix/phase3-clean-handoff/prepare_phase3_bundle.py",
    "evidence/compose-onboarding-matrix/phase3-clean-handoff/clean-runner.Dockerfile",
]


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def local_source_path(repo, archive_path):
    """Map the stable archive layout to this dated evidence checkout."""
    prefix = "evidence/compose-onboarding-matrix/phase3-clean-handoff/"
    if archive_path.startswith(prefix):
        archive_path = archive_path.replace(
            prefix,
            "evidence/compose-onboarding-matrix/phase3-clean-handoff-20261125/",
            1,
        )
    return repo / Path(archive_path)


def docker(context, *args, check=True):
    result = subprocess.run(["docker", "--context", context, *args], text=True,
                            encoding="utf-8", errors="replace", capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"docker {' '.join(args[:3])} failed: {result.stderr.strip()}")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--docker-context", default="desktop-linux")
    args = parser.parse_args()
    repo, output = args.repo.resolve(), args.output.resolve()
    if output.exists():
        raise SystemExit(f"Choose a new versioned output directory: {output}")
    old_bundle = OLD_BUNDLE.resolve()
    old_images = old_bundle / "images.tar"
    fixture_source = old_bundle / "approved-sqli-fixture.json"
    old_manifest = old_bundle / "artifact-manifest.json"
    if not old_images.is_file() or not fixture_source.is_file() or not old_manifest.is_file():
        raise SystemExit("The preserved gate3 bundle is incomplete")
    old_archive_sha = sha256(old_images)
    old_manifest_sha = sha256(old_manifest)
    if old_archive_sha != "6f65e747302f730c67d11bec25c96e2771e18b4b345c8804420ddc84b95ad5d5":
        raise SystemExit("The previous gate3 archive differs from its recorded identity")
    if sha256(fixture_source) != FIXTURE_FILE_SHA256:
        raise SystemExit("The approved offline fixture file identity changed")
    missing_sources = [relative for relative in SOURCE_FILES
                       if not local_source_path(repo, relative).is_file()]
    if missing_sources:
        raise SystemExit("Required installer package files are missing: " + ", ".join(missing_sources))

    for reference, expected_id in IMAGES.items():
        actual = docker(args.docker_context, "image", "inspect", "--format", "{{.Id}}", reference)
        if actual.stdout.strip() != expected_id:
            raise SystemExit(f"Pinned image is missing or mismatched: {reference}")

    base_before = docker(args.docker_context, "image", "inspect", "--format", "{{.Id}}", DIND_BASE,
                         check=False)
    base_preexisting = base_before.returncode == 0
    runner_before = docker(args.docker_context, "image", "inspect", "--format", "{{.Id}}", RUNNER_IMAGE,
                           check=False)
    if runner_before.returncode == 0:
        raise SystemExit(f"The versioned clean-runner tag already exists: {RUNNER_IMAGE}")
    pull = docker(args.docker_context, "pull", DIND_BASE)
    evidence_root = repo / "evidence" / "compose-onboarding-matrix" / "phase3-clean-handoff-20261125"
    dind_pull_log = evidence_root / "dind-pull-output.txt"
    dind_pull_log.write_text(pull.stdout + pull.stderr, encoding="utf-8")
    base_id = docker(args.docker_context, "image", "inspect", "--format", "{{.Id}}", DIND_BASE).stdout.strip()
    runner_dockerfile = evidence_root / "clean-runner.Dockerfile"
    built = docker(args.docker_context, "build", "--pull=false", "--file", str(runner_dockerfile),
                   "--tag", RUNNER_IMAGE, str(repo))
    runner_id = docker(args.docker_context, "image", "inspect", "--format", "{{.Id}}", RUNNER_IMAGE).stdout.strip()

    output.mkdir(parents=True)
    image_archive = output / "images.tar"
    docker(args.docker_context, "save", "--output", str(image_archive), *IMAGES.keys())
    runner_archive = output / "clean-runner.tar"
    docker(args.docker_context, "save", "--output", str(runner_archive), RUNNER_IMAGE)
    shutil.copy2(fixture_source, output / "approved-sqli-fixture.json")

    source_zip = output / "installer-source.zip"
    source_records = []
    with zipfile.ZipFile(source_zip, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for relative in SOURCE_FILES:
            source_file = local_source_path(repo, relative)
            if not source_file.is_file():
                raise SystemExit(f"Required installer package file is missing: {relative}")
            archive.write(source_file, arcname=relative)
            source_records.append({"path": relative, "sha256": sha256(source_file),
                                  "bytes": source_file.stat().st_size})

    manifest = {
        "bundle": output.name,
        "created_utc_date": "2026-11-25",
        "source_docker_context": args.docker_context,
        "previous_gate3_archive_sha256": old_archive_sha,
        "previous_gate3_manifest_sha256": old_manifest_sha,
        "images_tar_sha256": sha256(image_archive),
        "images_tar_bytes": image_archive.stat().st_size,
        "images": [{"reference": reference, "image_id": image_id}
                   for reference, image_id in IMAGES.items()],
        "clean_runner": {"reference": RUNNER_IMAGE, "image_id": runner_id,
                         "base_reference": DIND_BASE, "base_image_id": base_id,
                         "base_preexisting_before_pull": base_preexisting,
                         "runner_preexisting_before_build": False,
                         "image_tar_sha256": sha256(runner_archive),
                         "image_tar_bytes": runner_archive.stat().st_size,
                         "dockerfile_sha256": sha256(runner_dockerfile)},
        "installer_source_zip_sha256": sha256(source_zip),
        "installer_source_zip_bytes": source_zip.stat().st_size,
        "source_files": source_records,
        "approved_fixture": {"file_sha256": sha256(output / "approved-sqli-fixture.json"),
                             "value_bytes": 26,
                             "value_sha256": "824a362b55d17e550c2f0b2c7e503861b45c9296fa805d97d1ab9a0ae546988d",
                             "raw_value_in_manifest": False},
        "frozen_detector_artifacts_changed": False,
        "original_holdouts_copied": False,
    }
    (output / "phase3-package-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    host_cleanup = {"runner_image_removed": False, "base_image_removed": False,
                    "preexisting_base_preserved": base_preexisting}
    runner_rm = docker(args.docker_context, "image", "rm", "--force", runner_id)
    host_cleanup["runner_image_removed"] = (
        runner_rm.returncode == 0 and docker(args.docker_context, "image", "inspect", "--format",
            "{{.Id}}", RUNNER_IMAGE, check=False).returncode != 0)
    if not base_preexisting:
        base_rm = docker(args.docker_context, "image", "rm", "--force", base_id, check=False)
        host_cleanup["base_image_removed"] = (
            base_rm.returncode == 0 and docker(args.docker_context, "image", "inspect", "--format",
                "{{.Id}}", DIND_BASE, check=False).returncode != 0)
    (evidence_root / "packaging-host-cleanup.json").write_text(
        json.dumps(host_cleanup, indent=2) + "\n", encoding="utf-8")
    if not host_cleanup["runner_image_removed"] or (not base_preexisting and
            not host_cleanup["base_image_removed"]):
        raise RuntimeError("Task-only clean-runner image cleanup failed")
    if sha256(old_images) != old_archive_sha:
        raise RuntimeError("The previous rollback bundle archive changed during preparation")
    print(json.dumps({"status": "PASS", "bundle": str(output),
        "images_tar_sha256": manifest["images_tar_sha256"],
        "images_tar_bytes": manifest["images_tar_bytes"],
        "image_count": len(IMAGES), "clean_runner_image_id": runner_id,
        "installer_source_zip_sha256": manifest["installer_source_zip_sha256"],
        "fixture_sha256": manifest["approved_fixture"]["file_sha256"],
        "old_bundle_sha256_unchanged": sha256(old_images) == old_archive_sha,
        "runner_build_output_file": str(evidence_root / "runner-build-output.txt")},
        indent=2, sort_keys=True))
    (evidence_root / "runner-build-output.txt").write_text(
        built.stdout + built.stderr, encoding="utf-8")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, zipfile.BadZipFile) as error:
        raise SystemExit(str(error))
