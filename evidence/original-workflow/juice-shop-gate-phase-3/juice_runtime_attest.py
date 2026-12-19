"""Bind a local Engine container to the exact config and rootfs from the CI archive."""

import hashlib
import json
import subprocess
import sys
import tarfile
from pathlib import Path


base = Path(__file__).parent
retests = base / "retests"
image_ref, container_id, archive_path = sys.argv[1:4]
approved = json.loads((retests / "approved.json").read_text())
report = json.loads((retests / "reports" / "push.json").read_text())
archive = Path(archive_path)
archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
with tarfile.open(archive, "r") as saved:
    manifest = json.load(saved.extractfile("manifest.json"))[0]
    config_bytes = saved.extractfile(manifest["Config"]).read()
config = json.loads(config_bytes)
config_sha = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
image = json.loads(subprocess.check_output(["docker", "image", "inspect", image_ref], text=True))[0]
container = json.loads(subprocess.check_output(["docker", "inspect", container_id], text=True))[0]
revision = config["config"]["Labels"]["org.opencontainers.image.revision"]
if (archive_sha != approved["image_archive_sha256"]
        or config_sha != approved["image_id"]
        or config_sha != report["image_build"]["expected_image_id"]
        or image["Config"] != config["config"]
        or image["RootFS"]["Layers"] != config["rootfs"]["diff_ids"]
        or container["Image"] != image["Id"]
        or revision != approved["checkout_sha"]):
    raise SystemExit("Running container does not match the hosted image config and rootfs")
runtime = {
    "run_id": approved["run_id"],
    "checkout_sha": approved["checkout_sha"],
    "engine_image_id": image["Id"],
    "container_image_id": container["Image"],
    "image_config_sha256": config_sha,
    "revision_label": revision,
    "rootfs_diff_ids_match": True,
    "image_archive_sha256": archive_sha,
    "container_id": container_id,
    "verification": "archive config digest, Engine config, rootfs diff IDs, and container image reference match",
}
(retests / "runtime.json").write_text(json.dumps(runtime, indent=2) + "\n", encoding="utf-8")
print(json.dumps(runtime, indent=2))
