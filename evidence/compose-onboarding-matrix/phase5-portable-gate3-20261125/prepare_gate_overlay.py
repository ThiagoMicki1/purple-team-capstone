from pathlib import Path
import hashlib, json, shutil

repo = Path.cwd()
lab = repo / "evidence/compose-onboarding-matrix/phase5-portable-gate3-20261125/clean-engine/gate-lab"
source = repo / "evidence/compose-onboarding-matrix/phase5-standard-installer-rerun-20261124"
shutil.copy2(source / "phase5-nginx-debug.conf", lab / "phase5-nginx-debug.conf")
shutil.copytree(source / "purple-gate-config", lab / "purple-gate-config", dirs_exist_ok=True)
text = (source / "phase5-standard-proxy.compose.yaml").read_text(encoding="utf-8").replace("\r\n", "\n")
text = text.replace("C:/Users/Thiago Micki/School/Capstone/evidence/compose-onboarding-matrix/phase5-standard-installer-rerun-20261124/phase5-nginx-debug.conf", "/work/gate-lab/phase5-nginx-debug.conf")
text = text.replace("C:/Users/Thiago Micki/School/Capstone/evidence/compose-onboarding-matrix/phase5-standard-installer-rerun-20261124/purple-gate-config", "/work/gate-lab/purple-gate-config")
text = text.replace("C:/Users/Thiago Micki/School/Capstone", "/repo")
text = text.replace("docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177", "purple-team/local/python-pinned:05a994d2344e")
text = text.replace("image: purple-team/local/python-pinned:05a994d2344e\n    platform:", "image: purple-team/local/python-pinned:05a994d2344e\n    pull_policy: never\n    platform:")
anchor = "      - type: bind\n        source: ${PURPLE_PHASE5_FIXTURE:?approved fixture path required}\n"
mounts = (
    "      - type: bind\n"
    "        source: \"/repo/evidence/compose-onboarding-matrix/phase5-portable-gate3-20261125/run_xss_gate_checks.py\"\n"
    "        target: /staging/run_xss_gate_checks.py\n"
    "        read_only: true\n"
    "      - type: bind\n"
    "        source: \"/repo/evidence/original-workflow/ten-category-phase-5/phase5-xss-precision-20261124/xss-lab-fixtures.py\"\n"
    "        target: /staging/xss-lab-fixtures.py\n"
    "        read_only: true\n"
)
if text.count(anchor) != 1:
    raise SystemExit(f"fixture mount anchor count mismatch: {text.count(anchor)}")
text = text.replace(anchor, mounts + anchor)
(lab / "phase5-sqli.compose.yaml").write_text(text, encoding="utf-8", newline="\n")
xss = text.replace('command: ["serve-sqli-router-lab"]', 'command: ["serve-xss-lab"]')
xss = xss.replace("PURPLE_TEAM_SQLI_LAB_GATE_ENABLED: ${PURPLE_TEAM_SQLI_LAB_GATE_ENABLED:-0}", "PURPLE_TEAM_XSS_LAB_GATE_ENABLED: ${PURPLE_TEAM_XSS_LAB_GATE_ENABLED:-0}")
(lab / "phase5-xss.compose.yaml").write_text(xss, encoding="utf-8", newline="\n")
record = {"lab_overlay_only": True, "models_or_thresholds_changed": False,
          "source_or_production_files_changed": False,
          "reused_proxy_config_sha256": hashlib.sha256((lab / "phase5-nginx-debug.conf").read_bytes()).hexdigest(),
          "reused_gate_config_sha256": hashlib.sha256((lab / "purple-gate-config/server/fixtures.conf").read_bytes()).hexdigest(),
          "sqli_overlay_sha256": hashlib.sha256((lab / "phase5-sqli.compose.yaml").read_bytes()).hexdigest(),
          "xss_overlay_sha256": hashlib.sha256((lab / "phase5-xss.compose.yaml").read_bytes()).hexdigest()}
(lab / "overlay-preparation.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
print(json.dumps(record, indent=2))
