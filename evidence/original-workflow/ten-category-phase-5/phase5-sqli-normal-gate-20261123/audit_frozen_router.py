"""Verify frozen SQLi route metadata without opening evaluation data or scoring examples."""

import hashlib
import json
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
BENCH = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122"
GATE_PROOF = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-accepted-gate-proof-20261122/candidate-package-v1"
OLD = ROOT / "evidence/phase-3/default/shared"
ROUTER = BENCH / "step2-profile-router-freeze-v2.json"
ROUTER_SHA = "96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    freeze = json.loads(ROUTER.read_text(encoding="utf-8"))
    choose = runpy.run_path(str(BENCH / "freeze_profile_router_v2.py"))["choose"]
    compose_services = (HERE / "compose-services.txt").read_text(encoding="utf-8-sig").splitlines()
    compose_config = (HERE / "compose-config.yaml").read_text(encoding="utf-8-sig")
    models = freeze["models_unchanged"]
    selected = freeze["selected_model_by_profile"]
    assert sha(ROUTER) == ROUTER_SHA
    assert selected == {"juice_shop_query": "B", "vampi_username_path": "A",
                        "wordpress_json_title": "B"}
    assert compose_services == ["app", "proxy", "checks", "detector", "fixture-release"]
    assert not any("router" in service for service in compose_services)
    assert "candidate-package-v1" not in compose_config

    cases = [
        ("juice_shop_query", True, True, "B"),
        ("vampi_username_path", True, True, "A"),
        ("wordpress_json_title", True, True, "B"),
        ("juice_shop_query", False, True, "A"),
        ("wordpress_json_title", False, True, "A"),
        ("juice_shop_query", False, False, None),
        ("unsupported", True, True, None),
    ]
    decisions = []
    for profile, has_value, has_context, expected in cases:
        model = choose(profile, has_value, has_context, selected)
        assert model == expected
        decisions.append({"profile": profile, "value_available": has_value,
                          "context_available": has_context, "selected_model": model,
                          "models_scored": 0})

    hashes = {
        "A_model_sha256": sha(OLD / "shared.joblib"),
        "A_vectorizer_sha256": sha(OLD / "tfidf.joblib"),
        "B_model_sha256": sha(GATE_PROOF / "model.joblib"),
        "B_vectorizer_sha256": sha(GATE_PROOF / "vectorizer.joblib"),
        "B_contract_sha256": sha(GATE_PROOF / "contract.json"),
        "router_sha256": sha(ROUTER),
    }
    assert hashes["A_model_sha256"] == models["A"]["model_sha256"]
    assert hashes["A_vectorizer_sha256"] == models["A"]["vectorizer_sha256"]
    assert hashes["B_model_sha256"] == models["B"]["model_sha256"]
    assert hashes["B_vectorizer_sha256"] == models["B"]["vectorizer_sha256"]
    assert json.loads((GATE_PROOF / "contract.json").read_text())[
        "model_fingerprint"] == models["B"]["fingerprint"]

    result = {
        "status": "PASS",
        "scope": "frozen router metadata, chooser, and artifact integrity only; no model scoring",
        "router_version": freeze["version"],
        "thresholds": {name: models[name]["threshold"] for name in ("A", "B")},
        "hashes": hashes,
        "expected_profile_models": selected,
        "compose_services": compose_services,
        "superviz_package_mounted_in_runtime": False,
        "chooser_cases": decisions,
        "runtime_proxy_router": "NOT_PRESENT_IN_CURRENT_COMPOSE_STACK",
        "original_capstone_holdouts_opened": False,
    }
    (HERE / "frozen-router-audit.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
