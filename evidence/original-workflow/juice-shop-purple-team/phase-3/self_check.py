"""Assert the finding-state transition and controlled decision invariants."""

import contextlib
import io
import json
import tempfile
from pathlib import Path

import gate


def operate(action, finding, *values):
    with contextlib.redirect_stdout(io.StringIO()):
        gate.operate(action, [finding, *values])


def main():
    login = "JS-LOGIN-SQLI-001"
    search = "JS-SEARCH-XSS-001"
    phase2 = Path(__file__).parent / "phase2"
    with tempfile.TemporaryDirectory() as temporary:
        state = Path(temporary) / "state"
        state.mkdir()
        gate.STATE = state
        gate.PHASE2 = phase2
        gate.RELEASE = Path(temporary) / "release.json"
        local = json.loads((phase2 / "local-check.json").read_text(encoding="utf-8"))
        retest = json.loads((phase2 / "defensive-retest.json").read_text(encoding="utf-8"))
        source = retest["tested_app_source_revision"]
        gate.RELEASE.write_text(json.dumps({"host_verified": True, "app_source_revision": source,
                                            "image_revision_label": source,
                                            "running_image_id": local["running_image_id"]}), encoding="utf-8")
        operate("arm", login)
        operate("arm", search)
        operate("pr-pass", login)
        assert gate.mode(login) == gate.mode(search) == "active"
        operate("signal", login, "eligible")
        operate("signal", search, "eligible")
        assert gate.evaluate("/rest/user/login", {}, True)["disposition"] == "blocked"
        operate("retire", login)
        assert gate.mode(login) == "retired" and gate.mode(search) == "active"
        assert gate.evaluate("/rest/user/login", {}, True)["reason"] == "simulated_ids_alert"
        assert gate.evaluate("/rest/products/search", {}, True)["disposition"] == "blocked"
        return {"pr_pass_kept_gate_active": True, "login_transitioned_to_ids": True,
                "search_gate_preserved": True, "controlled_decisions_passed": True}


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True))
