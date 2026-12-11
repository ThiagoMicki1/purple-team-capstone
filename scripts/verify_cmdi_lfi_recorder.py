"""Exercise CMDi/path-traversal recorder routes in the declared disposable modes."""

import json
import os
import sys
from urllib.error import HTTPError
from urllib.request import urlopen


BASE = os.environ.get("CMDI_LFI_PROXY_URL", "http://127.0.0.1:8081")
CMDI_MODE = os.environ.get("CMDI_LFI_EXPECT_CMDI_MODE", "monitor")
PATH_MODE = os.environ.get("CMDI_LFI_EXPECT_PATH_MODE", "monitor")
if any(mode not in ("monitor", "active") for mode in (CMDI_MODE, PATH_MODE)):
    raise ValueError("Expected mode variables must be monitor or active")


def get(path):
    try:
        with urlopen(BASE + path, timeout=3) as response:
            return response.status, json.loads(response.read())
    except HTTPError as error:
        return error.code, json.loads(error.read())


def main():
    mode_status, modes = get("/__cmdi_lfi/modes")
    expected_modes = {"cmdi": CMDI_MODE, "path": PATH_MODE}
    if mode_status != 200 or modes != expected_modes:
        raise AssertionError(f"Expected modes {expected_modes}, received {modes}")
    expected = {alias: {"eligible": 403 if mode == "active" else 200, "benign": 200}
                for alias, mode in expected_modes.items()}
    before_status, before = get("/__cmdi_lfi/snapshot")
    if before_status != 200:
        raise AssertionError("Recorder snapshot is unavailable")
    results = {}
    for alias, stimuli in expected.items():
        results[alias] = {}
        for stimulus, wanted in stimuli.items():
            status, result = get(f"/__cmdi_lfi/{alias}/{stimulus}")
            results[alias][stimulus] = {"expected_status": wanted, "actual_status": status,
                                        "result": result}
            if status != wanted:
                raise AssertionError(json.dumps(results[alias][stimulus]))
            if expected_modes[alias] == "active" and stimulus == "eligible" and result.get("disposition") != "blocked":
                raise AssertionError(f"The flagged {alias} control was not denied by the active gate")
    after_status, after = get("/__cmdi_lfi/snapshot")
    if after_status != 200:
        raise AssertionError("Recorder snapshot is unavailable after the run")
    for alias in expected:
        calls_before = before[alias]["recorder_calls"]
        calls_after = after[alias]["recorder_calls"]
        active = expected_modes[alias] == "active"
        expected_calls = 1 if active else 2
        if calls_after - calls_before != expected_calls:
            raise AssertionError(f"Expected {expected_calls} controls to reach the {alias} recorder")
        if active:
            if after[alias]["incidents"] != before[alias]["incidents"]:
                raise AssertionError("An active CMDi block should occur before the recorder")
            continue
        if after[alias]["incidents"] <= before[alias]["incidents"]:
            raise AssertionError(f"Expected a redacted {alias} monitor incident")
    print(json.dumps({"mode": expected_modes, "proxy": BASE, "results": results,
                      "recorder_delta": {alias: after[alias]["recorder_calls"] - before[alias]["recorder_calls"]
                                         for alias in expected},
                      "incident_delta": {alias: after[alias]["incidents"] - before[alias]["incidents"]
                                         for alias in expected}}, indent=2))


if __name__ == "__main__":
    main()
