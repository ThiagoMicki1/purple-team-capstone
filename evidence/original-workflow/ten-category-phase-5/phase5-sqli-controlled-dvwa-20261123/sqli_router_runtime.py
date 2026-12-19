"""Isolated, test-only DVWA profile wrapper around the frozen router."""

import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import unquote_plus, urlsplit

sys.path.insert(0, "/staging")
import base_sqli_router_runtime as base  # noqa: E402


OVERLAY_PATH = Path("/staging/evidence/dvwa-profile-overlay.json")
OVERLAY_SHA256 = "87fe9b402fac88a30fd598b6583b4ae002fbf3c2084eb490a5a575bb6ee28e2d"
DVWA_PROFILE = "dvwa_sqli_query_id"
DVWA_ROUTE = "/vulnerabilities/sqli/"


class FrozenSqliRouter(base.FrozenSqliRouter):
    def __init__(self):
        super().__init__()
        overlay_bytes = OVERLAY_PATH.read_bytes()
        if hashlib.sha256(overlay_bytes).hexdigest() != OVERLAY_SHA256:
            raise ValueError("Frozen DVWA profile overlay digest mismatch")
        self.overlay = json.loads(overlay_bytes)
        if (self.overlay.get("status") != "FROZEN_BEFORE_BENCHMARK_SCORING"
                or self.overlay.get("app_profile") != DVWA_PROFILE
                or self.overlay.get("route") != DVWA_ROUTE
                or self.overlay.get("branch") != "B"
                or self.overlay.get("thresholds_unchanged") != {
                    "A": base.THRESHOLD_A, "B": base.THRESHOLD_B}
                or self.overlay.get("model_hashes_unchanged") != {
                    "A": base.MODEL_A_SHA, "B": base.MODEL_B_SHA}
                or self.overlay.get("raw_values_logged") is not False
                or self.overlay.get("gate_enabled") is not False):
            raise ValueError("Frozen DVWA profile overlay contract mismatch")
        self.overlay_sha256 = OVERLAY_SHA256
        self.selected_by_profile = {**base.SELECTED, DVWA_PROFILE: "B"}
        chooser = self.choose
        self.choose = lambda profile, has_value, has_context, _selected: chooser(
            profile, has_value, has_context, self.selected_by_profile)
        cases = (
            (DVWA_PROFILE, True, True, "B"),
            (DVWA_PROFILE, False, True, "A"),
            (DVWA_PROFILE, False, False, None),
            ("unsupported", True, True, None),
        )
        if any(self.choose(*case[:3], self.selected_by_profile) != case[3] for case in cases):
            raise ValueError("Frozen DVWA profile fallback check failed")

    def _value(self, profile, raw_input, target):
        if profile != DVWA_PROFILE:
            return super()._value(profile, raw_input, target)
        if not isinstance(raw_input, str) or not isinstance(target, str):
            return ""
        try:
            parsed = urlsplit(target)
            if parsed.scheme or parsed.netloc or parsed.path != DVWA_ROUTE or parsed.query or parsed.fragment:
                return ""
            decoded = unquote_plus(raw_input, encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError):
            return ""
        return base.utf8_cap(decoded, 2048) if decoded else ""

    def score(self, profile, method, target, body, raw_input):
        scored, metadata = super().score(profile, method, target, body, raw_input)
        if profile == DVWA_PROFILE:
            metadata["profile_overlay_version"] = self.overlay["overlay_version"]
            metadata["profile_overlay_sha256"] = self.overlay_sha256
        return scored, metadata

    def startup_record(self):
        result = super().startup_record()
        result["controlled_profile_overlay"] = {
            "version": self.overlay["overlay_version"],
            "sha256": self.overlay_sha256,
            "profile": DVWA_PROFILE,
            "selected_model": "B",
            "threshold": base.THRESHOLD_B,
            "gate_enabled": False,
            "raw_values_logged": False,
        }
        result["selected_model_by_profile"] = self.selected_by_profile
        return result
