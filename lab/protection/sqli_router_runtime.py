"""Load and execute the frozen SQLi profile router in isolated lab staging."""

import hashlib
import json
import runpy
import sys
from importlib.metadata import version
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

import joblib

from runtime import load_detector


ROUTER_DIR = Path("/router")
VALUE_BUNDLE = Path("/bundle-b")
ROUTER_SHA = "96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5"
ROUTER_CODE_SHA = "e6230660fbd881cac4030f559356556e811630c71ce387de10ef3e0150973d6a"
MODEL_A_SHA = "05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828"
VECTORIZER_A_SHA = "bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd"
MODEL_B_SHA = "e8f8e610ae56f9d9169b1a8bff582ec9c22bf27738e0659408a3716839d76f76"
VECTORIZER_B_SHA = "daf8b2330557e9ca4feb28a340417626bc4c9394f0b4474891ec28c7fce184cb"
CONTRACT_B_SHA = "82a450fde161f3f86dbda103eb0839ef75fafea1dcd99084b6d29fc0e0a1b0f3"
FINGERPRINT_B = "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"
VERSION_A = "v1-17914f353edfc958"
VERSION_B = "sqli-superviz26-char-superviz26-v1-dev"
THRESHOLD_A = 0.20708153611682614
THRESHOLD_B = 0.35786529154200997
SELECTED = {"juice_shop_query": "B", "vampi_username_path": "A",
            "wordpress_json_title": "B"}


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def utf8_cap(value, limit):
    return value.encode("utf-8", errors="replace")[:limit].decode("utf-8", errors="ignore")


def javascript_slice(value, units):
    return value.encode("utf-16-le", errors="surrogatepass")[:units * 2].decode(
        "utf-16-le", errors="surrogatepass")


class FrozenSqliRouter:
    def __init__(self):
        router_file = ROUTER_DIR / "step2-profile-router-freeze-v2.json"
        code_file = ROUTER_DIR / "freeze_profile_router_v2.py"
        if digest(router_file) != ROUTER_SHA or digest(code_file) != ROUTER_CODE_SHA:
            raise ValueError("Frozen SQLi router digest mismatch")
        self.freeze = json.loads(router_file.read_text(encoding="utf-8"))
        if (self.freeze.get("version") != "profile-router-sqli-v2"
                or self.freeze.get("selected_model_by_profile") != SELECTED
                or self.freeze.get("thresholds_unchanged") != {"A": THRESHOLD_A, "B": THRESHOLD_B}
                or self.freeze.get("raw_values_serialized") is not False):
            raise ValueError("Frozen SQLi router contract mismatch")
        sys.path.insert(0, str(ROUTER_DIR))
        self.choose = runpy.run_path(str(code_file))["choose"]
        self._verify_chooser()

        self.model_a, _baseline_manifest = load_detector()
        frozen_a = self.freeze["models_unchanged"]["A"]
        if (self.model_a.contract["model_version"] != VERSION_A
                or self.model_a.contract["thresholds"]["sqli"] != THRESHOLD_A
                or digest(Path("/bundle/shared.joblib")) != MODEL_A_SHA
                or digest(Path("/bundle/tfidf.joblib")) != VECTORIZER_A_SHA
                or frozen_a["model_sha256"] != MODEL_A_SHA):
            raise ValueError("Frozen model A digest or threshold mismatch")

        contract_path = VALUE_BUNDLE / "contract.json"
        model_path = VALUE_BUNDLE / "model.joblib"
        vectorizer_path = VALUE_BUNDLE / "vectorizer.joblib"
        if (digest(contract_path) != CONTRACT_B_SHA or digest(model_path) != MODEL_B_SHA
                or digest(vectorizer_path) != VECTORIZER_B_SHA):
            raise ValueError("Frozen model B digest mismatch")
        self.contract_b = json.loads(contract_path.read_text(encoding="utf-8"))
        if (self.contract_b.get("model_version") != VERSION_B
                or self.contract_b.get("model_fingerprint") != FINGERPRINT_B
                or self.contract_b.get("threshold") != THRESHOLD_B):
            raise ValueError("Frozen model B contract mismatch")
        for package, expected in self.contract_b["runtime_versions"].items():
            if version(package) != expected:
                raise ValueError(f"Frozen model B runtime mismatch: {package}")
        self.vectorizer_b = joblib.load(vectorizer_path)
        self.model_b = joblib.load(model_path)
        self.positive_class_b = next(
            (index for index, label in enumerate(self.model_b.classes_) if bool(label)), None)
        if self.positive_class_b is None:
            raise ValueError("Frozen model B has no positive class")

    def _verify_chooser(self):
        cases = (
            ("juice_shop_query", True, True, "B"),
            ("vampi_username_path", True, True, "A"),
            ("wordpress_json_title", True, True, "B"),
            ("juice_shop_query", False, True, "A"),
            ("wordpress_json_title", False, True, "A"),
            ("unsupported", True, True, None),
            ("juice_shop_query", False, False, None),
        )
        for profile, has_value, has_context, expected in cases:
            if self.choose(profile, has_value, has_context,
                           self.freeze["selected_model_by_profile"]) != expected:
                raise ValueError("Frozen SQLi router fallback check failed")

    def _value(self, profile, raw_input, target):
        if not isinstance(raw_input, str):
            return ""
        if profile == "juice_shop_query":
            try:
                values = [value for name, value in parse_qsl(
                    urlsplit(target).query, keep_blank_values=True, max_num_fields=100) if name == "q"]
            except ValueError:
                return ""
            if len(values) != 1:
                return ""
            raw_input = values[0]
            raw_input = javascript_slice(raw_input, 200)
        elif profile == "vampi_username_path":
            try:
                path = urlsplit(target).path
                prefix = next((value for value in ("/users/v1/", "/purple-fixtures/inventory/path/")
                               if path.startswith(value)), None)
                if prefix is None or "/" in path[len(prefix):]:
                    return ""
                raw_input = unquote(path[len(prefix):], errors="strict")
                if "/" in raw_input or "\\" in raw_input:
                    return ""
            except (ValueError, UnicodeDecodeError):
                return ""
        elif profile == "wordpress_json_title":
            try:
                # The proxy forwards JSON bytes in a header; the HTTP parser decoded them as Latin-1.
                raw_input = json.loads(raw_input.encode("latin-1").decode("utf-8")).get("title", "")
            except (UnicodeEncodeError, UnicodeDecodeError, json.JSONDecodeError,
                    AttributeError, TypeError):
                return ""
            if not isinstance(raw_input, str):
                return ""
        elif profile != "vampi_username_path":
            return ""
        return utf8_cap(raw_input, 2048) if raw_input else ""

    def score(self, profile, method, target, body, raw_input):
        value = self._value(profile, raw_input, target)
        has_value = bool(value)
        has_context = bool(method and target)
        selected = self.choose(profile, has_value, has_context,
                               self.freeze["selected_model_by_profile"])
        metadata = {"router_version": self.freeze["version"], "input_profile": profile,
                    "input_available": has_value,
                    "input_bytes": len(value.encode("utf-8")),
                    "selected_model": selected, "models_scored": int(selected is not None),
                    "decision_source": "offline_model"}
        if selected is None:
            return {"scores": {}, "flags": {}, "model_version": None}, metadata
        if selected == "A":
            result = self.model_a.score({"method": method, "target": target, "body": body})
            score = result["scores"]["sqli"]
            flag = result["flags"]["sqli"]
            metadata.update({"model_version": VERSION_A, "model_sha256": MODEL_A_SHA,
                             "threshold": THRESHOLD_A, "score": score})
        else:
            score = float(self.model_b.predict_proba(
                self.vectorizer_b.transform([value]))[0, self.positive_class_b])
            flag = score >= THRESHOLD_B
            metadata.update({"model_version": VERSION_B, "model_sha256": MODEL_B_SHA,
                             "model_fingerprint": FINGERPRINT_B,
                             "threshold": THRESHOLD_B, "score": score})
        return {"scores": {"sqli": float(score)}, "flags": {"sqli": bool(flag)},
                "model_version": metadata["model_version"]}, metadata

    def startup_record(self):
        return {"event": "frozen_sqli_router_ready", "router_version": self.freeze["version"],
                "router_sha256": ROUTER_SHA, "router_code_sha256": ROUTER_CODE_SHA,
                "selected_model_by_profile": SELECTED,
                "models": {
                    "A": {"version": VERSION_A, "model_sha256": MODEL_A_SHA,
                          "vectorizer_sha256": VECTORIZER_A_SHA, "threshold": THRESHOLD_A},
                    "B": {"version": VERSION_B, "fingerprint": FINGERPRINT_B,
                          "model_sha256": MODEL_B_SHA, "vectorizer_sha256": VECTORIZER_B_SHA,
                          "contract_sha256": CONTRACT_B_SHA, "threshold": THRESHOLD_B}},
                "raw_values_logged": False}
