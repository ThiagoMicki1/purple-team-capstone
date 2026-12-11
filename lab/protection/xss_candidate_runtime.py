"""Lab-only runtime for the frozen decoded-q XSS candidate."""

import hashlib
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import joblib


MODEL_PATH = Path("/xss-candidate/model.joblib")
VECTORIZER_PATH = Path("/xss-candidate/vectorizer.joblib")
MODEL_SHA256 = "700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5"
VECTORIZER_SHA256 = "ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed"
THRESHOLD = 0.7574261506846934
VERSION = "p5-xss-decoded-q-char-v1-20261124"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def decode_query_value(method, target):
    if method != "GET" or not isinstance(target, str):
        return None
    try:
        if len(target.encode("utf-8")) > 2048:
            return None
        parsed = urlsplit(target)
        if re.search(r"%(?![0-9a-fA-F]{2})", parsed.query):
            return None
        pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True,
                          encoding="utf-8", errors="strict", max_num_fields=2)
    except (UnicodeEncodeError, ValueError):
        return None
    if parsed.scheme or parsed.netloc or parsed.fragment or len(pairs) != 1 or pairs[0][0] != "q":
        return None
    return pairs[0][1]


class XssCandidate:
    def __init__(self):
        if sha256(MODEL_PATH) != MODEL_SHA256 or sha256(VECTORIZER_PATH) != VECTORIZER_SHA256:
            raise ValueError("Frozen XSS candidate digest mismatch")
        self.model = joblib.load(MODEL_PATH)
        self.vectorizer = joblib.load(VECTORIZER_PATH)
        classes = list(self.model.classes_)
        self.positive_index = classes.index(True) if True in classes else classes.index(1)
        self.version = VERSION
        self.fingerprint = hashlib.sha256(
            f"{MODEL_SHA256}|{VECTORIZER_SHA256}|{THRESHOLD:.17g}".encode("ascii")).hexdigest()

    def score(self, method, target):
        value = decode_query_value(method, target)
        if value is None:
            return {"score": None, "flag": False, "threshold": THRESHOLD, "no_score": True}
        score = float(self.model.predict_proba(self.vectorizer.transform([value]))[0][self.positive_index])
        return {"score": score, "flag": score >= THRESHOLD, "threshold": THRESHOLD, "no_score": False}

    def startup_record(self):
        return {"event": "xss_candidate_ready", "model_version": self.version,
                "model_sha256": MODEL_SHA256, "vectorizer_sha256": VECTORIZER_SHA256,
                "threshold": THRESHOLD, "fingerprint": self.fingerprint,
                "input": "decoded q only; single query value; target cap 2048 UTF-8 bytes",
                "raw_values_logged": False}
