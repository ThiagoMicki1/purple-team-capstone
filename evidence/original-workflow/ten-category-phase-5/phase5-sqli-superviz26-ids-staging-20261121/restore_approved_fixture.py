"""Restore the redacted, hashed development fixture for one isolated IDS check."""

import hashlib
import json
import sys
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import urlencode

import joblib
import pandas as pd


ROOT = Path(__file__).resolve().parents[4]
EVIDENCE = Path(__file__).resolve().parent
ARCHIVE = Path(tempfile.gettempdir()) / "capstone-superviz26-v2-21068333.zip"
REPORT = EVIDENCE / "rebuild-v2" / "superviz26-development-comparison.json"
PACKAGE = EVIDENCE / "candidate-package-v1"
OLD = ROOT / "evidence" / "phase-3" / "default" / "shared"
FIXTURE = Path(tempfile.gettempdir()) / "capstone-superviz26-sqli-monitor-fixture-20261121-v2.json"
MEMBER = "superviz26-full/AdventureWorks.csv"
VALUE_SHA256 = "824a362b55d17e550c2f0b2c7e503861b45c9296fa805d97d1ab9a0ae546988d"
ARCHIVE_SHA256 = "9f19d1bb675a81d3baacc66f7d783c00f626cd5ad2297b049cfefe93ce2a6cc5"
FINGERPRINT = "b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"
THRESHOLD = 0.35786529154200997
OLD_THRESHOLD = 0.20708153611682614

sys.path.insert(0, str(ROOT / "evidence" / "original-workflow" / "ten-category-phase-5" / "phase5-sqli-value-dev-20261120"))
import run_sqli_dev_calibrated as prior
from offline_detector import request_text


def sha256(value):
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def js200(value):
    return value.encode("utf-16-le", errors="surrogatepass")[:400].decode(
        "utf-16-le", errors="surrogatepass"
    )


def main():
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    proof = report["staging_fixture"]
    contract = json.loads((PACKAGE / "contract.json").read_text(encoding="utf-8"))
    assert report["heldout_development_profile"]["domain"] == "AdventureWorks"
    assert proof["domain_profile"] == "AdventureWorks" and proof["label"] == "sqli"
    assert proof["value_sha256"] == VALUE_SHA256 and proof["group_sha256"]
    assert contract["model_fingerprint"] == FINGERPRINT and contract["threshold"] == THRESHOLD
    assert file_sha256(ARCHIVE) == ARCHIVE_SHA256

    found = None
    with zipfile.ZipFile(ARCHIVE) as archive:
        with archive.open(MEMBER) as source:
            chunks = pd.read_csv(
                source,
                usecols=["label", "user_inputs"],
                dtype=str,
                keep_default_na=False,
                encoding="utf-8",
                chunksize=100_000,
                on_bad_lines="error",
            )
            for chunk in chunks:
                for label, raw in chunk.itertuples(index=False, name=None):
                    if label != "1":
                        continue
                    value = prior.bound_value(js200(raw))
                    if value and sha256(value) == VALUE_SHA256:
                        found = value
                        break
                if found is not None:
                    break
    assert found is not None, "The hashed approved fixture was not present in the pinned source member"

    model = joblib.load(PACKAGE / "model.joblib")
    vectorizer = joblib.load(PACKAGE / "vectorizer.joblib")
    old_model = joblib.load(OLD / "shared.joblib")
    old_vectorizer = joblib.load(OLD / "tfidf.joblib")
    candidate_score = float(model.predict_proba(vectorizer.transform([found]))[0, 1])
    target = "/rest/products/search?" + urlencode({"q": found})
    old_text = request_text({"method": "GET", "target": target, "body": ""})
    old_score = float(old_model.predict_proba(old_vectorizer.transform([old_text]))[0, list(old_model.classes_).index("sqli")])
    assert sha256(found) == proof["value_sha256"]
    assert len(target.encode("utf-8")) <= 2048
    assert abs(candidate_score - proof["candidate_score"]) < 1e-12 and candidate_score >= THRESHOLD
    assert old_score < OLD_THRESHOLD and proof["old_frozen_decision"] is False
    FIXTURE.write_text(json.dumps({"value": found}, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "PASS",
        "source_member": MEMBER,
        "source_domain": proof["domain_profile"],
        "source_group_sha256": proof["group_sha256"],
        "value_sha256": sha256(found),
        "value_bytes": len(found.encode("utf-8")),
        "target_bytes": len(target.encode("utf-8")),
        "candidate_fingerprint": FINGERPRINT,
        "candidate_score": candidate_score,
        "candidate_threshold": THRESHOLD,
        "old_frozen_score": old_score,
        "old_frozen_threshold": OLD_THRESHOLD,
        "old_frozen_decision": False,
        "destination": "isolated IDS scorer only; never Juice Shop",
    }, sort_keys=True))


if __name__ == "__main__":
    main()
