"""Disposable JSON-profile scorer; logs hashes and decisions, never values."""

import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import joblib
from runtime import load_detector


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def bounded_utf8(value, limit):
    return value.encode("utf-8", errors="replace")[:limit].decode("utf-8", errors="ignore")


def main():
    detector, _ = load_detector()
    package = Path("/sqli-candidate")
    contract = json.loads((package / "contract.json").read_text(encoding="utf-8"))
    assert digest(package / "model.joblib") == contract["model_sha256"]
    assert digest(package / "vectorizer.joblib") == contract["vectorizer_sha256"]
    value_model = joblib.load(package / "model.joblib")
    vectorizer = joblib.load(package / "vectorizer.joblib")
    positive_column = list(value_model.classes_).index(True)
    secret = os.environ["PURPLE_TEST_SECRET"].encode()
    assert len(secret) >= 32

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.send_response_only(204 if self.path == "/ready" else 404)
            self.end_headers()

        def do_POST(self):
            if self.path != "/score-json":
                self.send_response_only(404)
                self.end_headers()
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 16384:
                    raise ValueError("event size")
                raw = self.rfile.read(length)
                expected = hmac.new(secret, raw, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected, self.headers.get("X-Purple-Signature", "")):
                    raise PermissionError("signature")
                event = json.loads(raw)
                required = {"app_id", "environment", "profile", "method", "target", "body",
                            "value_present", "value", "source_revision", "correlation_id"}
                if (set(event) != required or event["app_id"] != "wordpress-catalog"
                        or event["environment"] != "isolated-staging"
                        or event["profile"] != "wordpress.posts.title.v1"
                        or event["method"] != "POST"
                        or not event["target"].startswith("/wp-json/wp/v2/posts")
                        or not isinstance(event["body"], str)
                        or not isinstance(event["value_present"], bool)
                        or (event["value_present"] and not isinstance(event["value"], str))
                        or (not event["value_present"] and event["value"] is not None)
                        or event["source_revision"] != os.environ["PURPLE_APP_SOURCE_REVISION"]
                        or not isinstance(event["correlation_id"], str)):
                    raise ValueError("event scope")
            except PermissionError:
                self.send_response_only(403)
                self.end_headers()
                return
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                self.send_response_only(400)
                self.end_headers()
                return

            context = {"method": "POST", "target": bounded_utf8(event["target"], 2048),
                       "body": bounded_utf8(event["body"], 8192)}
            old = detector.score(context)
            value = event["value"] if event["value_present"] else ""
            value = bounded_utf8(value, 2048)
            value_score = None
            if value:
                value_score = float(value_model.predict_proba(
                    vectorizer.transform([value]))[0, positive_column])
            record = {
                "event": "profile_handoff",
                "app_id": event["app_id"],
                "environment": event["environment"],
                "profile": event["profile"],
                "method": "POST",
                "route": "/wp-json/wp/v2/posts",
                "source_revision": event["source_revision"],
                "correlation_id": event["correlation_id"],
                "context_present": bool(event["target"] and event["body"]),
                "value_present": bool(value),
                "value_sha256": hashlib.sha256(value.encode()).hexdigest() if value else None,
                "body_sha256": hashlib.sha256(event["body"].encode()).hexdigest(),
                "body_bytes_scored": len(context["body"].encode()),
                "old_model_version": detector.contract["model_version"],
                "old_score": old["scores"]["sqli"],
                "old_threshold": detector.contract["thresholds"]["sqli"],
                "old_alert": old["flags"]["sqli"],
                "value_model_version": contract["model_version"],
                "value_model_fingerprint": contract["model_fingerprint"],
                "value_score": value_score,
                "value_threshold": contract["threshold"],
                "value_alert": value_score >= contract["threshold"] if value_score is not None else None,
                "value_no_score": value_score is None,
            }
            print(json.dumps(record, separators=(",", ":")), flush=True)
            self.send_response_only(204)
            self.end_headers()

    HTTPServer(("0.0.0.0", 9000), Handler).serve_forever()


if __name__ == "__main__":
    main()
