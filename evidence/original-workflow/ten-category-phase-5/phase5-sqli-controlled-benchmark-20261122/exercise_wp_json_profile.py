"""Exercise a disposable WordPress draft without printing its title or credentials."""

import base64
import hashlib
import json
import os
import urllib.error
import urllib.request
from pathlib import Path


BASE = os.environ["WP_PROFILE_URL"].rstrip("/")
USER = os.environ["WP_PROFILE_USER"]
PASSWORD = os.environ["WP_PROFILE_PASSWORD"]
OUT = Path(os.environ["WP_PROFILE_REPORT"])
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()


def request(path, method="GET", body=None):
    data = json.dumps(body, ensure_ascii=False).encode() if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Authorization": AUTH, "Content-Type": "application/json", "Host": "web"})
    try:
        return urllib.request.urlopen(req, timeout=10)
    except urllib.error.HTTPError as error:
        try:
            detail = json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            detail = {}
        code = detail.get("code", "unavailable") if isinstance(detail, dict) else "unavailable"
        raise RuntimeError(f"HTTP {error.code}; app_error={code}; path={path}") from None


def main():
    checks = []
    ids = []
    title = "Catalog notes: C++ and café review"
    for present in (True, False):
        payload = {"status": "draft", "content": "Ordinary catalog draft for a normal input-profile check."}
        if present:
            payload["title"] = title
        with request("/wp-json/wp/v2/posts", "POST", payload) as response:
            assert response.status == 201
            item = json.load(response)
            assert item["status"] == "draft" and isinstance(item["id"], int)
            ids.append(item["id"])
            receipt = response.headers.get("X-Purple-IDS-Receipt")
            assert receipt, "The scorer did not acknowledge the app event"
            checks.append({
                "case": "title_present" if present else "title_missing",
                "status": response.status,
                "receipt_present": True,
                "title_value_sha256": hashlib.sha256(title.encode()).hexdigest() if present else None,
            })
    report = {
        "status": "PASS",
        "profile": "wordpress.posts.title.v1",
        "app": "wordpress-catalog",
        "source_revision": os.environ["PURPLE_APP_SOURCE_REVISION"],
        "cases": checks,
        "created_draft_ids": ids,
        "cleanup": "pending orchestrator cleanup",
        "credentials_logged_or_saved": False,
        "raw_title_logged_or_saved": False,
        "raw_content_logged_or_saved": False,
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "cases": len(checks), "drafts_created": len(ids)}))


if __name__ == "__main__":
    main()
