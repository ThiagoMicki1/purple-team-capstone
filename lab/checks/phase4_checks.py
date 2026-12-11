"""Exercise Phase 4 outbound, upload and login controls in the isolated app."""

import base64
import io
import json
import os
import sys
import time
import uuid
import zipfile
from contextlib import closing
from http.client import HTTPConnection, HTTPException

PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/n9sAAAAASUVORK5CYII="
)


def request(path, method="GET", body=None, headers=None):
    with closing(HTTPConnection("proxy", 80, timeout=5)) as connection:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        content = response.read()
        return response.status, content


def json_request(path, method="GET", value=None, headers=None):
    request_headers = {"Content-Type": "application/json", **(headers or {})}
    body = json.dumps(value).encode() if value is not None else None
    status, content = request(path, method, body, request_headers)
    if not content:
        return status, {}
    try:
        return status, json.loads(content)
    except json.JSONDecodeError:
        return status, {"body": content.decode("utf-8", errors="replace")}


def multipart(fields, file_field=None):
    boundary = "phase4" + uuid.uuid4().hex
    chunks = []
    for name, value in fields.items():
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n".encode()
        )
    if file_field is not None:
        name, filename, content, content_type = file_field
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n"
            f"Content-Type: {content_type}\r\n\r\n".encode()
        )
        chunks.extend((content, b"\r\n"))
    chunks.append(f"--{boundary}--\r\n".encode())
    return f"multipart/form-data; boundary={boundary}", b"".join(chunks)


def multipart_request(path, fields, file_field, headers=None):
    content_type, body = multipart(fields, file_field)
    return request(path, "POST", body, {**(headers or {}), "Content-Type": content_type})


def synthetic_account():
    email = "phase4-" + uuid.uuid4().hex + "@juice-sh.op"
    password = "phase4-" + uuid.uuid4().hex
    status, _ = json_request("/api/Users", "POST", {"email": email, "password": password})
    if status != 201:
        raise AssertionError(f"Synthetic account registration returned {status}")
    status, result = json_request("/rest/user/login", "POST", {"email": email, "password": password})
    token = result.get("authentication", {}).get("token")
    if status != 200 or not token:
        raise AssertionError(f"Ordinary synthetic login returned {status}")
    return email, password, token


def wait_ready():
    deadline = time.monotonic() + 90
    while True:
        try:
            if request("/")[0] == 200:
                return
        except (HTTPException, OSError):
            pass
        if time.monotonic() >= deadline:
            raise AssertionError("Reference app did not become ready")
        time.sleep(.5)


def whoami(token):
    status, result = request("/rest/user/whoami", headers={"Cookie": "token=" + token})
    if status != 200:
        raise AssertionError(f"Synthetic profile lookup returned {status}")
    return json.loads(result)["user"]


def phase4():
    wait_ready()

    status, revision = json_request("/__purple_revision")
    expected_revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION")
    if status != 200 or revision.get("source_revision") != expected_revision or not revision.get("image_id"):
        raise AssertionError("Running app did not report the expected source revision and image ID")

    email, password, token = synthetic_account()
    before = whoami(token)["profileImage"]

    content_type, body = multipart({"imageUrl": "https://attacker.invalid/image.png"})
    denied_ssrf, _ = request("/profile/image/url", "POST", body, {
        "Cookie": "token=" + token, "Origin": "http://proxy", "Content-Type": content_type,
    })
    after_denied_ssrf = whoami(token)["profileImage"]

    content_type, body = multipart({"imageUrl": "https://cataas.com/phase4-image.png"})
    allowed_ssrf, _ = request("/profile/image/url", "POST", body, {
        "Cookie": "token=" + token, "Origin": "http://proxy", "Content-Type": content_type,
    })
    refresh_status, refreshed_login = json_request("/rest/user/login", "POST", {"email": email, "password": password})
    refreshed_token = refreshed_login.get("authentication", {}).get("token")
    after_allowed_ssrf = whoami(refreshed_token)["profileImage"] if refresh_status == 200 and refreshed_token else before

    profile_file_type, profile_file_body = multipart({}, ("file", "image.png", PNG, "image/png"))
    profile_image_allowed, _ = request("/profile/image/file", "POST", profile_file_body, {
        "Cookie": "token=" + token, "Origin": "http://proxy", "Content-Type": profile_file_type,
    })
    refresh_status, refreshed_login = json_request("/rest/user/login", "POST", {"email": email, "password": password})
    token = refreshed_login.get("authentication", {}).get("token") if refresh_status == 200 else token
    before_spoof = whoami(token)["profileImage"]
    spoof_type, spoof_body = multipart({}, ("file", "image.png", b"not an image", "image/png"))
    profile_image_spoofed, _ = request("/profile/image/file", "POST", spoof_body, {
        "Cookie": "token=" + token, "Origin": "http://proxy", "Content-Type": spoof_type,
    })
    after_spoof = whoami(token)["profileImage"]

    memories_before_status, memories_before_body = request("/rest/memories")
    memories_before = len(json.loads(memories_before_body).get("data", []))
    memory_type, memory_body = multipart({"caption": "Phase 4 synthetic image"}, ("image", "client-name.png", PNG, "text/plain"))
    memory_allowed, memory_response = request("/rest/memories", "POST", memory_body, {
        "Authorization": "Bearer " + token, "Content-Type": memory_type,
    })
    memory_record = json.loads(memory_response).get("data", {}) if memory_allowed == 200 else {}
    memories_after_status, memories_after_body = request("/rest/memories")
    memories_after = len(json.loads(memories_after_body).get("data", []))

    memory_spoof_type, memory_spoof_body = multipart(
        {"caption": "Phase 4 synthetic spoof"}, ("image", "client-name.png", b"not an image", "image/png")
    )
    memory_spoofed, _ = request("/rest/memories", "POST", memory_spoof_body, {
        "Authorization": "Bearer " + token, "Content-Type": memory_spoof_type,
    })
    memory_spoof_count_status, memory_spoof_count_body = request("/rest/memories")
    memory_spoof_count = len(json.loads(memory_spoof_count_body).get("data", []))

    too_large_type, too_large_body = multipart({"caption": "oversize"}, ("image", "large.png", b"x" * 200001, "image/png"))
    too_large_status, _ = request("/rest/memories", "POST", too_large_body, {
        "Authorization": "Bearer " + token, "Content-Type": too_large_type,
    })
    memories_final_status, memories_final_body = request("/rest/memories")
    memories_final = len(json.loads(memories_final_body).get("data", []))

    pdf_status, _ = multipart_request("/file-upload", {}, ("file", "inert.pdf", b"%PDF-1.4\ninert\n%%EOF\n", "application/pdf"))
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as archive:
        archive.writestr("phase4-no-extract.txt", "inert")
    zip_type, zip_body = multipart({}, ("file", "inert.zip", zip_buffer.getvalue(), "application/zip"))
    zip_status, _ = request("/file-upload", "POST", zip_body, {"Content-Type": zip_type})
    xml_status, _ = multipart_request("/file-upload", {}, ("file", "inert.xml", b"<record>inert</record>", "application/xml"))
    yaml_status, _ = multipart_request("/file-upload", {}, ("file", "inert.yaml", b"name: inert\n", "application/yaml"))

    failures = []
    for index in range(19):
        status, _ = json_request("/rest/user/login", "POST", {
            "email": f"phase4-ip-limit-{index}@juice-sh.op", "password": "wrong"
        }, {
            "X-Forwarded-For": f"198.51.100.{index + 1}"
        })
        failures.append(status)
    success_after_failures, _ = json_request("/rest/user/login", "POST", {"email": email, "password": password})
    status, _ = json_request("/rest/user/login", "POST", {
        "email": "phase4-ip-limit-19@juice-sh.op", "password": "wrong"
    }, {
        "X-Forwarded-For": "203.0.113.77"
    })
    failures.append(status)
    limited_status, limited_body = json_request("/rest/user/login", "POST", {
        "email": "phase4-ip-limit-20@juice-sh.op", "password": "wrong"
    }, {
        "X-Forwarded-For": "192.0.2.123"
    })
    time.sleep(301)
    recovered_login, _ = json_request("/rest/user/login", "POST", {"email": email, "password": password})

    checks = {
        "revision_matches": revision.get("source_revision") == expected_revision,
        "ssrf": denied_ssrf == 403 and after_denied_ssrf == before and allowed_ssrf == 302 and after_allowed_ssrf != before,
        "profile_upload": profile_image_allowed == 302 and profile_image_spoofed == 415 and after_spoof == before_spoof,
        "memory_upload": memories_before_status == 200 and memory_allowed == 200 and memory_record.get("caption") == "Phase 4 synthetic image"
            and memories_after_status == 200 and memories_after == memories_before + 1
            and memory_spoofed == 415 and memory_spoof_count_status == 200 and memory_spoof_count == memories_after
            and too_large_status == 413 and memories_final_status == 200 and memories_final == memories_after,
        "legacy_upload": pdf_status == 204 and zip_status == 415 and xml_status == 410 and yaml_status == 410,
        "login_abuse": len(failures) == 20 and set(failures) == {401} and success_after_failures == 200
            and limited_status == 429 and recovered_login == 200,
    }
    result = {
        "source_revision": revision["source_revision"],
        "image_id": revision["image_id"],
        "proxy_blocking": False,
        "ssrf": {"disallowed_host": denied_ssrf, "profile_unchanged": after_denied_ssrf == before,
                 "approved_test_double": allowed_ssrf == 302 and after_allowed_ssrf != before},
        "uploads": {"profile_valid": profile_image_allowed, "profile_spoof": profile_image_spoofed,
                    "profile_unchanged_after_spoof": after_spoof == before_spoof,
                    "memory_valid": memory_allowed, "memory_spoof": memory_spoofed,
                    "memory_spoof_count_unchanged": memory_spoof_count == memories_after,
                    "oversize_memory": too_large_status,
                    "memory_count_delta": memories_final - memories_before,
                    "pdf": pdf_status, "zip": zip_status, "xml": xml_status, "yaml": yaml_status},
        "login": {"ordinary_success": success_after_failures, "failed_attempts_before_limit": len(failures),
                  "failed_statuses": sorted(set(failures)), "spoofed_forwarded_headers_still_limited": limited_status,
                  "window_recovery": recovered_login,
                  "limit_body_redacted": "email" not in json.dumps(limited_body) and "password" not in json.dumps(limited_body)},
        "checks": checks,
        "passed": all(checks.values()) and "email" not in json.dumps(limited_body) and "password" not in json.dumps(limited_body),
    }
    print(json.dumps(result, sort_keys=True, indent=2))
    if not result["passed"]:
        raise AssertionError("Phase 4 isolated application checks failed")


def ssrf_smoke():
    wait_ready()
    email, password, token = synthetic_account()
    before = whoami(token)["profileImage"]
    content_type, body = multipart({"imageUrl": "https://attacker.invalid/image.png"})
    denied, _ = request("/profile/image/url", "POST", body, {
        "Cookie": "token=" + token, "Origin": "http://proxy", "Content-Type": content_type,
    })
    content_type, body = multipart({"imageUrl": "https://cataas.com/phase4-image.png"})
    allowed, _ = request("/profile/image/url", "POST", body, {
        "Cookie": "token=" + token, "Origin": "http://proxy", "Content-Type": content_type,
    })
    refresh_status, refreshed_login = json_request("/rest/user/login", "POST", {"email": email, "password": password})
    refreshed_token = refreshed_login.get("authentication", {}).get("token")
    result = {"denied_host_status": denied, "allowed_test_double_status": allowed,
              "profile_changed_after_allowed": refresh_status == 200 and refreshed_token is not None
              and whoami(refreshed_token)["profileImage"] != before}
    print(json.dumps(result, sort_keys=True))
    if result != {"denied_host_status": 403, "allowed_test_double_status": 302,
                  "profile_changed_after_allowed": True}:
        raise AssertionError("SSRF route smoke check failed")


def policy_event_smoke():
    wait_ready()
    _, _, token = synthetic_account()
    denied_url_type, denied_url_body = multipart({"imageUrl": "https://attacker.invalid/image.png"})
    denied_url, _ = request("/profile/image/url", "POST", denied_url_body, {
        "Cookie": "token=" + token, "Origin": "http://proxy", "Content-Type": denied_url_type,
    })
    profile_type, profile_body = multipart({}, ("file", "image.png", b"not an image", "image/png"))
    profile_spoof, _ = request("/profile/image/file", "POST", profile_body, {
        "Cookie": "token=" + token, "Origin": "http://proxy", "Content-Type": profile_type,
    })
    memory_before_status, memory_before_body = request("/rest/memories")
    memory_before = len(json.loads(memory_before_body).get("data", []))
    memory_type, memory_body = multipart({"caption": "synthetic"}, ("image", "image.png", b"not an image", "image/png"))
    memory_spoof, _ = request("/rest/memories", "POST", memory_body, {
        "Authorization": "Bearer " + token, "Content-Type": memory_type,
    })
    too_large_type, too_large_body = multipart(
        {"caption": "synthetic oversized"}, ("image", "image.png", b"x" * 200001, "image/png")
    )
    too_large, _ = request("/rest/memories", "POST", too_large_body, {
        "Authorization": "Bearer " + token, "Content-Type": too_large_type,
    })
    memory_after_status, memory_after_body = request("/rest/memories")
    memory_after = len(json.loads(memory_after_body).get("data", []))
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as archive:
        archive.writestr("phase4-no-extract.txt", "inert")
    zip_type, zip_body = multipart({}, ("file", "inert.zip", zip_buffer.getvalue(), "application/zip"))
    zip_status, _ = request("/file-upload", "POST", zip_body, {"Content-Type": zip_type})
    result = {"ssrf_denial": denied_url, "profile_spoof": profile_spoof, "memory_spoof": memory_spoof,
              "oversize_memory": too_large,
              "memory_count_unchanged": memory_before_status == 200 and memory_after_status == 200
              and memory_after == memory_before, "zip_rejection": zip_status}
    result["passed"] = result["ssrf_denial"] == 403 and result["profile_spoof"] == 415 \
        and result["memory_spoof"] == 415 and result["memory_count_unchanged"] and result["zip_rejection"] == 415
    result["passed"] = result["passed"] and result["oversize_memory"] == 413
    print(json.dumps(result, sort_keys=True))
    if not result["passed"]:
        raise AssertionError("Phase 4 denial and telemetry smoke check failed")


def login_rate_smoke():
    wait_ready()
    failures = [json_request("/rest/user/login", "POST", {
        "email": f"phase4-ip-limit-{index}@juice-sh.op", "password": "synthetic-invalid"
    })[0] for index in range(20)]
    limited_status, limited_body = json_request("/rest/user/login", "POST", {
        "email": "phase4-ip-limit-20@juice-sh.op", "password": "synthetic-invalid"
    })
    result = {"failed_attempts": len(failures), "failed_statuses": sorted(set(failures)),
              "limited_status": limited_status,
              "response_redacted": "email" not in json.dumps(limited_body) and "password" not in json.dumps(limited_body)}
    result["passed"] = len(failures) == 20 and set(failures) == {401} and limited_status == 429 \
        and result["response_redacted"]
    print(json.dumps(result, sort_keys=True))
    if not result["passed"]:
        raise AssertionError("Phase 4 login rate smoke check failed")


def login_account_smoke():
    wait_ready()
    email = "phase4-account-limit@juice-sh.op"
    failures = [json_request("/rest/user/login", "POST", {"email": email, "password": "synthetic-invalid"}, {
        "X-Forwarded-For": f"198.51.100.{index + 1}"
    })[0] for index in range(10)]
    other_account, _ = json_request("/rest/user/login", "POST", {
        "email": "phase4-other-account@juice-sh.op", "password": "synthetic-invalid"
    })
    limited_status, limited_body = json_request("/rest/user/login", "POST", {
        "email": email, "password": "synthetic-invalid"
    }, {"X-Forwarded-For": "203.0.113.77"})
    result = {"account_failures": len(failures), "failed_statuses": sorted(set(failures)),
              "other_account_status": other_account, "limited_status": limited_status,
              "response_redacted": "email" not in json.dumps(limited_body)
              and "password" not in json.dumps(limited_body)}
    result["passed"] = len(failures) == 10 and set(failures) == {401} \
        and other_account == 401 and limited_status == 429 and result["response_redacted"]
    print(json.dumps(result, sort_keys=True))
    if not result["passed"]:
        raise AssertionError("Phase 4 account rate smoke check failed")


if __name__ == "__main__":
    mode = sys.argv[1] if sys.argv[1:] else "full"
    if mode == "ssrf":
        ssrf_smoke()
    elif mode == "policy-events":
        policy_event_smoke()
    elif mode == "login-rate":
        login_rate_smoke()
    elif mode == "login-account":
        login_account_smoke()
    else:
        phase4()
