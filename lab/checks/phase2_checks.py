"""Check Juice Shop Phase 2 boundaries through the isolated proxy without retaining request data."""

import base64
import json
import sys
import time
import uuid
from contextlib import closing
from http.client import HTTPConnection, HTTPException
from urllib.parse import urlencode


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
    return status, json.loads(content) if content else {}


def account():
    suffix = uuid.uuid4().hex
    email, password = f"phase2-{suffix}@juice-sh.op", f"phase2-{suffix}"
    status, _ = json_request("/api/Users", "POST", {"email": email, "password": password})
    if status != 201:
        raise AssertionError(f"Synthetic user registration returned {status}")
    status, value = json_request("/rest/user/login", "POST", {"email": email, "password": password})
    if status != 200 or not value.get("authentication", {}).get("token"):
        raise AssertionError(f"Synthetic user login returned {status}")
    return value["authentication"]


def upload(filename, content):
    boundary = "phase3" + uuid.uuid4().hex
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + content + f"\r\n--{boundary}--\r\n".encode()
    return request("/file-upload", "POST", body, {
        "Content-Type": f"multipart/form-data; boundary={boundary}"
    })


def profile_image_file(token, origin):
    boundary = "profileimage" + uuid.uuid4().hex
    content = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/n9sAAAAASUVORK5CYII="
    )
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="profile.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
    ).encode() + content + f"\r\n--{boundary}--\r\n".encode()
    headers = {
        "Cookie": "token=" + token,
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    }
    if origin is not None:
        headers["Origin"] = origin
    return request("/profile/image/file", "POST", body, headers)


def csrf_form_post(path, token, values, origin):
    headers = {
        "Cookie": "token=" + token,
        "Content-Type": "application/x-www-form-urlencoded",
    }
    if origin is not None:
        headers["Origin"] = origin
    return request(path, "POST", urlencode(values).encode(), headers)


def phase3():
    deadline = time.monotonic() + 90
    while True:
        try:
            if request("/")[0] == 200:
                break
        except (HTTPException, OSError):
            pass
        if time.monotonic() >= deadline:
            raise AssertionError("Reference app did not become ready")
        time.sleep(.5)

    status, revision = json_request("/__purple_revision")
    if status != 200 or not revision.get("source_revision") or not revision.get("image_id"):
        raise AssertionError("Running app did not report its revision and image ID")

    token = account()["token"]
    cookie = {"Cookie": "token=" + token}
    blocked_marker = "phase3-cross-origin-update"
    source = "username=" + blocked_marker
    cross_status, _ = request("/profile", "POST", source.encode(), {
        **cookie, "Content-Type": "application/x-www-form-urlencoded",
        "Origin": "https://attacker.invalid",
    })
    absent_status, _ = request("/profile", "POST", b"username=phase3-missing-source", {
        **cookie, "Content-Type": "application/x-www-form-urlencoded",
    })
    invalid_status, _ = request("/profile", "POST", b"username=phase3-invalid-source", {
        **cookie, "Content-Type": "application/x-www-form-urlencoded", "Origin": "http://[invalid",
    })
    profile_status, profile = request("/profile", headers=cookie)
    allowed_marker = "phase3-same-origin-update"
    allowed_status, _ = request("/profile", "POST", urlencode({"username": allowed_marker}).encode(), {
        **cookie, "Content-Type": "application/x-www-form-urlencoded", "Origin": "http://proxy",
    })
    origin_profile_status, origin_profile = request("/profile", headers=cookie)
    referer_marker = "phase3-same-origin-referer"
    referer_status, _ = request("/profile", "POST", urlencode({"username": referer_marker}).encode(), {
        **cookie, "Content-Type": "application/x-www-form-urlencoded", "Referer": "http://proxy/profile",
    })
    updated_status, updated_profile = request("/profile", headers=cookie)

    image_file_results = {}
    for name, origin in (
        ("cross_origin", "https://attacker.invalid"),
        ("missing_source", None),
        ("malformed_origin", "http://[invalid"),
    ):
        image_file_results[name] = profile_image_file(token, origin)[0]
    image_file_allowed = profile_image_file(token, "http://proxy")[0]

    image_url = "https://cataas.com/phase3-image.png"
    image_url_results = {}
    for name, origin in (
        ("cross_origin", "https://attacker.invalid"),
        ("missing_source", None),
        ("malformed_origin", "http://[invalid"),
    ):
        image_url_results[name] = csrf_form_post(
            "/profile/image/url", token, {"imageUrl": image_url}, origin
        )[0]
    image_url_allowed = csrf_form_post(
        "/profile/image/url", token, {"imageUrl": image_url}, "http://proxy"
    )[0]

    erasure_results = {}
    for name, origin in (
        ("cross_origin", "https://attacker.invalid"),
        ("missing_source", None),
        ("malformed_origin", "http://[invalid"),
    ):
        erasure_results[name] = csrf_form_post(
            "/dataerasure/", token, {"email": "phase3-synthetic@juice-sh.op"}, origin
        )[0]
    erasure_allowed = csrf_form_post(
        "/dataerasure/", token, {"email": "phase3-synthetic@juice-sh.op"}, "http://proxy"
    )[0]

    xml_status, xml_response = upload("record.xml", b"<record>inert</record>")
    yaml_status, yaml_response = upload("record.yaml", b"name: inert\n")
    pdf_status, _ = upload("record.pdf", b"%PDF-1.4\ninert\n%%EOF\n")
    ordinary = {"home": request("/")[0], "catalog": request("/api/Products")[0], "pdf_upload": pdf_status}
    passed = (
        cross_status == 403 and absent_status == 403 and invalid_status == 403 and profile_status == 200
        and all(marker.encode() not in profile for marker in (blocked_marker, "phase3-missing-source", "phase3-invalid-source"))
        and allowed_status == 302 and origin_profile_status == 200
        and allowed_marker.encode() in origin_profile and referer_status == 302
        and updated_status == 200 and referer_marker.encode() in updated_profile
        and set(image_file_results.values()) == {403} and image_file_allowed == 302
        and set(image_url_results.values()) == {403} and image_url_allowed == 302
        and set(erasure_results.values()) == {403} and erasure_allowed == 200
        and xml_status == 410 and yaml_status == 410
        and b"record.xml" not in xml_response and b"inert" not in xml_response
        and b"record.yaml" not in yaml_response and b"inert" not in yaml_response
        and ordinary == {"home": 200, "catalog": 200, "pdf_upload": 204}
    )
    print(json.dumps({
        "source_revision": revision["source_revision"], "image_id": revision["image_id"],
        "proxy_blocking": False,
        "csrf": {"cross_origin": cross_status, "missing_source": absent_status,
                 "malformed_source": invalid_status, "same_origin": allowed_status,
                 "same_origin_referer": referer_status,
                 "blocked_changes_absent": all(marker.encode() not in profile for marker in
                                                 (blocked_marker, "phase3-missing-source", "phase3-invalid-source")),
                 "origin_change_visible": allowed_marker.encode() in origin_profile,
                 "referer_change_visible": referer_marker.encode() in updated_profile},
        "deserialization": {"xml": xml_status, "yaml": yaml_status,
                            "responses_redacted": (b"record.xml" not in xml_response and
                                                   b"record.yaml" not in yaml_response)},
        "csrf_routes": {
            "profile_image_file": {**image_file_results, "same_origin": image_file_allowed},
            "profile_image_url": {**image_url_results, "same_origin": image_url_allowed},
            "data_erasure": {**erasure_results, "same_origin": erasure_allowed},
        },
        "ordinary": ordinary, "passed": passed,
    }, sort_keys=True, indent=2))
    if not passed:
        raise AssertionError("Phase 3 application boundary checks failed")


def main(gate_mode):
    if gate_mode == "phase3":
        phase3()
        return
    if gate_mode not in ("ids", "active", "manual", "retired"):
        raise ValueError("Expected ids, active, manual, or retired gate mode")
    deadline = time.monotonic() + 90
    while True:
        try:
            if request("/")[0] == 200:
                break
        except (HTTPException, OSError):
            pass
        if time.monotonic() >= deadline:
            raise AssertionError("Reference app did not become ready")
        time.sleep(.5)
    status, revision = json_request("/__purple_revision")
    if status != 200 or not revision.get("source_revision") or not revision.get("image_id"):
        raise AssertionError("Running app did not report its revision and image ID")

    owner, other = account(), account()
    file_denial = request("/ftp/%2E%2E%5Cpackage.json%2Emd")[0]
    foreign_basket = request(f"/rest/basket/{owner['bid']}", headers={
        "Authorization": "Bearer " + other["token"]
    })[0]
    own_basket = request(f"/rest/basket/{owner['bid']}", headers={
        "Authorization": "Bearer " + owner["token"]
    })[0]
    ordinary = {
        "home": request("/")[0],
        "allowed_file": request("/ftp/acquisitions.md")[0],
        "owned_basket": own_basket,
    }
    if gate_mode == "active":
        path_gate_status, path_body = request("/ftp/%2E%2E%5Cpackage.json%2Emd")
        _, basket_body = json_request(f"/rest/basket/{owner['bid']}", headers={
            "Authorization": "Bearer " + other["token"]
        })
        gate_responses = {
            "path": (path_gate_status == 403 and
                     "Policy gate blocked file access" in path_body.decode("utf-8", "replace")),
            "basket": basket_body.get("error") == "Policy gate blocked access",
        }
    else:
        gate_responses = {"path": None, "basket": None}

    findings = [
        {"finding_id": "PT-PATH-TRAVERSAL-001", "category": "path_traversal",
         "route": "/ftp/:file", "operation": "file.read", "status": file_denial,
         "gate_mode": gate_mode,
         "passed": file_denial == 403 and (gate_responses["path"] is not False)},
        {"finding_id": "PT-BAC-001", "category": "broken_access_control",
         "route": "/rest/basket/:id", "operation": "basket.read", "status": foreign_basket,
         "gate_mode": gate_mode,
         "passed": foreign_basket == 403 and own_basket == 200 and (gate_responses["basket"] is not False)},
    ]
    passed = (all(row["passed"] for row in findings) and ordinary == {
        "home": 200, "allowed_file": 200, "owned_basket": 200
    })
    print(json.dumps({"source_revision": revision["source_revision"], "image_id": revision["image_id"],
                      "proxy_blocking": False, "gate_mode": gate_mode, "ordinary": ordinary,
                      "findings": findings, "passed": passed}, sort_keys=True, indent=2))
    if not passed:
        raise AssertionError("Phase 2 application boundary check failed")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (AssertionError, HTTPException, OSError, ValueError) as error:
        sys.exit(str(error))
