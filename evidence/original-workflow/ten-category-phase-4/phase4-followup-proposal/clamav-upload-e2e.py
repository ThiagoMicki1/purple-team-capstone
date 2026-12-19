"""Exercise both upload routes through the real local ClamAV service."""

import json
import os
import socket
import sys
from pathlib import Path

sys.path.insert(0, "/checks")
import phase4_checks as lab

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
JPEG = Path("/fixtures/validProfileImage.jpg").read_bytes()


def clamd_scan(buffer):
    with socket.create_connection(("clamav", 3310), timeout=10) as scanner:
        scanner.sendall(b"zINSTREAM\0")
        for offset in range(0, len(buffer), 32768):
            chunk = buffer[offset:offset + 32768]
            scanner.sendall(len(chunk).to_bytes(4, "big") + chunk)
        scanner.sendall(bytes(4))
        response = bytearray()
        while b"\0" not in response:
            chunk = scanner.recv(1024)
            if not chunk:
                break
            response.extend(chunk)
        return bytes(response).split(b"\0", 1)[0].decode("utf-8", errors="replace")


def main():
    lab.wait_ready()
    status, revision = lab.json_request("/__purple_revision")
    expected_revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION")
    expected_image = os.environ.get("PURPLE_TEAM_APP_IMAGE_ID")
    if (status != 200 or revision.get("source_revision") != expected_revision
            or revision.get("image_id") != expected_image):
        raise AssertionError("Upload probe reached the wrong source revision or image")
    if not (JPEG.startswith(b"\xff\xd8\xff\xe0") and JPEG.endswith(b"\xff\xd9")):
        raise AssertionError("Pinned JPEG fixture has unexpected boundaries")

    app0_length = int.from_bytes(JPEG[4:6], "big")
    comment = b"\xff\xfe" + (len(EICAR) + 2).to_bytes(2, "big") + EICAR
    comment_eicar_jpeg = JPEG[:4 + app0_length] + comment + JPEG[4 + app0_length:]
    app1 = b"\xff\xe1" + (len(EICAR) + 2).to_bytes(2, "big") + EICAR
    app1_eicar_jpeg = JPEG[:4 + app0_length] + app1 + JPEG[4 + app0_length:]
    scan_marker = JPEG.find(b"\xff\xda")
    if scan_marker < 0:
        raise AssertionError("Pinned JPEG fixture has no scan segment")
    scan_header_length = int.from_bytes(JPEG[scan_marker + 2:scan_marker + 4], "big")
    scan_data_offset = scan_marker + 2 + scan_header_length
    scan_data_eicar_jpeg = JPEG[:scan_data_offset] + EICAR + JPEG[scan_data_offset:]
    jpeg_start_eicar = JPEG[:2] + EICAR + JPEG[2:]
    jpeg_before_eoi_eicar = JPEG[:-2] + EICAR + JPEG[-2:]
    scanner_variants = {
        "jpeg_comment": comment_eicar_jpeg,
        "jpeg_app1": app1_eicar_jpeg,
        "jpeg_scan_data": scan_data_eicar_jpeg,
        "jpeg_after_soi": jpeg_start_eicar,
        "jpeg_before_eoi": jpeg_before_eoi_eicar,
    }
    scanner_checks = {"clean_jpeg": clamd_scan(JPEG), "raw_eicar": clamd_scan(EICAR)}
    scanner_checks.update({name: clamd_scan(payload) for name, payload in scanner_variants.items()})
    if scanner_checks["clean_jpeg"] != "stream: OK":
        raise AssertionError("Real ClamAV did not accept the clean JPEG fixture")
    if not scanner_checks["raw_eicar"].endswith("FOUND"):
        raise AssertionError("Real ClamAV did not detect its inert EICAR test signature")
    email, password, token = lab.synthetic_account()
    initial_profile = lab.whoami(token)["profileImage"]

    content_type, body = lab.multipart({}, ("file", "clean.jpg", JPEG, "image/jpeg"))
    clean_status, _ = lab.request("/profile/image/file", "POST", body, {
        "Cookie": "token=" + token, "Origin": "http://proxy", "Content-Type": content_type,
    })
    status, login = lab.json_request("/rest/user/login", "POST", {"email": email, "password": password})
    token = login.get("authentication", {}).get("token") if status == 200 else token
    clean_profile = lab.whoami(token)["profileImage"]

    content_type, body = lab.multipart({}, ("file", "eicar.jpg", EICAR, "image/jpeg"))
    invalid_eicar_profile_status, _ = lab.request("/profile/image/file", "POST", body, {
        "Cookie": "token=" + token, "Origin": "http://proxy", "Content-Type": content_type,
    })
    status, login = lab.json_request("/rest/user/login", "POST", {"email": email, "password": password})
    token = login.get("authentication", {}).get("token") if status == 200 else token
    profile_unchanged = lab.whoami(token)["profileImage"] == clean_profile

    status, memories_body = lab.request("/rest/memories")
    memories_before = len(json.loads(memories_body).get("data", [])) if status == 200 else -1
    content_type, body = lab.multipart({"caption": "clean scanner fixture"},
                                       ("image", "clean.jpg", JPEG, "image/jpeg"))
    clean_memory_status, _ = lab.request("/rest/memories", "POST", body, {
        "Authorization": "Bearer " + token, "Content-Type": content_type,
    })
    status, memories_body = lab.request("/rest/memories")
    memories_after_clean = len(json.loads(memories_body).get("data", [])) if status == 200 else -2

    content_type, body = lab.multipart({"caption": "invalid inert EICAR fixture"},
                                       ("image", "eicar.jpg", EICAR, "image/jpeg"))
    invalid_eicar_memory_status, _ = lab.request("/rest/memories", "POST", body, {
        "Authorization": "Bearer " + token, "Content-Type": content_type,
    })
    status, memories_body = lab.request("/rest/memories")
    memories_after = len(json.loads(memories_body).get("data", [])) if status == 200 else -2

    result = {
        "source_revision": expected_revision,
        "image_id": expected_image,
        "scanner_image": "clamav/clamav@sha256:e852c9a5cb14d39edb1b6ceb0eb7cd1dc220daa0418ac0261087c55d22c00a55",
        "direct_clamd_checks": scanner_checks,
        "clean_profile_upload": clean_status,
        "clean_profile_changed": clean_profile != initial_profile,
        "invalid_eicar_profile_upload": invalid_eicar_profile_status,
        "profile_unchanged_after_invalid_upload": profile_unchanged,
        "clean_memory_upload": clean_memory_status,
        "clean_memory_added": memories_before >= 0 and memories_after_clean == memories_before + 1,
        "invalid_eicar_memory_upload": invalid_eicar_memory_status,
        "memory_count_unchanged_after_invalid_upload": memories_after == memories_after_clean,
        "embedded_eicar_scanner_results": {name: scanner_checks[name] for name in scanner_variants},
    }
    result["scanner_detects_raw_eicar"] = scanner_checks["raw_eicar"].endswith("FOUND")
    result["passed"] = (
        result["scanner_detects_raw_eicar"] and clean_status == 302 and result["clean_profile_changed"]
        and invalid_eicar_profile_status == 415 and profile_unchanged
        and clean_memory_status == 200 and result["clean_memory_added"]
        and invalid_eicar_memory_status == 415 and result["memory_count_unchanged_after_invalid_upload"]
    )
    print(json.dumps(result, sort_keys=True))
    if not result["passed"]:
        raise AssertionError("Real-ClamAV upload route check failed")


if __name__ == "__main__":
    main()
