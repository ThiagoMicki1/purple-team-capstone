import json
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import urlopen

CASES = (
    ("plain", "Notebook", True),
    ("apostrophe", "O'Brien", True),
    ("escaped_apostrophe", "O''Brien", True),
    ("unicode", "café", True),
    ("empty_q", "", True),
    ("missing_q", None, False),
)


def main():
    for _ in range(60):
        try:
            with urlopen("http://proxy/", timeout=2) as response:
                if response.status < 500:
                    break
        except Exception:
            time.sleep(1)
    else:
        raise RuntimeError("Juice Shop readiness timeout")
    results = []
    for label, value, include_q in CASES:
        suffix = "?" + urlencode({"q": value}) if include_q else ""
        url = "http://proxy/rest/products/search" + suffix
        try:
            with urlopen(url, timeout=12) as response:
                status = response.status
                body = response.read()
        except HTTPError as error:
            status = error.code
            body = error.read()
        results.append({
            "case": label, "http_status": status,
            "response_bytes": len(body), "value_forwarded_by_app": bool(value),
        })
        time.sleep(0.8)
    print(json.dumps({"cases": results}, sort_keys=True))


if __name__ == "__main__":
    main()
