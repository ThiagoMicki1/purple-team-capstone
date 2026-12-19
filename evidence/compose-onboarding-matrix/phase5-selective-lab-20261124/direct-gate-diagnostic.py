"""Probe the internal gate with the approved inert fixture; emit no raw value."""

import hashlib
import json
import sys
import uuid
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

sys.path.insert(0, "/staging")
from run_proxy_checks import fixture

record = fixture()
target = "/purple-fixtures/inventory?" + urlencode({"q": record["value"]})
headers = {
    "X-Purple-Route": "/purple-fixtures/inventory",
    "X-Purple-Input-Profile": "juice_shop_query",
    "X-Purple-Input-Value": record["value"],
    "X-Purple-Request-Method": "GET",
    "X-Purple-Request-Target": target,
    "X-Purple-Request-ID": uuid.uuid4().hex,
}
request = Request("http://detector:9000/gate", headers=headers)
try:
    with urlopen(request, timeout=5) as response:
        status = response.status
except HTTPError as error:
    status = error.code

print(json.dumps({
    "endpoint": "internal-gate-diagnostic",
    "status": status,
    "fixture_bytes": len(record["value"].encode("utf-8")),
    "fixture_sha256": hashlib.sha256(record["value"].encode("utf-8")).hexdigest(),
    "raw_value_written": False,
}, sort_keys=True))
