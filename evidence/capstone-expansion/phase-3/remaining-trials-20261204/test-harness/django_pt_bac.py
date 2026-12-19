import hashlib, hmac, json, os, sys
sys.path.insert(0, "/app")
import app
from django.test import Client
secret = os.environ["PURPLE_FIXTURE_AUTH_MATERIAL"].encode()
results = {}
for principal, own, other in (("alice", "own", "other"), ("bob", "other", "own")):
    token = principal + "." + hmac.new(secret, principal.encode(), hashlib.sha256).hexdigest()
    client = Client()
    own_response = client.get("/rest/basket/" + own, HTTP_HOST="web", HTTP_AUTHORIZATION="Bearer " + token)
    other_response = client.get("/rest/basket/" + other, HTTP_HOST="web", HTTP_AUTHORIZATION="Bearer " + token)
    results[principal + "_own"] = own_response.status_code
    results[principal + "_other"] = other_response.status_code
passed = results == {"alice_own": 200, "alice_other": 403, "bob_own": 200, "bob_other": 403}
print(json.dumps({"finding_id": "PT-BAC-001", "route": "/rest/basket/:id",
    "operation": "basket.read", "test_identity": "synthetic principals Alice and Bob", "results": results,
    "passed": passed}, sort_keys=True))
sys.exit(0 if passed else 1)
