# Phase 3 source patch proposal — review only

Status: the proposal was shown before application. After the owner replied “continue,” the Juice Shop changes were applied in local commit eebf5f697b14502c00fa17b24972c28a4a94198c, and the Capstone adapter/IDS changes were applied in the workspace. Nothing was pushed, deployed, or routed live. No temporary enforcement or gate was enabled.

The Juice Shop target remains the disposable checkout at C:/Users/Thiago Micki/AppData/Local/Temp/capstone-ten-cat-phase2-juice-shop-20261119.

## Juice Shop CSRF patch

Proposed file scope:

- Juice Shop: lib/requestOrigin.ts; routes/updateUserProfile.ts; routes/profileImageFileUpload.ts; routes/profileImageUrlUpload.ts; routes/dataErasure.ts; lib/purpleTeamEvents.ts; test/server/requestOriginSpec.ts; test/server/purpleTeamEventsSpec.ts; test/api/profileImageUploadSpec.ts; test/api/erasureRequestApiSpec.ts.
- Capstone: lab/protection/ids.py; lab/checks/process_adapter.py; lab/checks/process_adapter_worker.py; tests/test_phase2_app_events.py; tests/test_phase3_process_adapter.py.

Reuse the existing `/profile` Origin/Referer check by moving it into `lib/requestOrigin.ts`, then import it from the existing profile handler and the three requested handlers. Missing or malformed source headers remain denied. Authenticated denials return 403 before a file write, outbound fetch, privacy request insert, or cookie clear.

~~~diff
+import { type Request } from 'express'
+
+export function isSameOriginRequest (req: Pick<Request, 'get' | 'protocol'>) {
+  const source = req.get('origin') ?? req.get('referer')
+  const host = req.get('host')
+  if (!source || !host) return false
+
+  try {
+    return new URL(source).origin === new URL(req.protocol + '://' + host).origin
+  } catch {
+    return false
+  }
+}
~~~

`routes/updateUserProfile.ts` imports this helper and removes its local duplicate. The upload and erasure handlers add the same denial branch after authentication:

~~~diff
+if (!isSameOriginRequest(req)) {
+  await reportPolicyDenial('PT-CSRF-002').catch(() => false)
+  return res.status(403).json({ error: 'Cross-origin request blocked' })
+}
~~~

Use `PT-CSRF-003` in `routes/profileImageUrlUpload.ts` before the SSRF challenge flag, `fetch`, and profile update. Use `PT-CSRF-004` in `routes/dataErasure.ts` before `PrivacyRequestModel.create` and `res.clearCookie('token')`; because the handler returns `Promise<void>`, send the response and then `return` without returning Express's `Response` object.

Add these fixed entries to `lib/purpleTeamEvents.ts` and matching `lab/protection/ids.py` policy entries:

~~~diff
+'PT-CSRF-002': { category: 'csrf', route: '/profile/image/file', operation: 'profile.image_file_upload', ruleVersion: 'juice-shop-policy-v3' },
+'PT-CSRF-003': { category: 'csrf', route: '/profile/image/url', operation: 'profile.image_url_upload', ruleVersion: 'juice-shop-policy-v3' },
+'PT-CSRF-004': { category: 'csrf', route: '/dataerasure', operation: 'privacy.erase_request', ruleVersion: 'juice-shop-policy-v3' }
~~~

The event payload remains the existing fixed schema and contains no Origin, Referer, username, filename, image URL, form body, or rejected value.

### Route placement

In profileImageFileUpload.ts, keep the existing image type check and authentication behavior, then add the guard after the logged-in user lookup and before fs.writeFile or UserModel.update:

~~~diff
     if (!loggedInUser) {
       next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
       return
     }
+    if (!isSameOriginRequest(req)) {
+      await reportPolicyDenial('PT-CSRF-002').catch(() => false)
+      return res.status(403).json({ error: 'Cross-origin request blocked' })
+    }
 
     const filePath = ...
~~~

In profileImageUrlUpload.ts, keep the existing authentication branch and put the guard before the challenge flag and the try/fetch/update block:

~~~diff
       const url = req.body.imageUrl
-      if (url.match(...)) req.app.locals.abused_ssrf_bug = true
       const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
       if (loggedInUser) {
+        if (!isSameOriginRequest(req)) {
+          await reportPolicyDenial('PT-CSRF-003').catch(() => false)
+          return res.status(403).json({ error: 'Cross-origin request blocked' })
+        }
+        if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
         try {
           const response = await fetch(url)
~~~

In dataErasure.ts, place the guard after authentication and before the existing try block:

~~~diff
   if (!loggedInUser) {
     next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
     return
   }
+  if (!isSameOriginRequest(req)) {
+    await reportPolicyDenial('PT-CSRF-004').catch(() => false)
+    res.status(403).json({ error: 'Cross-origin request blocked' })
+    return
+  }
 
   try {
     await PrivacyRequestModel.create({
~~~

### Juice Shop test changes

- `test/server/requestOriginSpec.ts`: same-Origin, same-origin Referer, cross-origin, absent, and malformed cases.
- `test/server/purpleTeamEventsSpec.ts`: assert the three fixed route/operation/rule tuples, HMAC, revision, and omission of request values.
- `test/api/profileImageUploadSpec.ts`: send the same-origin `Origin` header in existing successful API cases; add authenticated cross-origin file and URL denial cases. The URL denial target is loopback port 9 so a broken guard cannot contact an external host.
- `test/api/erasureRequestApiSpec.ts`: send same-origin headers for existing authenticated writes and add a cross-origin erasure denial case.

## OS command-injection check

Juice Shop has no production OS process boundary in the supported profile. Use an explicitly lab-scoped adapter in `lab/checks/process_adapter.py` with a fixed worker. The adapter accepts only fixed catalog IDs, passes each accepted ID as one argv element, and never invokes a shell:

~~~python
ALLOWED_ITEMS = frozenset({'sku-001', 'sku-002'})
WORKER = Path(__file__).with_name('process_adapter_worker.py')

def lookup_catalog(item):
    if not isinstance(item, str) or item not in ALLOWED_ITEMS:
        report_policy_denial()
        raise PermissionError('Unsupported catalog item')
    result = subprocess.run(
        [sys.executable, str(WORKER), 'lookup', item],
        shell=False, check=True, capture_output=True, text=True, timeout=2
    )
    return json.loads(result.stdout)
~~~

The worker maps only the same two fixed IDs to static output. A denied value produces one fixed signed event with no user input fields. Add this fixed IDS policy tuple:

~~~python
'PT-OS-COMMAND-INJECTION-001': (
    'os_command_injection', '/process-adapter/catalog', 'catalog.lookup', 'process-adapter-policy-v1'),
~~~

Extend tests/test_phase2_app_events.py to accept and reject wrong-revision variants for all three new CSRF events and the process-adapter event, while checking fixed scope and redaction. The separate process adapter test uses the existing app-event HMAC contract:

~~~python
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

ALLOWED_ITEMS = frozenset({'sku-001', 'sku-002'})
WORKER = Path(__file__).with_name('process_adapter_worker.py')
FINDING_ID = 'PT-OS-COMMAND-INJECTION-001'

def report_policy_denial():
    secret = os.environ.get('PURPLE_TEAM_EVENT_SECRET')
    revision = os.environ.get('PURPLE_TEAM_SOURCE_REVISION', '')
    if not secret or len(secret) < 32 or not re.fullmatch(r'[0-9a-f]{40}', revision):
        return False
    event = {
        'app_id': os.environ.get('PURPLE_TEAM_APP_ID', 'capstone-juice-shop'),
        'environment': os.environ.get('PURPLE_TEAM_ENVIRONMENT', 'isolated-lab'),
        'category': 'os_command_injection',
        'route': '/process-adapter/catalog',
        'operation': 'catalog.lookup',
        'finding_id': FINDING_ID,
        'source_revision': revision,
        'decision': 'deny',
        'rule_version': 'process-adapter-policy-v1',
        'timestamp': datetime.now(timezone.utc).isoformat()
    }
    body = json.dumps(event, separators=(',', ':')).encode()
    signature = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    request = Request(
        'http://detector:9000/app-event', data=body,
        headers={'Content-Type': 'application/json', 'X-Purple-Signature': signature},
        method='POST'
    )
    try:
        with urlopen(request, timeout=0.5) as response:
            return response.status == 204
    except (OSError, URLError):
        return False

def lookup_catalog(item):
    if not isinstance(item, str) or item not in ALLOWED_ITEMS:
        report_policy_denial()
        raise PermissionError('Unsupported catalog item')
    result = subprocess.run(
        [sys.executable, str(WORKER), 'lookup', item],
        shell=False, check=True, capture_output=True, text=True, timeout=2
    )
    return json.loads(result.stdout)
~~~

~~~python
# process_adapter_worker.py
import json
import sys

CATALOG = {
    'sku-001': {'sku': 'sku-001', 'available': True},
    'sku-002': {'sku': 'sku-002', 'available': True}
}

if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] != 'lookup' or sys.argv[2] not in CATALOG:
        raise SystemExit(2)
    print(json.dumps(CATALOG[sys.argv[2]], separators=(',', ':')))
~~~

Clarification: the test-double proof used a synthetic configured 40-character revision, not the Juice Shop candidate revision.

`tests/test_phase3_process_adapter.py` will replace `subprocess.run` with a test double. It checks the exact argv list, `shell=False`, fixed interpreter and worker, and that a shell metacharacter input never reaches the runner. A loopback IDS server receives the signed event and must record `source=trusted_app_event`, the proposed category/rule, and the current source revision while omitting the attempted input. The process itself is never launched by this test.

## Current verification and remaining work

The review-only test-double proof passed: one allowed value reached the mocked runner as a four-element argv list with `shell=False`; the injected value did not reach the runner; the real local IDS handler accepted the HMAC event and recorded one redacted, revision-bound trusted incident. Evidence: `process-adapter-test-double.json`. The proposed OS event tuple was added to the in-memory IDS policy only for this proof; no source file was changed.

At the review handoff, these checks were still pending. The owner then said “continue,” and the source patch and integrated checks were completed as recorded below.

## Applied result

- Juice Shop commit: eebf5f697b14502c00fa17b24972c28a4a94198c; app image ID sha256:fc84eb88d18c27536114ed4e578150b9033a7f3e460babd9bad6daf8b87a865d.
- Detector image ID: sha256:929cd9437e3cf41711e5e94c07894182af7f03b07e418cd063b77dfe3cfbdd7f.
- The shared Origin/Referer helper and all three route guards passed same-origin, cross-origin, missing-source, and malformed-origin runtime checks. The IDS created only the expected redacted, revision-bound incidents.
- The process-adapter unit test passed with a mocked process runner and the local IDS handler. Its 40-character revision is derived from the adapter and worker file contents; no subprocess was launched.
- The full API suite, focused server tests, Capstone unit tests, runtime IDS/outage checks, Phase 2 regressions, and cleanup passed.
- The full Juice Shop server suite still has two previously observed upstream jwtForgedChallenge failures in untouched verifySpec assertions at lines 301 and 313; the Phase 3 focused server tests pass.
- Phase 3 category exit checks passed. The updated dataset-readiness gate remains blocked for new model training; no model was trained and no fresh model splits were frozen. The original holdouts were untouched. Phase 4 remains on hold for explicit approval.
