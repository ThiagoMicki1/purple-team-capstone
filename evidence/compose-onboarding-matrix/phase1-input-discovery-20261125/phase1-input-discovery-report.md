# Standard Compose input discovery — Phase 1

Date: 2026-11-25  
Verdict: **PASS for the Phase 1 read-only discovery gate.** Phase 2 has not started.

## Result

Added `discover-inputs` to the standard Compose installer. It reads one local owner-provided OpenAPI 3.x document or one reviewed route manifest, limits OpenAPI discovery to exact path templates, resolves only local in-document JSON Pointer references, and returns deterministic proposal JSON. It performs no HTTP requests, Docker operations, profile installation, or active-configuration writes.

Each discovered field is marked `approval_status: pending`, `approval_required: true`, and `detector_compatibility: unverified`. The output is explicitly proposal-only and is rejected by the existing runtime profile parser. The existing manual `--ids-input-profiles` workflow was not changed.

The Express and Django reviewed manifests each proposed the same `POST /lookup`, form field `q`. Both repeat runs were byte-identical; the report SHA-256 is `2a3a82b96bc4ac7f130c433d3f66967ccbf6d8a8275ff3dec82ea72a22546834`. The app source, manifest hashes, and active-config state matched before and after. This phase used static manifests and did not send app traffic. The earlier Phase 2 runtime evidence for these test adapters remains linked below and was not rerun here.

The scoped OpenAPI fixture proposed four fields across query, path, JSON, and URL-encoded form inputs. It reported one route ambiguity (`POST /search` has both `q` and `title` while the current runtime schema allows one profile per route), excluded five fields (credentials, email, authorization header, session cookie, and a body marked sensitive), and reported four unsupported or unresolved shapes. No unscoped route appeared in output and example sentinels were not copied into the report. The fixture report SHA-256 is `185d053319ba487dbd246fb01f58b630cf562014e1cddf5cabbac928139fddaa`.

Sensitive field filtering checks field names, OpenAPI `writeOnly`, `format`, and `x-sensitive`. It cannot infer that a credential has been typed into an otherwise ordinary free-text field; that is an approval and runtime review gap. All proposals remain inactive until an explicit field-by-field approval and the separate runtime verification phase.

## Commands, expected and actual results

Run the full reproduction from the trusted Capstone checkout:

```powershell
python -B evidence/compose-onboarding-matrix/phase1-input-discovery-20261125/run_phase1_input_discovery.py
```

| Check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| Express reviewed manifest: `python -B scripts/onboard_compose.py discover-inputs --project-root tests/compose-onboarding/express --routes-manifest discovery-routes.json` (run twice) | One pending proposal for `POST /lookup`, form `q`; deterministic output; no active config change. | PASS. Both runs match; source/manifest hashes and active-config state match before/after. | [Proposal](express-proposals.json) · [results and hashes](phase1-input-discovery-results.json) |
| Django reviewed manifest: same command with `tests/compose-onboarding/django` (run twice) | Same proposal as Express; deterministic and read-only. | PASS. Output is byte-identical to Express; source/manifest hashes and active-config state match before/after. | [Proposal](django-proposals.json) · [results and hashes](phase1-input-discovery-results.json) |
| OpenAPI scoped local fixture: `python -B scripts/onboard_compose.py discover-inputs --project-root tests/fixtures/input-discovery --openapi openapi-v3.yaml --route-scope '/items/{item_id}' --route-scope /search --route-scope /submit --route-scope /private` | Query/path/JSON/form proposals, sensitive exclusions, unresolved/unsupported shapes, ambiguity, and no out-of-scope path or sample values. | PASS. Four proposals, five exclusions, four unsupported/unresolved entries, one ambiguity, zero unmatched scopes. | [Proposal](openapi-proposals.json) · [fixture](../../../tests/fixtures/input-discovery/openapi-v3.yaml) |
| `python -B -m unittest discover -s tests -p 'test_input_discovery.py' -v` | Determinism, OpenAPI resolution, scope, exclusions, ambiguity, path containment, and no-config behavior pass. | PASS, 4/4. | [Output](test_input_discovery-output.txt) |
| `python -B -m unittest discover -s tests -p 'test_onboard_compose.py' -v` with inherited `GIT_CONFIG_*` removed from the test child | Existing installer and manual-profile regressions pass. | PASS, 31/31. | [Output](test_onboard_compose-output.txt) |

Initial discovery checks exposed a tokenization bug and overbroad handling of `id` as a standalone sensitive token; both were corrected so compound identity fields remain filtered while ordinary `item_id` can be proposed. The OpenAPI expectation was also adjusted to match the existing schema’s one-profile-per-route limit. An initial installer regression invocation inherited conflicting `GIT_CONFIG_*` settings and failed during fixture `git init`, before testing installer behavior. The final reproducible runner removes those variables only from the regression child process, and all 31 installer regressions pass.

## Exact artifact identities

Tested worktree HEAD: `585a853dff45c21475fa375bf0bd27b6026ac834`. The code is evaluated by content hash because this worktree includes local changes.

| Artifact | SHA-256 |
| --- | --- |
| `scripts/onboard_compose.py` | `47370b3ac655a7156c83524424868b8dbd059ec7bc7d11ff5cab3c7ffec1d44b` |
| `scripts/input_discovery.py` | `4d7940111b84437370818ffbc40f9fee844c816a0f86fbfca514553aa5216cad` |
| `lab/protection/input_profiles.py` (reused, unchanged) | `bb4b064ba63103162d309c212e0e6514852be07e9ee60dbe2f4408bc44e002c4` |
| Express app source | `5b8fdeb8fcb7579423f13a9f637dd189b1614f7e1c4ecb5b286e3891bd40aee3` |
| Django app source | `cc97fc64f8568ff55e0179cd6fe2a6303bfc3e552ad371164daa721ed8fa2109` |
| Express and Django fallback manifests (same bytes) | `25c6acb3af33ae1dda484443d19e36ed67aadc97b9c8483ddb6bed5b94e8eec1` |
| Scoped OpenAPI test fixture | `edb45c633c5990ad976ff2150e647ce50ccbdf233bbaefe9cd5e9d249636334f` |
| Reproduction runner | `8a2e3a860b529a6ec273fae035ea6ff1a63f0df3f17567e2632e85a2c7e51a9b` |

Previously verified Express reference identity: revision `d9c716144dea9151fd86bb06d6e7941a9f57ddad`, image `sha256:bb0ee15dd7a7318cf0d17770320cca978a8ff14f8d2b7792216e01568e8b80f3`. Django: revision `db7314d4b5d931b5d8d99687ee9935cd56e141d1`, image `sha256:8108906fd06f1a57bd1a3f03aa854a2a717b0aca1ddcb8f264773757a89f8ee3`. These are the Phase 2 runtime fixture identities, not images launched during Phase 1; see the [Phase 2 configurable-profile report](../phase2-configurable-inputs-20261124/phase2-configurable-inputs-report.md).

Frozen runtime references were not changed: Juice Shop combined detector image `sha256:0a780ec24886b1d1184c0b9705e7566b05cc2ed74c53116db1d5e9b6e3a28528`; VAmPI/WordPress SQLi-only detector image `sha256:731c3da16331e201f3d72c6a13685fb181376640c0ed4897a665d97edb9d51de`; SQLi router SHA-256 `96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5`. No model, threshold, router, gate, signed-event, or detector image was modified or launched.

## Gaps and cleanup

- Static discovery does not verify decoding, repeated/missing/empty handling, content type, byte limits, detector compatibility, or app-to-scorer parity. These checks belong to Phase 2.
- The current runtime profile schema permits only one field per method and route. Collisions are reported and stay unapproved.
- The OpenAPI parser supports only simple string query/path parameters and flat top-level string JSON or URL-encoded form fields. Arrays, nested values, multipart, dynamic bodies, and unresolved/remote references are reported without fetching or scoring them.
- Name/schema screening cannot detect secrets in ordinary free-text values. No sample values are stored or used.
- No app requests, Docker operations, detector activation, blocking, live routing, or publishing occurred. No runtime cleanup was needed; generated JSON and test outputs are intentionally retained in this evidence directory.
- The reference fixture directories had no `.purple-team/onboarding.json` before or after discovery. Unit-test temporary directories were context-managed and removed. The three `.pyc` files produced by an explicit compile check were removed by exact path; `-B` regression runs left no new bytecode. The evidence directory is the only intended output.
- The original capstone holdouts and private split artifacts were not accessed.

The structured command ledger and final outputs are in [the result JSON](phase1-input-discovery-results.json). **Phase 1 is complete. Stop here pending explicit approval for Phase 2.**

The local evidence and documentation targets were checked after updating the guide and logs; all 13 referenced files exist ([link check](documentation-link-check.txt)). Cleanup is recorded in [cleanup verification](cleanup-verification.json).
