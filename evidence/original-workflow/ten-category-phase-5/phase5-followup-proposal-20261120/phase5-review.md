# Phase 5 follow-up review (awaiting source-patch approval)

## Scope and staging

This package is in isolated staging. The Capstone candidate is C:\p5s20261120\capstone at revision 244fafd667a43063be9a981ea3bfb7aa1a973a68; its source working tree was clean when the proposal was prepared. The separate Paperless-ngx checkout HEAD is pinned at 4973be8499bc61dc4f791a609d0d31e9ac9ccd41. Its pre-existing untracked argv test remains untouched. The deployed detector stays frozen at v1-17914f353edfc958. The prior tested Juice Shop app image is sha256:f34f94e810c61d6b96330832101795174c038093123617c49aae81be3a208daf; the detector image is sha256:e0537cf92a25197c96456f4c6ffee0579889ed3ac67de670fd10dd544dffce83.

No source patch has been applied. Nothing was trained or tuned. The original capstone holdouts were not opened or changed. No live route or gate was used.

## SQLi/XSS evaluation proposal

The frozen evaluation-only set contains 440 records: 120 positives and 100 benign controls for each category. Positives come from the pinned OWASP CRS v4.30.0 regression fixtures (commit e03a4f6dabc7a30ebd8c52c97d28a154f590a48f, Apache-2.0). The fixture URI, query, path, and body inputs are mapped to the actual Juice Shop q search field and encoded as the bounded GET target consumed by the deployed scorer. Source references: [CRS v4.30.0 release](https://github.com/coreruleset/coreruleset/releases/tag/v4.30.0), [pinned regression fixtures](https://github.com/coreruleset/coreruleset/tree/v4.30.0/tests/regression/tests), [license](https://github.com/coreruleset/coreruleset/blob/v4.30.0/LICENSE). The audit found 780 compatible SQLi positives across rule groups 9421-9425 and 149 compatible XSS positives across 9411-9414. The frozen sample is stratified across those groups; XSS group 9414 has only 8 compatible cases. The builder applies the app SQLi 200 UTF-16-code-unit and detector 2048-byte target bounds, then rejects any record outside those limits. No HTTP request is sent and no fixture payload is executed.

Each category has 100 benign controls: 46 names from the pinned default catalog and 54 authored benign security-text examples. The set was seeded with 20261120 and frozen at SHA-256 486c9ee761ecb171401ead8a07eda5a191e42e585407315bacd28aaea2267c1d. Provenance records the source fixture hashes and app configuration digest. It is not a training or tuning set.

Proposed acceptance, using the current frozen model and current decision threshold without retuning:

- Recall at least 114/120 (95% point estimate; one-sided 95% Wilson lower bound is 90.62%).
- At most 1 false alert per 100 benign controls (1% point estimate; one-sided 95% Wilson upper bound is 4.36%).
- For a rule group with at least 20 positive examples, detect at least 80% in that group. XSS rule group 9414 has only 8 compatible examples and will be descriptive only.
- Report exact counts and intervals by category, plus each rule-group result. These are challenge-set gates, not estimates of production prevalence or PPV.

Dataset files: evaluation/phase5-sqli-xss-eval-v1.jsonl and evaluation/phase5-sqli-xss-eval-v1-provenance.json.

## Proposed telemetry patch (not applied)

Review the full patch at patches/phase5-paperless-observation.patch. It changes only the Capstone IDS receiver and adds one receiver test:

1. Add a single allowlisted observation policy for Paperless PDF thumbnail process input.
2. Reject unknown finding IDs and accept a signed decision=observe event only for the fixed app, category, route, operation, finding ID, source revision, and rule version.
3. Record the trusted IDS incident as process_input_observed / forwarded, respond 204, and bypass gate enforcement for this observation. The receiver test uses a gate spy that fails if an observe event consults it; no real gate is enabled. Existing decision=deny mappings keep their current behavior.
4. Test that the signed event produces a redacted trusted incident, unknown IDs are rejected even with null policy fields, and no shell-metacharacter marker leaks.

Patch SHA-256: E96C73B86BA0735BA2E0E9F41F444D6BBC18F66C6C02C6A420378AF073449D6F. git apply --check against the candidate passed. The patch has not been applied.

The companion run_process_observation_e2e.py invokes the real Paperless rasterize_pdf_page_to_png function with a test double at the shared subprocess boundary. It asserts that the unsafe-looking filename remains one item in a string-list argv, shell is false by default, and a gate spy is not consulted. After this assertion, a test-only adapter posts a signed, payload-free observation to the candidate local IDS receiver and checks the persisted trusted incident. The adapter is a test fixture, not Paperless product instrumentation. No shell or subprocess payload is executed. The harness is prepared but has not been run; it requires approval and application of the receiver patch first.

Paperless source audit: rasterize_pdf_page_to_png builds a list of arguments and passes it to run_subprocess; documents.utils.run_subprocess calls subprocess.run(args=arguments, env=env, capture_output=True, check=False) without enabling shell. This is a reference process boundary, not a Juice Shop process sink.


## Corrections made while preparing the review

- The first generated unified patch failed git apply --check with dev/null: No such file or directory. The synthesized new-file diff omitted its mode header. Added new file mode 100644; reran git apply --check successfully. Final check reports exactly two paths: the IDS receiver and its new test.
- Source review found an unknown finding ID could match the old all-null fallback if signed with null category, route, operation, and version. The proposed receiver now rejects IDs absent from both allowlists, with a negative test for this case. The patch remains unapplied.
## Upload scope and ClamAV limits

The accepted Phase 5 upload scope is file-policy rejection plus trusted IDS alerting. Prior local evidence on app image sha256:fbe3e2ed0d73e97cf9dcc62e5ffd6bbb5f4ffa6979f8db318a132a1860652045 shows invalid inert EICAR-as-image uploads returned 415 on both memory and profile routes, state did not change, and both denials created revision-bound trusted IDS incidents. The same run allowed clean JPEG uploads. Pinned scanner image: clamav/clamav@sha256:e852c9a5cb14d39edb1b6ceb0eb7cd1dc220daa0418ac0261087c55d22c00a55.

ClamAV directly detected the standalone EICAR test string. It returned OK when that test string was embedded in a valid JPEG at five tested locations: JPEG comment, APP1, compressed scan data, immediately after SOI, and immediately before EOI. This is a concrete scanner limitation, not a clean bill of health for uploaded media. The fixtures were an antivirus test signature, not real malware. The evidence does not establish coverage for other formats, archives, obfuscation, novel malware, or updated signature freshness; no such claim will be made.

Prior upload artifacts are under ../phase5-upload-rerun/phase5-upload-clamav-rerun/, including clamav-upload-e2e.log and trusted-upload-incidents.json. The upload route check will be repeated on the exact selected candidate image after approval; this prior evidence will be identified separately.

## Preparation commands and current results

| Command/check | Expected | Actual | Evidence |
| --- | --- | --- | --- |
| python prepare_phase5_eval.py | Deterministically freeze 440 evaluation-only records, with no app requests or training | Reran with exit 0; 440 records, 120 positives and 100 controls/category; frozen hash above | prepare_phase5_eval.py, evaluation/phase5-sqli-xss-eval-v1-provenance.json |
| verify_phase5_eval.py | 440 unique evaluation rows; correct routes, GET method, empty body, SQLi and byte bounds, frozen digest | Passed; all assertions passed | verify_phase5_eval.py, evaluation JSONL and provenance JSON |
| git -C C:\p5s20261120\capstone apply --check <patch> | Patch matches the clean candidate base | Passed; no files changed | patches/phase5-paperless-observation.patch |
| Candidate git status --short | Source patch remains unapplied | Clean at review time | Candidate revision noted above |
| Python compile-only check for run_process_observation_e2e.py | Review harness syntax is valid without executing it | Passed | run_process_observation_e2e.py |
| Command-injection E2E harness | Safe argv reaches the boundary and receiver stores a trusted observation | Pending source-patch approval | run_process_observation_e2e.py |

The final Phase 5 SQLi/XSS score, command-injection receiver integration, and upload rerun are pending. The Phase 5 verdict remains NOT PASSED until affected checks complete. No Phase 6 work is included.