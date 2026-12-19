# Juice Shop Purple Team - Phase 1

## Baseline and scope

- Target Git root: `C:/Users/Thiago Micki/School/Juice Shop Purple Team`
- Origin: `https://github.com/ThiagoMicki1/juice-shop-purple-team.git`; upstream: `https://github.com/juice-shop/juice-shop.git`
- Branch and checkout: `main`, `cd62d99b6e7502126d145a02b72b4d154e6b3bf3`; parent upstream revision: `36870cbbdfe7864698e1adf644c7bf772f67ebb7`
- GitHub repository is private. `gh api repos/ThiagoMicki1/juice-shop-purple-team/actions/permissions` returned `enabled: false` before and after local work.
- Initial app worktree was clean. No app source files, normal `compose.yaml`, or inherited workflows were edited. The installer added six local managed files; reinstall added zero.
- Baseline report: [baseline.json](baseline.json)

Commands used:

```powershell
git rev-parse --show-toplevel
git rev-parse HEAD
git remote -v
python -B C:/Users/Thiago Micki/School/Capstone/scripts/onboard_compose.py inspect --compose compose.yaml --status prelaunch
python -B C:/Users/Thiago Micki/School/Capstone/scripts/onboard_compose.py install --compose compose.yaml --status prelaunch --confirm-lab-inputs
# Repeated the same install command; files_added was 0.
python -B .purple-team/onboard.py check
gh api repos/ThiagoMicki1/juice-shop-purple-team/actions/permissions --jq '{enabled,allowed_actions}'
```

Expected: prelaunch profile, service `shop`, internal port 3000, health path `/`, no host ports, and a pinned image. Actual: install discovered those values; the local isolated check reported revision `cd62d99b6e7502126d145a02b72b4d154e6b3bf3`, running image ID `sha256:547bd3fef4a6d7e25e131da68f454e6dc4a59d281f8793df6853e6796c9bbf58`, HTTP 200 through the proxy, isolated startup true, and teardown true. The report's `expected_image_id` is null because this local baseline uses the prebuilt digest-pinned image; its observed running image ID is recorded above.

## Source finding: SQL injection

**Finding ID proposal:** `JS-LOGIN-SQLI-001` (`loginAdminChallenge`).

`routes/login.ts:34` builds the `Users` lookup with a template-literal SQL string containing the request email and a hash of the request password. The same source line is marked `vuln-line loginAdminChallenge`; `SOLUTIONS.md:79` lists the documented `Login Admin` challenge. This is source evidence only; no login probe or payload was run.

**Minimal patch proposal:** compute the two existing values once, then use Sequelize bind parameters (`$email`, `$password`) in the same query while keeping the existing `UserModel`, `plain`, hash, and response flow.

**Defensive regression proposal:** call the route with an inert test account such as `operator@example.test` and an ordinary test password while a test double replaces `models.sequelize.query`. Assert that the SQL text has named bind placeholders, the values appear only in the bind object, the email is not interpolated into SQL, and the unauthenticated result still returns the existing 401 behavior. The test must not open a real database connection or send an exploit string.

## Source finding: DOM XSS

**Finding ID proposal:** `JS-SEARCH-XSS-001` (`localXssChallenge`).

`frontend/src/app/search-result/search-result.component.ts:56,161` stores the route query as `SafeHtml` after calling `DomSanitizer.bypassSecurityTrustHtml`. The template at `frontend/src/app/search-result/search-result.component.html:13` renders it with `[innerHTML]`. The source line is marked `vuln-line localXssChallenge`; `SOLUTIONS.md:73` lists the documented `DOM XSS` challenge. This is source evidence only; no browser or live probe was used.

**Minimal patch proposal:** make `searchValue` a string, assign the trimmed query without bypassing Angular security, and render it with text interpolation (`{{ searchValue }}`) instead of `[innerHTML]`. Keep the existing lowercase table filter and socket event unchanged. This intentionally fixes the training challenge and may change its challenge reward behavior; it needs approval.

**Defensive regression proposal:** in the existing component spec, provide an inert query such as `ordinary & safe text`, use the existing sanitizer test double, and assert the displayed node's `textContent` equals the query, the table filter still uses the lowercase query, and `bypassSecurityTrustHtml` is not called for the search term. Do not use executable markup or an exploit payload.

## Open gates

No source fix or defensive finding test was applied or executed. The two proposed fixes need owner approval. Actions remains disabled and no push was made. The locally generated workflow would attempt to `docker build --tag` the digest-only Compose image because the checkout has a root `Dockerfile`; enabling that workflow would fail at image tagging. Hosted CI is not needed for this phase. Any future hosted plan must address the digest/prebuilt image path and identify which inherited workflows remain disabled before separate approval. No capstone holdout or staging data was accessed.
