# Nested Endpoint Paths Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** built-in endpoints can declare `MatchTemplate` paths, such as `/admin/users/{id}/deactivate`. Every reader of `Endpoint.Match` judges them exactly: dispatch, collisions, confinement, and both stale checks.

**Architecture:**
- A single segment walker in `httpsec/path_template.go` compares a template with the escaped request path. It has two faces:
  - `templateMatch`, which collects decoded values for dispatch;
  - `templateMatches`, which collects nothing and allocates nothing, for confinement and the checks.
- The collision claim becomes a segment list, compared position by position.

**Tech Stack:** Go 1.27, `httpsec` with its ginsec and fibersec adapters, standard `net/url` decoding.

**Spec:**
- `openspec/changes/nested-endpoint-paths/specs/http-security-chain/spec.md`
- `openspec/changes/nested-endpoint-paths/design.md`: D1–D5, N1 and N2.

## Global Constraints

- A parameter is exactly one non-empty segment. Literals compare byte for byte, case-sensitively.
- Matching runs on `ex.Request.EscapedPath()`. Each parameter is percent-decoded on its own. A decoded value containing `/` gives `ErrMalformedRequest` (400). An empty or undecodable value does not match.
- `checkDeclared` accepts `MatchTemplate` only with:
  - at least one `{name}`;
  - names matching `[a-zA-Z][a-zA-Z0-9]*`, unique within the path;
  - no segment mixing literal and parameter;
  - no trailing `/`.
- Decoded-shape backstop at the chain entry, beside `refuseDotSegments`: only when the escaped path holds a `%`, a decoded path matching a template's shape that the escaped path does not match gives `ErrMalformedRequest` (400), before 405 and 401.
- Existing kinds, their listed values and every existing test stay unchanged (N2). Pairs with no template keep `onePath`'s verdicts.
- `templateMatches` allocates nothing: `testing.AllocsPerRun` gives 0.
- Templates are internal. There is no exported value accessor and no consumer-declared template.
- Test-first, as the red step. Git is the main session's job.

## Review Focus

1. **A template whose first segment equals another feature's exact path,** for example `/things` exact versus `/things/{id}/archive`. Expected: no collision, because the counts differ. Row in 3.2.
2. **`%2f` (lower case) inside a value.** Expected: refused like `%2F`. Row in 2.1.
3. **A request with a trailing slash, `/things/42/archive/`.** Expected: no match. The chain allows one trailing slash, so the matcher must refuse it itself; with no `%` the request passes through. Its encoded lookalike, `/things/x%2Farchive/`, is refused by the backstop. Rows in 2.1 and 2.4.
4. **A template under the base path, where the base path itself contains a literal equal to a template literal.** Expected: matched after the base is resolved, with no double counting. Row in 2.3.
5. **`HEAD` on a GET template endpoint under confinement.** Expected: accepted only where HEAD is listed, as the settled confinement rule has it for other endpoints; refused when the template passes other methods through. Row in 4.1.
6. **`%2F` in a path that also has a template prefix but a different count, `/things/a%2Fb%2Fc/archive`.** Expected: 400 from the value check, or from the backstop; never served. Row in 2.4.

---

### Task 1 (tasks 1.1, 1.2): the kind and the test-only built-in

**Files:**
- Modify: `httpsec/endpoints.go` (`MatchTemplate`, `String`, `checkDeclared`, `withTemplate`).
- Create: `httpsec/template_test_feature_test.go`. This is an internal `_test.go` built-in, declared through the test-only option hook `withTestEndpoints(eps ...Endpoint) Option`, defined in a `_test.go` file so it never ships.
- Test: `httpsec/endpoints_internal_test.go`.

**Interfaces (produces):**
- `const MatchTemplate PathMatch`, after `MatchSubtree`; `String()` returns `"MatchTemplate"`.
- `func withTemplate(prefix string, rest ...string) string`
- The test feature records each call as `(operationID string, values []string)`.

- [ ] **Step 1: Write the tests.**
  - `TestCheckDeclaredTemplate` (table):
    - no parameter;
    - a duplicate name;
    - `/a/x{id}`;
    - a trailing `/`;
    - an invalid name `{1d}`;
    - valid `/things/{id}/archive`.
  - `TestEndpointEnums_String` (`endpoints_internal_test.go:229`) gains a `MatchTemplate` row.
  - `TestEndpointsListTemplate`: the test feature at `/things/{id}/archive` is listed with `MatchTemplate`.
- [ ] **Step 2: Run** `go test -run 'TestCheckDeclaredTemplate|TestEndpointEnums_String|TestEndpointsListTemplate' -count=1 ./httpsec/`. Expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same command. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): MatchTemplate endpoint kind`.

### Task 2 (tasks 2.1–2.4): the matcher, dispatch and the backstop

**Files:**
- Create: `httpsec/path_template.go`, `httpsec/path_template_test.go`.
- Modify: the test feature's dispatch; `httpsec/chain.go` entry (beside `refuseDotSegments`, `path_canonical.go:34`) for the backstop.

**Interfaces (produces):**
- `func templateMatch(tmpl, escapedPath string) (values []string, ok bool, err error)`
- `func templateMatches(tmpl, escapedPath string) bool`. It is false whenever `templateMatch` would return `!ok` or an error.
- Both wrap one walker, `walkTemplate`, which visits each raw parameter segment and can compare shape only, without decoding, for an already-decoded path.
- `func refuseTemplateLookalike(templates []string, escapedPath string) error`: nil when the escaped path holds no `%`; it decodes the path itself, as `refuseDotSegments` does, and returns `ErrMalformedRequest` when the decoded path has some template's shape (compared by shape only) that `escapedPath` does not match, or when `escapedPath` has a template's shape with a parameter that decodes to `/`. One trailing slash is dropped from both before comparing.

- [ ] **Step 1: Write the tests.**
  - `TestTemplateMatch` (table), with `tmpl` `/things/{id}/archive` unless stated:
    - `/things/42/archive` gives `["42"]`, ok;
    - `/things/42/archive/now` gives !ok;
    - `/things/archive` gives !ok;
    - `/thingz/42/archive` gives !ok;
    - `/things/a%2Fb/archive` gives `ErrMalformedRequest`;
    - `/things/x%2Farchive` gives !ok (two segments; the backstop refuses it);
    - `/things/a%2fb/archive` gives `ErrMalformedRequest`;
    - `/things/a%20b/archive` gives `["a b"]`;
    - `/things/%zz/archive` gives !ok;
    - `/things/42/archive/` gives !ok;
    - `/u/{a}/r/{b}/p` with `/u/1/r/2/p` gives `["1","2"]`.
  - `TestTemplateMatchesAgrees` asserts `templateMatches == (ok && err == nil)` over the same table.
  - `BenchmarkTemplateMatch` covers a first-literal miss and a full match; `TestTemplateMatchesAllocatesNothing` asserts `testing.AllocsPerRun` is 0.
  - `TestTemplateDecodedShapeBackstop` (table, through the chain with the test feature at `POST /things/{id}/archive`, authentication required):
    - `POST /things/x%2Farchive`: 400, consumer handler not called;
    - `POST /things/42/%61rchive`: 400;
    - `GET /things/x%2Farchive`, no credentials: 400, not 405 or 401;
    - `POST /things/a%20b/archive`: served with `a b`;
    - an encoded slash under a segment endpoint (`/sessions/a%2Fb`): today's answer, unchanged;
    - `/things/42/archive`: backstop not consulted, 0 allocations.
  - `TestTemplateEndpointDispatch` covers the spec's first-requirement scenarios and Review Focus 4, under base path `/auth`.
- [ ] **Step 2: Run** `go test -run 'TestTemplateMatch|TestTemplateEndpointDispatch|TestTemplateDecodedShapeBackstop' -count=1 ./httpsec/`. Expect FAIL on assertions.
- [ ] **Step 3: Implement.** Walk segments by index. Decode a parameter with `url.PathUnescape` only when it contains `%`, and test the decoded value for `/` without allocating in `templateMatches`: scan for `%2F` or `%2f`, case-insensitively. Call `refuseTemplateLookalike` at the entry with the chain's template paths, collected once at `New`.
- [ ] **Step 4: Run** the tests, and `go test -run '^$' -bench TemplateMatch ./httpsec/`. Record ns/op in the report.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): template path matcher`.

### Task 3 (tasks 3.1, 3.2): collisions

**Files:** `httpsec/collisions.go`, `httpsec/collisions_test.go`.

**Interfaces:**
- `pathClaim` keeps `{match PathMatch; base string}`, so the existing `TestClaimsMeet` literals stay unchanged. For a template, `base` is the whole declared path. A `segments()` method derives the segment list D3 describes: a literal or a parameter at each position, plus a subtree flag.
- `claimsMeet(a, b pathClaim) bool`; `sameShape(a, b pathClaim) bool` is used when either claim is a template, and `onePath` is kept, unchanged, for pairs with no template.
- `placement` prints the declared path.

- [ ] **Step 1: Write the tests.**
  - `TestCollisionsTemplate` (table): D3's six examples and each spec scenario.
  - `TestClaimsMeetEveryKindPair`: every pair of the four kinds, one meeting and one non-meeting path each, plus Review Focus 1.
- [ ] **Step 2: Run** `go test -run 'TestCollisionsTemplate|TestClaimsMeetEveryKindPair|TestChainPathCollisions' -count=1 ./httpsec/`. Expect the new tests to FAIL and `TestChainPathCollisions` to stay green.
- [ ] **Step 3: Implement.** The exact/segment/subtree behaviour must reduce to today's results, including "told apart only by method" for the MFA listing at the verify prefix (`collisions_test.go:388-398`).
- [ ] **Step 4: Run** the same command. Expect all to PASS, with `TestChainPathCollisions` unchanged.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): judge collisions across template paths`.

### Task 4 (tasks 4.1–4.3): confinement and stale checks

**Files:** `httpsec/session_bearer_confine.go`, `httpsec/base_path_routes.go`, `httpsec/session_bearer_confine_test.go`, `httpsec/base_path_routes_internal_test.go`.

**Interfaces:**
- Consumes: `templateMatches`.
- Produces: `acceptedRequests.templates []templateEndpoint{path string; methods acceptedMethods}`.

- [ ] **Step 1: Write the tests.**
  - Rows in `TestSessionBearerAcceptedRequests` and `TestSessionBearerConfinement`: the spec scenarios and Review Focus 5.
  - A template endpoint added to `TestSessionBearerAcceptedRequests_MatchAllocatesNothing`.
  - Rows in `TestCheckStaleRoutes` for the cool-down (lower-cased) and for CSRF overlaps: wildcard over a parameter, literal mismatch, deeper, shallower.
- [ ] **Step 2: Run** `go test -run 'TestSessionBearerAcceptedRequests|TestSessionBearerConfinement|TestCheckStaleRoutes|TestBasePathRouteCheck' -count=1 ./httpsec/`. Expect FAIL.
- [ ] **Step 3: Implement.** Confinement uses `templateMatches` on the escaped path; the cool-down compares by shape only on `strings.ToLower` operands, since its routes are decoded. `overlaps` handles `MatchTemplate` as equal counts with `*` or a parameter agreeing with any non-empty segment.
- [ ] **Step 4: Run** the same command. Expect PASS, at 0 allocations.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): confinement and stale checks over template paths`.

### Task 5 (task 5.1): adapters

The matcher is a pure function of `EscapedPath()`. What each adapter must guarantee is that `EscapedPath()` hands it the request's escaped path unchanged. The adapters are separate modules and cannot reach the internal test built-in, so they test that property directly. The end-to-end three-adapter route table comes in `admin-endpoints` task 8.1, the first real template user.

**Files:** `httpsec/ginsec/template_paths_test.go`, `httpsec/fibersec/template_paths_test.go`, `httpsec/template_paths_test.go` (net/http).

- [ ] **Step 1: Write `TestTemplatePaths`** for each adapter. Send:
  - `/things/42/archive`;
  - `/things/x%2Farchive`;
  - `/things/a%2fb/archive`;
  - `/things/a%20b/archive`.

  Through a consumer handler, assert that `EscapedPath()` keeps each as sent, that `Path()` decodes as today, and that the chain does not refuse them before dispatch, since none has an empty or dot segment.
- [ ] **Step 2: Run** the three commands in `tasks.md` 5.1. Expect them to pass or fail per adapter. Any failure is a finding: report it.
- [ ] **Step 3: Fix only a reported difference,** in that adapter's `EscapedPath()`, with the failing row as its red step.
- [ ] **Step 4: Run** the three commands. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `test(httpsec): escaped paths reach the template matcher unchanged on every adapter`.

### Task 6 (task 6.1): godoc

- [ ] **Step 1: Write the godoc** for `MatchTemplate`, `PathMatch`, `Chain.Endpoints()` and the `Endpoint.Match`/`Endpoint.Path` fields (`endpoints.go:27-31`) per task 6.1.
- [ ] **Step 2: Run** `go vet ./httpsec/...` and `go doc ./httpsec PathMatch`. Read the output.
- [ ] **Step 3: Hand back to commit:** `docs(httpsec): template endpoint paths`.

### Task 7 (task 7.1): integration gate (main session)

- [ ] **Step 1: Run** every scoped command in `tasks.md`, then `make check` and `make spec-check`. Expect PASS, with the output read after the last edit.
