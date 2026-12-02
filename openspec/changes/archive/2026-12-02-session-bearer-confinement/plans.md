# Session Bearer Confinement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** opt-in confinement of session references. With `WithSessionBearerRequests(m)`, a reference authenticates only on the chain's own endpoints, matched by path and method, and on requests `m` matches. Without the option, nothing changes.

**Architecture:**
- A predicate is built once during the chain's wiring from `Chain.Endpoints()`, and OR-ed with the consumer's matcher.
- `sessionBearer.Intercept` consults it after the scheme test and before the throttle, only when the option was given.
- A miss returns `ErrSessionReferenceNotAccepted`, which wraps `ErrAuthenticationRequired`. It makes no store call and no charge, and writes one sampled log line.

**Tech Stack:** Go 1.27, testify, the `table-test` form, the typed mocks already in `httpsec`.

**Spec:**
- `openspec/changes/session-bearer-confinement/specs/http-security-chain/spec.md`
- `openspec/changes/session-bearer-confinement/design.md`: D1–D7 and the Failure modes table.

## Global Constraints

- **Prerequisite:** `request-matchers` has merged. Use `RequestMatcher`, `AnyRequest()` (a function), `m.Not()` and `RequestWithPathPrefix` as landed.
- **The default is unchanged.** Every existing test must pass untouched.
- **Built-in matching:**
  - compare the raw `Request.Path()` exactly; `{name}` matches one non-empty segment; `MatchSubtree` matches beneath the path;
  - the method must be in `Endpoint.Methods`, with `HEAD` accepted for `GET`;
  - matching allocates nothing.
- **Sentinel:** `fmt.Errorf("httpsec: session reference not accepted on this request: %w", ErrAuthenticationRequired)`.
- **Configuration mistakes** use `newConfigError`, which matches `ErrConfig`.
- **Test-first:** the red step fails on an assertion. Never copy or cite `.claude/.legacy`.
- **Git is the main session's job.** Dispatches do not commit. The main session commits after verification, with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and no session link.

## Review Focus

1. **A consumer handler at a built-in path, reached by a method the endpoint does not list.** Expected: refused. Covered by the `GET /sign-in/password` row in 1.2.
2. **Doubled slashes or a trailing slash.** Expected: refused unless the built-in answers that exact path. Covered by the `//sessions` row in 1.2.
3. **A matcher that panics.** Expected: it propagates (accepted), and the matcher is never called at build time. Covered by the counting-matcher row in 2.1.
4. **A lower-case scheme outside the accepted requests.** Expected: refused. Covered by a row in 2.1.
5. **Confinement plus a chain with no session endpoints.** Expected: `New` succeeds and every reference is refused. Covered by a row in 1.2.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1, 1.2, 2.1, 2.2, 2.3 | `httpsec/session_bearer.go`, `httpsec/session_bearer_confine.go` (new), `httpsec/session_bearer_confine_internal_test.go` (new), `httpsec/session_bearer_confine_test.go` (new), `httpsec/errors.go`, `httpsec/errors_test.go` | Opus | security refusal logic written for the first time |
| B (after A) | 3.1, 4.1, 4.2, 5.1, 5.2 | `httpsec/session_cookie_test.go`, `httpsec/doc.go`, `httpsec/example_session_bearer_confine_test.go` (new), `httpsec/ginsec/integration_test.go`, `httpsec/fibersec/integration_test.go`, `test/httpsecconformance/session_bearer_confinement_scenarios.go` (new) and its registration, `CHANGELOG.md`, `README.md` | Sonnet | tests and docs over a decided API |

The dispatches run in order. The main session verifies with the scoped commands after each, then reviews: Opus reviews A, Sonnet reviews B.

---

### Task 1.1: The sentinel

**Files:** `httpsec/errors.go`, `httpsec/errors_test.go`

- [ ] **Step 1:** Add `ErrSessionReferenceNotAccepted` to `errors_test.go`'s registered-errors table, expecting status 401.
- [ ] **Step 2:** Run `go test -run 'TestErr|TestStatusForError' -count=1 ./httpsec/`. Expected: FAIL, because the identifier is a stub that does not wrap.
- [ ] **Step 3:** Declare the sentinel as in Global Constraints, and add a status-table entry if the table does not already resolve wrapped sentinels.
- [ ] **Step 4:** Run the same command. Expected: PASS.

### Task 1.2: The predicate

**Files:** `httpsec/session_bearer_confine.go`, `httpsec/session_bearer_confine_internal_test.go`

**Interfaces:**
- Produces:
  - `type acceptedRequests struct{ exact map[string]map[string]struct{} /* path -> methods */; shaped []shapedEndpoint }`
  - `type shapedEndpoint struct{ segments []string; subtree bool; methods map[string]struct{} }`
  - `func newAcceptedRequests(eps []Endpoint) acceptedRequests`
  - `func (a acceptedRequests) match(method, path string) bool`

- [ ] **Step 1:** Write `TestSessionBearerAcceptedRequests` with every row from tasks 1.2, built from real chains (`New` with the endpoints enabled and `Endpoints()` read).
- [ ] **Step 2:** Run it. Expected: FAIL, because the stub matches nothing.
- [ ] **Step 3:** Implement it. Fold `HEAD` into `GET` when the methods are built. Iterate segments with `strings.Cut`, so matching does not allocate.
- [ ] **Step 4:** Run it. Expected: PASS.

### Tasks 2.1–2.3: The option, the check, the refusal

**Files:** `httpsec/session_bearer.go`, `httpsec/session_bearer_confine_test.go`

**Interfaces:**
- Produces:
  - `func WithSessionBearerRequests(matcher RequestMatcher) SessionBearerOption`
  - the field `sessionBearer.confine func(Request) bool`, nil when the option is absent, set during wiring to `func(r Request) bool { return accepted.match(r.Method(), r.Path()) || m(r) }`.

- [ ] **Step 1:** Write `TestSessionBearerConfinement`, `TestSessionBearerConfinement_NotChargedAndLogged` and `TestSessionBearerConfinement_DPoPAndResourceServer` with the rows from tasks 2.1–2.3. Add nil-matcher rows to `TestSessionBearerConstruction`.
- [ ] **Step 2:** Run them. Expected: FAIL on the confined rows; the default row passes.
- [ ] **Step 3:** Implement. In `Intercept`, after the claimed bearer is read:

  ```go
  if b.confine != nil && !b.confine(ex.Request) {
      b.sampler.refused(ex, "session-reference-not-accepted")
      return ErrSessionReferenceNotAccepted
  }
  ```

  Use the bearer's existing sampled-refusal reporter.
- [ ] **Step 4:** Run them, then the root scoped command. Expected: PASS, with no existing test changed.

### Task 3.1: The cookie is not confined

- [ ] **Step 1:** Write `TestSessionCookie_NotConfined`. For the red step, temporarily insert a call that applies the predicate to the cookie request inside the test's chain options, see the FAIL, then remove it.
- [ ] **Step 2:** Run it. Expected: PASS.

### Tasks 4.1–4.2: Adapters and conformance

- [ ] **Step 1:** Add the confined cases. In each adapter's `TestSessionReferenceBearer`:
  - add a row for the default;
  - add a row confined with `AnyRequest().Not()`, where a consumer route gives 401 and resume gives 200;
  - add a row confined with a prefix matcher.

  Add the conformance scenario across adapters under base path `/api/v1/auth`.
- [ ] **Step 2:** Run the nested and test-module scoped commands. Expected: PASS.

### Tasks 5.1–5.2: Docs

- [ ] **Step 1:** Write `ExampleWithSessionBearerRequests`. It prints `401` for a consumer route and `200` for a built-in, with an `// Output:` block. Run it. Expected: FAIL until the godoc example is wired, then PASS.
- [ ] **Step 2:** Write the godoc with every point from task 5.1, the `doc.go` paragraph, the *Added* changelog entry and the README.

### Task 6: Gate

- [ ] The main session runs every scoped command, then `make check` and `make spec-check`. Expected: exit 0. Then the whole-branch review (Opus) against the delta spec.
