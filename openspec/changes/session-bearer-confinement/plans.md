# Session Bearer Confinement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** by default, a session reference presented as a bearer authenticates only on the chain's own endpoints. One option, `WithSessionBearerRequests`, widens that set.

**Architecture:**
- `sessionBearer` gains an accepted-request predicate. It is built in the chain's finishing step from `Chain.Endpoints()`, so it already sees the base path, and is OR-ed with an optional consumer `RequestMatcher`.
- The check runs in `Intercept`, right after the scheme test and before the source throttle.
- A miss returns `errors.Join(ErrAuthenticationRequired, ErrSessionReferenceNotAccepted)`, with no store call and no charge.

**Tech Stack:** Go 1.27, `net/http`, testify (require/assert), `table-test` form, typed `go.uber.org/mock` mocks already in `httpsec` (session and user stores, limiter).

**Spec:**
- `openspec/changes/session-bearer-confinement/specs/http-security-chain/spec.md`
- `openspec/changes/session-bearer-confinement/design.md`: D1–D6 and the Failure modes table.

## Global Constraints

- **Prerequisite:** `request-matchers` has merged. Use `httpsec.RequestMatcher`, `AnyRequest` and `RequestWithPathPrefix` as landed; add no matcher type.
- **Test-first** (`golang-tdd.md`): the red step fails on an assertion, never a compile error. Stub new identifiers first.
- **Configuration mistakes** use `newConfigError` (`httpsec/options.go`), matching `ErrConfig`.
- **The accepted set is computed once.** Matching a request allocates nothing (D4).
- **Unchanged:**
  - the cookie mode (`EnableSessionCookie`);
  - the signed-bearer mode;
  - the endpoints that issue credentials.
- **Never copy or cite** `.claude/.legacy`.
- **Commits** end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, and no session link.

## Review Focus

1. **A trailing slash** (`/sessions/`) or a doubled segment on a built-in path. Expected: judged exactly as the chain routes the canonical path. Covered by a row in Task 2.2.
2. **`HEAD` on a `GET` built-in.** Expected: accepted, because confinement is path-only. Covered by a row in Task 2.2.
3. **A matcher that panics.** Expected: it propagates as any consumer predicate does (accepted failure mode). Covered by an assertion in Task 3.1 that `New` does not call the matcher at build time.
4. **A reference sent with a lower-case `bearer` scheme to a consumer route.** Expected: still refused as out of scope, since the scheme is matched case-insensitively. Covered by a row in Task 2.3.
5. **A chain with session bearer and no endpoints that need a session.** Expected: every reference is refused, and `New` succeeds. Covered by a row in Task 2.2.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1, 2.1–2.7 | `httpsec/session_bearer.go`, `httpsec/session_bearer_confine.go` (new), `httpsec/errors.go`, `httpsec/session_bearer_test.go`, `httpsec/session_bearer_confine_test.go` (new) | Opus | security refusal logic written for the first time |
| B (after A) | 3.1, 3.2, 4.1, 6.1, 6.2 | `httpsec/session_bearer_options.go` (or the option block in `session_bearer.go`), `httpsec/session_cookie_test.go`, example test | Sonnet | option plumbing on a decided design |
| C (after B) | 5.1, 5.2, 6.3 | `httpsec/ginsec/integration_test.go`, `httpsec/fibersec/integration_test.go`, `test/httpsec_*_test.go`, `test/httpsecconformance/*_scenarios.go`, `test/cmd/conformanceop/op.go`, `CHANGELOG.md`, `README.md` | Sonnet | caller updates and documentation |

The dispatches run in sequence: they share the interceptor and its option. Each dispatch gets a fresh reviewer: Opus for A, Sonnet for B and C. The main session runs the scoped verification after each one.

---

### Task 1.1: Reproduce the exposure

**Files:**
- Test: `httpsec/session_bearer_confine_test.go` (new)

**Interfaces:**
- Consumes: the existing session-bearer chain helpers in `httpsec/session_bearer_test.go` (a chain with a live session and user).
- Produces: `TestSessionBearer_ReferenceIsNotAcceptedOnConsumerRoutes`, kept as the regression test.

- [ ] **Step 1: Write the failing test.** Build a chain with `EnableSessionBearer` and a consumer handler at `/api/v1/vessels` that records whether it ran. Send `Authorization: Bearer <live ref>`, then assert:
  ```go
  require.Equal(t, http.StatusUnauthorized, rec.Code)
  require.False(t, handlerRan)
  ```
- [ ] **Step 2: Run it and record the red.**
  - Run: `go test -run TestSessionBearer_ReferenceIsNotAcceptedOnConsumerRoutes -count=1 ./httpsec/`
  - Expected: FAIL, with status 200 and the handler run.
  - If it passes, stop: report that the premise is false and drop the change.
- [ ] **Step 3: Commit the red test** with `t.Skip("red: confinement not implemented")` removed in Task 2.3. Or keep it uncommitted until 2.3 if the dispatch lands 1.1–2.7 in one commit.

### Task 2.1: The sentinel

**Files:**
- Modify: `httpsec/errors.go`

**Interfaces:**
- Produces: `var ErrSessionReferenceNotAccepted = errors.New("httpsec: session reference not accepted on this request")`. Its godoc says it always comes joined with `ErrAuthenticationRequired`, and that the 401 mapping comes from that joined error.

- [ ] **Step 1: Test.** In `TestSessionBearer_ReferenceIsNotAcceptedOnConsumerRoutes`, capture the error through the chain's error hook. Assert `errors.Is(err, ErrAuthenticationRequired)` and `errors.Is(err, ErrSessionReferenceNotAccepted)`.
- [ ] **Step 2: Run** the focused test. Expected: FAIL (the symbol is stubbed and never returned).
- [ ] **Step 3: Add the sentinel.** Green comes in Task 2.3.

### Task 2.2: The accepted-path predicate

**Files:**
- Create: `httpsec/session_bearer_confine.go`
- Test: `httpsec/session_bearer_confine_test.go`

**Interfaces:**
- Consumes: `Chain.Endpoints() []Endpoint`, `Endpoint.Path`, `Endpoint.Match` (`MatchExact`, `MatchSegment`, `MatchSubtree`), `{name}` segments, and `canonicalPath(string) string`.
- Produces:
  - `type acceptedPaths struct{ exact map[string]struct{}; patterns [][]string; subtrees [][]string }`;
  - `func newAcceptedPaths(eps []Endpoint) acceptedPaths`;
  - `func (a acceptedPaths) match(canonical string) bool`.

- [ ] **Step 1: Write `TestSessionBearerAcceptedPaths`** (table, `assert` closure). Rows, each with a path and the expected match:
  - `/oauth2/authorize/resume` → true
  - `/session/renewal` → true
  - `/sessions` → true
  - `/sessions/abc` → true
  - `/oauth2/consents/web-app` → true
  - `/oauth2/consents/` → false (empty parameter)
  - `/oauth2/consents/a/b` → false
  - `/api/v1/vessels` → false
  - `/sessions` with session management disabled → false
  - `/api/v1/auth/sessions` under base path `/api/v1/auth` → true
  - `/sessions` under that base path → false
  - a chain with no session endpoints → false for everything, and construction succeeds (Review Focus 5)
  - a trailing slash and a doubled segment, judged exactly as `canonicalPath` routes them (Review Focus 1)
- [ ] **Step 2: Run it.** Expected: FAIL (the stub matches nothing).
- [ ] **Step 3: Implement `newAcceptedPaths` and `match`.**
  - Split on `/`.
  - A `{name}` segment matches exactly one non-empty segment.
  - `MatchSubtree` matches the prefix's segments and any remainder.
  - Allocate nothing in `match`: iterate the segments with `strings.Cut`.
- [ ] **Step 4: Run it.** Expected: PASS.

### Task 2.3: The check in `Intercept`

**Files:**
- Modify: `httpsec/session_bearer.go` (`Intercept`, and the finishing step where the chain resolves `Endpoints`)

**Interfaces:**
- Consumes: `acceptedPaths.match`, `ErrSessionReferenceNotAccepted`.
- Produces: `sessionBearer.accepts func(Request) bool`, set during chain finishing.

- [ ] **Step 1: Write `TestSessionBearerConfinement`** (table). Every row runs with store and limiter mocks set to `Times(0)` unless noted:
  - a live, an unknown and a malformed reference to `/api/v1/vessels`, each giving an identical status, headers and body (compare `rec.Result()` minus `Date`);
  - a live reference to `/session/renewal`, which is accepted (store calls allowed);
  - no `Authorization` header, which passes on;
  - `Authorization: Basic …`, which passes on;
  - `bearer` in lower case to a consumer route, which is refused (Review Focus 4).
- [ ] **Step 2: Run it.** Expected: FAIL (the references are looked up).
- [ ] **Step 3: Implement.**
  - Resolve `accepts` in the chain's finishing step, after base path and endpoint declaration.
  - In `Intercept`, after `presentedBearer` returns a claimed value, and before `b.ref.resolve`: `if !b.accepts(ex.Request) { return errors.Join(ErrAuthenticationRequired, ErrSessionReferenceNotAccepted) }`.
- [ ] **Step 4: Run** this test and Task 1.1's. Expected: PASS.

### Tasks 2.4–2.7: Not charged, base path, DPoP, resource server

**Files:**
- Test: `httpsec/session_bearer_confine_test.go`

- [ ] **Step 1: Write the four tests:**
  - `TestSessionBearerConfinement_NotCharged`: 500 requests from one source through a limiter mock expecting `RecordFailure` `Times(0)`. All responses must be the out-of-scope refusal; none may be throttled.
  - `TestSessionBearerConfinement_BasePath`.
  - `TestSessionBearerConfinement_DPoP`: the proof verifier fails the test if it is called.
  - `TestSessionBearerConfinement_ResourceServer`: a provider-issued access token on `/api/v1/vessels` under `EnableResourceServer(..., WithPathPrefix("/api/v1/"), FromProvider(p))` gives 200, and a session reference on the same path gives 401.
- [ ] **Step 2: Run them.** Expected: PASS where 2.3 already covers the case. Otherwise FAIL, and fix in `Intercept` (for example, the DPoP read must come after the confinement check).
- [ ] **Step 3: Verify the dispatch.**
  - Run the root scoped command from `tasks.md`, plus `go vet ./httpsec/...` and `gofmt -l httpsec`.
  - Expected: all pass.
- [ ] **Step 4: Commit:** `feat(httpsec): confine session references to the chain's endpoints`.

### Task 3.1–3.2: `WithSessionBearerRequests`

**Files:**
- Modify: `httpsec/session_bearer.go` (option set)
- Test: `httpsec/session_bearer_confine_test.go`, `httpsec/session_bearer_test.go` (`TestSessionBearerConstruction`)

**Interfaces:**
- Produces: `func WithSessionBearerRequests(matcher RequestMatcher) SessionBearerOption`. A nil or typed-nil matcher gives `newConfigError("WithSessionBearerRequests: nil matcher")`. The last one given wins. `accepts = func(r Request) bool { return paths.match(canonicalPath(r.Path())) || (m != nil && m(r)) }`.

- [ ] **Step 1: Write `TestWithSessionBearerRequests`** (table). Rows:
  - `RequestWithPathPrefix("/api/v1")`: `/api/v1/vessels` → 200, `/internal/jobs` → 401;
  - `AnyRequest`: 200 everywhere;
  - a matcher returning false: `/session/renewal` is still 200;
  - the option given twice: the last wins;
  - a counting matcher: the count is 0 after `New` (Review Focus 3).

  Add nil and typed-nil rows to `TestSessionBearerConstruction`, asserting `errors.Is(err, ErrConfig)`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement the option.**
- [ ] **Step 4: Run them.** Expected: PASS.

### Task 4.1: The cookie is not confined

**Files:**
- Test: `httpsec/session_cookie_test.go`

- [ ] **Step 1: Write `TestSessionCookie_NotConfined`.** A live cookie on `/account` gives 200.
- [ ] **Step 2: Red by inversion.** Temporarily route the cookie through `accepts` and confirm a FAIL, then revert by editing back.
- [ ] **Step 3: Run it.** Expected: PASS.

### Tasks 6.1–6.2: Godoc and example

- [ ] **Step 1: Write `ExampleWithSessionBearerRequests`.** It builds a chain widening to `/api/v1` and prints the status for one accepted request and one refused request, with an `// Output:` block.
- [ ] **Step 2: Run it.** Expected: FAIL until the godoc example compiles and prints; then PASS.
- [ ] **Step 3: Update the godoc of `EnableSessionBearer`.** It must state:
  - the accepted set;
  - the refusal and its sentinel;
  - that the refusal is not charged;
  - the default and the option;
  - that `AnyRequest` restores the old behaviour and gives up confinement.
- [ ] **Step 4: Verify and commit.** Run the root scoped command, then commit with `feat(httpsec): WithSessionBearerRequests widens session-reference requests`.

### Tasks 5.1–5.2, 6.3: Callers, conformance, changelog

**Files:**
- Modify the adapter, `test` module and conformance files listed in dispatch C.

- [ ] **Step 1: Run the nested and test-module scoped commands first** to list what now fails. Expected: failures where a consumer route takes a reference.
- [ ] **Step 2: Fix each failing scenario.**
  - If the scenario is about consumer routes, add `httpsec.WithSessionBearerRequests(httpsec.RequestWithPathPrefix("<its prefix>"))`.
  - In each adapter's `TestSessionReferenceBearer`, add a row asserting the default refusal.
- [ ] **Step 3: Update `CHANGELOG.md`.** Under `## [Unreleased]`, add a `### BREAKING` entry giving the default, the sentinel, the migration line and the rollback. Update the README's session-bearer section.
- [ ] **Step 4: Verify.** Run every scoped command in `tasks.md`. Expected: all pass.
- [ ] **Step 5: Commit:** `test: session-bearer callers name the requests they use`.

### Task 7.1–7.2: Gate

- [ ] **Step 1:** The main session runs `make check` and `make spec-check`. Expected: exit 0.
- [ ] **Step 2:** Whole-branch review (Opus) against every requirement of the delta spec.
