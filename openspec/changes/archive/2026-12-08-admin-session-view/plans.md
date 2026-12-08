# Admin Session View Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** opt-in `GET <admin>/users/{id}/sessions` lists any user's sign-ins to a super administrator, charged to their list budget, and records each listing. Nothing ends another user's sign-in.

**Architecture:**
- An `AdminOption` adds one `MatchTemplate` built-in to the admin feature from `admin-endpoints`.
- It runs the `admin-endpoints` order up to the list budget, then `Users.CheckTarget` (super actor, existence, self), then `session.Sessions.ListSignIns(ctx, id, nil)`.
- It writes through the self-service sign-in document builder with `current` left out, or through the consumer's responder.

**Tech Stack:** Go 1.27; `httpsec`; `session`; `event`; `admin`.

**Spec:**
- `openspec/changes/admin-session-view/specs/admin-endpoints/spec.md`
- `design.md`: D1–D4 and S1.

## Global Constraints

- The operation id is `scrty.admin.sessions.list`. Super administrators only (`admin-endpoints` D5). No recency check. The path is `OtherMethodsRefused`.
- The body is `{"sessions":[{handle, created_at, last_used_at, first_factor, pending, client_ip, user_agent}]}`, sorted by `last_used_at` descending. `client_ip` and `user_agent` are present and empty when not collected, exactly as self-service writes them. Never `current`, never a session id. `Cache-Control: no-store` on every answer comes from `admin-endpoints`.
- `ErrListUnavailable` gives 503. Other store errors give 500.
- `CheckTarget` gives 403 `super-actor`, 404 unknown and 403 `self`. Every 403 emits `AdminAccessDenied` with its rule.
- The list budget is the `admin-endpoints` one: 429 with `Retry-After` when spent, 503 when it cannot decide.
- `event.SessionsListedByAdmin = "scrty_sessions_listed_by_admin"` carries `Actor` and `Target`, and never a handle, IP, user agent or count.
- `WithAdminSessionListResponder(fn func(ex *Exchange, user identity.UserID, list []session.SignIn) error)`: nil is `ErrConfig`.
- Test-first. Git is the main session's job. Prerequisite: `admin-endpoints` archived.

## Review Focus

1. **A user with no sign-ins.** Expected: 200 with `{"sessions":[]}`, never `null`, and one event. Row in 1.2.
2. **A refused listing (403, 404, 429).** Expected: `no-store` on the refusal too. Row in 1.3.
3. **`HEAD` on the route.** Expected: as for other admin GET built-ins under `OtherMethodsRefused`, 405 with `Allow: GET`, no event (corrected 2026-12-08 to the behaviour the admin routes already pin). Row in 1.1.
4. **A user agent with invalid UTF-8 or control characters stored before cleaning existed.** Expected: JSON-escaped and valid. Row in 1.2.
5. **A listing whose event sink panics.** Expected: 200, the panic recovered and logged. Row in 2.1.

---

### Task 1 (tasks 1.1–1.3): the route

**Files:**
- Create: `httpsec/admin_sessions.go`, `httpsec/admin_sessions_test.go`.
- Modify: `httpsec/admin_options.go`, `httpsec/endpoints.go` (operation id), `httpsec/session_management.go`: extract `signInDocuments(list []session.SignIn, withCurrent bool) []signInDocument` (`SignIn.Current` already carries the marker) with no behaviour change, so `TestSessionManagement` stays green.

**Interfaces:**
- Consumes (from `admin-endpoints`): the admin interceptor's gate, the list-budget charge (`chargeList`), `AdminDeps.Users.CheckTarget`, the refusal path that emits `AdminAccessDenied` (`storeRefusal`).
- Produces: `func WithAdminSessionView(sessions *session.Sessions) AdminOption`; `func WithAdminSessionListResponder(fn AdminSessionListResponder) AdminOption`; `type AdminSessionListResponder func(ex *Exchange, user identity.UserID, list []session.SignIn) error`; `const OperationAdminSessionsList = "scrty.admin.sessions.list"`.

- [ ] **Step 1: Write the tests.**
  - `TestAdminSessionViewDeclared`: listed in `Chain.Endpoints()` with `MatchTemplate`; nil sessions and nil responder give `ErrConfig`; not opted in, the request reaches the consumer's handler.
  - `TestAdminSessionViewMethods`: DELETE gives 405 and no sign-in ends; Review Focus 3.
  - `TestAdminSessionViewResponse` (table): two sign-ins, ordered, no `current`, no id; metadata not collected (empty strings); list unavailable 503; store error 500; consumer responder receives `ada`'s id and her list; consumer responder fails, 500; Review Focus 1 and 4.
  - `TestAdminSessionViewTarget` (table): non-super 403; demoted since the HTTP check 403; unknown 404; self 403; budget spent 429; budget undecidable 503. Each 403 asserts `AdminAccessDenied` with `super-actor` or `self`. Review Focus 2.
- [ ] **Step 2: Run** `go test -run 'TestAdminSessionView|TestSessionManagement' -count=1 ./httpsec/`. Expect the new tests to FAIL on assertions and `TestSessionManagement` to stay green.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same command. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): admin view of a user's sign-ins`.

### Task 2 (task 2.1): the event

**Files:** `event/event.go`, `httpsec/admin_sessions.go`, and tests.

- [ ] **Step 1: Write `TestAdminSessionViewEvent`.** One event per success with `Actor` and `Target`; no handle, IP or user agent anywhere in the event; Review Focus 5. Extend the `event` name-listing test.
- [ ] **Step 2: Run** `go test -run 'TestAdminSessionViewEvent|TestNames' ./httpsec/ ./event/`. Expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same command. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(event): sessions listed by administrator`.

### Task 3 (tasks 3.1, 3.2): adapters and documentation

- [ ] **Step 1: Add the route to `TestAdminEndpointsAdapters`, and write `ExampleWithAdminSessionView`** with `// Output:` listing the operation id. Godoc per 3.2: the default, the fields shown, the responder's duty to keep ids out, the accepted ASVS 7.4.5 gap.
- [ ] **Step 2: Run** `(cd test && go test -race -count=1 -run TestAdminEndpointsAdapters .)` and `go test -run Example ./httpsec/`. Expect FAIL, then PASS.
- [ ] **Step 3: Hand back to commit:** `test,docs: admin session view`.

### Task 4 (task 4.1): integration gate (main session)

- [ ] **Step 1: Run** every scoped command in `tasks.md`, then `make check` and `make spec-check`. Expect PASS, with the output read after the last edit.
