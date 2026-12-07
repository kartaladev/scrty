# Admin Endpoints Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** opt-in `EnableAdminEndpoints` serves user, role and assignment administration over HTTP from scrty's chain, to super administrators only, with authentication, the fixed check order, conditional writes, strict bodies, a list budget, events and optional in-transaction audit, identically on net/http, gin and fiber.

**Architecture:**
- One admin feature in `httpsec` declares `MatchTemplate` built-ins (from `nested-endpoint-paths`) and runs at the session-management slot (`OrderSessionRenewal - 1`), inside every gate and before the authorization stage.
- Each request passes the D4 order; the store's write guards (`admin-write-guards`) judge `super-actor` and `self` again inside the write.
- `admin` gains Decision E, `WithAuditRequired`, `WithAuditTimeout` and the `AuditInTx` port; the three stores implement the port; `event` gains `Operation` and `AdminAccessDenied`.

**Tech Stack:** Go 1.27; `httpsec` and its gin, fiber and prblmsec modules; `admin`; `event`; `ratelimit`; sqlstore, pgxstore, gormstore; PostgreSQL via testcontainers.

**Spec:**
- `openspec/changes/admin-endpoints/specs/`: admin-endpoints, security-administration, http-error-propagation, problem-details-rendering.
- `design.md`: D1–D13, the Decided list and the failure table.

## Global Constraints

- **Default off.** Prefix `/admin` under the base path (`WithAdminPrefix`). Operation ids `scrty.admin.<resource>.<op>` per D2's table.
- **Callers:** cookie session (CSRF and framing headers required); `FromProvider` token with credential kind `factor.AccessToken`, bound, scope `scrty:admin`; session bearer and signed session bearer only with `WithAdminSessionBearer()` and never on a confining chain. `FromIssuer`/`FromIntrospection`, API key, Basic, none: 401.
- **Super only:** active role non-blank after `strings.TrimSpace` with `SuperRole`; refusal is `admin.EscalationError{Rule: admin.RuleSuperActor}` → 403 `admin-escalation`.
- **Added requirement:** `WithAdminOperation(operationID string, requirement authorize.Requirement)`, judged after the super check with the chain's authorizer published to the context when `EnableAuthorization` is on. Denial 403 (rule `requirement`); `ErrAuthenticationRequired` 401; other errors 500, no event.
- **Recency:** `WithAdminRecency(d)`, 15 min, at least 1 s. Stale cookie: 403 `reauthentication-required`. Stale or missing `auth_time`: 401 `insufficient_user_authentication` with `max_age`.
- **Order (D4):** canonicalisation (400), method (405), authentication and scope, gates, super, added requirement, CSRF, recency, list budget, body (415, 413, 400, 422), `If-Match` (428, 400), store `super-actor`/`self` (403), existence (404) and version (412), last holder (409), write. The body is never read before the super check.
- **`If-Match`:** strong only; `*` or missing 428; weak 412; non-decimal or int64 overflow 400; a list matches any strong tag. `ETag: "<version>"` on reads and successful writes.
- **Bodies:** `application/json` (parameters allowed); BOM, non-object, trailing data 400; unknown, forbidden, duplicated or mistyped field 422 naming the field, never the value; 64 KiB default (`WithAdminBodyLimit`), 413. Role names containing `/` 422 at create. `?force=` must be `true` or `false`, else 422.
- **List budget:** `WithAdminListLimiter(charger, window)`, in-memory 60/min default, keyed by actor id, `Charge` only; spent 429 with `Retry-After` = window; charger error 503; `WithoutAdminListLimit()` turns it off.
- **DELETE user** always deactivates first, then deletes with the returned version.
- **Audit:** `AuditInTx.InAuditedTx(ctx, fn func(ctx context.Context) error) error`, READ COMMITTED; `admin.WithAuditTimeout(d)` 5 s default, at least 1 s; events after commit only.
- **Every admin response:** `Cache-Control: no-store`.
- **Construction refusals:** every D13 item, each `ErrConfig`.
- Test-first; the red step fails on an assertion. Git is the main session's job. Prerequisites: `admin-write-guards` and `nested-endpoint-paths` archived.

## Review Focus

1. **`If-Match: "3", W/"3"` on a record at version 3.** Expected: matches (the strong tag in the list). Row in 4.4.
2. **A JSON body whose duplicate key differs only in letter case (`{"name":1,"Name":2}`).** Expected: 422 naming `Name` as unknown, since keys are matched exactly. Row in 4.4.
3. **A PATCH with an empty object `{}`.** Expected: 200, nothing changed, the version unchanged, the current `ETag` returned. Row in 5.2.
4. **`DELETE users/{id}` for an already inactive user whose revocation now succeeds.** Expected: revocations re-run, then deleted; one user-deleted event, no archived event. Row in 5.3.
5. **The super check on a principal whose `ActiveRole` is set but `SuperRole` false, behind `WithAdminSessionBearer`.** Expected: 403 like any other caller; the bearer opt-in never widens. Row in 4.3.

---

### Task 1 (tasks 1.1–1.5): service, store and event changes

**Files:** `admin/users.go` (Decision E), `admin/audit.go` (new), `admin/*_options.go`, `admin/ports.go`; `store/sqlstore` (then pgxstore, gormstore as parallel lanes) caller-transaction support; `test/admin` conformance cases; `event/event.go`.

**Interfaces (produces):**
- `type AuditInTx interface{ InAuditedTx(ctx context.Context, fn func(ctx context.Context) error) error }`
- `func WithAuditRequired() UsersOption` (and the `Roles`/`Assignments` equivalents); `func WithAuditTimeout(d time.Duration) …Option`; `(*Users).AuditRequired() bool` and the same on `Roles`, `Assignments`, for D13.
- `event.Event.Operation string`; `event.AdminAccessDenied`.

- [ ] **Step 1 (1.1): Write** `TestUsers_DeactivateRepeatRevokes`; **run** `go test -run TestUsers_Deactivate ./admin/` (FAIL); **implement**; **run** (PASS).
- [ ] **Step 2 (1.2): Write** `TestAuditRequired` per 1.2; **run** `go test -run TestAuditRequired ./admin/` (FAIL); **implement** with `context.WithTimeout` around the sink and a recovered panic counted as a failure; **run** (PASS).
- [ ] **Step 3 (1.3–1.4): Write** the two conformance cases; **run** `(cd test && go test -race -count=1 -run TestAdminConformance ./sqlstore/...)` (FAIL); **implement** `InAuditedTx` through the store's caller-transaction support; **run** (PASS); dispatch the pgxstore and gormstore lanes.
- [ ] **Step 4 (1.5): Write** `TestEventOperationField`, extend `TestNames`; **run** (FAIL); **implement**; **run** (PASS).
- [ ] **Step 5: Hand back to commit** per step: `feat(admin): repeat deactivation revokes`, `feat(admin): required in-transaction audit`, `feat(store): audited transactions`, `feat(event): operation field and admin access denied`.

### Task 2 (tasks 2.1, 2.2): status rows and problem types

**Files:** `httpsec/errors.go`, `httpsec/admin_errors.go` (new, exported sentinels, decided 2026-12-07), `httpsec/prblmsec` types and tests.

**Interfaces (produces):** `ErrAdminPreconditionRequired`, `ErrAdminFieldRefused`, `ErrAdminMalformed`, `ErrAdminBodyTooLarge`, `ErrAdminMediaType`, `ErrAdminListThrottled`; prblmsec sub-types per both problem-details requirements.

- [ ] **Step 1: Write** `TestStatusForAdminErrors` and `TestAdminProblemTypes` per 2.1 and 2.2.
- [ ] **Step 2: Run** `go test -run TestStatusForAdminErrors ./httpsec/` and `(cd httpsec/prblmsec && go test -run TestAdminProblemTypes ./...)`. Expect FAIL.
- [ ] **Step 3: Implement**, with `ErrAdminListThrottled` placed before `ratelimit.ErrThrottled`.
- [ ] **Step 4: Run** the same. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): admin status rows and problem types`.

### Task 3 (tasks 3.1–3.3): the option, construction checks and slot

**Files:** `httpsec/admin.go`, `httpsec/admin_options.go`, `httpsec/admin_construction.go`, `httpsec/endpoints.go`, `httpsec/chain.go` (`collectEndpoints`), tests.

**Interfaces (produces):**
- `func EnableAdminEndpoints(deps AdminDeps, opts ...AdminOption) Option`; `type AdminDeps struct{ Users *admin.Users; Roles *admin.Roles; Assignments *admin.Assignments }`; `type AdminOption func(*adminConfig) error`
- the options named in 3.1; `const OperationAdmin…` per D2's table.

- [ ] **Step 1: Write** `TestAdminEndpointsListed`, `TestAdminEndpointsConstruction` (every row in 3.2) and `TestAdminRoutesBeforeRules`, `TestAdminRoutesInsideGates`.
- [ ] **Step 2: Run** `go test -run 'TestAdminEndpointsListed|TestAdminEndpointsConstruction|TestAdminRoutesBeforeRules|TestAdminRoutesInsideGates' ./httpsec/`. Expect FAIL.
- [ ] **Step 3: Implement**, registering the interceptor at `OrderSessionRenewal - 1` and the `no-store` marker as session management does.
- [ ] **Step 4: Run** the same. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): admin endpoints option and construction checks`.

### Task 4 (tasks 4.1–4.5): callers, super check, helpers and order

**Files:** `httpsec/admin_gate.go`, `httpsec/admin_request.go` (`If-Match`, decoder, body limit, budget, `force`), tests.

**Interfaces (produces):**
- `func parseIfMatch(header string, current int64) error` → nil, `ErrAdminPreconditionRequired`, `ErrAdminMalformed`, or `admin.ErrStaleUpdate`.
- `func decodeAdminBody(ex *Exchange, limit int64, dst any, allowed []string) error`
- `func (a *adminFeature) chargeList(ex *Exchange) error`

- [ ] **Step 1 (4.1–4.3): Write** `TestAdminCallerGate`, `TestAdminTokenScope`, `TestAdminRecency`, `TestAdminSuperOnly` per tasks, with Review Focus 5; **run** (FAIL); **implement**; **run** (PASS).
- [ ] **Step 2 (4.4): Write** `TestAdminRequestHelpers` per 4.4, with Review Focus 1 and 2; **run** (FAIL); **implement** (`json.Decoder` with `DisallowUnknownFields` is not enough for duplicates: scan tokens and track keys); **run** (PASS).
- [ ] **Step 3 (4.5): Write** `TestAdminCheckOrder`; **run** (FAIL where the order is wrong); **fix**; **run** (PASS).
- [ ] **Step 4: Run** `go test -run 'TestAdminCallerGate|TestAdminTokenScope|TestAdminRecency|TestAdminSuperOnly|TestAdminRequestHelpers|TestAdminCheckOrder' ./httpsec/`. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): admin caller gate, super check and request rules`.

### Task 5 (tasks 5.1–5.3): user routes

**Files:** `httpsec/admin_users.go`, `httpsec/admin_users_test.go`.

- [ ] **Step 1: Write** `TestAdminUsersList`, `TestAdminUsersCreate`, `TestAdminUsersGet`, `TestAdminUsersUpdate` (with Review Focus 3) and `TestAdminUsersLifecycle` (with Review Focus 4 and the concurrent-write row).
- [ ] **Step 2: Run** `go test -run 'TestAdminUsers' ./httpsec/`. Expect FAIL.
- [ ] **Step 3: Implement** against `admin.Users`; DELETE calls `Deactivate(id, ifMatch)` then `Delete(id, returnedVersion)`.
- [ ] **Step 4: Run** the same. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): admin user routes`.

### Task 6 (tasks 6.1, 6.2): role and assignment routes

**Files:** `httpsec/admin_roles.go`, `httpsec/admin_assignments.go`, tests.

- [ ] **Step 1: Write** `TestAdminRoles` and `TestAdminAssignments` per 6.1 and 6.2.
- [ ] **Step 2: Run** `go test -run 'TestAdminRoles|TestAdminAssignments' ./httpsec/`. Expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): admin role and assignment routes`.

### Task 7 (tasks 7.1, 7.2): events and audit

- [ ] **Step 1: Write** `TestAdminAccessDeniedEvent` (one row per rule, `Operation` set, no username or value) and `TestAdminAuditRequired`.
- [ ] **Step 2: Run** `go test -run 'TestAdminAccessDeniedEvent|TestAdminAuditRequired' ./httpsec/`. Expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): admin events and required audit`.

### Task 8 (tasks 8.1, 8.2): adapters and the shared limiter question

**Files:** `test/admin_endpoints_adapters_test.go`; `httpsec/two_chains_limiter_test.go`.

- [ ] **Step 1: Write** `TestAdminEndpointsAdapters` per 8.1 (sqlstore with guards; net/http, gin, fiber; status, headers including `no-store`, body compared).
- [ ] **Step 2: Run** `(cd test && go test -race -count=1 -run TestAdminEndpointsAdapters .)`. Expect PASS; any adapter difference is a finding, fixed with that row as its red step.
- [ ] **Step 3: Write and run** `TestTwoChainsShareLimiterFactory` (UNREPRODUCED until run). Report whether counters merge; the main session records the result in design.md.
- [ ] **Step 4: Hand back to commit:** `test: admin endpoints on every adapter`.

### Task 9 (task 9.1): documentation

- [ ] **Step 1: Write** the README and package-doc changes and godoc listed in 9.1, `ExampleEnableAdminEndpoints` and `ExampleEnableAdminEndpoints_isolated`.
- [ ] **Step 2: Run** `go test -run Example ./httpsec/ ./admin/` and `go vet ./httpsec/... ./admin/...`. Expect PASS.
- [ ] **Step 3: Hand back to commit:** `docs: admin endpoints`.

### Task 10 (task 10.1): integration gate (main session)

- [ ] **Step 1: Run** every scoped command in `tasks.md`, then `make check` and `make spec-check`. Expect PASS, with the output read after the last edit.
