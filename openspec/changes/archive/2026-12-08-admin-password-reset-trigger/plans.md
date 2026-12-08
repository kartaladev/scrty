# Admin Password Reset Trigger Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** a super administrator triggers a user's reset or invitation by id through `POST <admin>/users/{id}/password-reset` and learns which was queued. It is refused for 24 h after an email change, of which the old address was told, and bounded by its own budgets and its own token purpose.

**Architecture:**
- The stores record `email_changed_at`; `identity.Details` carries it.
- `admin.Users.Update` calls an email-change notifier after commit.
- `passwordreset.Resets.Trigger`: actor, load, refuse, charge actor then target, issue (`password-reset-admin` or invitation), queue through the existing non-blocking sender, revoke if the queue refuses.
- The route runs the `admin-endpoints` order, then `Users.CheckTarget`, then `Trigger`, and answers 202.

**Tech Stack:** Go 1.27; `authenticate/passwordreset`, `admin`, `identity`, `notify`; the three stores with goose migrations in `store/migrate/identity`; `ratelimit.Charger`; `httpsec` and prblmsec.

**Spec:**
- `openspec/changes/admin-password-reset-trigger/specs/`: password-reset, admin-endpoints, security-administration, identity-model, default-identity-store, schema-migrations.
- `design.md`: D1–D6 and the Decided list.

## Global Constraints

- **Refusal order:** `inactive`, `email-recently-changed`, `no-verified-email`, `refused-by-check`; first match wins. Unknown user: `identity.ErrUserNotFound`. No actor: `admin.ErrNoActor`, before anything is loaded.
- **Cool-down on every path (D7):** `Request` (silent), `Invite` (reason `email-recently-changed`) and `Trigger` judge it alike; one switch.
- **Cool-down:** 24h default (`WithEmailChangeCooldown`, positive only) or `WithoutEmailChangeCooldown()`; both given is `ErrConfig`. Refused when `now - EmailChangedAt < cooldown`, `now` from the `Resets` clock. Zero `EmailChangedAt` never blocks.
- **Budgets:** `WithTriggerActorLimit(charger, window)` 30/h, charged first; `WithTriggerTargetLimit(charger, window)` 3/h. Keys `admin-trigger-actor:<id>`, `admin-trigger-target:<id>`. `Charge` only, never `Refund`. Nil charger, window below 1 s, or a charger whose `Policy()` window differs is `ErrConfig`.
- **Redeem:** a link issued before the user's last email change is refused, as one issued before the last password change is. Charger error: `ErrTriggerUnavailable`. Retry time = window.
- **Token purpose:** `password-reset-admin`, reset lifetime, redeemed like `password-reset`; expiry task `password-reset-admin-tokens`. `Request`'s `IssueWithin` never counts it.
- **Queueing:** `Send` error (`notify.ErrQueueFull`, or a synchronous sender's failure) revokes the token and returns `ErrTriggerUnavailable` wrapping it; the error text never carries the sender's text, `errors.Is` reaches both. Failures after queueing are the sender's to log.
- **Loader contract:** a loaded user with an empty username is a contract violation (logged, error returned), as in `Request` and `Redeem`.
- **Response:** 202 `{"queued":"reset"|"invitation","expires_at":"<RFC 3339>"}`, never a link. 409 `admin-reset-refused` with `reason`; 429 `admin-reset-limited` with `Retry-After`; 503 `admin-reset-unavailable`.
- **Email change time:** stamped only on a change beyond letter case (compared `COALESCE(lower(email), '')`, so adding or removing an email counts), by admin update and import; a create leaves it null. The shipped stores write no email through the identity port, so that path records nothing.
- **Notice:** only `Users.Update`; previous address from the record read at the caller's version; changed unless the two differ only in ASCII letter case (`ascii.EqualFold`; the stores' stamp and keep-verification rule use the same ASCII fold); runs after the rename's session revocation; detached and bounded like the changed-password notice; fail-open, logged at Error without addresses (`email-change-notifier`, `-timeout`, `-panicked`).
- **Migration:** `20261205000000_email_changed_at.sql`, after `20261203000000`; nullable, no default; Down `DROP COLUMN IF EXISTS`.
- Test-first. Git is the main session's job. Prerequisite: `admin-endpoints` archived.

## Review Focus

1. **An email changed exactly 24h ago, to the nanosecond.** Expected: allowed, the comparison is strict `<`. Row in 3.3.
2. **The same address re-sent in a PATCH.** Expected: no stamp, no notice, no cool-down. Rows in 1.3 and 2.1.
3. **An email removed (set to empty) by an admin.** Expected: notifier called with `previous`, time stamped; the trigger then refuses `email-recently-changed` (cool-down first). Rows in 1.3, 2.1 and 3.3.
4. **A trigger while the user is locked out by failed sign-ins.** Expected: queued; lockout is cleared at redeem (existing behaviour). Row in 3.2.
5. **Two admins trigger the same user at once, at the budget's edge.** Expected: exactly the budget queues, never more. Row in 3.4, under `-race`.

---

### Task 1 (tasks 1.1–1.4): the email change time

**Files:** `identity/details.go`; `store/migrate/identity/20261205000000_email_changed_at.sql`; `internal/pgschema` (column and the stamp expression); `store/sqlstore` user writes and loads; then `store/pgxstore`, `store/gormstore` as two parallel lanes; tests in `identity`, `test` (migrations), `test/admin` (conformance), `test/sqlstore`.

**Interfaces (produces):** `identity.Details.EmailChangedAt time.Time` (zero = unknown).

- [ ] **Step 1: Write the tests:** `TestDetailsEmailChangedAtZeroIsUnknown`; `TestIdentityMigration_EmailChangedAt` and the column row in `TestIdentityMigrations_Schema` (column after Up, existing rows null, gone after Down); conformance cases `Users/EmailChangedAt` and `Import/ImportEmailChangedAt` ("email change stamps", "letter case does not stamp", "create leaves zero", "email added stamps", Review Focus 2 and 3); `TestIdentityStore_EmailChangedAt` pinning every load path, import stamping, and that an identity-port email records nothing; a rollback-bound case for the new migration.
- [ ] **Step 2: Run** `go test -run TestDetailsEmailChangedAt ./identity/` and `(cd test && go test -count=1 -run 'TestIdentityMigrations_Schema|TestIdentityQueriesMatchSchema|TestAdminConformance|TestIdentityStore_EmailChangedAt' . ./sqlstore/...)`. Expect FAIL on assertions.
- [ ] **Step 3: Implement** in `internal/pgschema` and sqlstore: `email_changed_at = CASE WHEN COALESCE(lower(email), '') <> COALESCE(lower(new), '') THEN <store clock now> ELSE email_changed_at END`; never the database's `now()`.
- [ ] **Step 4: Run** the same commands. Expect PASS. Then dispatch 1.4 for pgxstore and gormstore with the same runs in `./pgxstore/...` and `./gormstore/...`.
- [ ] **Step 5: Hand back to commit:** `feat(store): record when a user's email changed`.

### Task 2 (tasks 2.1, 2.2): the email-change notice

**Files:** `admin/users.go`, `admin/users_options.go`, `admin/users_test.go`; `authenticate/passwordreset/notify.go`, `options.go` and tests.

**Interfaces (produces):**
- `type EmailChangeNotifier func(ctx context.Context, user identity.UserID, previous string, changedAt time.Time) error`
- `func WithEmailChangeNotice(n EmailChangeNotifier) UsersOption`; `func (u *Users) SendsEmailChangeNotice() bool`
- `func (r *Resets) EmailChangeNotifier() admin.EmailChangeNotifier`; `func WithEmailChangeNoticeRenderer(renderer NoticeRenderer) Option`

- [ ] **Step 1: Write the tests:** `TestUsersEmailChangeNotice` (table): changed; case only; same address; from no email; to empty (Review Focus 3); `ſ` versus `s` (a change); fails; hangs past the bound (`-timeout` reason); panics; caller cancels after commit (still called); revocation runs first and its failure does not suppress the notice; stale version, store error, not found and rolled-back audit (not called); audit and notice together; import changes the email (not called); no notifier. `TestEmailChangeNotifierRendersAndSends`: recipient forced to `previous`, consumer renderer used.
- [ ] **Step 2: Run** `go test -run TestUsersEmailChangeNotice ./admin/` and `go test -run TestEmailChangeNotifier ./authenticate/passwordreset/`. Expect FAIL.
- [ ] **Step 3: Implement.** Detach with `detach.Bounded` and the changed-password notice's bound; recover a panic and log it.
- [ ] **Step 4: Run** the same commands. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(admin): tell the previous address of an email change`.

### Task 3 (tasks 3.1–3.4): `Trigger`

**Files:** `authenticate/passwordreset/trigger.go`, `trigger_test.go`, `passwordreset.go` (third token set), `redeem.go`, `expiry.go`, `options.go`.

**Interfaces (produces):**
- `const PurposeAdminReset = "password-reset-admin"`
- `func (r *Resets) Trigger(ctx context.Context, user identity.UserID) (TriggerOutcome, error)`
- `type TriggerOutcome struct { Kind TriggerKind; ExpiresAt time.Time }`; `TriggerReset`, `TriggerInvitation` with `String()` `"reset"`, `"invitation"`
- `ErrTriggerNotAllowed` with reasons `ReasonInactive`, `ReasonEmailRecentlyChanged`, `ReasonNoVerifiedEmail`, `ReasonRefusedByCheck` (`errors.As` target `*TriggerRefusal{Reason string}`)
- `ErrTriggerLimited` (`*TriggerLimited{RetryAfter time.Duration}`), `ErrTriggerUnavailable`
- `WithEmailChangeCooldown`, `WithoutEmailChangeCooldown`, `WithTriggerActorLimit`, `WithTriggerTargetLimit`

- [ ] **Step 1 (3.1): Write** rows in the existing tables (`table-test`): `TestRedeem` "administrator-triggered purpose redeems like a reset"; `TestExpiryTasks` (three tasks; admin-purpose tokens removed by their own task); `TestRequest` "administrator-triggered tokens do not spend the user's own issuance limit". **Run** `go test -run 'TestRedeem$|TestExpiryTasks|TestRequest$' ./authenticate/passwordreset/` (FAIL); **implement** the third token set; **run** (PASS).
- [ ] **Step 2 (3.2): Write** `TestTrigger` (table) per `tasks.md` 3.2, plus Review Focus 4, an empty username, a token-store failure at issue (plain error, nothing sent), a renderer redirecting `To` (still the user's address), and a sender error quoting the address (absent from the returned error). **Run** `go test -run 'TestTrigger$' ./authenticate/passwordreset/` (FAIL). **Implement** the D1 steps. **Run** (PASS).
- [ ] **Step 3 (3.3): Write** `TestTriggerCooldown` per 3.3, plus Review Focus 1 and 3. **Run** (FAIL), **implement**, **run** (PASS).
- [ ] **Step 4 (3.4): Write** `TestTriggerBudgets` per 3.4, plus Review Focus 5. **Run** `go test -race -run TestTriggerBudgets ./authenticate/passwordreset/` (FAIL), **implement**, **run** (PASS).
- [ ] **Step 5 (3.5): Write** `TestCR_EmailChangeCooldownHoldsOnEveryIssuingPath` (table) per `tasks.md` 3.5. **Run** it (FAIL: Request and Invite mail a link). **Implement** the shared cool-down judgement (`emailRecentlyChanged`) in `Request` before its checks (silent refusal, Debug log with neither the address nor the user reference) and in `loadInvitee`'s refusals (`ErrInvitationNotAllowed`, reason `ReasonEmailRecentlyChanged`). **Run** (PASS).
- [ ] **Step 6: Hand back to commit** after each step's green: `feat(passwordreset): administrator-triggered reset`.

### Task 4 (tasks 4.1–4.3): the route

**Files:** `httpsec/admin_password_reset.go` and test; `httpsec/errors.go` (status rows); `httpsec/prblmsec` (types); `event/event.go`; `test/admin_endpoints_adapters_test.go`.

**Interfaces:**
- Consumes: `Resets.Trigger`, the `Trigger*` errors, `Users.CheckTarget`, `Users.SendsEmailChangeNotice`, the `admin-endpoints` gate.
- Produces: `func WithAdminPasswordReset(resets *passwordreset.Resets) AdminOption`; `const OperationAdminUsersPasswordReset = "scrty.admin.users.password-reset"`; `event.AdminPasswordResetTriggered`.

- [ ] **Step 1: Write** `TestAdminPasswordReset` (table): every spec scenario; non-super 403; self 403; unknown 404; each 409 reason; 429 with `Retry-After`; queue full 503; non-empty body 422; construction refusals (no notifier; provider chain without decided grant revocation). `TestAdminPasswordResetEvent` (table): queued; each refusal cause. Rows in `TestAdminProblemTypes`.
- [ ] **Step 2: Run** `go test -run 'TestAdminPasswordReset' ./httpsec/` and `(cd httpsec/prblmsec && go test -run TestAdminProblemTypes ./...)`. Expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same, then add the route to `TestAdminEndpointsAdapters` and run `(cd test && go test -race -count=1 -run TestAdminEndpointsAdapters .)`. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(httpsec): admin password reset trigger route`.

### Task 5 (task 5.1): documentation

- [ ] **Step 1: Write** the godoc per 5.1 and `ExampleWithAdminPasswordReset` with the notifier wired.
- [ ] **Step 2: Run** `go test -run Example ./authenticate/passwordreset/ ./httpsec/` and `go vet ./authenticate/passwordreset/... ./httpsec/... ./admin/...`. Expect PASS.
- [ ] **Step 3: Hand back to commit:** `docs: admin password reset trigger`.

### Task 6 (task 6.1): integration gate (main session)

- [ ] **Step 1: Run** every scoped command in `tasks.md`, then `make check` and `make spec-check`. Expect PASS, with the output read after the last edit.
