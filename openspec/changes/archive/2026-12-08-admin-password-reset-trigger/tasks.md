# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Doubles come from `use-mockgen`. PostgreSQL comes from `use-testcontainers`. Each task states how completion is verified.

**Prerequisites.**
- `admin-endpoints` is archived.
- Every decision in design.md is settled (2026-12-06).

**Scoped verification** (`test-scope.md`):

- root (dependents found with `go list`): `go test -race -count=1 ./identity/... ./admin/... ./authenticate/... ./authorize/... ./event/... ./httpsec/... ./internal/... ./notify/... ./oidcprovider/... ./policy/... ./recovery/... ./session/... ./store/... ./token/...`
- nested modules:
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
- test module (needs Docker): `(cd test && go test -race -count=1 ./...)`. The identity type change reaches nearly every package there, so the whole module is the scoped set.
- Every PostgreSQL-backed run covers the oldest and newest supported versions, as the store suites already do.
- `go vet` and `gofmt -l` over the touched packages.

## 1. The email change time

- [x] 1.1 Add `identity.Details.EmailChangedAt`, with godoc: zero means unknown.
  - Red: `TestDetailsEmailChangedAtZeroIsUnknown`.
  - Verified by `go test -run TestDetailsEmailChangedAt ./identity/`.
- [x] 1.2 Add the migration `20261205000000_email_changed_at.sql`, ordered after `20261203000000`: a nullable column with no default, and a Down that drops it with `IF EXISTS`.
  - Red: the migration test asserts the column after Up with existing rows reading null, and its absence after Down (the `schema-migrations` scenarios).
  - Verified by `(cd test && go test -count=1 -run 'TestIdentityMigrations_Schema|TestIdentityQueriesMatchSchema' .)`.
- [x] 1.3 In sqlstore, stamp the column on every email change beyond letter case, adding and removing an email included (admin `UpdateUser`, import), and return it in `Details`. The identity port writes no email in the shipped stores; pin that it records nothing.
  - Red: new cases in the `test/admin` conformance suite, plus `TestIdentityStore_EmailChangedAt` in `test/sqlstore` for the identity-port and import paths, one per spec scenario.
  - Verified by `(cd test && go test -race -count=1 -run 'TestAdminConformance|TestIdentityStore_EmailChangedAt' ./sqlstore/...)`.
- [x] 1.4 Carry 1.3 over to pgxstore and gormstore. These are two lanes that can run in parallel.
  - Verified by the same run in `./pgxstore/...` and `./gormstore/...`.

## 2. The email-change notice

- [x] 2.1 Add `admin.EmailChangeNotifier`, `admin.WithEmailChangeNotice` (nil is `ErrConfig`) and `Users.SendsEmailChangeNotice()`. Call the notifier after a committed `Users.Update` change beyond ASCII letter case, after the rename's session revocation, with the previous address from the record read at the caller's version, detached and bounded like the changed-password notice. On failure, timeout or panic, log it without either address and keep the change. Import and the identity port never call it.
  - Red: `TestUsersEmailChangeNotice` (table): changed; case only; from no email; notifier fails; notifier hangs past the bound; notifier panics; caller cancels after commit (still called); import changes the email (not called); no notifier.
  - Verified by `go test -run TestUsersEmailChangeNotice ./admin/`.
- [x] 2.2 Add `passwordreset.Resets.EmailChangeNotifier()`, rendered by a replaceable renderer (`WithEmailChangeNoticeRenderer`) and sent through the sender to the previous address, forced as the recipient.
  - Red: `TestEmailChangeNotifierRendersAndSends`.
  - Verified by `go test -run TestEmailChangeNotifier ./authenticate/passwordreset/`.

## 3. `Trigger`

- [x] 3.1 Add the purpose `password-reset-admin` (D6): a third token set with the reset lifetime, accepted by redemption, and a third expiry task `password-reset-admin-tokens`.
  - Red, as rows of the existing tables (`table-test`): a `TestRedeem` row (a triggered token redeems; a magic-link token still refused), `TestExpiryTasks` rows (three tasks; expired admin-purpose tokens removed by their own task), and a `TestRequest` row that issues three admin-purpose tokens for a user and asserts a public `Request` still issues.
  - Verified by `go test -run 'TestRedeem$|TestExpiryTasks|TestRequest$' ./authenticate/passwordreset/`.
- [x] 3.2 Add `Trigger`, `TriggerOutcome`, `ErrTriggerNotAllowed` with reason constants, `ErrTriggerLimited` (carrying the retry time) and `ErrTriggerUnavailable`. Implement the D1 order: actor, load, refuse in the stated order, charge, issue, queue, revoke on a refused queue.
  - Red: `TestTrigger` (table) covers:
    - reset (purpose `password-reset-admin`); invitation;
    - no actor (nothing loaded);
    - inactive; unverified; inactive and unverified (inactive wins); unknown; check refused;
    - loader contract violations;
    - queue full, and a synchronous sender failing under `WithSynchronousDelivery`: `ErrTriggerUnavailable`, and the token is refused at redeem afterwards;
    - revocation after the queue refusal also fails (logged).
  - Verified by `go test -run 'TestTrigger$' ./authenticate/passwordreset/`.
- [x] 3.3 Add the cool-down: `WithEmailChangeCooldown` (zero or negative is `ErrConfig`) and `WithoutEmailChangeCooldown` (both given is `ErrConfig`), judged with the `Resets` clock, before the verification check.
  - Red: `TestTriggerCooldown` (table): an hour ago, verified; an hour ago, unverified (cool-down reason wins); exactly at the boundary; one minute past; unknown; the consumer's 72 h; off.
  - Verified by `go test -run TestTriggerCooldown ./authenticate/passwordreset/`.
- [x] 3.4 Add the budgets: `WithTriggerActorLimit(charger, window)` and `WithTriggerTargetLimit(charger, window)` (nil charger, window below one second, or a charger whose `Policy()` window differs is `ErrConfig`), Charge only, actor first, keys prefixed `admin-trigger-actor:` and `admin-trigger-target:`. A charger error is `ErrTriggerUnavailable`.
  - Red: `TestTriggerBudgets` (table):
    - target spent; actor spent (target not charged);
    - the public form flooded first;
    - one shared charger for both (counts separate);
    - charger error (nothing issued);
    - a concurrent burst at the limit under `-race` that asserts exactly the limit is queued.
  - Verified by `go test -race -run TestTriggerBudgets ./authenticate/passwordreset/`.

- [x] 3.5 Apply the cool-down (D7) to `Request` (silent refusal, Debug log with neither the address nor the user reference, as its other refusals) and `Invite` (`ErrInvitationNotAllowed`, reason `email-recently-changed`), with the same clock, rule and options as `Trigger`; godoc names the cost to the owner.
  - Red: `TestCR_EmailChangeCooldownHoldsOnEveryIssuingPath` (table): Request within the cool-down (nothing sent); Invite within it (refused with the reason, nothing sent); Trigger (409, control); after the cool-down (sent); cool-down off (sent); unknown change time (sent).
  - Verified by `go test -race -run 'TestCR_EmailChangeCooldownHoldsOnEveryIssuingPath|TestRequest$|TestInvite' ./authenticate/passwordreset/`.

## 4. The route

- [x] 4.1 Add `WithAdminPasswordReset(resets)`:
  - the template endpoint `scrty.admin.users.password-reset`;
  - the construction refusals: a nil `Resets`, no notifier, a provider chain whose `Resets` has not decided grant revocation, and a requirement naming the operation while the route is not served;
  - the super-role check from `admin-endpoints`, then `CheckTarget` (super actor, existence, self), then `Trigger`;
  - a 202 body `{"queued":…,"expires_at":…}` with no link;
  - status rows and prblmsec types for `ErrTriggerNotAllowed` (409, `admin-reset-refused` with a `reason` member), `ErrTriggerLimited` (429 with `Retry-After`, `admin-reset-limited`) and `ErrTriggerUnavailable` (503, `admin-reset-unavailable`).
  - Red: `TestAdminPasswordReset` (table): every spec scenario (including non-super 403, own account 403, unknown 404, queue full 503), and a non-empty body giving 422.
  - Verified by `go test -run TestAdminPasswordReset ./httpsec/` and `(cd httpsec/prblmsec && go test -run TestAdminProblemTypes ./...)`.
- [x] 4.2 Emit `AdminPasswordResetTriggered`: `Actor`, `Target`, `Factor` the kind, `Outcome` success; or for 409, 429 and 503, `Outcome` failure and `Cause` the reason word (`limited` for 429, `unavailable` for 503). No address.
  - Red: `TestAdminPasswordResetEvent` (table): queued; refused by each cause.
  - Verified by `go test -run TestAdminPasswordResetEvent ./httpsec/`.
- [x] 4.3 Add the route to the three-adapter route table from `admin-endpoints`.
  - Verified by `(cd test && go test -race -count=1 -run TestAdminEndpointsAdapters .)`.

## 5. Documentation

- [x] 5.1 Update the godoc for `Trigger` and every option, naming its default.
  - The `passwordreset` package doc: trigger versus request versus invite; 202 means queued, and a failure after queueing is only logged; budgets are per process by default.
  - The `admin` package doc: the notice.
  - An `Example` for wiring the route with the notifier.
  - Verified by `go test -run Example ./authenticate/passwordreset/ ./httpsec/` and `go vet`.

## 6. Integration

- [x] 6.1 Run the scoped verification in full, then `make check` and `make spec-check`. The main session reads the output.
  - Verified by both passing after the last code edit.

## Workflow follow-up

- Whole-branch review against every requirement in `specs/` before archive.
- When `enumeration-timing-equalization` is refreshed, add its requirement that `Trigger` stays in the foreground and outside per-user coalescing.
