# What a Rename Leaves Behind: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Lockout state follows the account across a rename, and an opt-in reservation keeps a
renamed-away username from another user while username-subject tokens naming it may still be valid.

**Architecture:** Lockout keys become namespaced text (`user:<id>`, `name:<identifier>`) in the
existing attempt and streak columns, derived once per attempt by `policy.Input.AttemptKey()` after
every password login resolves its identifier. Reservations are rows in a new identity-set table,
written by the store inside the rename's transaction and honoured by every username write.

**Tech Stack:** Go 1.27, PostgreSQL (pgx, database/sql, gorm stores), testcontainers, mockgen.

**Spec:** `openspec/changes/rename-lockout-and-reservation/` (`proposal.md`, `design.md`,
`specs/**`, `tasks.md`). This plan maps onto `tasks.md` task numbers; it adds no scope.

## Global Constraints

- Independent of `admin-user-rename-and-paging`: nothing here may change what that change ships;
  this change targets a later release.
- Key prefixes are exactly `user:` and `name:`; an identifier is stored after `name:` as typed,
  never case-folded (usernames stay exact).
- A refused password makes one `lockout.Store.RecordFailures` pair write, and the same sequence of
  lockout-store calls whether or not its identifier names an account (D5).
- Security events name no user; error text never contains a username, email or identifier.
- `WithUsernameReservation` and `WithImportUsernameReservation` are off by default; `d <= 0` is
  `ErrConfig` at construction.
- A reservation is live while `ReservedUntil` is strictly after the store's clock.
- Test-first for every task: the red step fails for the intended reason; a compile error is not red.
- Table tests use the project's `table-test` skill; mocks `use-mockgen`; containers
  `use-testcontainers`. The toy admin store needs `-tags admin_stub`.
- Agents never edit `openspec/`, never run `git checkout --`, `restore`, `reset --hard`, `stash`
  or `clean`, never read or cite the read-only reference snapshot, and commit only in their own worktree.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and carry no session
  link.

## Review Focus

1. **A known and an unknown identifier must stay indistinguishable at the login.** Same loads, same
   lockout reads, one `RecordFailures` pair write, the same call sequence, same refusal. Task P3 tests the call sequence; the Opus
   review of P3 checks the order of loads against D3.
2. **An identifier typed as `user:<someone's id>` must never reach that account's state.** It is
   stored as `name:user:<id>`. Tasks P2 (unit) and P3 (conformance) test it.
3. **A flow still recording bare usernames must fail loudly, not stop locking.** The view refuses a
   string of neither kind with `ErrInvalidAttemptKey`. Task P2 tests it.
4. **A creation racing the rename that releases its name must be refused in every interleaving.**
   Task P5's barrier race tests it on every SQL store.
5. **The upgrade must keep unknown identifiers' holds.** Task P4 tests it against a populated
   database, and the CHANGELOG (P7) gives the query to list held keys before upgrading.

---

## Lanes, waves and models

| Lane | Plan task (tasks.md) | Owns | Model (reason) |
|---|---|---|---|
| Z | P1 (0.1) | `test/httpsecconformance` (the two rename scenarios only) | Sonnet: two scenarios on today's API. |
| K1 | P2 (1.1–1.11) | `policy`, `policy/lockout`, the memory and SQL attempt stores' `RecordFailures`, `internal/pgschema/attempts.go`, every caller of the lockout API and attempt view (gopls references), `test/storetest` streak cases | Opus: an interface several modules compile against, and a refusal path. |
| K2 | P3 (2.1–2.9) | `authenticate`, `httpsec`, `httpsec/*sec`, `test/httpsecconformance` | Opus: security-relevant login ordering and timing. |
| M | P4 (3.1–3.3) | `store/migrate/securitystate`, its test in `test/`, the security-state inventory | Sonnet: one migration with a stated rewrite. |
| R1 | P5 (4.1–4.10) | `admin/ports.go`, `admin/records.go` (new type), `admin/users.go` and `admin/importer.go` call sites, `admin` mocks, `internal/pgschema/admin.go`, the three stores' `admin_users.go` and `identity.go`, `store/migrate/identity`, `test/admin`, `test/internal/adminfix`, identity-store tests | Opus: port change, transactions and a barrier race. |
| R2 | P6 (5.1–5.6) | the rest of `admin` (options, service, importer option, expiry task, examples) | Sonnet: option plumbing over P5's ports. |
| D | P7 (6.1–6.2) | `admin/records.go` (godoc), `CHANGELOG.md`, `README.md` | Sonnet: documentation. |
| I | P8 (7.1) | one new test file in `test/` | Sonnet: an integration test over landed APIs. |

**Waves.** Each lane runs in its own worktree branched from the tip of
`feat/rename-lockout-and-reservation` after the previous wave merged. The main session merges one
lane at a time and runs its scoped verification on the merged tree.

1. Z (P1). Its failing output is recorded; the scenarios are kept for P3.
2. K1, M and R1 in parallel.
3. K2 and R2 in parallel.
4. D, then I, then P9 (main session).

**Shared files.** `test/schema_inventory_test.go`: if it holds both migration sets, M and R1 each
edit only their set's hunk and the main session merges M first. Regenerated mocks are re-run with
`go generate` after a merge, never hand-merged.

**Reviewers:** Opus for K1, K2 and R1; Sonnet for Z, M, R2, D and I.

### Scoped verification

Every lane runs, from its worktree root, with `PKGS` set to the import paths its task lists:

```sh
MODS=". authenticate/passkey/webauthn expiry/sweep httpsec/fibersec httpsec/ginsec httpsec/prblmsec ratelimit/redisstore store/gormstore store/pgxstore test"
for m in $MODS; do (cd $m && go build ./... && go vet ./... && go vet -tags admin_stub ./...) || echo "FAIL $m"; done
for m in $MODS; do (cd $m && go list -deps -test -f '{{if not .Standard}}{{.ImportPath}} {{join .Deps " "}}{{end}}' ./... \
  | awk -v pk="$PKGS" 'BEGIN{n=split(pk,a," ")} {for(i=1;i<=n;i++) if(index(" "$0" "," "a[i]" ")){print $1; break}}' \
  | grep -v '\.test$' | sed 's/_test$//' | sort -u | xargs -r go test -race -count=1 -p 2); done
(cd test && SCRTY_TEST_POSTGRES_IMAGE=postgres:15.19-alpine go test -race -count=1 -p 2 <test-module packages from above>)
gofmt -l $(git diff --name-only --diff-filter=AM | grep '\.go$')
```

Lanes touching `admin` add the toy store's load-bearing run:
`(cd test && go test -race -count=1 -tags admin_stub -run '^(TestAdminSuiteIsLoadBearing|TestBrokenAdminStore)$' ./admin/)`.

---

### Task P1 (tasks 0.1): Reproduce what a rename leaves behind

**Files:** Test: `test/httpsecconformance/lockout_scenarios.go` (two scenarios)

- [ ] **Step 1:** Add "Held account renamed" (hold `ada` by the streak cap, rename her to
  `ada.lovelace` through the admin service, log in as `ada.lovelace` with the right password:
  expect refused as held) and "New holder of the old username" (then create a new `ada`: expect her
  login with the right password to succeed).
- [ ] **Step 2:** Run on net/http: `(cd test && go test -run 'Lockout.*Rename' -count=1 ./...)`.
  Expected: both FAIL (the renamed account logs in; the new `ada` is refused as held). If either
  passes, stop and report: D1's premise is wrong.
- [ ] **Step 3:** Commit the scenarios marked as expected-to-fail per the suite's convention, with
  the failing output in the report. They become P3's red steps.

### Task P2 (tasks 1.1–1.11): Lockout keys

**Files:**
- Create: `policy/attempt_key.go`, `policy/attempt_key_test.go`
- Modify: `policy/input.go` (`Account`, `AttemptKey()`), `policy/lockout/lockout.go`, `policy/lockout/lockout_observer.go`, `policy/lockout/attempts.go` (`Store.RecordFailures`, memory store), `internal/pgschema/attempts.go`, `store/{pgxstore,sqlstore,gormstore}/attempts.go`, every caller gopls finds
- Test: `policy/lockout/*_test.go`, `test/storetest/streak_suite.go`

**Interfaces (produces):**
```go
package policy
type AttemptKey struct{ /* unexported */ }
const AccountKeyPrefix, IdentifierKeyPrefix = "user:", "name:"
func AccountKey(id identity.UserID) AttemptKey
func IdentifierKey(identifier string) AttemptKey
func ParseAttemptKey(s string) (AttemptKey, bool)
func (k AttemptKey) Account() (identity.UserID, bool)
func (k AttemptKey) Identifier() (string, bool)
func (k AttemptKey) IsZero() bool
func (k AttemptKey) String() string
// Input gains: Account identity.UserID; func (in Input) AttemptKey() AttemptKey

package lockout
var ErrInvalidAttemptKey error
func (p *Policy) RecordFailure(ctx context.Context, key policy.AttemptKey) error
func (p *Policy) Reset(ctx context.Context, key policy.AttemptKey) error
// Report.Key policy.AttemptKey replaces Report.Identifier
// Store gains: RecordFailures(ctx context.Context, key, typed string, at time.Time) error

package policy
type AttemptPairRecorder interface { // optional, on an AttemptStore
	RecordFailures(ctx context.Context, key, typed string, at time.Time) error
}
```

- [ ] **Step 1 (1.1–1.2):** Table tests `TestAttemptKey` and `TestInput_AttemptKey` with the cases
  tasks.md lists (round trip; `AccountKey("")` zero; `IdentifierKey("user:x")` parses as an
  identifier; bare `ada`, empty and unknown prefix do not parse; account set vs not). Red, then
  implement.
- [ ] **Step 2 (1.3–1.7):** Red first for each spec scenario tasks.md names ("Username-only login"
  at policy level, zero key refused, view refuses `ada` with `ErrInvalidAttemptKey` before the store
  is called, "Unknown and known look alike" on `Report.Key`, "Unlock by account"). Implement
  `Evaluate`, `RecordFailure`, `Reset`, the view and `Report.Key`.
- [ ] **Step 3 (1.8):** Move every caller (gopls references to `RecordFailure`, `Reset`,
  `Report.Identifier`, `Attempts()`) to `policy.IdentifierKey(username)`: behaviour unchanged.
  Existing tests stay green.
- [ ] **Step 4 (1.10):** `TestStreakSuite` cases `RecordFailuresBothKeys`,
  `RecordFailuresEqualKeysOnce`, `RecordFailuresTypedNoStreak` in `test/storetest`, seen red against
  a stub recording only `key`; implement in the memory store (one critical section) and as one statement in each SQL store, window log only (the view advances the streak first through `AddStreakFailure`)
  (`pgschema.AttemptRecordPair`). Then `policy.AttemptPairRecorder` (in `policy/attempt_views.go`,
  `RecordFailures(ctx context.Context, key, typed string, at time.Time) error`) on the lockout view:
  `TestPolicy_ViewRefusesTextThatIsNoKey` gains `RecordFailures` (either argument bad, mock store
  expects no call); `TestLockoutObserver` case "pair reports the key only" (five pairs for
  `AccountKey(id)`/`IdentifierKey("ada")`: one locked report naming the account, none naming
  `ada`).
- [ ] **Step 5 (1.9):** Package docs and godoc: keys, the view's refusal, the unlock by account.
- [ ] **Step 6 (1.11):** Scoped verification (`PKGS` = `policy`, `policy/lockout`, the three stores,
  `internal/pgschema`); commit `feat(lockout): attempt keys name an account or an identifier`.

### Task P3 (tasks 2.1–2.9): Resolve before the lockout at every password login

**Files:** Modify: `authenticate/resolve.go` (`FirstOf.ResolveIdentifier`, empty-ID refusal), `httpsec/login.go` (`resolveIdentifier`, `judgePassword`, record/clear), `httpsec/basic.go`, the re-proof and recovery password proof, the password-change gate; Test: their `_test.go`, `test/httpsecconformance/lockout_scenarios.go`

**Interfaces:** Consumes P2's `Input.Account`, `Input.AttemptKey()`, `Store.RecordFailures`.

- [ ] **Step 1 (2.1–2.2):** Red: `FirstOf` with no email-login member resolves through its first
  password member; a resolved record with an empty ID is refused as unknown and counted under the
  typed identifier. Implement.
- [ ] **Step 2 (2.3):** Red: "One load without login by email" (loader mock expects exactly one
  `LoadByUsername`), "Lookup fails before the lockout" (no attempt-store call, one decoy).
  Implement `resolveIdentifier` for any `IdentifierResolver`, setting `Input.Account`.
- [ ] **Step 3 (2.4):** Red: "Re-proof clears the account" and "Known and unknown cost the same"
  (a recording store captures the call sequence for a known and an unknown username, with and without a cap and an observer: equal sequences, each with exactly one `RecordFailures`).
  Record via `RecordFailures(account-or-identifier key, IdentifierKey(typed))`; a success clears both.
- [ ] **Step 3a (2.4a):** Red: `TestLogin_SuccessByEmailClearsUsernameRecord` (failures typed as `ada`, success by
  `ada@example.com`, `FailureCount("name:ada")` is 0); clear `IdentifierKey(details.Username)` unreported when it
  differs from the typed identifier, in form login and Basic.
- [ ] **Step 4 (2.5):** P1's two scenarios now pass on net/http, gin and fiber; add "Unknown and
  known still look alike" and "Identifier shaped like an account key".
- [ ] **Step 5 (2.6–2.7):** The password-change gate clears `AccountKey(principal.ID)` and, unreported,
  `IdentifierKey(principal.Username)`; move the fixtures that seed lockout for known users to
  account keys where the chain under test resolves (the rename scenarios); fixtures whose
  authenticator exposes no resolver stay on identifier keys.
- [ ] **Step 6 (2.9):** `TestAttemptKeysMigration_PolicyAfterUpgrade` in
  `test/migrate_attempt_keys_test.go`: `UpTo` the version before `20261130000000`, hold `nobody` and
  `ada` (a created user) under their bare keys, `Up`; then a `lockout.Policy` over the pgx attempt
  store: `Evaluate(policy.Input{Username: "nobody"})` is refused with `lockout.ErrAccountHeld`, and
  `Evaluate(policy.Input{Username: "ada", Account: adaID})` is allowed. Red: with the migration's Up
  replaced by a no-op, `nobody`'s hold is not found under `name:nobody` and the first assertion fails.
- [ ] **Step 7 (2.8–2.9):** Docs; scoped verification (`PKGS` = `authenticate`, `httpsec`); commit
  `feat(httpsec): lockout follows the account at every password login`.

### Task P4 (tasks 3.1–3.3): Rewrite existing lockout keys

**Files:** Create: `store/migrate/securitystate/<next-timestamp>_attempt_keys.sql`; Test: `test/migrate_attempt_keys_test.go`; Modify: the security-state inventory test.

- [ ] **Step 1:** Red: on a populated database (helper `RunTestPostgres`), "Unknown identifier's
  hold survives the upgrade" and "Account state recorded under a username" (found under `name:ada`,
  not `ada`).
- [ ] **Step 2:** Up: `UPDATE ... SET username = 'name:' || username` on both tables under
  `SET LOCAL lock_timeout`; Down: delete `user:` rows, strip `name:`.
- [ ] **Step 3:** "Rollback" scenario; inventory and migration-count tests updated.
- [ ] **Step 3b:** The rewrite is exact (no guard on existing prefixes): the set must run before the
  new version (design.md failure modes, decided 2026-11-30). Down skips a table already dropped
  (`TestAttemptKeysMigration_RollbackSkipsTableDroppedOutOfBand`).
- [ ] **Step 4:** `(cd test && go test -run 'Migrat|Inventory' -count=1 ./...)` on PG 18 and 15;
  commit `feat(migrate): existing lockout rows move into the identifier namespace`.

### Task P5 (tasks 4.1–4.10): Reservations in the stores

**Files:** Create: `store/migrate/identity/<next-timestamp>_username_reservations.sql`; Modify: `admin/ports.go`, `admin/records.go`, `admin/users.go` and `admin/importer.go` (zero release), `internal/pgschema/admin.go`, `store/{pgxstore,sqlstore,gormstore}/{admin_users,identity}.go`, `test/admin/toystore_test.go`, `test/internal/adminfix/{userstore,races}.go`, identity-store tests.

**Interfaces (produces):**
```go
package admin
type UsernameRelease struct{ ReservedUntil time.Time } // zero: record none
// UserStore.UpdateUser(ctx, id identity.UserID, version int64, change UserChange, release UsernameRelease) (User, bool, error)
// UserStore.PurgeUsernameReservations(ctx context.Context, before time.Time) (int, error)
// ImportStore.ImportUser(ctx context.Context, user ImportedUser, release UsernameRelease) (ImportOutcome, error)
```

- [ ] **Step 1 (4.1):** Red: the `default-identity-store` migration scenarios; table
  `scrty_username_reservations(username text PRIMARY KEY, released_by uuid NOT NULL, reserved_until timestamptz NOT NULL)` plus an index on `reserved_until`.
- [ ] **Step 2 (4.2):** Port shapes above, zero releases at the call sites, mocks regenerated; the
  existing suites pass unchanged.
- [ ] **Step 3 (4.3–4.6):** Conformance cases, red on every store first: `Reservation/RecordedOnRename`,
  `Reservation/ResentReservesNothing`, `Reservation/RefusedRenameReservesNothing`,
  `Reservation/CreateRefused`, `Reservation/RenameOntoRefused`, `Reservation/ImportRefused`,
  `Reservation/ImportRenameRecords`, `Reservation/Expired` (store clock one second past the end),
  `Reservation/CaseDiffers`, `Reservation/ReleaserTakesBack`, `Reservation/Purge`,
  `Reservation/PurgeZeroCutoff`. Implement per D10 and D11 (old username read and locked under the
  row lock, recorded only when `renamed`).
- [ ] **Step 4 (4.7):** Red: `Provision` of a live reserved username returns `identity.ErrUserExists`;
  an expired one succeeds. Implement in each store's `identity.go`.
- [ ] **Step 5 (4.8):** Barrier race `Reservation/RacingCreation` and `Reservation/TwoClaims` in
  `test/internal/adminfix/races.go`.
- [ ] **Step 6 (4.9):** Toy-store defects `records-no-reservation`, `never-lets-releaser-back`,
  `ignores-expiry`, `honours-no-reservation-on-import`, each caught by its named case in
  `TestAdminSuiteIsLoadBearing`.
- [ ] **Step 7 (4.10):** Scoped verification plus the toy store's run; commit
  `feat(admin): stores record and honour username reservations`.

### Task P6 (tasks 5.1–5.6): The reservation options and the sweep

**Files:** Modify: `admin/users_options.go`, `admin/users.go`, `admin/importer.go` (and its options), `admin/expiry.go` (or the file holding the admin expiry tasks); Test: `admin/reservation_test.go`, `admin/example_reservation_test.go`.

**Interfaces (produces):**
```go
func WithUsernameReservation(d time.Duration) UsersOption
func WithImportUsernameReservation(d time.Duration) ImporterOption
func (u *Users) PurgeExpiredReservations(ctx context.Context) (int, error)
func UsernameReservationExpiryTask(u *Users) expiry.Task // name "username-reservations", no interval
```

- [ ] **Step 1 (5.1, 5.4):** Red: "Invalid period" for zero and negative on both constructors.
- [ ] **Step 2 (5.2):** Red with the mocked store: "Default" (zero release) and "Consumer opts in"
  (release = clock now + d).
- [ ] **Step 3 (5.3):** Red: "Expired and live reservations" over the toy store and one SQL store;
  the task's name and interval; a store error returned wrapped.
- [ ] **Step 4 (5.4):** Red: "Import that renames" over the toy store and one SQL store.
- [ ] **Step 5 (5.5):** Godoc and `ExampleWithUsernameReservation`.
- [ ] **Step 6 (5.6):** Scoped verification plus the toy store's run; commit
  `feat(admin): opt-in reservation of renamed-away usernames`.

### Task P7 (tasks 6.1–6.2): Documentation

- [ ] **Step 1:** `UserChange.Username` godoc: lockout stays with the account (no `Reset` after a
  rename); reservations for username-subject tokens; the user-identifier subject is the fix.
- [ ] **Step 2:** CHANGELOG BREAKING (lockout API, `Report.Key`, `Store.RecordFailures`,
  `UserStore`/`ImportStore` signatures, the upgrade's effect with the query
  `SELECT username FROM scrty_login_failure_streaks WHERE held_at IS NOT NULL` adjusted to the
  actual column names, and the order: apply the security-state set before any instance runs the
  new version; during a mixed-version rollout each version writes keys the other never reads) and
  Added (both options, the expiry task). README sections.
- [ ] **Step 3:** `go doc` each cited name; commit `docs: lockout keys and username reservations`.

### Task P8 (tasks 7.1): Integration

- [ ] **Step 1:** `TestRenameKeepsLockoutAndReservesName` in `test/`: pgx store, streak cap, admin
  service with a one-hour reservation and a shared controlled clock; assertions as tasks.md 7.1.
- [ ] **Step 2:** Red recorded by switching each half off in the test (resolver hidden; no reservation option); green with both on.
- [ ] **Step 3:** Commit `test: a rename keeps the account's lockout and reserves its old name`.

### Task P9 (tasks 8.1–8.2): Final gate and review (main session)

- [ ] **Step 1:** `make check` and `make spec-check` after the last code edit; read the output.
- [ ] **Step 2:** Whole-branch Opus review against every requirement of the six spec deltas and
  every failure-mode row; findings to a fresh dispatch of their lane, then Step 1 again.
- [ ] **Step 3:** Tick, commit, push, update the PR checklist.

### Task P10 (tasks 9.1–9.6): Review findings

Found after the final gate by `/code-review high`; `/security-review` reported nothing (design.md,
"Security review notes"). Each is UNREPRODUCED until its red step.

| Lane | Tasks | Owns | Model (reason) |
|---|---|---|---|
| F1 | 9.1 | `policy/lockout/{attempts,lockout_observer}.go` and tests, `internal/pgschema/attempts.go`, `store/{sqlstore,pgxstore,gormstore}/attempts.go`, `test/storetest/streak_suite.go`, store attempt tests in `test/{sqlstore,pgxstore,gormstore}`, one chain test in `httpsec/login_account_key_test.go` | Opus: lockout-bypass fix in a store contract |
| F2 | 9.2, 9.3 | `httpsec/{password_change,reauth_password,basic}.go` and tests, `CHANGELOG.md` | Opus: reporting on a security path |
| F3 | 9.4 | `store/migrate/securitystate/20261130000000_attempt_keys.sql`, `test/migrate_attempt_keys_test.go`, the CHANGELOG rollback line (handed to F2 as text) | Sonnet: one stated SQL fix |

F1, F2 and F3 run in parallel in their own worktrees; F1's `login_account_key_test.go` addition is
the only `httpsec` file it touches, and F2 does not touch it.

**Interfaces (produces):**
```go
package lockout
// ErrTypedRecordNotStored: RecordFailures wrote key but not typed; wraps the reason
// (ErrAttemptStoreFull, or the store's unstorable-text error).
var ErrTypedRecordNotStored error
```

- [ ] **Step 1 (9.1):** Red: `TestMemoryAttemptStore_ConsumerCapacity` case "a full store holding
  the key counts it and drops a new typed identifier" (`errors.Is(err, ErrTypedRecordNotStored)`,
  `errors.Is(err, ErrAttemptStoreFull)`, the key's `FailureCount` grew by one); streak-suite case
  `RecordFailuresKeyWrittenTypedUnstorable` on every store (`typed` = `"caf\xe9"`, the key counted,
  the typed not); `TestLogin_FullStoreStillLocksTheAccount` (memory store sized to fill, five
  wrong passwords typed `Ada@x.com`, `aDa@x.com`, … → `ErrAccountLocked` on the sixth). Implement
  per D14; the view's `RecordFailures` treats `ErrTypedRecordNotStored` as recorded; godoc. The
  equal-calls tests stay green.
- [ ] **Step 2 (9.2):** Red: `TestChangePasswordEndpointReportsReleaseWithoutResolver` (no resolver,
  `ada` held under `name:ada`, observer → one `ReportReleased` keyed `IdentifierKey("ada")`) and the
  re-proof counterpart in `httpsec/reauth_password_test.go`. Implement: the gate and the re-proof
  decide the judged key from whether the chain's authenticator exposes an `IdentifierResolver`;
  clear it reported, the other unreported. `TestChangePasswordEndpointReportsOneClearing` stays green.
- [ ] **Step 3 (9.3):** CHANGELOG BREAKING (behaviour) entry for the empty-identifier refusal;
  `BasicAuthDeps` godoc corrected; `go doc` check.
- [ ] **Step 4 (9.4):** Red: `TestAttemptKeysMigration_RollbackAfterMixedRollout` (Down fails today on
  the unique key); implement the merge in Down, one statement per line; CHANGELOG rollback text.
- [ ] **Step 5 (9.5):** Scoped verification per lane (`PKGS` as in "Scoped verification" above for
  `policy/lockout`, the stores, `httpsec`, `authenticate`, `store/migrate`); Opus review of the
  group-9 diff against D7, D8, D14 and the three new scenarios.
- [ ] **Step 6 (9.6):** `make check` and `make spec-check` by the main session; push; update PR #169.

## Workflow follow-up

- Archive after `admin-user-rename-and-paging` is archived and this change's review is satisfied.
- Check the archived specs carry the renamed `security-policy` requirement and the added
  requirements of `security-administration`, `default-identity-store`, `expiry-sweeping` and
  `schema-migrations`.
