# Tasks

Every task is test-first. For each one:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails for the intended reason. A compile error is not a red step, and neither is a
   test that was skipped or never compiled.
4. Implement.
5. Re-run the test.

Each task states how completion is verified. Scoped verification follows `test-scope.md`: the
changed packages and their transitive dependents, in this module and in the workspace modules that
import them (`test/`, `store/pgxstore`, `store/gormstore`, `httpsec/*sec`). The full suite runs
once, in group 8.

Lanes, by file ownership (`subagent-delegation.md`):

- **Lane K (lockout keys):** groups 1 then 2. Group 1 owns `policy`, `policy/lockout` and, because
  ownership follows the call graph, every caller of the lockout API and of the attempt view: the
  attempt-key call sites in `httpsec` and the test-module callers (`test/httpsecconformance` and any
  other gopls finds). Group 1 moves those callers to identifier keys without changing behaviour.
  Group 2 owns `authenticate` and `httpsec` and switches them to account keys. Group 2 starts after
  group 1 lands, because it compiles against group 1's API.
- **Task 0.1** is its own small dispatch, before lane K, because it must run on today's API.
- **Lane M (migration):** group 3 owns `store/migrate/securitystate` and its new test in `test/`.
  It runs in parallel with lane K and lane R.
- **Lane R (reservation):** groups 4 then 5. Group 4 owns `admin/ports.go`, `admin/records.go`'s
  new type, `admin/users.go`'s call to `UpdateUser`, the regenerated `admin` mocks,
  `internal/pgschema/admin.go`, the `admin_users.go` and `identity.go` of `store/pgxstore`,
  `store/sqlstore` and `store/gormstore`, `store/migrate/identity`, `test/admin`,
  `test/internal/adminfix` and the identity-store tests in `test/`. Group 5 owns the rest of
  `admin`. It runs in parallel with lanes K and M.
- **Group 6** (CHANGELOG, README, the `UserChange.Username` godoc) runs after groups 2, 3 and 5,
  because every lane would otherwise write the same files.

The toy-store conformance tests in `test/admin` carry the build tag `admin_stub`; a toy-store red or
green step runs
`(cd test && go test -tags admin_stub -run '^TestAdminSuiteIsLoadBearing$' -count=1 ./admin/)`.

## 0. Reproduce what a rename leaves behind

- [x] 0.1 Before any code changes, add the two rename scenarios of `http-security-chain` ("Held
  account renamed", "New holder of the old username") to `test/httpsecconformance` and run them
  against the current tree. Record the failing output of each: the renamed account logs in past its
  hold, and the new `ada` is refused. These become the red steps of 2.5. If either passes, stop:
  the premise of D1 is wrong and the main session decides again (`defect-claims.md`).

## 1. Lockout keys (`policy`, `policy/lockout`) — lane K, first dispatch

- [x] 1.1 Add `policy.AttemptKey`, `AccountKey`, `IdentifierKey`, `ParseAttemptKey`, the two prefix
  constants, `AttemptKey.Account`, `AttemptKey.Identifier`, `IsZero` and `String` (D2). Verify with
  a table test: round trip of both kinds; `AccountKey("")` is zero; `IdentifierKey("user:x")`
  parses back as an identifier, never an account (spec scenario "Identifier shaped like an account
  key", unit side); a bare `ada`, an empty string and an unknown prefix do not parse.
- [x] 1.2 Add `policy.Input.Account` and `Input.AttemptKey()` (D3). Verify with a table test:
  account set gives the account key; no account gives the identifier key of `Username`, the empty
  username included.
- [x] 1.3 `lockout.Policy.Evaluate` keys on `in.AttemptKey()`. Red first: spec scenario
  "Username-only login" at the policy level (five failures recorded under `AccountKey(id)`, an input
  carrying that account and the username `ada` is denied; the same input without the account is
  allowed). Existing `Evaluate` tests move to keys and stay green.
- [x] 1.4 `RecordFailure` and `Reset` take an `AttemptKey`; a zero key returns
  `ErrInvalidAttemptKey` and calls no store (D4). Red first: spec scenario "Missing key", with a
  mockgen store that expects no call.
- [x] 1.5 The view (`Attempts()`) and its unreported methods refuse a string that does not parse,
  before the store, with `ErrInvalidAttemptKey`. Red first: spec scenario "Bare username through the
  view", for `RecordFailure`, `Reset`, `FailureCount`, `RecordFailureUnreported` and
  `ResetUnreported`.
- [x] 1.6 `Report.Key` replaces `Report.Identifier` (D6). Red first: spec scenario "Unknown and known
  identifiers are reported alike" (the account's report names the account, the unknown one names
  the identifier, kinds and counts equal). Every other observer scenario moves to keys and stays
  green.
- [x] 1.7 Spec scenario "Unlock by account" at the policy level: a held `AccountKey(id)` is cleared
  by `Reset(AccountKey(id))` and reported as released.
- [x] 1.8 Move every caller of `RecordFailure`, `Reset`, `Report.Identifier` and the attempt view to
  keys, found with gopls references: `httpsec` records, clears and reads under
  `policy.IdentifierKey(key).String()` and `IdentifierKey(typed)`, which keeps today's behaviour
  (identifier keying); the test-module callers (`test/httpsecconformance/hold_scenarios.go`,
  `recovery_scenarios.go`, `httpsec/login_email_report_test.go`, and any other) pass keys. Verify the
  existing `httpsec` and `test/httpsecconformance` suites pass unchanged in outcome.
- [x] 1.9 Documentation in the package docs and godoc of `policy` and `policy/lockout`: keys, the
  administrator's unlock, the observer's account-revealing reports, the line for a consumer
  authenticator without a resolver. Update `example_test.go` files to keys. Verify with
  `go test ./policy/... -count=1`, `go vet ./policy/...`, `gofmt -l policy`.
- [x] 1.10 `lockout.Store.RecordFailures(ctx, key, typed string, at time.Time) error` (D5): one
  atomic write (one statement in each SQL store, one critical section in the memory store),
  recording a failure under `key` and a window-only failure under `typed` in the failure log, once
  when they are equal; neither streak is touched, since the policy advances `key`'s streak through
  `AddStreakFailure` first under a cap. Add streak-suite cases in `test/storetest` that run on every store: both keys counted,
  equal keys counted once, `typed`'s streak not advanced. Red first against a stub that records only
  `key`. Then the optional `policy.AttemptPairRecorder` (D5): the lockout's view implements it,
  refusing text that is no key before the store (red: a mock store expecting no call), making one
  store call, and reporting the key's transitions but never the typed record's (red: an observer
  told of the key's lock only). Callers of the store's two separate writes move to it with 2.4.
- [x] 1.11 Scoped verification: `policy`, `policy/lockout` and every package that imports them, in
  this module and in `test/` (`httpsec` and its adapters included); read the output. Then an Opus reviewer checks the diff against D2, D4,
  D6 and the `security-policy` requirements, enumerating failure modes first.

## 2. Resolve before the lockout at every password login (`authenticate`, `httpsec`) — lane K, second dispatch

- [x] 2.1 `FirstOf.ResolveIdentifier` with no email-login member forwards to its first
  `UsernamePasswordAuthenticator` member in offer order (D3). Red first: a `FirstOf` of one
  username-only provider resolves `ada` with `Details.ID` set, where today it returns no details.
- [x] 2.2 A resolved account with an empty user identifier is refused as unknown and recorded as a
  contract breach (`found`). Red first: spec scenario "Account without a user identifier".
- [x] 2.3 `httpsec.resolveIdentifier` runs for any `IdentifierResolver`, sets `Input.Account` from
  `Details.ID`, and returns the attempt key; the post-authentication input keeps the username.
  Red first: spec scenarios "One load without login by email" (a loader mock expecting exactly one
  `LoadByUsername`) and "Lookup fails before the lockout" (no attempt-store call, one decoy).
- [x] 2.4 Form login, Basic, the re-proof and the recovery password proof record under the account
  key and, unreported, under `IdentifierKey(typed)`; a success clears both; `hadRecentFailures` and
  the automation challenge read the right keys (D5, D8). Every refused password records through one
  `RecordFailures(ctx, key, typed, at)` pair write, and known and unknown identifiers make the same
  lockout-store calls in the same order (D5). Red first: spec scenarios "Re-proof clears the account"
  and "Known and unknown cost the same" (a recording store capturing the call sequence for a known
  username and for an unknown one, with and without a streak cap and an observer: the sequences
  are equal, each with exactly one `RecordFailures`).
- [x] 2.4a A successful form login or Basic by email also clears, unreported, `IdentifierKey` of the
  account's username when it differs from the identifier typed (D8). Red first: failures typed as
  `ada`, then a success by `ada@example.com`: no window failures remain under `name:ada`.
- [x] 2.5 Make the two scenarios from 0.1 pass on every adapter, and add "Unknown and known still
  look alike" and "Identifier shaped like an account key" to `test/httpsecconformance`. Verify on
  net/http, gin and fiber.
- [x] 2.6 The password-change gate clears `AccountKey(principal.ID)` and, unreported,
  `IdentifierKey(principal.Username)`. Red first: spec scenario "Failures made before a rename".
- [x] 2.7 Move the test-module fixtures that seed lockout state for a known user
  to the user's account key wherever the chain under test now judges that key, that is, where its
  authenticator exposes a resolver (the rename scenarios). Fixtures whose authenticator exposes none
  (`hold_scenarios.go`, `recovery_scenarios.go`) stay on identifier keys, which is what the chain
  judges for them (D1's line), and say so. Verify each scenario passes on every adapter.
- [x] 2.8 Documentation: `IdentifierResolver` (account keyed by `Details.ID`), `ResolverOf`,
  `FirstOf`, the chain's login documentation, and `lockout`'s cross-references. Verify with
  `go vet` and `gofmt -l` on the touched packages.
- [x] 2.9 Before the scoped run, cover the `schema-migrations` scenarios "Unknown identifier's hold
  survives the upgrade" and "Account state recorded under a username" at the policy level, which
  group 3 could only check through the store: on a PostgreSQL database migrated up to the version
  before the key rewrite, hold `nobody` and `ada` (a user) under their bare keys, apply the rewrite,
  then a `lockout.Policy` over the pgx store denies `nobody` as held and allows `ada` with her
  account set. Scoped verification: `authenticate`, `httpsec`, `httpsec/ginsec`, `httpsec/fibersec`,
  `httpsec/prblmsec` and `test/` packages that import them; read the output. Then an Opus reviewer
  checks the diff against D1, D3, D5, D8 and the `security-policy` and `http-security-chain`
  requirements, enumerating failure modes first, with the timing rows of D3 and D5 in view.

## 3. Rewrite existing lockout keys (`store/migrate/securitystate`) — lane M

- [x] 3.1 Add a security-state migration that rewrites `scrty_login_attempts.username` and
  `scrty_login_failure_streaks.username` to `'name:' || username`, under `SET LOCAL lock_timeout`,
  and a Down that deletes `user:` rows and strips `name:` (D7). Red first, against the PostgreSQL
  helper on a populated database: spec scenarios "Unknown identifier's hold survives the upgrade"
  and "Account state recorded under a username" (read back through a store: the row is found under
  `name:ada` and not under `ada`).
- [x] 3.2 Spec scenario "Rollback": up, record under an account key and an identifier key, down;
  only the identifier rows remain, without prefix.
- [x] 3.3 Update the schema inventory and the migration-count tests the new file changes. Verify
  with `(cd test && go test -run 'Migrat|Inventory' -count=1 ./...)`. Then a Sonnet reviewer checks
  the migration against D7 and the `schema-migrations` requirement.

## 4. Reservations in the stores (`admin/ports.go`, `internal/pgschema`, the three stores, the identity migration) — lane R, first dispatch

- [x] 4.1 Identity migration creating `scrty_username_reservations` (`username text PRIMARY KEY`,
  `released_by uuid NOT NULL`, `reserved_until timestamptz NOT NULL`, an index on
  `reserved_until`), with Down. Red first: spec scenarios "Applied to a populated database" and
  "Rollback" of `default-identity-store`. Update the identity schema inventory tests. If they share
  a file with the security-state inventory that 3.3 updates (check `test/schema_inventory_test.go`
  before dispatch), that file belongs to whichever of the two dispatches runs second.
- [x] 4.2 `admin.UsernameRelease`; `UserStore.UpdateUser` takes it; `UserStore` gains
  `PurgeUsernameReservations`; `Users.Update` passes a zero release for now; regenerate the `admin`
  mocks (`use-mockgen`); the toy store in `test/admin` and every SQL store implement the new shape.
  Verify the tree compiles and the existing admin suites pass unchanged.
- [x] 4.3 `ImportStore.ImportUser` takes a `UsernameRelease` too, for 5.4. The stores record the
  reservation only when they report `renamed` (an update, or an import that renames), inside the
  rename's transaction, after reading the old username under the row lock and locking the old username's
  identifier key with the new username and email (D10). Red first, as conformance cases on the toy
  store and every SQL store: "Consumer opts in" (store side: a rename with a release, then a creation
  of the old name, is refused), "Re-sent username reserves nothing", "Refused rename reserves
  nothing".
- [x] 4.4 Every username write honours a live reservation (D11): `CreateUser`, `UpdateUser`,
  `ImportUser`. Red first: "Another user renamed onto it", "Import of another identifier",
  "Expired reservation" (store clock one second past the end), "Case differs".
- [x] 4.5 The releaser takes it back, and the reservation is removed. Red first: "The releaser takes
  it back".
- [x] 4.6 `PurgeUsernameReservations` deletes ended reservations and refuses a zero cutoff. Red
  first: "Purge" (store side) and "Zero cutoff".
- [x] 4.7 The default identity store's `Provision` refuses a live reserved username with
  `identity.ErrUserExists`. Red first: `default-identity-store` scenarios "Reserved username
  provisioned" and "Expired reservation", on every SQL store.
- [x] 4.8 Barrier race in `test/internal/adminfix`: a rename releasing `ada` under a release, racing
  a creation of `ada`; the creation is refused in every interleaving the barrier forces (spec
  scenario "Racing creation"), and a race of two users claiming one released name lets at most one
  through.
- [x] 4.9 Make the reservation cases load-bearing: the toy store gains one named defect per case
  ("records no reservation", "never lets the releaser back", "ignores expiry", "honours no
  reservation on import"), and `TestAdminSuiteIsLoadBearing` shows each fails its named case (spec
  scenarios "Conformance suite on a store that ignores reservations", "Conformance suite on a store
  that never lets the releaser back").
- [x] 4.10 Scoped verification: `admin`, `internal/pgschema`, `store/sqlstore`, `store/pgxstore`,
  `store/gormstore`, `store/migrate`, and the `test/` packages that import them (`test/admin`,
  `test/sqlstore`, `test/pgxstore`, `test/gormstore`, `test/identity`); read the output. Then an Opus
  reviewer checks the diff against D10, D11 and the reservation requirements, enumerating failure
  modes first.

## 5. The reservation option and its sweep (`admin`) — lane R, second dispatch

- [x] 5.1 `WithUsernameReservation(d)`; `d <= 0` fails `NewUsers` with `ErrConfig` (D9). Red first:
  spec scenario "Invalid period", with zero and a negative period.
- [x] 5.2 `Users.Update` passes `UsernameRelease{ReservedUntil: now + d}` from the service clock when
  the option is on and the change names a username, and a zero release otherwise. Red first, with
  the mocked store: "Default" (zero release), "Consumer opts in" (service side: the release carries
  the clock's now plus the period).
- [x] 5.3 `Users.PurgeExpiredReservations` and `UsernameReservationExpiryTask` named
  `username-reservations` with no interval (D12). Red first: `expiry-sweeping` scenario "Expired and
  live reservations" over the memory toy store and one SQL store, and a test that the task's name
  and interval are as stated; a store error is returned wrapped.
- [x] 5.4 `admin.WithImportUsernameReservation(d)` on `NewImporter` (D11): `d <= 0` fails construction
  with `ErrConfig`, and an import that renames passes the release. Red first: spec scenario "Import
  that renames", over the toy store and one SQL store.
- [x] 5.5 Godoc of the option, the release, the purge and the task: the period covers the longest
  username-subject token lifetime; the user-identifier subject is the fix; both clocks should be
  the same; reservations outlive turning the option off; an import reserves only under its own option. Add an example test
  of the option. Verify with `go test ./admin/ -count=1`, `go vet ./admin/`, `gofmt -l admin`.
- [x] 5.6 Scoped verification: `admin` and its dependents in `test/`; read the output. Then a Sonnet
  reviewer checks the diff against D9, D12 and the option and purge requirements.

## 6. Documentation shared by both halves

- [x] 6.1 `UserChange.Username` godoc (`admin/records.go`): lockout state stays with the account,
  no `Reset` after a rename; the reservation option for username-subject tokens. Verify by reading
  the rendered `go doc admin.UserChange`.
- [x] 6.2 CHANGELOG: BREAKING entries for the lockout API (`RecordFailure`, `Reset`, the view's
  refusal), `Report.Key`, the upgrade's effect on stored lockout state with the query to list held
  keys, and the `UserStore` change; Added entries for the option and the task. README: the lockout
  key and the reservation option. Verify that every exported name the entries cite exists
  (`go doc`).

## 7. Integration

- [x] 7.1 A cross-package test in `test/`: a chain over the pgx store with a failure-streak cap and
  the admin service with a one-hour reservation; hold `ada`, rename her to `ada.lovelace` through
  `Users.Update`, then: a login as `ada.lovelace` is refused as held; creating a user `ada` is
  refused as taken; after the reservation's end by the shared controlled clock (given to the
  identity store, the admin service, the lockout policy and the chain; the attempt store takes its
  times from the policy), `ada` can be created and logs in. Red step: switch each half off inside
  the test (an authenticator that exposes no resolver; a service without the reservation option)
  and record which assertion fails, since both halves have landed by the time the test is written.

## 8. Final gate and review

- [x] 8.1 `make check` and `make spec-check`, run by the main session after the last code edit; read
  the output.
- [x] 8.2 A whole-branch Opus review against every requirement of the six delta specs and every row
  of the design's failure modes, enumerating failure modes first. A finding fixed after the gate
  means running 8.1 again.

## 9. Review findings (code review and security review, 2026-11-30)

Found after 8.1 and 8.2 by `/code-review high`; `/security-review` found nothing to report (design.md,
"Security review notes"). Each finding is UNREPRODUCED until its red step. Lanes: 9.1 owns
`policy/lockout`, `internal/pgschema/attempts.go`, the three stores' `attempts.go` and
`test/storetest`; 9.2 and 9.3 own `httpsec` and `authenticate`; 9.4 owns the security-state
migration and `test/migrate_attempt_keys_test.go`. They do not share files and may run in parallel;
9.3's CHANGELOG lines go with 9.2's dispatch. 9.1 and 9.2 are security logic (Opus); 9.3 and 9.4
are stated fixes (Sonnet). 9.5–9.7 come from the review of 9.1–9.4 (2026-11-30): 9.5 owns the
migration, its test and the CHANGELOG's migration notes; 9.6 and 9.7 own `httpsec/reauth_password.go`,
`httpsec/login.go` and their tests. Both are stated fixes (Sonnet) and may run in parallel.

- [x] 9.1 The judged key is always counted (D14). `RecordFailures` writes `key` whenever it can be
  stored, drops only an unwritable `typed`, and returns `lockout.ErrTypedRecordNotStored` (wrapping
  the reason) when it does; nothing is written only when `key` itself cannot be. The lockout's view
  treats `ErrTypedRecordNotStored` as a recorded failure for `key` (reports its transitions, returns
  the error for the chain to log). Red first:
  - memory store: capacity holding the account key, `typed` new and no room → today
    `ErrAttemptStoreFull` and the account's count unchanged; after, the count grows and the error is
    `ErrTypedRecordNotStored`;
  - SQL stores (streak suite, every store): `typed` unstorable (NUL, invalid UTF-8) with a storable
    `key` → the key's failure is counted;
  - the spec scenario "Full in-memory store" through the chain: five wrong passwords, each typed as
    a new case variant of `ada`'s email, on a full memory store that holds her account → she is
    locked;
  - the equal-calls tests (`TestLogin_KnownAndUnknownCostTheSame`, the locked variant) stay green.
  Update the `RecordFailures` godoc, `policy.AttemptPairRecorder`'s, the existing all-or-nothing
  suite cases (`RecordFailuresAllOrNothing` becomes "the key is written, the typed record dropped")
  and the memory-store capacity cases.
- [x] 9.2 The key the chain judges is cleared reported (D8). The password-change gate and the
  re-proof clear, through the reporting `Reset`, the key the chain judges for the principal
  (`AccountKey(principal.ID)` when its authenticator exposes an `IdentifierResolver`, else
  `IdentifierKey(principal.Username)`), and the other unreported. Red first: the spec scenario
  "Without an account resolver" (a chain whose authenticator exposes no resolver, `ada` held under
  `name:ada`, an observer; a successful password change → `ReportReleased` for `name:ada`), and the
  same for a password re-proof; the existing one-clearing test with a resolver
  (`TestChangePasswordEndpointReportsOneClearing`) stays green.
- [x] 9.3 Record the refusal of an account with an empty user identifier at every login (scrty's
  provider, Basic included): a CHANGELOG BREAKING (behaviour) entry, and the `BasicAuthDeps` godoc
  (`httpsec/basic.go` ~:355 and ~:422) no longer says a principal with no user identifier is
  allowed, but that scrty's provider refuses such a record as unknown. Verify with `go doc`.
- [ ] 9.4 Down merges a colliding streak pair (D7). Before stripping `name:`, where a bare `x` and
  `name:x` both exist in `scrty_login_failure_streaks`, merge into `x` (larger failure count, the
  newest failure, the hold if either holds) and delete `name:x`; keep each Down statement on one line
  for the migration runner. Red first: the spec scenario "Rollback after a mixed-version rollout"
  (`nobody` held under `name:nobody`, a bare `nobody` row with a larger count, Down → succeeds,
  `nobody` held with the larger count); today Down fails on the unique key. Update the CHANGELOG's
  rollback note.
- [ ] 9.5 The key rewrite is exact in both directions (D7). Found by the group-9 review; both REPRODUCED
  in a scratch copy. Up prefixes row by row, longest key first, so a pre-upgrade `x` beside a
  pre-upgrade identifier typed as `name:x` cannot collide (today Up fails on the unique key, the
  outcome depending on row order); correct Up's comment, which says no collision is possible. Down
  merges a `name:x` row only into an unprefixed `x` (never into a row that is itself `name:`
  prefixed), and strips row by row, shortest key first, so `name:name:x` and `name:x` restore to the
  distinct `name:x` and `x` (today, after 9.4, they merge into `x` and a hold is lifted). Red first,
  both in `test/migrate_attempt_keys_test.go`: `name:x` (held) and `x` seeded before the upgrade, Up
  then Down → both rows back unchanged; and the Up collision with the `x` row inserted first → Up
  succeeds, `x` and `name:x` read back under `name:x` and `name:name:x`. The mixed-rollout cases of
  9.4 stay green. Update the CHANGELOG's order and rollback notes. Each statement stays on one line.
- [ ] 9.6 The re-proof reports every key its store's logins judge (D8). As the password-change gate
  does, the password re-proof clears through the reporting `Reset` each key the attempt store is
  judged under by the chain's logins (the account key for a login whose authenticator exposes an
  `IdentifierResolver`, the identifier key for one that exposes none), and the rest unreported. Red
  first: form login with a resolver and Basic without one share one store with an observer; `ada` is
  held under `name:ada` by Basic failures; a successful re-proof → `ReportReleased` for `name:ada`
  (today none). `TestReauthPasswordReportsReleaseWithoutResolver` stays green.
- [ ] 9.7 A dropped typed record is logged as such (D14). When `RecordFailures` returns
  `lockout.ErrTypedRecordNotStored`, the chain logs its own message at WARN, saying the failure was
  counted under the judged key and only the record under the identifier as typed was dropped, in place
  of the ERROR "could not be recorded". The message names no identifier. Red first: in
  `TestLogin_FullStoreStillLocksTheAccount` (or beside it), the log carries the new WARN message and
  not the "not recorded" one; a store that refuses the key still logs the ERROR.
- [ ] 9.8 Scoped verification of 9.1–9.7 (`policy/lockout`, the three stores, `httpsec` and its
  adapters, `authenticate`, `store/migrate`, and their `test/` dependents); then an Opus reviewer
  checks the group-9 diff against D7, D8, D14, the three new spec scenarios and the failure-modes
  rows they changed, enumerating failure modes first.
- [ ] 9.9 Final gate again: `make check` and `make spec-check`, run by the main session after the last
  code edit; read the output. Push, and update PR #169's description (group 9).

## Workflow follow-up

- Archive the change after `admin-user-rename-and-paging` is archived and this change's review
  requirements are satisfied.
- Verify that the archived `security-policy` spec carries the renamed requirement, and the
  `security-administration`, `default-identity-store`, `expiry-sweeping` and `schema-migrations`
  specs their added requirements.
- `openspec/config.yaml`'s capability map names this change in place of the follow-up
  `lockout-by-user-id` (done when the change was proposed).
