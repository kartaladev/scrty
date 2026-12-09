# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet. A stub statement must be valid SQL that returns no rows.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error or a database error is not a red step.
4. Implement.
5. Re-run the test.

A test that pins behaviour the change must not alter (marked **pin**) passes before implementation. It is shown to fail once by temporarily inverting the code it guards, and the agent reports the output it saw.

Table tests follow the `table-test` skill. Doubles come from `use-mockgen`. PostgreSQL comes from the existing `use-testcontainers` helpers in the `test` module. Each task states how completion is verified.

**Prerequisite.** None. Every decision in `design.md` is settled (2026-12-09), and its Open Questions change no task.

**Scoped verification** (`test-scope.md`; dependents found with `go list -test -deps`).

- **A change to `admin` or `internal/pgschema`:**
  - root: `go test -race -count=1 ./admin/... ./internal/delegation/... ./internal/pgschema/... ./internal/storekit/... ./internal/pglimiter/... ./store/sqlstore/... ./httpsec/... ./authenticate/oidc/... ./authenticate/passkey/... ./authenticate/passwordreset/... ./oidcprovider/... ./policy/... ./session/...`
  - nested modules: `(cd store/pgxstore && go test -race -count=1 ./...)`, `(cd store/gormstore && go test -race -count=1 ./...)`, `(cd httpsec/prblmsec && go test -race -count=1 ./...)`, `(cd httpsec/fibersec && go test -race -count=1 ./...)`, `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - test module (needs Docker): `(cd test && go test -race -count=1 . ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/... ./crossbackend/... ./storetest/... ./httpsecconformance/... ./oidc/... ./internal/... ./mfamethodtest/... ./ratelimittest/... ./timing/... ./cmd/conformanceop/...)` and `go test -tags admin_stub -count=1 ./test/admin/...`
- **A change to `event`:** nearly every package depends on it. Run the root `go test -race -count=1 ./...`, every nested module's `./...`, and the test-module set above.
- **`internal/delegation` alone:** `go test -race -count=1 ./internal/delegation/...`
- **Always:** `go vet` and `gofmt -l` over the touched packages.

## 1. Names, the call table, the call mark and the hook types in `admin`

- [ ] 1.1 Add:
  - the names: `Group`, the four `Resource*` constants and the six `PrivilegeName*` constants;
  - the `Call` enum: `CallUnknown` zero value, `CallGetGrants` included, unexported `callEnd`, and `String()`;
  - the unexported table of design D2, read through the methods `Requirement()`, `NeedsAllScope()`, `MoveOnOrganizationChange()`, `ForceDeleteWhenForced()`, `UsesOrganizations()` and `HandsOverAccount()`;
  - the call mark: `CallTarget{User identity.UserID; Role string}`, an unexported setter, `CallFrom(ctx) (Call, CallTarget, bool)`, and a strip helper the services use before consumer ports.

  Document the table in `Call`'s godoc.
  - Red: `TestCallTable` (table), one row per D2 row, checking every method. `TestCallTableCoversEveryCall` iterates the enum. `TestCallString`. `TestCallFrom`: a marked context for a user and for a role; a re-marked one (the new mark wins); a stripped one; an unmarked one.
  - Verified by `go test -run 'TestCall' ./admin/`.
- [ ] 1.2 Add `CatalogueResources()`.
  - Red: `TestCatalogueResources`: every table privilege allowed at `own` and `all`; `scrty/admin.users:purge` refused; results independent between calls.
  - Verified by `go test -run TestCatalogueResources ./admin/`.
- [ ] 1.3 Add the nine rule constants, each typed `EscalationRule`.
  - Red: extend `TestErrEscalation` in `admin/guards_test.go`. Each rule matches `ErrEscalation` alone and its text names only the rule. The red step uses stub constants set to `""`.
  - Verified by `go test -run TestErrEscalation ./admin/`.
- [ ] 1.4 Add `DelegatedOrganizationsFunc`, `MaxDelegatedOrganizations = 1024`, `NewDelegatedOrganizationsError`, `*DelegatedOrganizationsError` (D6), the unexported organizations memo, `MemoizedOrganizations(ctx, compute)`, `ReportBasis(ctx, role, scope)`, and `ErrOrganizationsReentered` with the deciding-context flag. They go in the new file `admin/delegated_organizations.go`.
  - Red: `TestDelegatedOrganizationsErrorMatchesNoReason` (table) wraps each administration reason, `context.Canceled`, a status-carrying error type and a plain error. It expects:
    - no reason matches;
    - `As` reaches a non-reason cause, and never `*AlreadyExistsError`, `EscalationError` or the last-holder types;
    - the text is fixed;
    - `Cause()` is set.
  - Red: `TestMemoizedOrganizations` (table): a memo in the context computes once across three calls and keeps a failure; with no memo, it computes on every call; a compute that calls `MemoizedOrganizations` again on a deciding context gets `ErrOrganizationsReentered` and never blocks, also when the deciding context carries a fresh memo from a nested service call. `TestReportBasis`: written into a memo; a no-op without one.
  - Verified by `go test -run 'TestDelegatedOrganizationsErrorMatchesNoReason|TestMemoizedOrganizations|TestReportBasis' ./admin/`.

## 2. The delegation port, checks, pre-reads and recording in `admin` and `event`

- [ ] 2.1 Add `GuardReport.Delegation`, the optional `DelegationChecker` port, and `requireGuardPorts`, which replaces `requireTargetChecker` in every constructor:
  - `NewUsers`, `NewRoles`, `NewAssignments` and `NewGrants` refuse delegation without the port, or delegation without guards;
  - groups, organizations and the importer keep today's check.
  - Red: extend `TestServicesReportGuards` with rows for each of these. The group row is a **pin**.
  - Verified by `go test -run TestServicesReportGuards ./admin/`.
- [ ] 2.2 Add `Users.CheckCall` and `Users.CheckCallTarget`. Under delegation, `Users.CheckTarget` becomes `CheckCallTarget(CallCheckTarget)`.
  - Red: `TestUsersCheckCall` and `TestUsersCheckCallTarget` (tables):
    - no actor;
    - guards off;
    - delegation off (they behave as `CheckActor` and `CheckTarget`);
    - delegation on;
    - `CallUnknown` (`ErrInvalidInput`);
    - port refusals;
    - a storage error passed through.
  - Verified by `go test -run 'TestUsersCheckCall' ./admin/`.
- [ ] 2.3 Under delegation, each service call of D8 asks the port for its own call, installs its mark and memo, and strips both before every consumer port. `checkTargetFirst`, `checkActorFirst`, `auditBefore` and `readAt` take the call. Groups and organizations keep `CheckActor`.
  - Red: extend `admin/guards_preread_test.go` with `TestPreReadsAskTheirCall` (table), one row per service call:
    - the port is asked with that call;
    - every store read carries the mark for its own target, user or role;
    - the audit sink, the revokers and the password policy receive an unmarked context;
    - a refusal stops the call before the pre-read, the policy and the sink;
    - a delegating group write answers `super-actor`.
  - Verified by `go test -run TestPreReadsAskTheirCall ./admin/`.
- [ ] 2.4 Add `event.Event.ActorRole`, `event.Event.ActorScope` and the name `event.AdminChangeRefused`, adding it to `Names()` and extending `Operation`'s and `Cause`'s docs to it. Add `admin.Change.ActorRole` and `admin.Change.ActorScope`. With delegation on, the services fill both from what the store reported through `ReportBasis`.
  - Red: `TestChangeEventsCarryBasis` (table): delegation off (both empty, **pin**); a super change; a delegated change at `own`; at `all`; a group write (`super`); an import (`super`); a system actor (empty); a consumer store that does not report (empty). Extend `TestEventOperationField` and the event-name list test.
  - Verified by `go test -run TestChangeEventsCarryBasis ./admin/`, then the `event` scoped set.
- [ ] 2.5 With delegation on, a write refused by an escalation rule emits `AdminChangeRefused` with the actor, the role, the scope, the target, the call (in `Operation`) and the rule (in `Cause`), and no change event. A not-found answer emits nothing.
  - Red: `TestServicesRecordRefusals` (table): one row per rule; not found (no event); a storage error (no event); a system actor's last-holder refusal (no event, since that is not escalation); delegation off with a `super-actor` refusal (no event, **pin**); a refused read (no event); a refused `CheckCall` and `CheckCallTarget` (no event); an import refused with `super-actor` under delegation (event).
  - Verified by `go test -run TestServicesRecordRefusals ./admin/`.
- [ ] 2.6 Document the delegation model, the call mark, the memo and the events in `admin/doc.go`, `event`'s godoc and the godoc of every new name:
  - defaults and overrides;
  - the bound;
  - "the hook must honour ctx and answer from current data";
  - the caller's-transaction warning;
  - the dormant-assignment note.
  - Verified by `go doc ./admin DelegationChecker`, `go doc ./event AdminChangeRefused`, `go vet ./admin/ ./event/` and `gofmt -l admin event`.

## 3. Pure rules in `internal/delegation`

- [ ] 3.1 Add `Holds(actor []admin.Grant, group, resource, privilege string, scope identity.Scope) bool`.
  - Red: `TestHolds` (table): exact match; case and whitespace variants; a non-ASCII look-alike; `own` against `all` and the reverse; empty scope; `ALL` and `team` (never held); `granted = false` (never held); group or resource mismatch.
  - Red: `TestHoldsAgreesWithDefaultAuthorizer` runs the same rows through the default authorizer with a stub loader.
  - Verified by `go test -run 'TestHolds' ./internal/delegation/`.
- [ ] 3.2 Add `JudgeActor(ActorInput) error`, judging in order: `privilege`, `privilege` on force-delete, `tenant` for all-scope calls, then the held hook failure and `no-organization` for an own-scoped actor on a call that uses the set.
  - Red: `TestJudgeActor` (table):
    - each refusal;
    - an all-scoped actor with an empty set (passes);
    - an own-scoped role write gives `tenant`, even with an empty set and a held failure;
    - an own-scoped user call with a held failure gives the failure;
    - an own-scoped user call with an empty set gives `no-organization`;
    - a role list whose counts use the set (`UsesOrganizations` set because user read is own-only), with a held failure, gives the failure.
  - Verified by `go test -run TestJudgeActor ./internal/delegation/`.
- [ ] 3.3 Add `JudgeChange(ChangeInput) (placeIn string, err error)` and `JudgeHolders(HoldersFacts) error` (D5).
  - Red: `TestJudgeChange` (table): one row per spec scenario that needs no storage, plus:
    - order rows: `self` before `target`; `super-role` before `grants`; `grants` before `tenant`;
    - an assignment that outlives the actor's: `validity`;
    - an account handover to a target whose roles outlive the actor's: `validity` (password set, email change, username change, reactivation, reset);
    - the same handover to a target with no assignment: passes;
    - a display-name edit of the same target: passes;
    - appointing an administrator: `grants`;
    - an undefined role scope by an own-scoped actor: `tenant`;
    - clearing the organization: `move`;
    - placement with one organization, and with several and none named.
  - Red: `TestJudgeHolders` (table): a holder beyond; none beyond; new grants adding `scrty/admin.*` to a held role; a held role losing `scrty/admin.*` (peer demotion); an unheld administrator role (passes).
  - Verified by `go test -run 'TestJudgeChange|TestJudgeHolders' ./internal/delegation/`.
- [ ] 3.4 Add `NormalizeOrganizations(ctx, ids, valid)`.
  - Red: `TestNormalizeOrganizations` (table): duplicates; blanks only; exactly the bound; the bound plus one; an upper-case UUID; a braced UUID; nil; a done context, which returns `ctx.Err()` as it is.
  - Verified by `go test -run TestNormalizeOrganizations ./internal/delegation/`.

## 4. Statements in `internal/pgschema`

- [ ] 4.1 Add the delegation statements, each reading granted rows only (D3–D7):
  - `ActorAssignment`, which joins users and requires them active and not deleted, returns the end date and the stored organization, and lets an open end win, otherwise the latest;
  - `RoleGrants`, by exact name;
  - `TargetGrants`, over assignments not ended, any active flag, roles LEFT JOINed, returning super, administrator, `has_assignment` and the latest end;
  - `HoldersBeyond`, in D5's shape;
  - `AdminUserByIDScoped`, `LockAdminUserScoped` and `AssignmentsOfUserScoped`, all with the scoped pair;
  - `ListAdminUsersScoped`, `CountAdminUsersScoped`, `ListAdminRolesScoped` and `AdminRoleByNameScoped`, with an unconditional `= ANY($n)` and the user count confined.

  Existing statements stay byte-identical.
  - Verified by 4.2, and by the existing store suites passing unchanged: `(cd test && go test -race -count=1 ./sqlstore/... ./pgxstore/... ./gormstore/... ./crossbackend/... ./storetest/...)`.
- [ ] 4.2 Add `test/sqlstore/delegation_statements_test.go`, which runs the statements on the test database.
  - `TestDelegationStatements` (table):
    - actor assignments: refused grants; a deactivated actor; a deleted actor; duplicates; an ended assignment;
    - target assignments: future-dated, ended, non-primary, inactive user, super flag on the assignment only with no stored role (dangling), an administrator privilege spelled `' SCRTY'` or `'Admin.Users'`, orphan grants of an unstored role (not held); an only open-ended assignment granting nothing (`has_assignment` true, end NULL); no assignment (`has_assignment` false);
    - holders: stronger; weaker; through a super role;
    - users: in the set, outside it, unknown, deleted and with no organization, through the same text;
    - sets: empty and NULL;
    - filters: the group filter intersected with the set;
    - role counts confined;
    - the assignments of an out-of-scope user;
    - `unscoped statement texts unchanged` (**pin**, compared with the strings recorded before the change).
  - `TestDelegationComparisonGrid` runs D5's grid through `Holds` and through the SQL statements.
  - `TestScopedListUsesIndexUnderGenericPlan`: seed 10k users across 50 organizations, `ANALYZE`, `SET plan_cache_mode = force_generic_plan`, then EXPLAIN the scoped count and list, and assert `organization_id` is an index condition.
  - Verified by `(cd test && go test -race -count=1 -run 'TestDelegationStatements|TestDelegationComparisonGrid|TestScopedListUsesIndexUnderGenericPlan' ./sqlstore/)`.
- [ ] 4.3 Add `BenchmarkHoldersBeyond` in `test/sqlstore`: a role with 100k holders and about 10 assignments each, on the success and refusal paths. It reports `ns/op` and, through `b.ReportMetric`, the median of the per-iteration durations it records. If the median exceeds 50 ms, stop and report for a design decision; do not add an index.
  - Verified by `(cd test && go test -run '^$' -bench BenchmarkHoldersBeyond -benchtime 20x ./sqlstore/)`, reading the `median-ms` metric.

## 5. Conformance in `test/admin`

- [ ] 5.1 Add `RunDelegationSuite(t, Fixture)` and the `DelegationFixture` hook. A fixture without the hook, or one whose delegating fixture is not a `GuardedFixture`, fails before any case. `RunWriteGuardSuite` is unchanged.
  - Red: `TestDelegationSuiteNeedsHook` (tag `admin_stub`) covers both failures. `TestWriteGuardSuiteIgnoresDelegation` is a **pin**.
  - Verified by `go test -tags admin_stub -run 'TestDelegationSuiteNeedsHook|TestWriteGuardSuiteIgnoresDelegation' ./test/admin/`.
- [ ] 5.2 Add one case per scenario of the delegation requirements in `security-administration` and `default-identity-store`. That includes:
  - offboarding: a deactivated, deleted, moved or unassigned actor;
  - the temporary-administrator handover cases, including a target whose only open-ended role grants nothing (`validity`);
  - the hook cases: error, panic, oversized, invalid, a reason as the error, cancellation, empty, failure during a role list, a super actor and an all-scoped actor unaffected;
  - a write-only actor's audited write and password set;
  - a consumer port's read on a marked context;
  - a hook that reads the store through its context, directly and through `Users.Get` (`ErrOrganizationsReentered`, surfaced as a hook failure);
  - a delegated write under `WithAuditRequired` on a user created earlier in the audited transaction (succeeds);
  - a delegated write inside a caller's transaction on a user created earlier in it (succeeds);
  - demoting peer administrators through their role (`grants`);
  - appointing an administrator;
  - clearing the organization;
  - events: the basis on change events, and the refusal event.
  - Verified by 5.4 and by groups 6–8.
- [ ] 5.3 Add the races (`HoldRole`, `HoldLastSuper`), and a statement-counting case: an own-scoped `ReplaceGrants` is refused `tenant` without `HoldersBeyond`, and an out-of-scope deactivation is refused without taking `LockLastSuper`.
  - Verified by 5.4 and by groups 6–8.
- [ ] 5.4 Add the toy-store delegation and every mutation listed in D10.
  - Red: `TestDelegationSuiteCatchesDefects` (table) fails while any variant passes its named case. Add the mutation "assigns without `FOR KEY SHARE` on the assigned role", caught by the assignment race case.
  - Verified by `go test -tags admin_stub -run TestDelegationSuiteCatchesDefects ./test/admin/`.

## 6. sqlstore

- [ ] 6.1 Add `WithDelegation()` and `WithDelegatedOrganizations(fn)`, with their refusals and the report.
  - Red: `TestIdentityStoreDelegationOptions` (table).
  - Verified by `go test -run TestIdentityStoreDelegationOptions ./store/sqlstore/`.
- [ ] 6.2 Wire the guarded path in D5's order:
  - the hook through `MemoizedOrganizations` (panic recovered) and `NormalizeOrganizations`;
  - the unlocked pre-check before the advisory locks;
  - the locks;
  - `ActorAssignment`, `RoleGrants` and `JudgeActor`;
  - the scoped load, `TargetGrants` (and `RoleGrants` for the assigned role), then `JudgeChange`;
  - `HoldersBeyond` and `JudgeHolders`, last;
  - the write;
  - the after-checks;
  - the basis reported back for events.

  Implement `DelegationChecker` with unlocked reads, in a `REPEATABLE READ READ ONLY` transaction on their own, or in the caller's transaction when there is one. Honour the call mark only for the call's own target and reads. Call the hook with a stripped, deciding context. Report the basis with `ReportBasis`.
  - Red: add `TestAdminDelegationConformance` to `test/sqlstore/admin_test.go`, plus `TestDelegationCheckInReadOnlyTx`.
  - Verified by `(cd test && go test -race -count=1 -run 'TestAdminWriteGuardConformance|TestIdentityStore_WriteGuards|TestAdminDelegationConformance|TestDelegationCheckInReadOnlyTx' ./sqlstore/)`.
- [ ] 6.3 Scope the reads (D5, D7): list, count, get, assignment list, and the role list, get and grants with their counts.
  - Verified by the same command as 6.2.

## 7. pgxstore

- [ ] 7.1 Same as 6.1, for `store/pgxstore`.
  - Verified by `(cd store/pgxstore && go test -run TestIdentityStoreDelegationOptions ./...)`.
- [ ] 7.2 Same as 6.2–6.3, for pgxstore. The hook runs before `BeginTx`, and inside a caller's `WithTx` before the first guard statement.
  - Red: add `TestDelegationCheckInReadOnlyTx` to `test/pgxstore`, including a caller's `WithTx`.
  - Verified by `(cd test && go test -race -count=1 -run 'TestAdminWriteGuardConformance|TestIdentityStore_WriteGuards|TestAdminDelegationConformance|TestDelegationCheckInReadOnlyTx' ./pgxstore/)`.

## 8. gormstore

- [ ] 8.1 Same as 6.1, for `store/gormstore`.
  - Verified by `(cd store/gormstore && go test -run TestIdentityStoreDelegationOptions ./...)`.
- [ ] 8.2 Same as 6.2–6.3, for gormstore.
  - Red: add `TestDelegationCheckInReadOnlyTx` to `test/gormstore`, including a store with a transaction resolver.
  - Verified by `(cd test && go test -race -count=1 -run 'TestAdminWriteGuardConformance|TestIdentityStore_WriteGuards|TestAdminDelegationConformance|TestDelegationCheckInReadOnlyTx' ./gormstore/)`.

## 9. Endpoints in `httpsec` and `prblmsec`

- [ ] 9.1 Add `WithAdminDelegation()` and its refusal.
  - Red: `TestAdminDelegationConstruction` (table). The option-absent row is a **pin**: the store delegates, the endpoints do not, and a non-super caller gets 403 `super-actor`.
  - Verified by `go test -run TestAdminDelegationConstruction ./httpsec/`.
- [ ] 9.2 Implement the gate: `adminDelegatedCalls map[string][]admin.Call`, with two calls for user deletion, and `Users.CheckCall` per call. `WithAdminOperation` runs after. Under delegation, the `userRecord` and `grantsRecord` check closures call `CheckCallTarget` with the operation's call (`CallSetActive` for deletion). Regenerate the `httpsec` mocks.
  - Red: `TestAdminDelegatedGate` (table):
    - each of the 18 operations served with its privileges and refused 403 `privilege` without them;
    - deletion without write;
    - a super caller;
    - a narrowing requirement;
    - a forced delete refused by the store.
  - Red: `TestAdminDelegatedCallsCoverEveryOperation`.
  - Red: extend `TestAdminCheckOrder` with privilege before body, privilege before `If-Match`, out-of-scope with a stale `If-Match` (404), and, for each user and assignment write, two strong tags without the read privilege (403 `privilege`) and one strong tag without it (served); a role write with a weak tag without role read (403 `privilege`); an actor holding assignment write and assignment read but not user write sending two strong tags to an assignment route (412 or 2xx, never 403).
  - Verified by `go test -run 'TestAdminDelegatedGate|TestAdminDelegatedCallsCoverEveryOperation|TestAdminCheckOrder' ./httpsec/`.
- [ ] 9.3 The session view and the reset trigger call `CheckCallTarget`.
  - Red: `TestAdminSessionsDelegated` and `TestAdminPasswordResetDelegated`: served; an administrator target (403 `target`); a temporary administrator resetting a permanent user (403 `validity`); out of scope (404, no event); the help-desk row.
  - Verified by `go test -run 'TestAdminSessionsDelegated|TestAdminPasswordResetDelegated' ./httpsec/`.
- [ ] 9.4 `lookup` recognises `*admin.DelegatedOrganizationsError` first. `escalationOf` and the `prblmsec` allow-list take every rule. A store refusal over HTTP emits both events.
  - Red: `TestAdminDeniedCauses` (table): each rule passes through verbatim; an unknown rule becomes `escalation`; not found emits nothing; the organizations error gives 500, also with a cause wrapping `admin.ErrNotFound` or an `*httpsec.ChallengeError`; a cancellation; both events on a store refusal.
  - Red: `TestStatusForErrorDelegatedOrganizations` in `httpsec`.
  - Red: `TestAdminEscalationRuleMember` in `prblmsec`.
  - Verified by `go test -run 'TestAdminDeniedCauses|TestStatusForErrorDelegatedOrganizations' ./httpsec/` and `(cd httpsec/prblmsec && go test -run TestAdminEscalationRuleMember ./...)`.
- [ ] 9.5 Framework parity.
  - Red: add delegated and refused rows to `TestAdminEndpointsAdapters`.
  - Verified by `(cd test && go test -race -count=1 -run TestAdminEndpointsAdapters .)`.
- [ ] 9.6 Document `WithAdminDelegation`, the delegated statuses and the two refusal events.
  - Verified by `go doc ./httpsec WithAdminDelegation`, `go vet ./httpsec/` and `gofmt -l httpsec`.

## 10. Integration and the final gate

- [ ] 10.1 Add `TestAdminDelegationEndToEnd` in `test/admin_e2e_test.go` over sqlstore. It covers a help-desk role; an organization administrator over two organizations through a hook; and, over HTTP, the help-desk, organization, administrator-protection, offboarding and temporary-administrator scenarios, with their events.
  - Verified by `(cd test && go test -race -count=1 -run TestAdminDelegationEndToEnd .)`.
- [ ] 10.2 Run the full suite once after the last code edit: `make check` and `make spec-check`.
  - Verified by both exiting 0.
- [ ] 10.3 Run the whole-branch review against every requirement of the four deltas. Fold its findings, then re-run 10.2.
  - Verified by a review with no open finding and a green 10.2 after it.

## Workflow follow-up

- Archive with `/opsx:archive` after 10.3.
- Refresh `enumeration-timing-equalization` so that it names `AdminUserByIDScoped` and `AssignmentsOfUserScoped`, and the extra heap fetch an out-of-scope row pays.
