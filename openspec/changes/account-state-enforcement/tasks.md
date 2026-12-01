# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill, and revoker doubles use the generated typed mocks (`use-mockgen`). Each task states how completion is verified.

**Scoped verification** (`test-scope.md`). `admin` and its dependents:

- `go test -race -count=1 ./admin/...`
- `(cd test && go test -race -count=1 ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/... .)`, which needs Docker
- `go vet ./admin/...` and `test -z "$(gofmt -l admin)"`

## 1. Reproduce the gaps

- [x] 1.1 Add `TestUsers_AccountChangesRevokeSessions` in `admin/users_revocation_test.go`. It is a table over deactivate, delete, and a password set by `root` for `ada`, each with a session-revoker mock expecting `DeleteByUser(ada)` once.
  - Red: run it on today's code and record the failure (the expected call is missing).
  - If any row passes, drop that row's change and record why.
  - Verified by: the recorded red output.

## 2. One post-commit step

- [x] 2.1 Refactor the rename revocation into `endSignIns` (D1), used by `Update` with grants off.
  - This is a behaviour-preserving extraction, so no new red step.
  - Verified by: `TestUpdate_SessionRevocation` and `TestUpdate_SessionRevocationDetached` passing before and after.
  - Mutation check: make the helper skip the call and confirm both fail. Then restore.
- [x] 2.2 Deactivation ends sessions after a committed write. Verified by the table test `TestUsers_DeactivateRevocation`:
  - committed: called once;
  - repeat: not called, no event;
  - stale: not called;
  - not found: not called;
  - reactivate: not called;
  - no revoker: no panic;
  - no actor: `ErrNoActor` and no store call;
  - revoker error: the inactive user is returned with `ErrSessionsNotRevoked` and the cause, and one `UserArchived` event is emitted.
- [x] 2.3 Deletion ends sessions after a committed soft delete. Verified by `TestUsers_DeleteRevocation`:
  - committed: called once;
  - `ErrNotFound`: not called;
  - stale: not called;
  - no actor;
  - revoker error: only `ErrSessionsNotRevoked`, the user loads as not found, and one `UserDeleted` event is emitted.
- [x] 2.4 Password set: an administrator's revokes, a self-service one does not (D2). Verified by `TestUsers_SetPasswordRevocation`:
  - principal `root` setting `ada`'s password: called once;
  - principal `ada` setting her own: not called;
  - `WithSystemActor("migrate")`: called;
  - principal `ADA` against target `ada`: called, because IDs are compared exactly;
  - policy refusal: not called;
  - stale: not called;
  - revoker error: `ada` is returned with `ErrSessionsNotRevoked`, the new hash is stored, and one `AuthnPasswordChange` event is emitted.
- [x] 2.5 Add `GrantRevoker` and `WithGrantRevocation` (D4), and wire them into `endSignIns` with the causes in D1's table. Generate the mock.
  - Red: a stub option that never calls the revoker.
  - Verified by the table test `TestUsers_GrantRevocation`:
    - deactivate, delete and the administrator's password set call `RevokeUserGrants(ada, <cause>)` once each;
    - rename, self-service password set and reactivate never call it;
    - a grant revoker alone (no session revoker) works;
    - a revoker error gives `ErrSessionsNotRevoked`;
    - nil and typed-nil values fail `NewUsers` with `ErrConfig`.
- [x] 2.6 Every new revocation is detached and bounded. Verified by `TestUsers_AccountChangeRevocationDetached`, a table over deactivate, delete and the administrator's password set, for both revokers, under `testing/synctest`:
  - a caller context cancelled after the commit: the revoker sees a live context with a deadline;
  - a revoker blocking on `<-ctx.Done()`: the call returns at the bound with `context.DeadlineExceeded`.

  Mutation check: call the revoker on the caller's context and confirm the test fails.

## 3. End to end

- [x] 3.1 Add `test/sqlstore/account_state_sessions_test.go`, using a real `*session.Sessions`, the sqlstore identity store and a real OpenID Provider:
  - deactivating `ada` leaves no session loading, even after reactivation, and her offline refresh token is refused;
  - deleting her leaves none;
  - setting her password as `root` leaves none;
  - setting it as `ada` leaves hers loading.

  Red: written and run first against the pre-change tree (task 1.1's commit); the deactivation row fails. Verified by `(cd test && go test -race -count=1 -run 'AccountState|RenameSessions' ./sqlstore/...)`.

## 4. Documentation

- [x] 4.1 Change `ErrSessionsNotRevoked`'s text and godoc (D3). Update the godoc of `WithSessionRevocation` and `WithGrantRevocation`, covering:
  - the table in D1;
  - the self-service and system-actor rules;
  - the transaction caveat;
  - retrying through the revoker directly;
  - the users deactivated before the upgrade.

  Also update `Deactivate`, `Delete` and `SetPassword`. Verified by `go doc` showing the text, by `go vet ./admin/...`, and by `TestErrors` asserting the new message.
- [x] 4.2 Extend `ExampleWithSessionRevocation` with a deactivation, printing `0` sessions left. Verified by `go test -run ExampleWithSessionRevocation ./admin/`.
- [x] 4.3 Under `## [Unreleased]` in `CHANGELOG.md`:
  - *Changed*: the widened revocation, `Delete`'s error, and the error text;
  - *Added*: `WithGrantRevocation`.

  Verified by review against D1–D4.

## 5. Integration

- [x] 5.1 Run the scoped verification above and read its output. Verified by every command exiting zero.
- [ ] 5.2 Final gate before the whole-branch review: `make check` and `make spec-check`. Verified by both exiting zero, with output read after the last code edit.

## Workflow follow-up

- Run the whole-branch review against every requirement of `specs/security-administration/spec.md`.
- Archive the change after review.
