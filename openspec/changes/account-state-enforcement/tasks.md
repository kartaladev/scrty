# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill, and revoker doubles use the generated `MockSessionRevoker` (`use-mockgen`). Each task states how completion is verified.

**Scoped verification** (`test-scope.md`). `admin` and its dependents:

- `go test -race -count=1 ./admin/...`
- `(cd test && go test -race -count=1 ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/... .)`, which runs the admin conformance suite, the end-to-end admin tests and the rename-sessions test against PostgreSQL. Needs Docker.
- `go vet ./admin/...` and `test -z "$(gofmt -l admin)"`

## 1. Reproduce the gaps

- [ ] 1.1 Add `TestUsers_AccountChangesRevokeSessions` in `admin/users_revocation_test.go`, a table over deactivate, delete and administrator's set-password, each with a revoker mock expecting `DeleteByUser(userID)` once.
  - Red: run it on today's code and record the failing output (the expected call never happens).
  - If any row passes, that claim was wrong: drop that row's change and record why in the design.
  - Verified by: the recorded red output.

## 2. One post-commit revocation step

- [ ] 2.1 Refactor the rename revocation into one helper, `revokeAfterCommit`, used by `Update` (D1).
  - Red step: not needed for a refactor covered by existing tests. Instead run `TestUpdate_SessionRevocation` and `TestUpdate_SessionRevocationDetached` before and after.
  - Verified by: both tests passing unchanged.
- [ ] 2.2 Deactivation revokes after a committed write. Turns 1.1's deactivate row green. Verified by a table test `TestUsers_DeactivateRevocation`, which covers:
  - committed deactivation: revoker called once;
  - repeat deactivation: not called, no event;
  - stale version: not called;
  - reactivation: not called;
  - no revoker configured: nothing happens;
  - revoker error: the inactive user is returned with `ErrSessionsNotRevoked` and the cause, and one `UserArchived` event is emitted.
- [ ] 2.3 Deletion revokes after a committed soft delete. Turns 1.1's delete row green. Verified by `TestUsers_DeleteRevocation`, which covers:
  - committed: called once;
  - already deleted (`ErrNotFound`): not called;
  - stale: not called;
  - revoker error: only `ErrSessionsNotRevoked` is returned, the user loads as not found, and one `UserDeleted` event is emitted.
- [ ] 2.4 An administrator's password set revokes; a self-service one does not (D2). Turns 1.1's set-password row green. Verified by `TestUsers_SetPasswordRevocation`, which covers:
  - actor `root` setting `ada`: called once;
  - actor `ada` setting her own: not called;
  - system actor: called;
  - password refused by the policy: not called;
  - stale: not called;
  - revoker error: `ada` is returned with `ErrSessionsNotRevoked`, the new hash is stored, and one `AuthnPasswordChange` event is emitted.
- [ ] 2.5 Every new revocation is detached and bounded. Verified by `TestUsers_AccountChangeRevocationDetached`, a table over deactivate, delete and administrator's set-password, which covers:
  - a caller context cancelled after the commit: the revoker still runs on a context that is live and has a deadline;
  - a revoker blocking until its context ends: the call returns within the bound with `ErrSessionsNotRevoked` and `context.DeadlineExceeded`.

  The test uses a fake clock or the injectable bound, never a 10 s sleep.

## 3. End to end with a real session manager

- [ ] 3.1 Extend `test/sqlstore/rename_sessions_test.go` (or add `account_state_sessions_test.go` beside it) with a real `*session.Sessions` and the sqlstore identity store:
  - deactivate `ada`: none of her sessions loads, even after reactivation;
  - delete her: none loads;
  - set her password as `root`: none loads;
  - set it as `ada`: hers still load.

  Red step: the deactivation case fails on today's code. Verified by `(cd test && go test -race -count=1 -run 'AccountState|RenameSessions' ./sqlstore/...)`.

## 4. Documentation

- [ ] 4.1 Update the godoc of `WithSessionRevocation` (every revoking change, the self-service rule, the transaction caveat), `ErrSessionsNotRevoked`, `Users.Deactivate`, `Users.Delete` and `Users.SetPassword`. Verified by `go doc ./admin WithSessionRevocation` showing the new text, and by `go vet ./admin/...`.
- [ ] 4.2 Extend `ExampleWithSessionRevocation` (`admin/example_rename_test.go`) with a deactivation. Verified by `go test -run ExampleWithSessionRevocation ./admin/`.
- [ ] 4.3 Under `## [Unreleased]` in `CHANGELOG.md`, add a *Changed* entry for the widened revocation and for `Delete` returning `ErrSessionsNotRevoked` after a committed deletion. Verified by review against D1–D3.

## 5. Integration

- [ ] 5.1 Run the scoped verification above and read its output. Verified by every command exiting zero.
- [ ] 5.2 Final gate before the whole-branch review: `make check` and `make spec-check`. Verified by both exiting zero, with output read after the last code edit.

## Workflow follow-up

- Run the whole-branch review against every requirement of `specs/security-administration/spec.md`.
- Archive the change after review.
