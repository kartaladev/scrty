# Account State Enforcement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** with `WithSessionRevocation` configured, `admin.Users` ends a user's sessions after these committed changes:
- a deactivation;
- a deletion;
- a password set by an actor other than that user.

**Architecture:**
- The existing post-commit rename revocation in `Users.Update` is extracted into one helper.
- `setActive`, `Delete` and `SetPassword` call that helper after their event is reported.
- A failure returns `ErrSessionsNotRevoked` wrapping the cause, exactly as for a rename.

**Tech Stack:** Go 1.27, testify, the `table-test` form, the generated typed `MockSessionRevoker` (`admin/sessionrevoker_mock_test.go`), and `internal/detach`.

**Spec:**
- `openspec/changes/account-state-enforcement/specs/security-administration/spec.md`
- `openspec/changes/account-state-enforcement/design.md`: D1–D3 and the Failure modes table.

## Global Constraints

- **No new option, port method or error.** The `SessionRevoker` interface is unchanged.
- **Revocation runs after the event and audit.** It uses `detach.Bounded(ctx, detach.RevocationTimeout)`, so the caller's cancellation does not stop it.
- **A self-service password set** (`ActorFrom(ctx) == userID`) never revokes. A `system:` actor counts as an administrator.
- **Error text** never contains a username or email.
- **Test-first:** the red step fails on an assertion.
- **Commits** end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, with no session link.

## Review Focus

1. **Deactivate on a user deleted between read and write.** Expected: the store's `ErrNotFound` is returned and nothing is revoked. Covered by a row in Task 2.2.
2. **The actor ID differs from the target only in case.** Expected: IDs are compared exactly, as `identity.UserID` is opaque, so the call counts as an administrator's and revokes. Covered by a row in Task 2.4.
3. **The revoker panics.** Expected: the panic propagates, as from the rename path, and is not swallowed. Accepted, and documented in the godoc. No test.
4. **No revoker and a deactivation.** Expected: unchanged behaviour, with no nil dereference. Covered by a row in Task 2.2.
5. **A context with no actor.** Expected: `ErrNoActor` before any write, and no revocation. Covered by a row in Tasks 2.2, 2.3 and 2.4.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1, 2.1–2.5, 4.1, 4.2 | `admin/users.go`, `admin/users_options.go`, `admin/errors.go`, `admin/users_revocation_test.go` (new), `admin/example_rename_test.go` | Sonnet | the pattern exists (rename); the plan decides every case |
| B (after A) | 3.1, 4.3 | `test/sqlstore/account_state_sessions_test.go` (new), `CHANGELOG.md` | Sonnet | an end-to-end test over existing helpers |

Each dispatch gets a Sonnet reviewer, and the main session runs the scoped verification after each one.

---

### Task 1.1: Reproduce

**Files:**
- Test: `admin/users_revocation_test.go`

- [ ] **Step 1: Write `TestUsers_AccountChangesRevokeSessions`.** It is a table with three rows: deactivate, delete, and `SetPassword` with actor `root` and target `ada`. Each row builds `NewUsers(storeMock, WithSessionRevocation(revokerMock))`, expects `revokerMock.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("ada")).Return(nil).Times(1)`, and calls the method.
- [ ] **Step 2: Run** `go test -run TestUsers_AccountChangesRevokeSessions -count=1 ./admin/`. Expected: FAIL with "missing call(s) to DeleteByUser" on every row. Record the output.

### Task 2.1: Extract the helper

**Files:**
- Modify: `admin/users.go`

**Interfaces:**
- Produces: `func (u *Users) revokeAfterCommit(ctx context.Context, userID identity.UserID) error`. It returns nil when no revoker is configured. Otherwise it returns nil, `fmt.Errorf("%w: %w", ErrSessionsNotRevoked, err)`, or the existing bound-reached variant.

- [ ] **Step 1: Run** `go test -run 'TestUpdate_SessionRevocation' -count=1 ./admin/`. Expected: PASS before the change.
- [ ] **Step 2: Move** the body at `users.go:402-420` into the helper, and call it from `Update` under the unchanged rename condition.
- [ ] **Step 3: Run it again.** Expected: PASS, unchanged.

### Task 2.2: Deactivation

**Files:**
- Modify: `admin/users.go` (`setActive`)
- Test: `admin/users_revocation_test.go`

- [ ] **Step 1: Write `TestUsers_DeactivateRevocation`.** It is a table whose rows each have an `assert` closure:
  - committed: revoker called once;
  - already inactive (store reports no write): `Times(0)`, no event;
  - stale (`ErrStaleUpdate`): `Times(0)`;
  - not found: `Times(0)` (Review Focus 1);
  - reactivate: `Times(0)`;
  - no revoker: no panic (Review Focus 4);
  - no actor: `ErrNoActor`, no store call (Review Focus 5);
  - revoker error: `errors.Is(err, ErrSessionsNotRevoked)`, `errors.Is(err, cause)`, the returned user has `Active == false`, and the event sink holds one `UserArchived`.
- [ ] **Step 2: Run it.** Expected: FAIL on the committed and revoker-error rows.
- [ ] **Step 3: Implement.** In `setActive`, after reporting, call `u.revokeAfterCommit` only when `active == false` and the store reported a write.
- [ ] **Step 4: Run it.** Expected: PASS.

### Task 2.3: Deletion

- [ ] **Step 1: Write `TestUsers_DeleteRevocation`.** Rows:
  - committed: called once;
  - `ErrNotFound`: `Times(0)`;
  - stale: `Times(0)`;
  - no actor;
  - revoker error: only `ErrSessionsNotRevoked` is returned and one `UserDeleted` event was emitted.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement.** In `Delete`, after reporting, `return u.revokeAfterCommit(ctx, userID)`.
- [ ] **Step 4: Run it.** Expected: PASS.

### Task 2.4: Password set

- [ ] **Step 1: Write `TestUsers_SetPasswordRevocation`.** Rows, each by actor:
  - `root` → called once;
  - `ada` → `Times(0)`;
  - `system:migrate` → called once;
  - `ADA` → called once (Review Focus 2);
  - policy refusal → `Times(0)`;
  - stale → `Times(0)`;
  - no actor → `ErrNoActor`;
  - revoker error → the user is returned, `ErrSessionsNotRevoked`, the store mock saw the new hash, and one `AuthnPasswordChange` event.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement.** After the event: `if actor != string(userID) { return updated, u.revokeAfterCommit(ctx, userID) }`. Use the actor string `ActorFrom` returns, compared exactly.
- [ ] **Step 4: Run it, plus Task 1.1's test.** Expected: PASS.

### Task 2.5: Detached and bounded

- [ ] **Step 1: Write `TestUsers_AccountChangeRevocationDetached`.** It is a table over the three calls with two cases each:
  - cancel the caller's context inside the store mock's write; the revoker mock asserts `ctx.Err() == nil` and that the context has a deadline;
  - the revoker blocks on `<-ctx.Done()`.

  Shrink the bound through the package's existing test seam (the one `TestUpdate_SessionRevocationDetached` uses). Assert a return within the shortened bound with `errors.Is(err, context.DeadlineExceeded)`.
- [ ] **Step 2: Run it.** Expected: PASS if 2.2–2.4 used the helper. Otherwise FAIL, and route the call through the helper.
- [ ] **Step 3: Verify.** Run `go test -race -count=1 ./admin/...`, `go vet ./admin/...` and `gofmt -l admin`. Expected: all pass.

### Tasks 4.1–4.2: Godoc and example

- [ ] **Step 1: Extend `ExampleWithSessionRevocation`** with a deactivation, printing the number of sessions left, `0`. Run it. Expected: FAIL until the example's revoker counts calls; then PASS.
- [ ] **Step 2: Rewrite the godoc** of `WithSessionRevocation`, `ErrSessionsNotRevoked`, `Deactivate`, `Delete` and `SetPassword`. It covers:
  - the revoking-change table from D1;
  - the self-service rule;
  - the system-actor rule;
  - the transaction caveat;
  - `Delete`'s committed-but-error case.
- [ ] **Step 3: Commit:** `fix(admin): session revocation covers deactivation, deletion and administrator password sets`.

### Task 3.1: End to end

**Files:**
- Create: `test/sqlstore/account_state_sessions_test.go`

**Interfaces:**
- Consumes: the helpers in `test/sqlstore/rename_sessions_test.go` (PostgreSQL helper, identity store, `*session.Sessions`).

- [ ] **Step 1: Write `TestAccountStateSessions`.** It is a table whose rows each create `ada` with two sessions, then act:
  - deactivate, then reactivate: zero sessions load;
  - delete: zero load;
  - `SetPassword` as `root`: zero load;
  - `SetPassword` as `ada`: two load.
- [ ] **Step 2: Run it against today's code** (stash nothing; run before A merges, or on `main`). Expected: FAIL on the deactivate row.
- [ ] **Step 3: Run it after A.** Run `(cd test && go test -race -count=1 -run 'AccountState|RenameSessions' ./sqlstore/...)`. Expected: PASS.
- [ ] **Step 4: Update `CHANGELOG.md`.** Under `## [Unreleased]`, add a *Changed* entry. Then commit.

### Task 5: Gate

- [ ] The main session runs the scoped commands, then `make check` and `make spec-check`. Expected: exit 0.
- [ ] Whole-branch review (Sonnet) against the delta spec.
