# Account State Enforcement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** with the revocation options configured, `admin.Users` ends sign-ins after these committed changes:
- a deactivation;
- a deletion;
- a password set by someone other than the user.

Sessions are ended through `WithSessionRevocation`, and every provider grant through the new `WithGrantRevocation`.

**Architecture:**
- A single post-commit helper, `endSignIns`, extracted from the rename path, runs both revokers on one detached, bounded context.
- `setActive`, `Delete` and `SetPassword` call it after reporting their event.
- Failures surface as `ErrSessionsNotRevoked`.

**Tech Stack:** Go 1.27, testify, the `table-test` form, typed mocks for `SessionRevoker` and `GrantRevoker`, `testing/synctest`, and `internal/detach`.

**Spec:**
- `openspec/changes/account-state-enforcement/specs/security-administration/spec.md`
- `openspec/changes/account-state-enforcement/design.md`: D1–D4 and the Failure modes table.

## Global Constraints

- **Revokers run after the event and audit**, on `detach.Bounded(ctx, detach.RevocationTimeout)`.
- **Self-service** means `identity.PrincipalFromContext(ctx)` returns a principal whose `ID == userID`, compared exactly. A system actor is never self-service.
- **Grant causes:** `admin_deactivation`, `admin_deletion`, `admin_password_set`. Rename revokes no grants.
- **`ErrSessionsNotRevoked`'s text** is `admin: the user's sign-ins were not ended`. No error text contains a username or email.
- **Test-first:** the red step fails on an assertion. Use `synctest` for time, never sleeps.
- **Git is the main session's job.** Dispatches do not commit.

## Review Focus

1. **Deactivate on a user deleted between read and write.** Expected: `ErrNotFound`, and nothing revoked. Covered by a row in 2.2.
2. **An actor ID that differs from the target only in case.** Expected: counts as an administrator. Covered by a row in 2.4.
3. **Both revokers configured, the session revoker fails and the grant revoker succeeds.** Expected: grants still revoked, and the error wraps the session cause. Covered by a row in 2.5.
4. **A context with no actor.** Expected: `ErrNoActor` before any write. Covered by rows in 2.2–2.4.
5. **A revoker that panics.** Expected: it propagates, as from the rename path. Accepted. No test.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1, 2.1, 2.2, 2.3 | `admin/users.go`, `admin/users_revocation_test.go` (new) | Opus | behaviour-preserving extraction of shared code (2.1) plus the first callers |
| B (after A) | 2.4, 2.5, 2.6, 4.1, 4.2 | `admin/users.go`, `admin/users_options.go`, `admin/ports.go`, `admin/errors.go`, `admin/grantrevoker_mock_test.go` (generated), `admin/users_revocation_test.go`, `admin/example_rename_test.go`, `admin/errors_test.go` | Sonnet | the pattern is fixed by A; the plan decides every case |
| C (after B) | 3.1, 4.3 | `test/sqlstore/account_state_sessions_test.go` (new), `CHANGELOG.md` | Sonnet | end to end over existing helpers |

The main session runs the scoped verification and commits after each dispatch. Reviewers: Opus for A, Sonnet for B and C.

---

### Task 1.1: Reproduce

- [ ] **Step 1:** Write `TestUsers_AccountChangesRevokeSessions`. There are three rows, each building `NewUsers(store, WithSessionRevocation(rev))` with `rev.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("ada")).Times(1)`.
- [ ] **Step 2:** Run `go test -run TestUsers_AccountChangesRevokeSessions -count=1 ./admin/`. Expected: FAIL with missing calls. Record the output. The main session commits this red test alone (with `t.Skip` removed in 2.2), so task 3.1 can run against it.

### Task 2.1: Extract `endSignIns`

**Interfaces:**
- Produces: `func (u *Users) endSignIns(ctx context.Context, userID identity.UserID, cause string, grants bool) error`. It returns nil when nothing is configured, and otherwise the joined failures wrapped as `fmt.Errorf("%w: %w", ErrSessionsNotRevoked, errors.Join(...))`, or the bound-reached variant.

- [ ] **Step 1:** Run `go test -run 'TestUpdate_SessionRevocation' -count=1 ./admin/`. Expected: PASS.
- [ ] **Step 2:** Move `users.go:402-420` into the helper. `Update` calls it with `grants=false` under the unchanged rename condition.
- [ ] **Step 3:** Run it again. Expected: PASS. Then run the mutation check (skip the call: FAIL), and restore.

### Tasks 2.2–2.3: Deactivation and deletion

- [ ] **Step 1:** Write `TestUsers_DeactivateRevocation` and `TestUsers_DeleteRevocation` with the rows from tasks.md.
- [ ] **Step 2:** Run them. Expected: FAIL on the committed rows.
- [ ] **Step 3:** In `setActive`, when `active == false` and the store wrote, call `u.endSignIns(ctx, id, "admin_deactivation", true)`. In `Delete`, call `return u.endSignIns(ctx, id, "admin_deletion", true)`.
- [ ] **Step 4:** Run them, together with 1.1's test. Expected: PASS.

### Task 2.4: Password set

- [ ] **Step 1:** Write `TestUsers_SetPasswordRevocation` with the rows from tasks.md. Set principals with `identity.ContextWithPrincipal`, and the system actor with `admin.WithSystemActor`.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** After the event:

  ```go
  if p, ok := identity.PrincipalFromContext(ctx); !ok || p.ID != userID || isSystem(ctx) {
      return updated, u.endSignIns(ctx, userID, "admin_password_set", true)
  }
  return updated, nil
  ```

  `isSystem` reads the same context value `ActorFrom` uses.
- [ ] **Step 4:** Run it. Expected: PASS.

### Task 2.5: Grant revoker

**Interfaces:**
- Produces:
  - `type GrantRevoker interface{ RevokeUserGrants(ctx context.Context, user identity.UserID, cause string) error }`
  - `func WithGrantRevocation(revoker GrantRevoker) UsersOption`

- [ ] **Step 1:** Add the port with `//go:generate mockgen -typed` and run `go generate ./admin/`. Write `TestUsers_GrantRevocation` with the rows from tasks.md plus Review Focus 3. Add `var _ admin.GrantRevoker = (*oidcprovider.Provider)(nil)` in an external test file to pin compatibility.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Implement the option (nil and typed nil give `ErrConfig`) and the call in `endSignIns`.
- [ ] **Step 4:** Run it. Expected: PASS.

### Task 2.6: Detached and bounded

- [ ] **Step 1:** Write `TestUsers_AccountChangeRevocationDetached` with `synctest.Test`, following `TestUpdate_SessionRevocationDetached`.
- [ ] **Step 2:** Run it. Expected: PASS. Then run the mutation check (use the caller's context: FAIL), and restore.
- [ ] **Step 3:** Run `go test -race -count=1 ./admin/...`, `go vet ./admin/...` and `gofmt -l admin`. Expected: clean.

### Tasks 4.1–4.2: Error text, godoc, example

- [ ] **Step 1:** Assert the new message in `TestErrors`. Run it. Expected: FAIL.
- [ ] **Step 2:** Change the text and every godoc listed in tasks.md 4.1, and extend the example. Run `go test -run 'TestErrors|ExampleWithSessionRevocation' ./admin/`. Expected: PASS.

### Task 3.1: End to end

- [ ] **Step 1:** Write `TestAccountStateSessions` with the rows from tasks.md. It uses the provider test helpers already used by the `test` module's OIDC tests to mint an offline refresh token.
- [ ] **Step 2:** Run it on 1.1's commit. Expected: FAIL on the deactivation row. Run it after B. Expected: PASS.
- [ ] **Step 3:** Add the `CHANGELOG.md` entries.

### Task 5: Gate

- [ ] The main session runs the scoped commands, then `make check` and `make spec-check`. Expected: exit 0. Then the whole-branch review (Opus) against the delta spec.
