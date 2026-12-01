# Admin Last-Holder Protection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** an identity store built with `WithProtectedPrivileges` refuses, with `admin.ErrLastHolder`, any write that takes a protected privilege's holder count from at least one to zero. It stays correct under concurrency.

**Architecture:** every judged write runs these steps in order:
1. Take `pg_advisory_xact_lock` per protected privilege, in sorted key order, as the transaction's first statement.
2. Count the holders.
3. Perform the write.
4. Count again.
5. Roll back if the count went from at least one to zero.

The holder count mirrors the privilege authorizer. The admin services and ports are unchanged.

**Tech Stack:** Go 1.27, PostgreSQL 15 and 18 (testcontainers helpers), the three identity stores, the `test/admin` conformance harness with `together` and `raceRounds`.

**Spec:**
- `openspec/changes/admin-last-holder/specs/security-administration/spec.md`
- `openspec/changes/admin-last-holder/specs/default-identity-store/spec.md`
- `openspec/changes/admin-last-holder/design.md`: D1–D7 and the Failure modes table.

## Global Constraints

- **Prerequisite:** `admin-groups-organizations` has merged. Its lock-order comment is the one being extended.
- **Default is off.** Without the option, no extra statement runs on any write.
- **Holder** (D2): the user is active and not deleted; the assignment is primary and in force by the database's `now()` (`start_date IS NULL OR <= now()`, `valid_until IS NULL OR > now()`); and the role is either a super role or grants the privilege with scope `all` or empty, under `lower(btrim())` name equality.
- **Advisory key:** `hashtextextended('scrty:last-holder:' || lower(btrim(group)) || '/' || lower(btrim(resource)) || '/' || lower(btrim(privilege)), 0)`.
- **Judged writes** are exactly D4's table. No other write takes the lock.
- **A judged write in a caller transaction stricter than READ COMMITTED** gets `ErrIsolationTooStrong`.
- **`ErrLastHolder` text** names `group/resource/privilege`, never a user.
- **Test-first:** the red step fails on an assertion.
- **Commits** end with the Co-Authored-By line, and no session link.

## Review Focus

1. **Two protected privileges, one write removing the last holder of the second only.** Expected: refused, naming the second privilege. Covered by a conformance row in Task 3.1.
2. **A reducing write inside a caller's READ COMMITTED transaction that already ran other statements.** Expected: the lock is still the first statement of the write's savepoint, and the outcome is correct. Covered by a conformance row in Task 3.1.
3. **`ReplaceGrants` that re-sends the same grants unchanged.** Expected: not refused (before = after). Covered by a conformance row in Task 3.1.
4. **A user who is both the last holder and the target of `Delete` while already inactive.** Expected: allowed (before = 0 for that user). Covered by a conformance row in Task 3.1.
5. **Protected-privilege names with surrounding spaces in the option.** Expected: folded, and duplicates collapse. Covered by a row in Task 2.2.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1, 2.1, 2.2 | `admin/errors.go`, `admin/records.go`, `admin/errors_test.go`, `internal/pgschema/admin_holders.go` (new), the `internal/pgschema/admin_roles.go` comment, `store/sqlstore/protected.go` (new), and the reducing writes in `store/sqlstore/admin_*.go` and `identity.go`, plus `test/sqlstore/last_holder_test.go` | Opus | concurrency and refusal logic written for the first time |
| B (after A, B1 and B2 in parallel) | 2.3 / 2.4 | B1: `store/pgxstore/protected.go` and its writes. B2: `store/gormstore/protected.go` and its writes | Sonnet | mirror sqlstore over the same SQL |
| C (after B) | 3.1, 3.2, 4.1, 4.2 | `test/admin/conformance_last_holder.go` (new), `test/admin/fixture.go`, `test/internal/adminfix/*`, `test/admin/toystore_test.go`, godoc, `CHANGELOG.md`, `README.md` | Opus | race proof |

Reviewers: Opus for A and C, Sonnet for B. The main session runs the scoped verification after each dispatch.

---

### Task 1.1: The error and the type

**Interfaces:**
- Produces:
  - `type ProtectedPrivilege struct{ Group, Resource, Privilege string }`;
  - `var ErrLastHolder = errors.New("admin: the change would leave no holder of a protected privilege")`;
  - `func LastHolderError(p ProtectedPrivilege) error`, which returns an error that `errors.Is` matches against `ErrLastHolder`, with text `admin: the change would leave no holder of a protected privilege: settings/roles/update`.

- [ ] **Step 1: Write `TestErrLastHolder`** (table). Assert:
  - `errors.Is(err, ErrLastHolder)`;
  - no match against each of `ErrNotFound`, `ErrAlreadyExists`, `ErrStillAssigned`, `ErrStaleUpdate`, `ErrUnknownPrivilege`, `ErrInvalidInput`, `ErrNoActor` and `ErrSessionsNotRevoked`;
  - the text contains `settings/roles/update`.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement it.** Run again. Expected: PASS.

### Task 2.1: The SQL

**Files:** `internal/pgschema/admin_holders.go`

**Interfaces:**
- Produces:
  - `const LockProtectedPrivilege = "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))"`;
  - `const CountProtectedHolders`, with params `($1 group, $2 resource, $3 privilege)`, returning `count(DISTINCT u.id)`;
  - `func ProtectedKey(p admin.ProtectedPrivilege) string`. If importing `admin` here would create a cycle, it takes the three strings instead.

- [ ] **Step 1: Write the statements**, and update the lock-order comment to: protected-privilege advisory locks first, then group, organization, role and user rows, then other advisory locks. They are verified by Task 2.2's fixture table.

### Task 2.2: sqlstore protection

**Files:** `store/sqlstore/protected.go`, and the reducing writes

**Interfaces:**
- Produces:
  - `func WithProtectedPrivileges(ps ...admin.ProtectedPrivilege) Option`. A blank field is a configuration error; entries are trimmed, folded and deduplicated (Review Focus 5).
  - `func (s *IdentityStore) guarded(ctx context.Context, q querier, write func() error) error`.
- Decided here:
  - `guarded` returns `write()` directly when no privileges are configured.
  - Otherwise it runs `requireReadCommitted`, then the locks in sorted key order, then the before counts, then `write()`, then the after counts. It returns `admin.LastHolderError(p)` for the first privilege whose count went from at least one to zero, so the transaction rolls back.
  - It wraps the body of every D4 write, inside the existing `atomically` transaction, before the write's own row locks.
- For each D4 path, the judged condition is decided at the call site:
  - `UpdateRole`: the super flag changed;
  - `DeleteRole`: forced;
  - `AddAssignment`: primary;
  - `SetActive`: to inactive;
  - identity `Update`: it names roles.

- [ ] **Step 1: Write `TestIdentityStore_LastHolder` in `test/sqlstore`.** It is a table that seeds through SQL fixtures (the D2 holder table plus one row per D4 path). Assert that a refusal returns `ErrLastHolder`, and that the role version and rows are unchanged. Also cover:
  - a blank field gives a construction error;
  - the folded duplicates.
- [ ] **Step 2: Run it.** Expected: FAIL (the deactivation of the only holder succeeds).
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run** `(cd test && go test -race -count=1 -run LastHolder ./sqlstore/...)`. Expected: PASS.
- [ ] **Step 5: Commit:** `feat(sqlstore): last-holder protection`.

### Tasks 2.3–2.4: pgxstore and gormstore

- [ ] **Step 1 (per store):** mirror `WithProtectedPrivileges` and `guarded` over the same statements and each store's transaction helper.
- [ ] **Step 2: Run** the store's `TestIdentityStore_LastHolder`. Expected: PASS.
- [ ] **Step 3: Commit each store separately.**

### Task 3.1: Conformance cases

**Interfaces:**
- Produces:
  - `func RunLastHolderSuite(t *testing.T, f Factory)`;
  - `Fixture.WithProtection(ps ...admin.ProtectedPrivilege) Fixture`, which a harness implements by rebuilding its store with the option. A harness that returns nil skips the suite with `t.Skip("store does not claim last-holder protection")`.

- [ ] **Step 1: Write the rows** of `tasks.md` 3.1, plus Review Focus 1–4.
- [ ] **Step 2: Red.** Use the toy store variant that counts only after the write. Expected: FAIL on the fresh-installation row.
- [ ] **Step 3: Run the three harnesses.** Expected: PASS.

### Task 3.2: Race case

- [ ] **Step 1: Write the race case** with `together(t, 2, …)` over `raceRounds`. `root` and `ops` are the only holders. One goroutine deactivates `root`; the other removes `ops`'s holding assignment. Alternate which goroutine starts first per round. Assert exactly one nil, one `ErrLastHolder`, and `CountProtectedHolders` ≥ 1 after the round.
- [ ] **Step 2: Red.** Run against the toy store without the lock. Expected: FAIL.
- [ ] **Step 3: Run** `(cd test && go test -race -count=1 -run 'LastHolder' ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/...)`. Expected: PASS.

### Tasks 4.1–4.2: Docs

- [ ] **Step 1: Write the godoc** listing the default, the holder definition, the judged writes, expiry not prevented, the database clock and the isolation requirement. Add `ExampleWithProtectedPrivileges` in `store/sqlstore`. Run `go test -run Example ./store/sqlstore/`. Expected: PASS.
- [ ] **Step 2: Update `CHANGELOG.md`** (*Added*) and the README (map `ErrLastHolder` to 409). Commit.

### Task 5: Gate

- [ ] The main session runs every scoped command, then `make check` and `make spec-check`. Expected: exit 0.
- [ ] Whole-branch review (Opus) against both delta specs.
