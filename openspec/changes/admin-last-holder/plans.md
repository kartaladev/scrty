# Admin Last-Holder Protection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** an identity store built with `WithProtectedPrivileges` refuses, with `admin.ErrLastHolder`, any judged write that takes a protected privilege from having a holder to having none. The guarantee holds under concurrency.

**Architecture:** a judged write runs these steps:
1. Take two-integer advisory locks, one per protected privilege, as its first statement.
2. Check that a holder exists, at the store's clock time.
3. Write.
4. Check again.
5. Roll back on a true-to-false change.

The holder check mirrors the default authorizer through the existing ASCII-fold SQL.

**Tech Stack:** Go 1.27, PostgreSQL 15 and 18 through the testcontainers helpers, the three identity stores, `test/admin` with `together`, `raceRounds` and a barrier helper.

**Spec:**
- `openspec/changes/admin-last-holder/specs/security-administration/spec.md`
- `openspec/changes/admin-last-holder/specs/default-identity-store/spec.md`
- `openspec/changes/admin-last-holder/design.md`: D1–D7 and the Failure modes table.

## Global Constraints

- **Prerequisite:** `admin-groups-organizations` has merged.
- **Off by default.** Without the option, no extra statement runs.
- **Holder** (D2): the user is active and not deleted, and the first in-force primary assignment (ordered by `position, id`; start inclusive, end exclusive, at `$at` from the store clock) has a non-blank role that is either super or granting.
  - **Granting** means a row that is granted, has scope exactly `''` or `'all'`, and whose group, resource and privilege match after `translate(btrim(x, asciiSpace), asciiUpper, asciiLower)`.
  - The role name is compared exactly.
- **Lock:** `pg_advisory_xact_lock(lastHolderLockClass, hashtext(<folded key>))`, taken first, in sorted order.
- **Judged writes** are exactly those in D4. `UpdateRole` is judged when `change.SuperRole != nil && !*change.SuperRole`.
- **Isolation.** With protection configured, judged writes call `requireReadCommitted`.
- **Errors.** `ErrLastHolder` text names the privilege, never a user. The no-holder log is sampled once per privilege.
- **Test-first:** the red step fails on an assertion.
- **Git is the main session's job.** Dispatches do not commit.

## Review Focus

1. **Two protected privileges, where a write removes the last holder of the second.** Expected: refused, naming the second. Covered by a case in 3.1.
2. **A judged write inside a caller's READ COMMITTED transaction after other statements.** Expected: the lock is the savepoint's first statement, and the outcome is correct. Covered by a row in 2.2.
3. **The same grants re-sent.** Expected: allowed. Covered by a case in 3.1.
4. **An already-inactive last holder deleted.** Expected: allowed. Covered by a case in 3.1.
5. **Spaces and case in the option.** Expected: folded, and duplicates collapsed. Covered by a row in 2.2.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1, 2.1, 2.2 | `admin/errors.go`, `admin/records.go`, `admin/errors_test.go`, `internal/pgschema/admin_holders.go` (new), the lock-order comment, `store/sqlstore/{options.go, protected.go (new), admin_roles.go, admin_users.go, identity.go}`, `test/sqlstore/last_holder_test.go` | Opus | concurrency and refusal logic written for the first time |
| B1 / B2 (after A, in parallel) | 2.3 / 2.4 | each store module's options, `protected.go` and writes, plus `test/<store>/last_holder_test.go` | Sonnet | mirror sqlstore |
| C (after B) | 3.1, 3.2 | `test/admin/{conformance_last_holder.go, fixture.go, conformance_test.go, toystore_test.go}`, `test/internal/adminfix/*`, `test/{sqlstore,pgxstore,gormstore}/admin_test.go` | Opus | race proof |
| D (after C) | 4.1, 4.2 | godoc, example, `CHANGELOG.md`, `README.md` | Sonnet | documentation |

The main session verifies and commits after each dispatch. Reviewers: Opus for A and C, Sonnet for the others.

---

### Task 1.1: The error

**Interfaces:**
- Produces:
  - `type ProtectedPrivilege struct{ Group, Resource, Privilege string }`
  - `var ErrLastHolder`
  - `func LastHolderError(p ProtectedPrivilege) error`

- [ ] **Step 1:** Write `TestErrLastHolder` with the rows in tasks.md.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run it. Expected: PASS.

### Tasks 2.1–2.2: The SQL and sqlstore

**Interfaces:**
- Produces:
  - `const ProtectedHoldersExist`, with params `($1 at timestamptz, $2 group, $3 resource, $4 privilege)`, returning `bool`;
  - `const LockProtectedPrivilege`, with params `($1 key text)`;
  - `func ProtectedKey(group, resource, privilege string) string`, which returns the folded `group/resource/privilege`;
  - `func WithProtectedPrivileges(ps ...admin.ProtectedPrivilege) Option`, an identity-only kind;
  - `func (s *IdentityStore) judged(ctx context.Context, q querier, write func() error) error`.

- [ ] **Step 1:** Write `TestIdentityStore_LastHolder` with every row in tasks.md 2.2, plus Review Focus 2 and 5, under a fixed `WithClock`.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Implement the statements and the wrapper, then wrap each D4 call site, deciding the judged condition before any lock.
- [ ] **Step 4:** Run it. Expected: PASS.

### Tasks 2.3–2.4: pgx and gorm

- [ ] **Step 1 (per store):** Copy the test. Run it. Expected: FAIL.
- [ ] **Step 2:** Mirror the implementation.
- [ ] **Step 3:** Run it. Expected: PASS.

### Tasks 3.1–3.2: Conformance

**Interfaces:**
- Produces:
  - `type ProtectionFixture interface{ WithProtection(ps ...admin.ProtectedPrivilege) (Fixture, error) }`
  - `func RunLastHolderSuite(t *testing.T, f Factory)`

- [ ] **Step 1:** Write the cases and the race case from tasks.md, with per-case privilege names and the barrier.
- [ ] **Step 2:** Red runs against the stub variants: check-after-only fails the fresh-installation case, and no-lock fails the race.
- [ ] **Step 3:** Run the three harnesses and the stub run. Expected: PASS.

### Tasks 4.1–4.2: Docs

- [ ] **Step 1:** Write `ExampleWithProtectedPrivileges`. Run it. Expected: PASS.
- [ ] **Step 2:** Write the godoc and changelog per tasks.md.

### Task 5: Gate

- [ ] The main session runs every scoped command, then `make check` and `make spec-check`. Expected: exit 0. Then the whole-branch review (Opus) against both delta specs.
