# Username Case Folding Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** make usernames unique ignoring case, deleted users included, for every `admin.UserStore`. A migration refuses existing collisions without quoting usernames, stores detect folded collisions before the write, reservations fold, lookup stays exact, and a replaceable `admin.UsernamePolicy` refuses Cf and non-NFC text on create and rename.

**Architecture:**

- **Migration:** a new identity migration: `SHARE` lock, a capped collision guard, the unique `scrty_users_username_folded` index, and the non-unique `scrty_username_reservations_folded` index.
- **Stores:** `UsernameTaken`, `UsernameReserved` and `TakeBackUsername` fold; provisioning pre-checks the folded name and maps 23505 to `ErrUserExists`.
- **Contract:** the public conformance suite and its reference store fold.
- **Policy:** `admin` runs the policy after its fixed checks, on create and on a rename that changes the stored name.

**Tech Stack:** Go 1.27, PostgreSQL 15 and 18 (testcontainers), goose SQL, `golang.org/x/text/unicode/norm`, `table-test`.

**Spec:** `username-case-folding/specs/{default-identity-store,security-administration,schema-migrations}/spec.md` and `design.md` D1–D5.

## Global Constraints

- **New migration file:** `store/migrate/identity/<timestamp after 20261202000000>_username_case_insensitive.sql`. It never edits released files, starts with `SET LOCAL lock_timeout = '5s'`, then `LOCK TABLE scrty_users IN SHARE MODE`.
- **Index names:** `scrty_users_username_folded` (unique, `lower(username)`, all rows) and `scrty_username_reservations_folded` (non-unique). The baseline's `scrty_users_username_lower` is never created, dropped or altered.
- **The collision error** names at most the first 100 user ids and the total count, never usernames. The `DO` block sits between `-- +goose StatementBegin` and `-- +goose StatementEnd`.
- **Folding:** `lower()` in SQL only. No case folding in Go for uniqueness, and `LoadByUsername` is unchanged.
- **No constraint-name mapping.** Precise errors come from the folded pre-checks; the index is the backstop.
- **Policy API:**
  - `type UsernamePolicy interface { CheckUsername(username string) error }`;
  - `func DefaultUsernamePolicy() UsernamePolicy`;
  - `func WithUsernamePolicy(p UsernamePolicy) Option`, where nil is `ErrConfig`.
- **Policy refusals** are `ErrInvalidInput` with fixed text; the consumer error is detached and reachable by `errors.As` only; a consumer error matching an `admin` sentinel is still `ErrInvalidInput` only.
- **Policy scope:** create always; `Update` only when the requested username differs byte for byte from `GetUser`'s; never import.

## Review Focus

1. **A username whose `lower()` is longer in bytes than the original** (for example `İ`, U+0130, which lowers to two code points). Expected: the index and the pre-check agree; no length limit is exceeded by the fold. Add a row to 2.1.
2. **An email-shaped username differing from another live user's email only in case.** Expected: the existing clash refusal, unchanged. Add a row to 2.1.
3. **A rename whose only change is case, while a reservation of the other case is live and held by someone else.** Expected: already-exists. Add a row to 2.4.
4. **Two concurrent renames to `Bob` and `BOB` of different users.** Expected: one succeeds. Add a row to 2.3.
5. **`WithUsernamePolicy` given twice.** Expected: the last wins, or `ErrConfig`, following how `admin` options behave today; the test states which. Add a row to 3.3.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.3 | the new migration file, the migration tests in `test/`, the schema-inventory test | Opus | a migration with a lock and a refusal guard over live data, where a mistake passes the tests |
| C (parallel with A) | 3.1–3.4 | `admin/validate.go`, `admin/users.go`, the file holding `admin.Option`, a new `admin/username_policy.go` and its tests, root `go.mod` and `go.sum` | Opus | security-critical refusal with redaction of consumer errors, written for the first time |
| B (after A and C) | 2.1–2.6 | `internal/pgschema/admin.go`, `internal/pgschema/admin_reservations.go`, `internal/pgschema/identity.go`, the provisioning paths and 23505 mapping in `store/sqlstore`, `store/pgxstore`, `store/gormstore`, `test/internal/adminfix`, `test/{sqlstore,pgxstore,gormstore}`, and in `test/admin`: `conformance_reservations.go`, the new case-variant cases, `conformance_guard_test.go`, `toystore_test.go` | Opus | a schema change across several packages and modules, a public contract change, and a race test |
| D (after B) | 4.1 | godoc in `admin` (including `ports.go`), `identity`, `store`; `admin/doc.go`; `store/migrate` docs; `CHANGELOG.md` | Sonnet | documentation |

- A and C share no file: A owns `test/` migration files and the migration; C owns `admin` and the root `go.mod`.
- B starts after both: its `test/admin` cases build an `admin.Users` that already runs C's policy, and its store tests need A's index.

**Review after each dispatch:** A, B and C get fresh Opus reviewers; D a Sonnet reviewer. Before 5.2, one whole-branch review on Opus.

### Tasks 1.1–1.3: Migration

- [ ] **Step 1:** Write 1.1 and 1.2. Run `go test -run 'TestIdentityMigration_(UsernameUnique|RefusesExisting)' -count=1 ./...` in `test` on both images. Expected: FAIL; the insert of `ALICE` succeeds, and the build's error quotes the username.
- [ ] **Step 2:** Write the migration (D1 steps 1–6) and its Down. Run again. Expected: PASS. Add the index names to the schema inventory, and run the migration rollback suite.
- [ ] **Step 3:** Commit: `feat(store): usernames are unique ignoring case`.

### Tasks 3.1–3.4: Policy

**Interfaces:**

- Produces: the policy API from the Global Constraints.

**Steps:**

- [ ] **Step 1:** Write 3.1 against a stub that accepts everything. Run `go test -run TestDefaultUsernamePolicy -count=1 ./admin/`. Expected: FAIL.
- [ ] **Step 2:** Write 3.2 and 3.3 plus Review Focus row 5. Expected: FAIL.
- [ ] **Step 3:** Implement. Wire the policy into `Create` and into `Update`'s rename path with the `GetUser` comparison. Run `go mod tidy`. Expected: PASS, with a clean `go.mod` diff. Commit.

### Tasks 2.1–2.6: Stores, reservations and the contract

**Interfaces:**

- Consumes: the index names from A; `admin.WithUsernamePolicy` from C.

**Steps:**

- [ ] **Step 1:** Write 2.1–2.4 plus Review Focus rows 1–4. Run them per store. Expected: FAIL; generic conflicts, accepted variants, and the unfolded take-back.
- [ ] **Step 2:** Implement 2.5. Expected: PASS on all three stores, with `-race`.
- [ ] **Step 3:** Write 2.6's reversed and new conformance cases; see the guard fail against the exact reference store; make the reference store fold. Expected: PASS.
- [ ] **Step 4:** Run the scope on both images, then commit.

### Task 4.1

- [ ] **Step 1:** Write the D5 docs and remove the U+200B sentence from `admin/users.go`. Commit.
- [ ] **Step 2 (5.1, 5.2):** The main session runs the scoped verification on both images, the whole-branch review and the full gate.
