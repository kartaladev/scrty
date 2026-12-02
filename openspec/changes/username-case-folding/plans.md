# Username Case Folding Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** make usernames unique ignoring case, deleted users included. A migration refuses existing collisions, reservations fold, lookup stays exact, and a replaceable `admin.UsernamePolicy` refuses Cf and non-NFC text.

**Architecture:**

- **Migration:** a new identity migration with a collision guard, a unique `lower(username)` index and a non-unique reservation index.
- **Stores:** the store mappings name the new index.
- **Reservations:** `UsernameReserved` folds.
- **Policy:** `admin` runs the policy after its fixed checks.

**Tech Stack:** Go 1.27, PostgreSQL 15 and 18 (testcontainers), goose SQL, `golang.org/x/text/unicode/norm`, `table-test`.

**Spec:** `username-case-folding/specs/{default-identity-store,security-administration,schema-migrations}/spec.md` and `design.md` D1–D5.

## Global Constraints

- **New migration file:** `store/migrate/identity/<timestamp after 20261202000000>_username_case_insensitive.sql`.
  - It never edits released files.
  - It starts with `SET LOCAL lock_timeout = '5s'`.
- **Index names:**
  - `scrty_users_username_lower`, unique on `lower(username)`, all rows;
  - `scrty_username_reservations_lower`, non-unique.
- **The collision error** names user ids only, never usernames.
- **Folding:** `lower()` in SQL only. No case folding in Go for uniqueness, and `LoadByUsername` is unchanged.
- **Policy API:**
  - `type UsernamePolicy interface { CheckUsername(username string) error }`;
  - `func DefaultUsernamePolicy() UsernamePolicy`;
  - `func WithUsernamePolicy(p UsernamePolicy) Option`, where nil is `ErrConfig`.
- **Policy refusals** are `ErrInvalidInput` wrapping the policy's error. The text never contains the username.
- **The fixed admin checks** (blank, edge white space, UTF-8, control characters, length) stay outside the port.

## Review Focus

1. **A rename to a case variant of the user's own name** (`ada` to `Ada`). Expected: allowed, because the index row is the same user's. Add a row to 2.1 (`test/admin`).
2. **A rename to a case variant of another user's reservation.** Expected: already-exists. Add a row to 2.4.
3. **An import whose new username collides, ignoring case, with another user.** Expected: already-exists naming `username`. Add a row to 2.1.
4. **A username in NFC that holds combining marks with no precomposed form, such as a Devanagari conjunct.** Expected: accepted, because only non-NFC text is refused. Add a row to 3.1.
5. **Migration Down, then Up again, with case variants created in between.** Expected: Up refuses and names their ids. Add a row to 1.2.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.3 | the new migration file, the migration tests in `test/`, the schema-inventory test | Opus | a migration with a refusal guard over live data, where a mistake passes the tests |
| B (after A) | 2.1–2.4 | `internal/pgschema/admin_reservations.go`, the constraint mapping in `store/sqlstore`, `store/pgxstore` and `store/gormstore`, `test/storetest` and `test/admin` cases | Opus | a schema change across several packages, plus a race test |
| C (parallel with A) | 3.1–3.4 | `admin/validate.go`, `admin/users.go`, `admin/options.go` (or the file holding `Option`), a new `admin/username_policy.go` and its test, root `go.mod` and `go.sum` | Sonnet | a port with a stated default, plus option plumbing |
| D (after B and C) | 4.1 | godoc in `admin`, `identity`, `store`; `admin/doc.go`; `store/migrate` docs; `CHANGELOG.md` | Sonnet | documentation |

- C owns `admin` and `go.mod`. A and B own `test/`, `store/` and `internal/`. Neither A nor B touches `admin` or `go.mod`.
- The `test/admin` cases for 3.3's uniqueness row belong to B. Run them after C lands.

### Tasks 1.1–1.3: Migration

- [ ] **Step 1:** Write 1.1 and 1.2 plus Review Focus row 5. Run `go test -run 'TestIdentityMigration_' -count=1 ./...` in `test` on both images. Expected: FAIL. The insert of `ALICE` succeeds, and the collision is applied.
- [ ] **Step 2:** Write the migration (D1 steps 1–5) and its Down. Run again. Expected: PASS. Add the two index names to the schema inventory, and run the migration rollback suite.
- [ ] **Step 3:** Commit: `feat(store): usernames are unique ignoring case`.

### Tasks 2.1–2.4: Stores and reservations

**Interfaces:**

- Consumes: the index names from A.

**Steps:**

- [ ] **Step 1:** Write 2.1 and 2.3 plus Review Focus rows 1 and 3. Run them per store. Expected: FAIL. The collision maps to a generic store error, or succeeds.
- [ ] **Step 2:** Map `scrty_users_username_lower` in each store. Expected: PASS.
- [ ] **Step 3:** Write 2.4 plus Review Focus row 2. Expected: FAIL. Then change `UsernameReserved` to fold. Expected: PASS.
- [ ] **Step 4:** Run the scope with `-race`, then commit.

### Tasks 3.1–3.4: Policy

**Interfaces:**

- Produces: the policy API from the Global Constraints.

**Steps:**

- [ ] **Step 1:** Write 3.1 plus Review Focus row 4, against a stub that accepts everything. Run `go test -run TestDefaultUsernamePolicy -count=1 ./admin/`. Expected: FAIL.
- [ ] **Step 2:** Write 3.2 and 3.3 (the `admin` package rows; the `test/admin` uniqueness row is B's). Expected: FAIL.
- [ ] **Step 3:** Implement with `unicode.Is(unicode.Cf, r)` and `norm.NFC.IsNormalString`. Wire the policy into Create, rename and Import (only a username that differs from the stored one). Run `go mod tidy`. Expected: PASS, with a clean `go.mod` diff. Commit.

### Task 4.1

- [ ] **Step 1:** Write the D5 docs and remove the U+200B sentence from `admin/users.go`. Commit.
- [ ] **Step 2 (5.1):** The main session runs the scoped verification on both images.
