# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`. PostgreSQL comes from the existing `use-testcontainers` helpers, on 15 and 18.

**Scoped verification** (`test-scope.md`; the changed packages and their transitive dependents):

- root: `go test -race -count=1 ./admin/... ./identity/... ./internal/... ./store/... ./authenticate/... ./httpsec/...`
- nested:
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
- test module, under both PostgreSQL images (`SCRTY_TEST_POSTGRES_IMAGE=postgres:15.19-alpine` and the default 18):
  - `(cd test && go test -race -count=1 ./...)`
- `go vet` on the changed packages; `gofmt -l .`; `go mod tidy` leaves no diff in every module.

## 1. Migration (D1)

- [x] 1.1 Add `TestIdentityMigration_UsernameUniqueIgnoringCase` in `test`:
  - on a populated database, apply the set; existing users load, and the baseline's `scrty_users_username_lower` list index still exists;
  - inserting `ALICE` beside `alice` fails on `scrty_users_username_folded`;
  - Down drops only the two new indexes.

  Red: the insert succeeds without the migration. Verified by the focused run on both images.
- [x] 1.2 Add `TestIdentityMigration_RefusesExistingCaseCollision`, a table:
  - `alice` and a deleted `Alice` → the migration fails; the error names both identifiers and neither username; both rows are unchanged; no version is recorded;
  - 400 000 colliding rows → the error names 100 identifiers and the count, and stays under 8 KiB;
  - a writer inserting a case variant from another connection while the migration holds its lock → the writer waits, then fails on the new index; no error quotes a username;
  - Down, then a case variant created, then Up → Up refuses and names their identifiers.

  Red: no guard exists, so the build's own error quotes the username. Verified by the focused run on both images.
- [x] 1.3 Write the migration (D1 steps 1–6) with `-- +goose StatementBegin` / `StatementEnd` around the `DO` block. Add the two index names to the schema-inventory test, and run the migration rollback suite. Verified by the test-module scope on both images.

## 2. Stores and reservations (D1a, D3)

- [x] 2.1 Add the folded-collision cases to the default-store suites (`test/internal/adminfix` and the per-store suites in `test/{sqlstore,pgxstore,gormstore}`), run against all three stores:
  - create `Alice` beside `alice` → already-exists naming `username`;
  - rename `bob` to `ALICE` → the same;
  - import a new identifier as `Alice` → the same;
  - create `ALICE` beside a deleted `alice` → the same;
  - rename `ada` to `Ada` → succeeds.

  Red: admin create returns the generic conflict, and rename and import succeed. Verified by the focused run per store.
- [x] 2.2 Add provisioning cases to the same per-store suites: provisioning `Alice` beside `alice` or a deleted `alice` → `identity.ErrUserExists`; a 23505 forced from `InsertUser` → `identity.ErrUserExists`; the OIDC broker's provisioning of a case variant answers its provisioning-refused outcome. Red: a generic store error. Verified by the focused run per store.
- [x] 2.3 Add a concurrency case to the same suites: eight goroutines provision or create `bob`, `Bob`, `BOB` → exactly one user, the rest already-exists. Verified under `-race` on all three stores.
- [x] 2.4 Add reservation cases to the same suites:
  - provision and create of a case variant of a live reservation → already-exists;
  - the releaser renames back to a case variant → succeeds, and neither variant is reserved afterwards (`TakeBackUsername` folded);
  - an expired reservation → no longer blocks.

  Red: the case variant is accepted, and the folded take-back leaves the other row. Verified by the focused run.
- [x] 2.5 Implement D1a and D3 in `internal/pgschema` (`UsernameTaken`, `UsernameReserved`, `TakeBackUsername`, provisioning's pre-check) and the three stores (provisioning's 23505 mapping). Verified by the root and test-module scopes.
- [x] 2.6 Make the contract public (D4a) in `test/admin`: reverse `Users/Reservation/CaseDiffers` to expect already-exists; add create, rename and import case-variant cases; make the guard's `defectFoldsReservations` a defect of not folding; make the reference store `toystore_test.go` fold. Red: the guard reports the reversed case against the exact reference store. Verified by `(cd test && go test -race -count=1 ./admin/...)`.

## 3. Username policy (D4)

- [x] 3.1 Add `TestDefaultUsernamePolicy`, a table:
  - `alice` → ok; `josé` with U+00E9 → ok; a Devanagari name in NFC with combining marks → ok;
  - `alice` + U+200B, U+FEFF inside, U+200D inside, U+2060 → refused;
  - `jose` + U+0301 → refused (not NFC);
  - U+3164 inside → ok (documented gap).

  Red: against a stub that accepts everything. Verified by the focused run.
- [x] 3.2 Add `TestUsers_UsernamePolicyApplies`, an `admin` table with the in-memory reference store:
  - create with U+200B → `ErrInvalidInput`, the store not called, the text without the username;
  - rename to a refused name → the same;
  - re-sent stored name that the policy refuses → succeeds, policy not consulted;
  - a concurrent rename between `Update`'s read and write → the version conflict;
  - import with U+200B → succeeds.

  Red: today all are accepted. Verified by the focused run.
- [x] 3.3 Add `TestWithUsernamePolicy`, a table:
  - nil → `ErrConfig` at construction;
  - a consumer policy allowing U+200D → created;
  - an accept-all policy with `ada` stored and `ADA` created → already-exists, from the store;
  - a policy whose error quotes the username → `ErrInvalidInput`, text without the username, the consumer error reachable by `errors.As`;
  - a policy returning `ErrAlreadyExists` → `ErrInvalidInput` only.

  Verified by the focused run.
- [x] 3.4 Implement D4 with `unicode.Is(unicode.Cf, r)` and `norm.NFC.IsNormalString`, and add `golang.org/x/text` to the root `go.mod`. Verified by the `admin` scope and `go mod tidy` leaving no diff.

## 4. Documentation (D5)

- [ ] 4.1 Update the godoc listed in D5 (including `admin/ports.go` and removing the U+200B sentence in `admin/users.go`), `admin/doc.go`, the `store/migrate` docs, and the CHANGELOG (`### BREAKING`, `### Security`). Verified by review against D5 and D4a, and by `go doc` on each symbol.

## 5. Gate

- [ ] 5.1 Run the scoped verification above on both PostgreSQL images after the last code change, and read its output in the main session.
- [ ] 5.2 Run the whole-branch review against every requirement in this change's specs, then the full gate: `make check` and `make spec-check`. Read the output in the main session.
