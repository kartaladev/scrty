# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`. PostgreSQL comes from the existing `use-testcontainers` helpers, on 15 and 18.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./admin/... ./identity/... ./internal/pgschema/... ./store/... ./authenticate/...`
- nested:
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
- test module, under both PostgreSQL images (`SCRTY_TEST_POSTGRES_IMAGE=postgres:15.19-alpine` and the default 18):
  - `(cd test && go test -race -count=1 ./storetest/... ./admin/... ./...)`
- `go vet` on the changed packages; `gofmt -l .`; `go mod tidy` leaves no diff.

## 1. Migration (D1)

- [ ] 1.1 Add `TestIdentityMigration_UsernameUniqueIgnoringCase` in `test`:
  - on a populated database, apply the set; existing users load;
  - inserting `ALICE` beside `alice` fails on `scrty_users_username_lower`.

  Red: the insert succeeds without the migration. Verified by the focused run on both images.
- [ ] 1.2 Add `TestIdentityMigration_RefusesExistingCaseCollision`:
  - seed `alice` and a deleted `Alice` under the previous version, then apply;
  - assert it fails, the error names both identifiers and neither username, both rows are unchanged, and no version is recorded.

  Red: there is no migration yet, so applying succeeds. Verified by the focused run.
- [ ] 1.3 Write the migration (D1, steps 1–5) and its Down. Extend the schema-inventory test with the two new index names. Verified by 1.1, 1.2 and the rollback test in the migration suite.

## 2. Stores and reservations (D1, D3)

- [ ] 2.1 Add the conformance cases `UsernameUniqueIgnoringCase` to `test/storetest` (create and provision) and `test/admin` (create, rename, import): `Alice` beside `alice`, and beside a deleted `alice` → already-exists naming `username`, on sqlstore, pgxstore and gormstore. Red: they succeed today. Verified by the focused run per store.
- [ ] 2.2 Map `scrty_users_username_lower` to the username collision in each store's unique-violation mapping. Verified by 2.1.
- [ ] 2.3 Add `UsernameCaseVariantsRace` to `test/storetest`: eight goroutines provision `bob`, `Bob` and `BOB` at once → exactly one user, and the rest get already-exists. Red before 1.3. Verified by the focused run with `-race`.
- [ ] 2.4 Add `ReservationIgnoresCase` to `test/storetest` and `test/admin`:
  - `ada` renamed under a live reservation;
  - provisioning `ADA` → already-exists;
  - an admin create of `Ada` → already-exists;
  - the releasing user renamed back to `Ada` → allowed.

  Red: `UsernameReserved` compares exactly. Then change `UsernameReserved` in `internal/pgschema`. Verified by the focused run.

## 3. Username policy (D4)

- [ ] 3.1 Add `TestDefaultUsernamePolicy`, a table:
  - U+200B inside, U+FEFF leading, U+200D → refused;
  - `jose` plus U+0301 → refused;
  - `josé` precomposed, `ada`, `Ada` → accepted.

  Red: write it against a stub that accepts everything. Verified by the focused run in `admin`.
- [ ] 3.2 Add `TestUsers_ApplyUsernamePolicy`, a table over Create, Update (rename) and Import:
  - a refused name → `ErrInvalidInput` whose text lacks the username, and nothing is written;
  - a re-sent stored name that the policy refuses → accepted.

  Red as 3.1. Verified by the focused run.
- [ ] 3.3 Add `TestWithUsernamePolicy`:
  - nil → `ErrConfig`;
  - a consumer policy accepting U+200D → created;
  - a consumer policy accepting everything still gets already-exists for `ADA` beside `ada` (in `test/admin`);
  - a control character is still refused by the fixed checks.

  Verified by the focused runs.
- [ ] 3.4 Implement the port, the option and the default. Add `golang.org/x/text` to the root `go.mod`. Verified by the scoped run and a clean `go mod tidy`.

## 4. Documentation (D5)

- [ ] 4.1 Update the godoc for `admin.Users.Create`, `Update`, `Import`, `UsernamePolicy`, `WithUsernamePolicy` and `DefaultUsernamePolicy`, and for `identity.UserLoader.LoadByUsername` and the default store. Update `admin/doc.go`, the `store/migrate` docs and the CHANGELOG (**Breaking**, **Security**). Verified by review against D5.

## 5. Gate

- [ ] 5.1 Run the scoped verification above on both PostgreSQL images, and read its output in the main session.
