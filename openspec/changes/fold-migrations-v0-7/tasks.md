# Tasks

One lane: the baselines, the frozen fixture and the tests that apply them are one call graph, in
`store/migrate` and the `test` module. Groups run in order.

## 1. Frozen pre-fold chain and the tests that pin the fold

- [ ] 1.1 Copy the six pre-fold files, unchanged, into
  `test/testdata/migrate/pre-v0.7.0/{securitystate,identity}/`. Verify with `diff -r` against
  `store/migrate/`. Remove `test/testdata/migrate/v0.5.0/` in the same step (D4).
- [ ] 1.2 Retarget the equivalence test (`test/baseline_equivalence_test.go`) at the frozen
  pre-fold chain, for both sets, on PostgreSQL 15 and 18 (D4; spec "The baseline produces the schema
  of the earlier chain", both sets). Red: the sets still apply the old files, so the test fails on
  "one migration recorded" with the new version. Then show the catalog comparison red by mutation:
  drop a column in a scratch copy of the fixture, see the diff, restore the copy. Record both
  failures.
- [ ] 1.3 Add the refusal test for both sets (spec scenarios "Database migrated by the previous
  release", `schema-migrations` and `default-identity-store`; F1, F3). Apply the frozen chain and
  write rows, including a user and a lockout streak. Then apply the set. Expect the apply to fail,
  no version above the chain's recorded, and every row intact. Red: today the set is the chain, so
  the apply succeeds as a no-op. Replace `TestBaselineRefusesV050Chain`.

## 2. The two baselines

- [ ] 2.1 Write `store/migrate/securitystate/20261201000000_security_state.sql` and
  `store/migrate/identity/20261201000000_identity.sql`, and remove the six earlier files (D1, D3,
  D5). Keep the previous baseline's conventions: one transaction, `SET LOCAL lock_timeout`, prefixed
  names only, and a Down section that drops the set. Green: 1.2 and 1.3 pass on PostgreSQL 15 and
  18.
- [ ] 2.2 Fold the tests of the removed migrations into baseline tests, test-first, each red against
  a scratch baseline missing the piece it checks:
  - the sign-in proof columns: spec "The security-state baseline records how each sign-in was
    proved", scenarios "Records without a proof" and "Sign-in documents need no column";
  - the persistent-cookie columns;
  - the reservations relation: spec "The identity baseline records username reservations",
    scenarios "Fresh database" and "One reservation per username".

  Delete `test/migrate_attempt_keys_test.go` and the single-migration populated and rollback cases
  (D3). Verify with
  `cd test && go test -run 'Migrat|Baseline|Inventory|Rollback' -count=1 .`.
- [ ] 2.3 Retarget the tests that pin file lists, versions or the lock bound:
  `store/migrate/migrate_test.go`, `test/migrate_securitystate_test.go`,
  `test/migrate_identity_test.go`, `test/migrate_rollback_bound_test.go` and
  `test/schema_inventory_test.go`. Expect one migration per set, version `20261201000000`, the
  default version tables unchanged (D2), and the full-set Down bounded by `lock_timeout` (F8).
  Verify: `go test -count=1 ./store/migrate/...`, and in `test/`, `go test -count=1 .`.

## 3. References and documentation

- [ ] 3.1 Update every remaining reference to a removed file or version (F10): comments in
  `internal/pgschema/admin_reservations.go` and the three stores' `oidcprovider_device.go`, the
  `store/migrate` package godoc, `README.md`, and any other hit of
  `rg --glob '!.claude' -e '2026112[678]0000|20261130000000|attempt_keys|username_reservations\.sql'`.
  Verify: the search returns only the frozen fixture, and `go doc ./store/migrate` reads correctly.
- [ ] 3.2 `CHANGELOG.md`, unreleased section:
  - replace the `20261130000000_attempt_keys` data entry and its Order note, and fold the
    reservations migration line, into one first BREAKING entry: each set is one new baseline, and
    a v0.6.0 database must be recreated;
  - give the drop statements for scrty's relations and version tables, as v0.6.0's entry did;
  - say that lockout state, MFA enrolments, API keys, OIDC links, signing keys and identity users
    do not survive (F9), and that a downgrade is not supported (F6).

  Verify by reading the rendered section.

## 4. Verification

- [ ] 4.1 Scoped verification: `store/migrate`, the stores that apply the sets (`store/sqlstore`,
  `store/pgxstore`, `store/gormstore`), and every `test/` package that applies them (found with
  `go list` per `test-scope.md`), plus `go vet` and `gofmt -l`. Then an Opus reviewer checks the
  diff against D1–D5, the four spec deltas' requirements and F1–F10, enumerating failure modes first.
- [ ] 4.2 Final gate: `make check` and `make spec-check`, run by the main session after the last edit,
  output read. Push, and open the PR stacked on `feat/rename-lockout-and-reservation`.

## Workflow follow-up

- Archive this change after `rename-lockout-and-reservation`'s PR (#169) is merged and this
  change's PR is reviewed.
- Tag v0.7.0 only after this change is merged.
