# Fold the Migration Sets Before v0.7.0: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Each migration set becomes one new baseline (version `20261201000000`). Each produces
exactly the schema of the chain it replaces, and refuses a database that chain migrated.

**Architecture:**
- Two SQL baselines replace six files in `store/migrate`.
- A frozen copy of the pre-fold chain in the `test` module serves both the catalog equivalence
  test and the refusal test.
- The tests that pinned single migrations are folded into baseline tests, and the lockout
  key-rewrite migration is dropped outright.

**Tech Stack:** Go 1.27, goose v3.30.1, PostgreSQL 15 and 18 via testcontainers.

**Spec:** `openspec/changes/fold-migrations-v0-7/` (`proposal.md`, `design.md`, `specs/**`,
`tasks.md`). This plan maps onto `tasks.md` task numbers; it adds no scope.

## Global Constraints

- **Versions:** both baselines are `20261201000000`: `20261201000000_security_state.sql` and
  `20261201000000_identity.sql`.
- **Version tables:** the defaults stay `scrty_state_migrate` and `scrty_identity_migrate` (D2).
- **Schema neutrality:** the fold changes no schema. Every catalog facet equals the pre-fold
  chain's, and only the names of constraints that no index backs may differ.
- **Baseline conventions:** each baseline is one transaction with `SET LOCAL lock_timeout`. It has
  no `NO TRANSACTION` annotation, creates only `scrty_` names, and has a Down that drops the whole
  set.
- **Frozen fixture:** it lives at `test/testdata/migrate/pre-v0.7.0/{securitystate,identity}/`, a
  byte-identical copy of the six pre-fold files, and is never embedded in the library.
- **Project rules:**
  - Test-first. The red step fails for the intended reason; a compile error is not red.
  - Table tests use the `table-test` skill, and containers the existing helpers
    (`use-testcontainers`).
  - Agents never edit `openspec/` and never run `git checkout --`, `restore`, `reset --hard`,
    `stash` or `clean`.
  - Agents never read or cite the read-only reference snapshot.
- **Commits** end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and carry no
  session link.

## Review Focus

1. **A v0.6.0 database must fail, not pass silently.** If a baseline's version is wrong, the
   refusal test (1.3) catches it: apply succeeds where it must fail.
2. **A column default or nullability lost in the fold.** The equivalence test compares defaults and
   nullability on both PostgreSQL majors (1.2).
3. **The reservations relation's primary key** (one reservation per username). The equivalence
   test compares constraints, and 2.2's "One reservation per username" case writes a duplicate.
4. **A file list or version still pinned somewhere.** 2.3's retargeted tests and 3.1's search.
5. **A partial baseline apply leaving relations.** The existing late-relation case, retargeted in
   2.3 (F4).

---

### Task P1 (tasks 1.1–1.3): Frozen chain and the tests that pin the fold

**Files:**
- Create: `test/testdata/migrate/pre-v0.7.0/securitystate/` (four files), `…/identity/` (two
  files)
- Delete: `test/testdata/migrate/v0.5.0/`
- Modify: `test/baseline_equivalence_test.go`

**Interfaces:**
- Produces: `const frozenChainDir = "testdata/migrate/pre-v0.7.0"`. The existing
  `catalogOf`, `assertCatalogsEqual`, `baselineOnly` and `rowCount` are kept.

- [ ] **Step 1 (1.1):** Copy the six files from `store/migrate/{securitystate,identity}/`. Run
  `diff -r store/migrate/securitystate test/testdata/migrate/pre-v0.7.0/securitystate` and the
  identity counterpart. Expected: no output. Delete `test/testdata/migrate/v0.5.0/`.
- [ ] **Step 2 (1.2):** Rename `TestBaselineMatchesV050Chain` to `TestBaselineMatchesPreFoldChain`,
  over both sets and both majors. Assert:
  - the set has exactly one file, whose version is `20261201000000`;
  - the catalog of `baselineOnly(set)` equals the catalog of the frozen chain.

  Run `cd test && go test -run TestBaselineMatchesPreFoldChain -count=1 .`. Expected FAIL: the set
  has four files (security-state) and two (identity), not one at `20261201000000`.
- [ ] **Step 3 (1.2, mutation red):** Make a scratch copy of the fixture with one column dropped,
  point the test at it, and see the catalog diff fail naming that column. Then restore the copy.
  Record the output.
- [ ] **Step 4 (1.3):** Replace `TestBaselineRefusesV050Chain` with
  `TestBaselineRefusesPreFoldDatabase` (table: security-state, identity).
  - Setup: apply the frozen chain with goose under the default version table, then insert one
    `scrty_users` row (identity), or one `scrty_login_failure_streaks` row keyed `name:nobody`
    (security-state).
  - Then apply `set` to the same database.
  - Assert: an error; the highest recorded version is still the chain's last (`20261130000000`);
    `rowCount` of the seeded table is 1.

  Expected FAIL today: the apply succeeds, because the set is the chain.
- [ ] **Step 5:** Commit the fixture and the red tests: "test(migrate): pin the v0.7.0 fold against
  the frozen pre-fold chain".

### Task P2 (tasks 2.1–2.3): The two baselines

**Files:**
- Create: `store/migrate/securitystate/20261201000000_security_state.sql`,
  `store/migrate/identity/20261201000000_identity.sql`
- Delete: the six pre-fold files, `test/migrate_attempt_keys_test.go`,
  `test/migrate_sign_in_proof_test.go`, `test/migrate_persistent_cookie_test.go`
- Modify: `test/migrate_securitystate_test.go` (`TestSecurityStateBaseline`, `…_VersionTable`,
  `…_Lifecycle`, `TestMigrations`), `test/migrate_identity_test.go` (`TestIdentityBaseline`,
  `TestUsernameReservationsMigration`), `test/migrate_rollback_bound_test.go`,
  `test/schema_inventory_test.go`, `store/migrate/migrate_test.go`, `test/gormstore/statements_test.go`
  if it names a removed version

**Interfaces:**
- Consumes: the frozen fixture and tests from P1.
- Produces: `migrate.SecurityState()` and `migrate.Identity()`, each returning one migration at
  version `20261201000000`.

- [ ] **Step 1 (2.1):** Write the security-state baseline. Its Up is the v0.6.0 baseline's Up, with
  the `sign_in_proof` and `persistent_cookie` additions merged into the `CREATE` statements in the
  same column order as the chain's `ALTER … ADD COLUMN`. Its Down drops the set. Write the identity
  baseline with `scrty_username_reservations`, with its primary key and its `reserved_until` index,
  merged in. Delete the six files.
- [ ] **Step 2 (2.1):** Run
  `cd test && go test -run 'TestBaselineMatchesPreFoldChain|TestBaselineRefusesPreFoldDatabase' -count=1 .`.
  Expected: PASS on 15 and 18.
- [ ] **Step 3 (2.2, red):** Fold the removed migrations' checks into the baseline tables:
  - `TestSecurityStateBaseline` gains:
    - "Records without a proof": a grant, a code and a browser session stored through `sqlstore`
      read back with no marker and no federated evidence;
    - "Sign-in documents need no column": no proof column on pending requests or device
      authorizations;
    - "persistent cookie columns": the columns `persistent_cookie` added exist with its types and
      defaults.
  - `TestIdentityBaseline` gains:
    - "Fresh database": `scrty_username_reservations` exists and is empty;
    - "One reservation per username": a second insert of the same username fails with SQLSTATE
      23505, and the first row is unchanged.

  Show each red against a scratch baseline missing the piece, then restore. Delete
  `TestUsernameReservationsMigration`, `test/migrate_attempt_keys_test.go`,
  `test/migrate_sign_in_proof_test.go` and `test/migrate_persistent_cookie_test.go`.
- [ ] **Step 4 (2.3):**
  - Retarget the tests that pin file lists or versions to one file per set at `20261201000000`,
    with the default version tables unchanged: `TestSecurityStateSet`, `TestIdentitySet`,
    `TestSecurityStateMigrations_VersionTable`, `TestSecurityStateMigrations_Lifecycle` and
    `TestMigrations`.
  - `TestMigrationRollback_LockBound`: the full-set Down of each baseline fails within
    `lock_timeout` against a held lock, with nothing changed.
  - `TestRelationInventory`: the inventory is unchanged.
- [ ] **Step 5:** Run `go test -count=1 ./store/migrate/...`, and `cd test && go test -count=1 .`.
  Expected: ok. Commit: "feat(migrate)!: fold each set into one v0.7.0 baseline".

### Task P3 (tasks 3.1–3.2): References and documentation

**Files:**
- Modify: `internal/pgschema/admin_reservations.go`,
  `store/{sqlstore,pgxstore,gormstore}/oidcprovider_device.go` (comments only), `store/migrate`
  package doc, `README.md`, `CHANGELOG.md`

- [ ] **Step 1 (3.1):** Run
  `rg --glob '!.claude' --glob '!openspec' -e '2026112[678]0000|20261130000000|attempt_keys|username_reservations\.sql'`.
  Update every hit outside `test/testdata/migrate/pre-v0.7.0/`. Expected after the edit: hits only
  in the fixture. Check with `go doc ./store/migrate`.
- [ ] **Step 2 (3.2):** In the CHANGELOG's unreleased section, remove the `attempt_keys` BREAKING
  (data) entry, its query and its Order note, and the reservations-migration line. Add as the first
  BREAKING entry: each set is one baseline at `20261201000000`, and a v0.6.0 database must be
  recreated. Include:
  - the DROP statements for scrty's relations and both version tables, as v0.6.0's entry did;
  - that lockout state, MFA enrolments, API keys, OIDC links, signing keys and identity users do
    not survive;
  - that a downgrade is not supported.
- [ ] **Step 3:** Commit: "docs: v0.7.0 folds the migration sets".

### Task P4 (tasks 4.1–4.2): Verification

- [ ] **Step 1 (4.1):** Main session, scoped:
  - `go test -count=1 ./store/...` in the core module;
  - `go test -count=1 ./...` in `store/pgxstore`, `store/gormstore` and `test/`;
  - `go vet` and `gofmt -l` on the changed packages.

  Then an Opus reviewer checks the diff against D1–D5, the two spec deltas and F1–F10, enumerating
  failure modes first.
- [ ] **Step 2 (4.2):** Main session: `make check` and `make spec-check`, with the output read.
  Push `feat/fold-migrations-v0-7` and open the PR with base `feat/rename-lockout-and-reservation`.
