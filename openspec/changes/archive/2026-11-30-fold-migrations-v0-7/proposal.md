# Proposal: fold the migration sets again before v0.7.0

## Why

Since v0.6.0 folded each migration set into one baseline, four migrations have been added:
`sign_in_proof` (released in v0.6.0), `persistent_cookie`, `attempt_keys` and
`username_reservations` (all unreleased). One of them, `attempt_keys`, changes no schema. It
rewrites the lockout rows an earlier version wrote into the account-keyed form, and it brings an
upgrade order, a rollback merge and a mixed-rollout edge case that cannot be resolved. All of that
exists only to carry lockout counts across an upgrade, and those counts age out within a day.

The user decided on 2026-11-30 to fold every set into one new baseline before v0.7.0, with no
upgrade path from v0.6.0, as v0.6.0's own fold did. The library is pre-1.0. A database migrated by
v0.6.0 is recreated, as one migrated by v0.5.0 was.

## What Changes

- **BREAKING (schema): one new baseline per set.**
  - The security-state set becomes one migration with a new version, after every existing one. It
    creates the schema that the v0.6.0 baseline plus `sign_in_proof` and `persistent_cookie`
    produce.
  - The identity set becomes one migration with a new version. It creates the schema that the
    v0.6.0 baseline plus `username_reservations` produce.
  - Every earlier file of both sets is removed: the two v0.6.0 baselines and the four later
    migrations.
- **BREAKING (upgrade): a v0.6.0 database must be recreated.**
  - The new baseline's version is unrecorded in a v0.6.0 database, so the runner applies it. Its
    first `CREATE` fails on the existing relation, and nothing is changed.
  - It never skips silently. A baseline that kept the v0.6.0 version would be read as applied, and
    the folded columns and tables would be missing.
  - The default version tables keep their names.
- **The lockout key-rewrite migration is dropped.** A recreated database has no lockout rows to
  rewrite. Its upgrade order, rollback merge, and the accepted loss of holds at upgrade go with it.
- **Released migrations are removed once more, by decision.** From v0.7.0 the rule "never edited
  or removed" holds again, and the new baselines are released files.
- **The equivalence test compares the new baselines with a frozen copy of the pre-fold chain**,
  replacing the frozen v0.5.0 copy.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `schema-migrations`:
  - removes the key-rewrite requirement;
  - replaces the requirement on the sign-in proof migration with one on the baseline's columns;
  - adds the refusal of a database migrated by the previous release to the baseline's
    no-adoption requirement.
- `security-state-stores`:
  - rewords the scenarios about records from before the sign-in proof and persistent-cookie
    migrations as rows whose columns are NULL, and adds one for a stored sign-in document that
    holds no proof.
- `default-identity-store`:
  - replaces the username reservations migration requirement with one on the baseline;
  - adds the same refusal scenario to the identity baseline's no-adoption requirement.

## Impact

- **Migration files.** `store/migrate/securitystate/` and `store/migrate/identity/`: six files
  removed, two baselines added. `migrate.SecurityState()` and `migrate.Identity()` keep their API.
- **Tests (`test` module).**
  - The baseline equivalence test and its frozen fixture under `testdata/migrate/`.
  - The migration lifecycle, version-table and lock-bound tests.
  - The tests of the removed migrations: `migrate_attempt_keys_test.go`, the sign-in proof,
    persistent cookie and reservation migration tests.
  - Helpers that apply the sets.
- **Documentation.** `CHANGELOG.md`:
  - the unreleased `attempt_keys` data entry and its order note give way to one BREAKING fold
    entry;
  - the reservations migration line is folded into that entry.
- **Consumers.** Anyone who applied v0.6.0's sets, or any unreleased migration from `main`,
  recreates the scrty relations.
