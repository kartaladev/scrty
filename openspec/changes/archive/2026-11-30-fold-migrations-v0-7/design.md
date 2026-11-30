# Design: fold the migration sets again before v0.7.0

## Context

See proposal.md, "Why". The two sets as they stand on this branch:

| Set | File | Released | Shape |
|---|---|---|---|
| security-state | `20261126000000_security_state.sql` | v0.6.0 | baseline |
| security-state | `20261127000000_sign_in_proof.sql` | v0.6.0 | adds nullable proof columns |
| security-state | `20261128000000_persistent_cookie.sql` | no | schema |
| security-state | `20261130000000_attempt_keys.sql` | no | data only: rewrites lockout keys |
| identity | `20261126000000_identity.sql` | v0.6.0 | baseline |
| identity | `20261130000000_username_reservations.sql` | no | adds `scrty_username_reservations` |

The previous fold (archived as `2026-11-25-fold-migrations-callback-server-error`) set the pattern
this change follows:
- one baseline per set, under `scrty_` names;
- no detection of an earlier history;
- equivalence with the earlier chain, proven against a frozen copy on PostgreSQL 15 and 18;
- the "never edited or removed" rule suspended for one release by decision.

goose v3.30.1, which the module pins, ignores a version recorded in the version table that has no
file, and applies every file version it has not recorded. It creates the version table before the
migration's transaction.

## Goals / Non-Goals

**Goals:**
- One migration per set, producing exactly the schema of the chain it replaces.
- A database migrated by v0.6.0, or by any unreleased migration of this branch, fails loudly with
  nothing changed.

**Non-Goals:**
- Any schema change. The fold is schema-neutral.
- An upgrade path, a detector of earlier histories, or a guard that names the release found.
- Renaming the default version tables.

## Decisions

### D1. One new baseline per set, under a new version

- The security-state set becomes `20261201000000_security_state.sql`. It creates what the v0.6.0
  baseline plus `sign_in_proof` and `persistent_cookie` produce.
- The identity set becomes `20261201000000_identity.sql`. It creates what the v0.6.0 baseline plus
  `username_reservations` produce.
- Every earlier file of both sets is removed.
- Each baseline keeps the previous baseline's conventions:
  - one transaction, with `SET LOCAL lock_timeout`;
  - every relation created directly under its `scrty_` name;
  - a Down section that drops the whole set.
- `migrate.SecurityState()` and `migrate.Identity()` keep their signatures and still return one
  migration each.

**Why a new version:** a v0.6.0 database records `20261126000000`.
- A baseline that kept that version would be read as applied. goose would also ignore the
  recorded `20261127000000` that has no file. The folded columns and the reservations table would
  then be silently missing, and the stores would fail at first use.
- With a new, higher version, goose applies the baseline. Its first `CREATE TABLE` fails on the
  existing relation, and the transaction leaves nothing (F1).

**Alternative considered:** keep the v0.6.0 baselines and fold only the unreleased migrations into
one migration after them. That keeps an upgrade path. The user chose a full fold with no upgrade
path, as v0.6.0 did, so v0.7.0 ships one file per set.

**Default and override:** none. The baselines are the library's schema. A consumer who applies the
set with their own tool still runs the same SQL (the `schema-migrations` requirement "Consumers can
run the set with goose or their own tool" is unchanged).

### D2. The default version tables keep their names

`SecurityStateVersionTable` stays `"scrty_state_migrate"` and `IdentityVersionTable` stays
`"scrty_identity_migrate"`.
- D1's new version already makes a v0.6.0 database fail loudly, so renaming the tables buys
  nothing.
- Keeping them means a refused apply leaves no stray empty version table. The previous fold
  accepted that leftover (its F14) because it renamed them.

**Default and override:** unchanged. A consumer passes another name to their runner
(`goose.WithTableName`).

### D3. The lockout key-rewrite migration is dropped, with no replacement

`20261130000000_attempt_keys.sql` and its tests are removed, and no Go-side or SQL step replaces
them.
- A recreated database has no lockout rows to rewrite.
- The lockout writes only `user:` and `name:` keys from the first request.
- With it go the upgrade order, the rollback merge and the mixed-rollout ambiguity. They were
  recorded as D7 of the archived `rename-lockout-and-reservation` change, and its failure-modes
  rows that name the migration.

The settled requirement that lockout state is written only under a key naming an account or an
identifier is unaffected: it is the policy's, not the migration's.

### D4. Equivalence is proven against a frozen copy of the pre-fold chain

- The six pre-fold files are copied, unchanged, into the `test` module under
  `testdata/migrate/pre-v0.7.0/{securitystate,identity}/`.
- They replace `testdata/migrate/v0.5.0/`. That copy proved the v0.6.0 baseline, which no longer
  exists, and the new baselines are compared with the chain they actually replace.
- The equivalence test (`test/baseline_equivalence_test.go`) applies the frozen chain to one
  database and the new baseline to another, on PostgreSQL 15 and 18. It compares the same catalog
  facets as before:
  - columns, with type, nullability, default and identity;
  - persistence and storage parameters;
  - index names and definitions;
  - sequences;
  - constraint definitions.

  Only names of constraints that no index backs may differ.
- The refusal test applies the frozen chain, with rows, and then the new baseline. It expects the
  apply to fail, no new version recorded, and every row intact (the two new spec scenarios). It
  replaces the v0.5.0 refusal test.
- `attempt_keys` changes no schema, so the chain and the baseline must agree with it applied.

**Red step:** the baselines do not exist yet, so the test first fails because each set still
applies the old files: it expects one recorded version and a new version number. The catalog
comparison is then shown red by mutation, as before: a column is dropped from a scratch copy of the
frozen fixture, the diff is seen, and the copy is restored.

**Alternative considered:** keep the v0.5.0 fixture and add a second one. Two frozen chains test a
baseline that is gone. One copy of the chain each baseline replaces is enough.

### D5. Released migrations are removed once more, by decision

The settled rule "migration files SHALL NOT be edited or removed" (`schema-migrations`, "Released
migrations are never edited, and later migrations apply to populated databases") is suspended for
v0.7.0 only, by the user's decision of 2026-11-30. It covers the two v0.6.0 baselines and
`sign_in_proof`. From v0.7.0 the rule holds again, and the new baselines are released files. The
requirement's text needs no change: it binds from the release that introduces the baseline.

## Failure modes

| # | Failure | State | What the caller sees |
|---|---|---|---|
| F1 | A database migrated by v0.6.0 (or by unreleased migrations of this branch) is migrated by v0.7.0 | Handled, tested | The new baseline's first `CREATE TABLE` fails on the existing relation. The transaction leaves no relation and no new version; the old rows are intact. The changelog tells the consumer to recreate |
| F2 | The new baseline differs from the pre-fold chain's schema | Handled, tested | The equivalence test fails on PostgreSQL 15 and 18 |
| F3 | A new baseline keeps a v0.6.0 version by mistake | Handled, tested | The refusal test fails: the apply succeeds silently instead of failing |
| F4 | A statement of a baseline fails partway | Handled, tested (existing test, retargeted) | Rolled back; no relation of the set remains |
| F5 | A database migrated by v0.5.0 or earlier | Accepted (as in v0.6.0) | A v0.3.0–v0.5.0 database fails on an existing `scrty_` relation, as F1. A v0.2.x database (unprefixed tables only) gets new, empty `scrty_` tables beside its own. The changelog says to recreate |
| F6 | Running v0.6.0's migrations against a v0.7.0 database (a downgrade) | Accepted | v0.6.0's baseline version is unrecorded there, so goose applies it, and it fails on an existing relation with nothing changed. The changelog says a downgrade is not supported |
| F7 | Two replicas apply the set at once without a session locker | Accepted (unchanged) | The second fails on an existing relation, with nothing applied, and succeeds on retry; the changelog recommends `goose.WithSessionLocker` |
| F8 | `goose down` on a baseline | Handled, tested (existing) | Drops the whole set and its data, bounded by `lock_timeout`; the changelog warns |
| F9 | A consumer who recreates loses lockout counts and holds, MFA enrolments, API keys, OIDC links, signing keys and identity users | Accepted (user decision) | The changelog says to recreate, and that the data does not survive |
| F10 | Documentation, godoc or a test still names a removed migration file or version | Handled | Every reference is found by search and updated; tests that pin a file list or a version fail until they are |

## Risks / Trade-offs

- **[A second release in a row with no upgrade path]** → Pre-1.0, by the user's decision. The
  changelog states it as the first BREAKING entry of v0.7.0.
- **[The equivalence test compares only what it queries]** → It covers every catalog facet a store
  depends on, as in v0.6.0.
- **[The frozen fixture ships in the `test` module's zip]** → As the v0.5.0 copy did; it is test
  data, never embedded in the library.

## Migration Plan

1. Before v0.7.0: stop every instance. Recreate the database, or drop scrty's relations and its
   two version tables. The changelog gives the statements, as v0.6.0's entry did. Then start
   v0.7.0, which applies the two baselines.
2. Rollback: run v0.6.0 against a database recreated for it. A v0.7.0 database is not downgraded
   (F6).

## References

**Researched** (consulted 2026-11-30):
- Reasoned from scrty's own settled specs (`schema-migrations`, `default-identity-store`), the
  archived designs of `fold-migrations-callback-server-error` (D1–D4, D6, F3–F14) and
  `rename-lockout-and-reservation` (D7), and the code: `store/migrate`,
  `test/baseline_equivalence_test.go` (D1–D5).
- goose v3.30.1 behaviour, as recorded by the previous fold's research of its source
  (`internal/gooseutil` `UpVersions` and the provider's version-table setup): versions recorded with
  no file are ignored, unrecorded file versions are applied, and the version table is created before
  the migration's transaction. It supports D1's new version and D2. It is re-checked by F1's test.
