# Spec Delta

## RENAMED Requirements

- FROM: `### Requirement: The identity set is one baseline migration`
- TO: `### Requirement: The identity set is a baseline followed by later migrations`

## MODIFIED Requirements

### Requirement: The identity set is a baseline followed by later migrations
The identity set SHALL consist of one baseline migration that creates every identity relation, the administration columns and tables included, directly under its `scrty_` name, followed by the migrations added after it. No migration of the set SHALL create a relation under an unprefixed name at any point, so the set applies to a schema that already holds a consumer's `users` or `roles` table. Later schema changes SHALL be added as new migrations after the baseline.

#### Scenario: Beside a consumer's users table
- **WHEN** the identity set is applied to a schema that already holds the consumer's own `users` table with rows
- **THEN** applying succeeds and `scrty_users` exists
- **AND** the consumer's `users` table and its rows are unchanged

#### Scenario: One migration recorded
- **WHEN** the identity set is applied to an empty database
- **THEN** its version table records the baseline exactly once, first, followed by each later migration of the set exactly once

### Requirement: The store implements every administration port
The store SHALL implement the user, import, role, grant, assignment, group and organization administration ports, and SHALL pass the administration conformance suite, as every shipped adapter does.

#### Scenario: Adapters pass the suite
- **WHEN** the administration conformance suite runs against the sqlstore, pgxstore and gormstore identity stores
- **THEN** every case passes on the oldest and newest supported PostgreSQL versions

### Requirement: The administration conformance suite tests any implementation
The test module SHALL publish an administration conformance suite a consumer can run against their own implementation of the administration ports, covering versions, serialisation, soft deletion, email and username uniqueness, import idempotence, the primary-grant hand-over, the user filters by organization and group, and, for an implementation that offers them, group and organization references.

#### Scenario: Consumer implementation
- **WHEN** a consumer runs the suite against an implementation that ignores the version on update
- **THEN** the stale-update case fails

#### Scenario: Consumer user store ignores the organization filter
- **WHEN** a consumer runs the user suite against a user store that ignores the organization filter
- **THEN** the organization-filter case fails

#### Scenario: Consumer implementation ignores references
- **WHEN** a consumer runs the group and organization suites against an implementation that deletes an organization a live user names
- **THEN** the still-referenced case fails

#### Scenario: Fixture without group support
- **WHEN** a consumer runs the group and organization suites with a fixture that does not provide group and organization stores
- **THEN** the run fails before any case with the hook-unsupported error

## ADDED Requirements

### Requirement: Administrative deletes of groups and organizations are serialised with administrative references
An administration-port deletion of a group or organization SHALL be serialised with concurrent administration-port writes that reference it: of the two, either the deletion fails with the still-assigned error, or the write fails with the invalid-input error. Identity-port writes SHALL keep their documented behaviour, where a missing reference loads as none.

#### Scenario: Assignment races a delete
- **WHEN** organization `acme` has no users, and a deletion of `acme` and an administrative update setting `ada`'s organization to `acme` run at the same time, repeated over many rounds
- **THEN** in every round exactly one of them succeeds, and no live user names a deleted organization

#### Scenario: Group reference races a delete
- **WHEN** group `suppliers` is named by no organization, and a deletion of `suppliers` and the creation of an organization naming `suppliers` run at the same time, repeated over many rounds
- **THEN** in every round exactly one of them succeeds

#### Scenario: Caller transaction at a stricter isolation
- **WHEN** an organization deletion runs inside a caller's transaction at repeatable read
- **THEN** it fails with the isolation error and changes nothing

### Requirement: Group and organization records carry a version on a populated database
The migration that adds versions to groups and organizations SHALL apply to a database whose group and organization tables hold rows, giving each existing row version 1, and SHALL add the indexes the reference checks read. Rolling it back SHALL remove what it added, bounded by a lock timeout, tolerate an object already gone, and leave the rows readable.

#### Scenario: Upgrade a populated database
- **WHEN** the new migration is applied to a database migrated by the baseline, holding groups, organizations and users
- **THEN** every existing group and organization loads with version 1, and users still load with their organization and group

#### Scenario: Rollback
- **WHEN** the new migration is rolled back
- **THEN** the version columns and the added indexes are gone and every row is still readable through the baseline's queries
