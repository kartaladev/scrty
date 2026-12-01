# Spec Delta

## MODIFIED Requirements

### Requirement: The store implements every administration port
The store SHALL implement the user, import, role, grant, assignment, group and organization administration ports, and SHALL pass the administration conformance suite, as every shipped adapter does.

#### Scenario: Adapters pass the suite
- **WHEN** the administration conformance suite runs against the sqlstore, pgxstore and gormstore identity stores
- **THEN** every case passes on the oldest and newest supported PostgreSQL versions

### Requirement: The administration conformance suite tests any implementation
The test module SHALL publish an administration conformance suite a consumer can run against their own implementation of the administration ports, covering versions, serialisation, soft deletion, email and username uniqueness, import idempotence, the primary-grant hand-over, and group and organization references.

#### Scenario: Consumer implementation
- **WHEN** a consumer runs the suite against an implementation that ignores the version on update
- **THEN** the stale-update case fails

#### Scenario: Consumer implementation ignores references
- **WHEN** a consumer runs the suite against an implementation that deletes an organization a live user names
- **THEN** the still-referenced case fails

### Requirement: The identity set is one baseline migration
The identity set SHALL consist of one baseline migration that creates every identity relation, the administration columns and tables included, directly under its `scrty_` name, followed by the migrations added after it. No migration of the set SHALL create a relation under an unprefixed name at any point, so the set applies to a schema that already holds a consumer's `users` or `roles` table. Later schema changes SHALL be added as new migrations after the baseline.

#### Scenario: Beside a consumer's users table
- **WHEN** the identity set is applied to a schema that already holds the consumer's own `users` table with rows
- **THEN** applying succeeds and `scrty_users` exists
- **AND** the consumer's `users` table and its rows are unchanged

#### Scenario: One migration recorded
- **WHEN** the identity set is applied to an empty database
- **THEN** its version table records the baseline exactly once, first, followed by each later migration of the set exactly once

## ADDED Requirements

### Requirement: Deleting a group or organization is serialised with the writes that reference it
A deletion of a group or an organization SHALL be serialised with every concurrent write that makes an organization name that group, or a user name that organization. Of a deletion and such a write racing on the same record, exactly one outcome SHALL hold: either the deletion fails with the still-assigned error and the write succeeds, or the deletion succeeds and the write fails with the invalid-input error. A reference SHALL never be left naming a record deleted by a concurrent call.

#### Scenario: Assignment races a delete
- **WHEN** organization `acme` has no users, and a deletion of `acme` and an update setting `ada`'s organization to `acme` run at the same time, repeated over many rounds
- **THEN** in every round exactly one of them succeeds, and no live user names a deleted organization

#### Scenario: Group reference races a delete
- **WHEN** group `suppliers` is named by no organization, and a deletion of `suppliers` and the creation of an organization naming `suppliers` run at the same time, repeated over many rounds
- **THEN** in every round exactly one of them succeeds

### Requirement: Group and organization records carry a version on a populated database
The migration that adds versions to groups and organizations SHALL apply to a database whose group and organization tables hold rows, giving each existing row version 1, and SHALL add the indexes the reference checks read. Rolling it back SHALL remove what it added and leave the rows readable.

#### Scenario: Upgrade a populated database
- **WHEN** the new migration is applied to a database migrated by the baseline, holding groups, organizations and users
- **THEN** every existing group and organization loads with version 1, and users still load with their organization and group

#### Scenario: Rollback
- **WHEN** the new migration is rolled back
- **THEN** the version columns and the added indexes are gone and every row is still readable through the baseline's queries
