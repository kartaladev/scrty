# Spec Delta

## MODIFIED Requirements

### Requirement: The identity baseline does not adopt existing relations
The identity baseline SHALL fail when the schema already holds any relation it creates, and SHALL then leave no relation of its own behind and record no applied version. It SHALL NOT detect or upgrade a database migrated by an earlier release; such a database is recreated. A database migrated by the previous release's identity baseline SHALL be refused in the same way, never read as already migrated.

#### Scenario: Relation already present
- **WHEN** the identity set is applied to a database that already holds a relation the baseline creates late in its order, such as `scrty_username_reservations`
- **THEN** applying fails
- **AND** none of the set's other relations exists and no version is recorded

#### Scenario: Database migrated by the previous release
- **WHEN** the identity set is applied to a database that the previous release's identity migrations were applied to, holding users
- **THEN** applying fails, and no new version is recorded
- **AND** the existing relations and their rows are unchanged

## ADDED Requirements

### Requirement: The identity baseline records username reservations
The identity baseline SHALL create the username reservations relation, under the `scrty_` prefix and with no foreign key, holding at most one reservation per username with the user who released it and the end of the reservation.

#### Scenario: Fresh database
- **WHEN** the identity set is applied to an empty database
- **THEN** the reservations relation exists and is empty

#### Scenario: One reservation per username
- **WHEN** a second reservation is written for a username that already has one
- **THEN** the write is refused, and the first reservation is unchanged

## REMOVED Requirements

### Requirement: The identity set records username reservations
**Reason**: The username reservations migration is folded into the identity baseline; the relation is now required of the baseline ("The identity baseline records username reservations"), and a single migration's populated-database and rollback behaviour no longer applies.
**Migration**: Recreate a database migrated by v0.6.0; the baseline creates the relation.
