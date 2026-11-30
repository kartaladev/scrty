# Spec Delta

## ADDED Requirements

### Requirement: A renamed-away username is reserved when the consumer opts in
By default a rename SHALL release the old username at once. With a reservation period configured, a committed update that changed the stored username SHALL reserve the old username for the renamed user until the service's current time plus the period, in the same write as the rename. A period of zero or less SHALL fail construction with the configuration error.

#### Scenario: Default
- **WHEN** a service built with defaults renames `ada` to `ada.lovelace`, and a user is then created with the username `ada`
- **THEN** the creation succeeds

#### Scenario: Consumer opts in
- **WHEN** a service configured with a reservation period of one hour renames `ada` to `ada.lovelace`, and a user is created with the username `ada` ten minutes later
- **THEN** the creation fails with the already-exists error for the username, and the error text does not contain `ada`

#### Scenario: Re-sent username reserves nothing
- **WHEN** a service with a reservation period updates `ada` with the username `ada` and a new display name
- **THEN** no reservation is recorded

#### Scenario: Refused rename reserves nothing
- **WHEN** a service with a reservation period attempts a rename of `ada` that fails with the stale-update error
- **THEN** no reservation is recorded and the username `ada` is unchanged

#### Scenario: Import that renames
- **WHEN** the importer is constructed with a one-hour reservation period, and an import renames `ada` to `ada.lovelace`
- **THEN** creating another user named `ada` within the hour fails with the already-exists error for the username

#### Scenario: Invalid period
- **WHEN** the service is constructed with a reservation period of zero
- **THEN** construction fails with an error matching the configuration error

### Requirement: A reserved username is refused to every other user until it expires
While a reservation is live, every user store write that would give the username to a user other than the one who released it SHALL fail with the already-exists error for the username and write nothing: a creation, a rename and an import. The user who released it SHALL be able to take it back, which ends the reservation. A reservation SHALL be live only while its end is after the store's current time. Usernames SHALL be compared exactly, as for every other username rule.

#### Scenario: Another user renamed onto it
- **WHEN** `ada` was renamed to `ada.lovelace` under a one-hour reservation, and `bob` is renamed to `ada` within the hour
- **THEN** the rename fails with the already-exists error for the username and `bob` keeps his username

#### Scenario: The releaser takes it back
- **WHEN** `ada` was renamed to `ada.lovelace` under a one-hour reservation, and she is renamed back to `ada` within the hour
- **THEN** the rename succeeds, and the username `ada` is no longer reserved

#### Scenario: Import of another identifier
- **WHEN** `ada` was renamed under a live reservation, and another identifier is imported with the username `ada`
- **THEN** the import fails with the already-exists error for the username and writes nothing

#### Scenario: Expired reservation
- **WHEN** the reservation of `ada` ended one second ago by the store's clock, and a user is created with the username `ada`
- **THEN** the creation succeeds

#### Scenario: Case differs
- **WHEN** `ada` is reserved, and a user is created with the username `Ada`
- **THEN** the creation succeeds

#### Scenario: Racing creation
- **WHEN** a rename of `ada` under a reservation period races a creation of a new user named `ada`
- **THEN** the creation fails with the already-exists error for the username, whichever commits first

### Requirement: Expired username reservations are purged
The service SHALL purge reservations whose end is at or before its current time, through the user store, and SHALL offer that purge as an expiry task with a stable default name. A store SHALL refuse a purge with a zero cutoff and delete nothing. A reservation that has expired but has not been purged SHALL refuse nothing.

#### Scenario: Purge
- **WHEN** one reservation ended an hour ago and another ends in an hour, and the purge runs
- **THEN** one reservation is removed and the live one still refuses its username

#### Scenario: Zero cutoff
- **WHEN** a user store is asked to purge reservations before the zero time
- **THEN** it refuses with the invalid-input error and deletes nothing

### Requirement: Every user store records and honours reservations
Every user store SHALL record a reservation it is given with a rename, honour live reservations in creation, rename and import, and purge expired ones. The store conformance suite SHALL run its reservation cases against every store.

#### Scenario: Library stores
- **WHEN** the `database/sql`, pgx and GORM user stores are each given a rename with a reservation, and then a creation of the old username
- **THEN** each refuses the creation with the already-exists error for the username

#### Scenario: Conformance suite on a store that ignores reservations
- **WHEN** the store conformance suite runs against a store that records no reservation
- **THEN** the reservation cases fail

#### Scenario: Conformance suite on a store that never lets the releaser back
- **WHEN** the store conformance suite runs against a store that refuses a reserved username to the user who released it
- **THEN** the take-back case fails
