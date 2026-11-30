# Spec Delta

## ADDED Requirements

### Requirement: Provisioning refuses a reserved username
Provisioning SHALL fail with the identity model's user-already-exists error, and write nothing, when the username is reserved by a live reservation that an administrative rename recorded, so a just-in-time provisioned user cannot take a name a still-valid token may carry.

#### Scenario: Reserved username provisioned
- **WHEN** `ada` was renamed under a live reservation, and a user is provisioned with the username `ada`
- **THEN** provisioning fails with the user-already-exists error and no user is created

#### Scenario: Expired reservation
- **WHEN** the reservation of `ada` has ended by the store's clock, and a user is provisioned with the username `ada`
- **THEN** provisioning succeeds

### Requirement: The identity set records username reservations
A later identity migration SHALL create the username reservations relation, under the `scrty_` prefix and with no foreign key, holding one reservation per username with the user who released it and the end of the reservation. Rolling it back SHALL remove only that relation.

#### Scenario: Applied to a populated database
- **WHEN** the identity set is applied to a database whose users table already holds rows
- **THEN** the reservations relation exists, empty, and every existing user reads back unchanged

#### Scenario: Rollback
- **WHEN** the migration is rolled back
- **THEN** the reservations relation is gone and every other identity relation remains
