# Spec Delta

## ADDED Requirements

### Requirement: The store records when a user's email changed
The shipped identity stores SHALL record the store clock's time whenever a write changes a user's email by more than letter case, through administration, the identity port or import, and SHALL return it with the user's details. Creating a user SHALL record none.

#### Scenario: Administrative change
- **WHEN** `ada`'s email is changed through the user administration service at 10:00 by the store clock
- **THEN** her details carry 10:00 as the email change time

#### Scenario: Letter case only
- **WHEN** `ada`'s email changes only in letter case
- **THEN** her email change time is unchanged

#### Scenario: Created user
- **WHEN** `bo` is created with an email
- **THEN** his details carry the zero email change time

#### Scenario: Conformance
- **WHEN** the administration conformance suite runs against the sqlstore, pgxstore and gormstore identity stores
- **THEN** its email-change-time cases pass on the oldest and newest supported PostgreSQL versions
