# Spec Delta

## ADDED Requirements

### Requirement: The store records when a user's email changed
The shipped identity stores SHALL record the store clock's time whenever a write changes a user's email by more than ASCII letter case, through administration or import, and SHALL return it with the user's details. Adding an email to a user who had none, and removing one, SHALL count as a change. Creating a user SHALL record none. The shipped stores never write an email given through the identity port, so that path records nothing; a consumer store that does write it SHOULD record the time.

#### Scenario: Administrative change
- **WHEN** `ada`'s email is changed through the user administration service at 10:00 by the store clock
- **THEN** her details carry 10:00 as the email change time

#### Scenario: A Unicode variant that folds to the same address
- **WHEN** `ada`'s email `ada@icorp.example` is changed to `ada@İcorp.example` at 10:00 by the store clock
- **THEN** her details carry 10:00 as the email change time and her email is no longer verified

#### Scenario: Letter case only
- **WHEN** `ada`'s email changes only in letter case
- **THEN** her email change time is unchanged

#### Scenario: Email added or removed
- **WHEN** an email is added to `ada`, who had none, or her email is removed, at 10:00 by the store clock
- **THEN** her details carry 10:00 as the email change time

#### Scenario: Import changes the email
- **WHEN** an import changes an existing user's email at 10:00 by the store clock
- **THEN** her details carry 10:00 as the email change time

#### Scenario: Created user
- **WHEN** `bo` is created with an email
- **THEN** his details carry the zero email change time

#### Scenario: Conformance
- **WHEN** the administration conformance suite runs against the sqlstore, pgxstore and gormstore identity stores
- **THEN** its email-change-time cases pass on the oldest and newest supported PostgreSQL versions
