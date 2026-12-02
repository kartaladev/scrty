## ADDED Requirements

### Requirement: Usernames are unique ignoring case, and existing collisions stop the migration
The identity set SHALL add a migration that creates a unique index over the lower-cased username of every user, deleted users included, leaving existing indexes unchanged. Holding the users table against writes, it SHALL first look for usernames that collide ignoring case, and when any exist it SHALL fail, naming at most the first 100 by identifier only, with the count, and change nothing. It SHALL NOT rename, delete or rewrite any user.

#### Scenario: No collisions
- **WHEN** the migration is applied to a database whose users are `alice` and `bob`
- **THEN** it applies, and a later write of `ALICE` fails on the index

#### Scenario: Existing collision
- **WHEN** the migration is applied to a database holding users `alice` and a deleted `Alice`
- **THEN** the migration fails with an error naming both users' identifiers and neither username, both users are unchanged, and no version is recorded

#### Scenario: Populated database
- **WHEN** the migration is applied to a database holding users with no collision
- **THEN** it applies, and every existing user loads as before

#### Scenario: Many collisions
- **WHEN** the migration is applied to a database holding 400 000 users whose usernames collide ignoring case
- **THEN** the migration fails with an error naming 100 identifiers and the count of 400 000

#### Scenario: A writer during the migration
- **WHEN** a case variant of an existing username is written while the migration runs
- **THEN** either the write waits and then fails with the user-already-exists error, or the migration fails naming identifiers only; no error quotes a username
