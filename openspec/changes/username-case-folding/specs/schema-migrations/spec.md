## ADDED Requirements

### Requirement: Usernames are unique ignoring case, and existing collisions stop the migration
The identity set SHALL add a migration that creates a unique index over the lower-cased username of every user, deleted users included. Before it builds the index, the migration SHALL look for usernames that collide ignoring case, and when any exist it SHALL fail, naming the colliding users by identifier only, and change nothing. It SHALL NOT rename, delete or rewrite any user.

#### Scenario: No collisions
- **WHEN** the migration is applied to a database whose users are `alice` and `bob`
- **THEN** it applies, and a later write of `ALICE` fails on the index

#### Scenario: Existing collision
- **WHEN** the migration is applied to a database holding users `alice` and a deleted `Alice`
- **THEN** the migration fails with an error naming both users' identifiers and neither username, both users are unchanged, and no version is recorded

#### Scenario: Populated database
- **WHEN** the migration is applied to a database holding users with no collision
- **THEN** it applies, and every existing user loads as before
