## RENAMED Requirements

- FROM: `### Requirement: Usernames are matched exactly as given`
- TO: `### Requirement: Usernames are loaded exactly and are unique ignoring case`

## MODIFIED Requirements

### Requirement: Usernames are loaded exactly and are unique ignoring case
The store SHALL store a username exactly as supplied and load by username exactly as given, with no case folding, trimming or Unicode normalization. It SHALL refuse to store a username that equals another user's username ignoring case, deleted users included, with the user-already-exists error, decided by the write. Case SHALL be compared with the database's `lower()`, the comparison the store's other case-insensitive checks use. A consumer that normalizes usernames before calling the store gets matching on the normalized form.

#### Scenario: Case differs
- **WHEN** a user is provisioned as `Alice` and then loaded as `alice`
- **THEN** loading fails with the user-not-found error

#### Scenario: Case differs on provisioning
- **WHEN** a user `alice` exists, and a user is provisioned as `Alice`
- **THEN** provisioning fails with the user-already-exists error and no user is created

#### Scenario: Deleted user keeps the folded name
- **WHEN** the user `alice` is soft-deleted, and a user is provisioned as `ALICE`
- **THEN** provisioning fails with the user-already-exists error

#### Scenario: Concurrent case variants
- **WHEN** eight callers provision `bob`, `Bob` and `BOB` at once
- **THEN** exactly one user is created, and every other call fails with the user-already-exists error

#### Scenario: Consumer normalizes usernames
- **WHEN** a consumer lowercases every username before provisioning and before loading, and provisions `Alice` then loads `ALICE`
- **THEN** both calls use `alice` and the load returns the provisioned user

### Requirement: Provisioning refuses a reserved username
Provisioning SHALL fail with the identity model's user-already-exists error, and write nothing, when the username equals, ignoring case, a username reserved by a live reservation that an administrative rename recorded, so a just-in-time provisioned user cannot take a name a still-valid token may carry.

#### Scenario: Reserved username provisioned
- **WHEN** `ada` was renamed under a live reservation, and a user is provisioned with the username `ada`
- **THEN** provisioning fails with the user-already-exists error and no user is created

#### Scenario: Case variant of a reserved username
- **WHEN** `ada` was renamed under a live reservation, and a user is provisioned with the username `ADA`
- **THEN** provisioning fails with the user-already-exists error and no user is created

#### Scenario: Expired reservation
- **WHEN** the reservation of `ada` has ended by the store's clock, and a user is provisioned with the username `ada`
- **THEN** provisioning succeeds
