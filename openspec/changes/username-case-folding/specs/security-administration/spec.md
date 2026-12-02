## MODIFIED Requirements

### Requirement: Creating a user generates its identifier and refuses a taken name or email
Creating a user SHALL generate the identifier, and SHALL fail with the already-exists error, naming the field, when the username is taken by any user, deleted or not, ignoring case, or the email is taken by a live user, ignoring case. The collision SHALL be decided by the write, so concurrent creations produce one user.

#### Scenario: Deleted user's username
- **WHEN** user `ada` was soft-deleted and a new user `ada` is created
- **THEN** the call fails with the already-exists error for the username

#### Scenario: Username differing only in case
- **WHEN** user `ada` exists and a new user `Ada` is created
- **THEN** the call fails with the already-exists error for the username

#### Scenario: Deleted user's email
- **WHEN** a deleted user had email `ada@example.com` and a new user is created with `ADA@example.com`
- **THEN** the user is created

#### Scenario: Concurrent creations
- **WHEN** eight callers create a user with the same email at once
- **THEN** exactly one succeeds and every other call fails with the already-exists error

## ADDED Requirements

### Requirement: New usernames pass a replaceable username policy
Creating, renaming, and importing a user under a username other than the stored one SHALL check the new username against a username policy, and SHALL fail with the invalid-input error, writing nothing, when it refuses. By default the policy SHALL refuse a username holding a Unicode format character (category Cf) anywhere, or not in Normalization Form C. A consumer SHALL be able to replace the policy, which SHALL NOT relax case-insensitive uniqueness.

#### Scenario: Zero-width space
- **WHEN** a user is created with the username `alice` followed by U+200B
- **THEN** the call fails with the invalid-input error and no user is created

#### Scenario: Decomposed accent
- **WHEN** a user is created with `jose` followed by U+0301 COMBINING ACUTE ACCENT, which is not in NFC
- **THEN** the call fails with the invalid-input error

#### Scenario: Composed accent
- **WHEN** a user is created with `josé` written with U+00E9
- **THEN** the user is created

#### Scenario: Re-sent username not checked again
- **WHEN** a user stored before this policy holds a username the policy refuses, and an update re-sends that same username
- **THEN** the update succeeds

#### Scenario: Consumer policy
- **WHEN** the consumer replaces the policy with one that allows U+200D ZERO WIDTH JOINER, and a user is created with a username holding it
- **THEN** the user is created

#### Scenario: Consumer policy cannot relax uniqueness
- **WHEN** the consumer's policy accepts everything, `ada` exists, and a user `ADA` is created
- **THEN** the call fails with the already-exists error for the username
