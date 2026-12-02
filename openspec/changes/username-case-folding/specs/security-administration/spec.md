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

### Requirement: An update may change the username under the rules of creation
An update SHALL change the username when the caller names one, alone or with other fields, under the version check every update makes. A username SHALL be refused with the invalid-input error as creation refuses one, and with the already-exists error for the username when another user holds it, deleted or not, ignoring case, or when it equals another live user's email ignoring case. The user's own username and email SHALL NOT count as a clash.

#### Scenario: Rename
- **WHEN** an administrator updates `ada` at her current version with the username `ada.lovelace` and no other field
- **THEN** she loads as `ada.lovelace`, her version has increased, and the username `ada` names no live user

#### Scenario: Username held by a deleted user
- **WHEN** user `bob` was soft-deleted and `ada` is renamed to `bob`
- **THEN** the call fails with the already-exists error for the username and nothing is written

#### Scenario: Username held by another user in another case
- **WHEN** user `bob` exists and `ada` is renamed to `BOB`
- **THEN** the call fails with the already-exists error for the username and nothing is written

#### Scenario: Username equal to another user's email
- **WHEN** user `carol` has email `carol@example.com` and `ada` is renamed to `CAROL@example.com`
- **THEN** the call fails with the already-exists error for the username and nothing is written

#### Scenario: Only the case changes
- **WHEN** `ada` is renamed to `Ada`
- **THEN** the update succeeds and the username is stored as `Ada`

#### Scenario: Stale rename
- **WHEN** an administrator deactivates `ada` after another caller read her, and that caller then renames her at the version it read
- **THEN** the rename fails with the stale-update error, and `ada` stays inactive with her username unchanged

#### Scenario: Surrounding white space
- **WHEN** `ada` is renamed to ` ada.lovelace`
- **THEN** the call fails with the invalid-input error and the store is not called

### Requirement: A reserved username is refused to every other user until it expires
While a reservation is live, every user store write that would give the username to a user other than the one who released it SHALL fail with the already-exists error for the username and write nothing: a creation, a rename and an import. The user who released it SHALL be able to take it back, in any case, which ends the reservation. A reservation SHALL be live only while its end is after the store's current time. Usernames SHALL be compared ignoring case, as for every other username uniqueness rule.

#### Scenario: Another user renamed onto it
- **WHEN** `ada` was renamed to `ada.lovelace` under a one-hour reservation, and `bob` is renamed to `ada` within the hour
- **THEN** the rename fails with the already-exists error for the username and `bob` keeps his username

#### Scenario: The releaser takes it back
- **WHEN** `ada` was renamed to `ada.lovelace` under a one-hour reservation, and she is renamed back to `ada` within the hour
- **THEN** the rename succeeds, and the username `ada` is no longer reserved

#### Scenario: The releaser takes it back in another case
- **WHEN** `ada` was renamed to `ada.lovelace` under a one-hour reservation, and she is renamed to `Ada` within the hour
- **THEN** the rename succeeds, and neither `ada` nor `Ada` is reserved any longer

#### Scenario: Import of another identifier
- **WHEN** `ada` was renamed under a live reservation, and another identifier is imported with the username `ada`
- **THEN** the import fails with the already-exists error for the username and writes nothing

#### Scenario: Expired reservation
- **WHEN** the reservation of `ada` ended one second ago by the store's clock, and a user is created with the username `ada`
- **THEN** the creation succeeds

#### Scenario: Case differs
- **WHEN** `ada` is reserved, and a user is created with the username `Ada`
- **THEN** the creation fails with the already-exists error for the username

#### Scenario: Racing creation
- **WHEN** a rename of `ada` under a reservation period races a creation of a new user named `ada`
- **THEN** the creation fails with the already-exists error for the username, whichever commits first

## ADDED Requirements

### Requirement: New usernames pass a replaceable username policy
Creating a user, or renaming one to a username other than the stored one, SHALL check it against a username policy, and SHALL fail with the invalid-input error, writing nothing, on refusal; import SHALL NOT. By default the policy SHALL refuse a Unicode Cf character anywhere, or text not in NFC. The error text SHALL NOT hold the username. A consumer SHALL be able to replace the policy, which SHALL NOT relax case-insensitive uniqueness.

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

#### Scenario: Import is not checked by the policy
- **WHEN** a user is imported with a username holding U+200B, and no other user's username equals it ignoring case
- **THEN** the import succeeds

#### Scenario: Consumer policy error quoting the username
- **WHEN** the consumer's policy refuses `alice` with an error whose text contains `alice`
- **THEN** the call fails with the invalid-input error, whose text does not contain `alice`

### Requirement: Every user store compares usernames ignoring case
Every user store given to the service SHALL refuse a username equal to another user's username ignoring at least ASCII letter case, deleted users included, and SHALL compare reservations the same way. The service's public conformance suite SHALL check it.

#### Scenario: Consumer store that compares exactly
- **WHEN** a consumer's user store accepts `Ada` beside `ada`, and the conformance suite runs against it
- **THEN** the suite reports the case-variant creation as a failure
