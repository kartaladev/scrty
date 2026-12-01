# Spec Delta

## MODIFIED Requirements

### Requirement: A rename's session revocation outlives its caller
With a session revoker or a grant revoker configured, every revocation that follows a committed change, whether a rename, a deactivation, a deletion or an administrator's password set, SHALL run detached from the caller's cancellation and under its own bound. A revocation ended by the bound SHALL be reported as a failed revocation.

#### Scenario: Caller hangs up after the commit
- **WHEN** the service is configured with a session revoker and the caller's context is cancelled after the store commits the rename of `ada`, before the revoker runs
- **THEN** the revoker runs on a context that is not cancelled and carries a deadline, and none of `ada`'s sessions loads after the call returns

#### Scenario: Revoker never returns
- **WHEN** the configured session revoker blocks until its context ends, after `ada` is renamed
- **THEN** the call returns within the revocation bound with `ada` as `ada.lovelace` and an error matching the sessions-not-revoked error and the deadline-exceeded error

#### Scenario: Caller hangs up after a deactivation commits
- **WHEN** the service is configured with a session revoker and the caller's context is cancelled after the store commits the deactivation of `ada`, before the revoker runs
- **THEN** the revoker runs on a context that is not cancelled and carries a deadline, and none of `ada`'s sessions loads after the call returns

#### Scenario: Caller hangs up after a deletion commits
- **WHEN** the service is configured with a session revoker and the caller's context is cancelled after the store commits the deletion of `ada`, before the revoker runs
- **THEN** the revoker runs on a context that is not cancelled and carries a deadline

#### Scenario: Grant revoker never returns after a password set
- **WHEN** the configured grant revoker blocks until its context ends, after administrator `root` sets `ada`'s password
- **THEN** the call returns within the revocation bound with an error matching the sessions-not-revoked error and the deadline-exceeded error, and the new password is stored

### Requirement: Administration errors carry one reason each
Every administration failure the application can act on SHALL be identifiable by exactly one reason: not found, already exists (naming the field), still assigned, stale update, unknown privilege, invalid input, no actor, or sessions not revoked (for a committed rename, deactivation, deletion or administrator's password set whose opted-in session or grant revocation failed). A storage failure SHALL match none of them. Error text SHALL NOT contain a username, email, attribute value or password hash.

#### Scenario: Storage outage
- **WHEN** the store's connection fails during an update
- **THEN** the error matches none of the administration reasons

#### Scenario: No identifiers in text
- **WHEN** creating `ada@example.com` fails because the email is taken
- **THEN** the error text does not contain `ada@example.com`

#### Scenario: Sessions not revoked
- **WHEN** a rename commits and the configured session revoker then fails
- **THEN** the error matches the sessions-not-revoked reason and the revoker's error, and the text contains neither username

#### Scenario: Sessions not revoked after a deletion
- **WHEN** the deletion of `ada` commits and the configured session revoker then fails
- **THEN** the error matches the sessions-not-revoked reason and the revoker's error, `ada` loads as not found, and one user-deleted event was emitted

## ADDED Requirements

### Requirement: Deactivation and deletion end the user's sessions when the consumer opts in
With a session revoker configured, a committed deactivation and a committed deletion SHALL then revoke every session of the user. A deactivation that wrote nothing, a reactivation, and a refused or failed call SHALL revoke nothing. A failed revocation SHALL leave the change committed and its event emitted, and SHALL return the sessions-not-revoked error. By default nothing SHALL be revoked.

#### Scenario: Deactivation ends sessions
- **WHEN** the service is configured with a session revoker and `ada`, signed in on two devices, is deactivated
- **THEN** neither session loads after the call returns, even after `ada` is reactivated

#### Scenario: Default keeps sessions stored
- **WHEN** `ada` is deactivated by a service configured with defaults and then reactivated
- **THEN** her session loads again, as before this change

#### Scenario: Repeat deactivation revokes nothing
- **WHEN** the service is configured with a session revoker and an already inactive user is deactivated again
- **THEN** the call succeeds, the revoker is not called and no event is emitted

#### Scenario: Reactivation revokes nothing
- **WHEN** the service is configured with a session revoker and `ada` is reactivated
- **THEN** the revoker is not called

#### Scenario: Deletion ends sessions
- **WHEN** the service is configured with a session revoker and `ada` is deleted
- **THEN** none of her sessions loads after the call returns

#### Scenario: Stale deactivation revokes nothing
- **WHEN** the service is configured with a session revoker and a deactivation of `ada` fails with the stale-update error
- **THEN** the revoker is not called and her sessions still load

#### Scenario: Deactivation revocation fails
- **WHEN** the revoker returns an error after `ada`'s deactivation commits
- **THEN** the call returns `ada` as inactive with an error matching the sessions-not-revoked error and the revoker's error, and one user-archived event was emitted

### Requirement: An administrator's password set ends the user's sessions when the consumer opts in
With a session revoker configured, a committed password set SHALL then revoke every session of the target user unless the caller's principal is that user. A password set by the user themselves SHALL revoke nothing, so the caller's own sign-in survives; a system actor never counts as the user. A refused password, a stale version or a failed write SHALL revoke nothing. By default nothing SHALL be revoked.

#### Scenario: Administrator reset signs the user out
- **WHEN** the service is configured with a session revoker and administrator `root` sets `ada`'s password
- **THEN** none of `ada`'s sessions loads after the call returns

#### Scenario: Self-service change keeps the caller signed in
- **WHEN** the service is configured with a session revoker and `ada`, as the signed-in principal, sets her own password
- **THEN** the revoker is not called and her sessions still load

#### Scenario: System actor counts as an administrator
- **WHEN** the service is configured with a session revoker and a system actor sets `ada`'s password
- **THEN** none of `ada`'s sessions loads after the call returns

#### Scenario: Refused password revokes nothing
- **WHEN** the service is configured with a session revoker and administrator `root` sets `ada`'s password to one the policy refuses
- **THEN** the call fails with the policy's error and the revoker is not called

#### Scenario: Stale password set revokes nothing
- **WHEN** the service is configured with a session revoker and administrator `root` sets `ada`'s password with a stale version
- **THEN** the call fails with the stale-update error and the revoker is not called

#### Scenario: Password revocation fails
- **WHEN** the revoker returns an error after administrator `root` sets `ada`'s password
- **THEN** the call returns `ada` with an error matching the sessions-not-revoked error and the revoker's error, her new password authenticates, and one password-change event was emitted

### Requirement: The consumer can also revoke the user's provider grants
A consumer SHALL be able to give the user services a grant revoker, independent of the session revoker. With one, a committed deactivation, deletion or administrator's password set SHALL then revoke every provider grant of the user, offline grants included, with a cause naming the change; no other call SHALL. A nil revoker SHALL fail construction. By default no grant SHALL be revoked.

#### Scenario: Offline grant ended on deactivation
- **WHEN** the service is configured with the OpenID Provider as grant revoker and `ada`, holding an offline refresh token, is deactivated
- **THEN** her refresh token is refused after the call returns

#### Scenario: Grant revoker without session revoker
- **WHEN** the service is configured with a grant revoker and no session revoker, and `ada` is deleted
- **THEN** her provider grants are revoked and the session revoker is not required

#### Scenario: Rename revokes no grant
- **WHEN** the service is configured with a grant revoker and `ada` is renamed
- **THEN** the grant revoker is not called

#### Scenario: Grant revocation fails
- **WHEN** the grant revoker returns an error after `ada`'s deletion commits
- **THEN** the call returns an error matching the sessions-not-revoked error and the revoker's error, and `ada` loads as not found

#### Scenario: Nil grant revoker
- **WHEN** the service is constructed with a nil grant revoker
- **THEN** construction fails with an error matching the configuration error
