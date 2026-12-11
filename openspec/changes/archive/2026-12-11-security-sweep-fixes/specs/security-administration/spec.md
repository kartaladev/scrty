## MODIFIED Requirements

### Requirement: The consumer can also revoke the user's provider grants
A consumer SHALL be able to give the user services a grant revoker, independent of the session revoker. With one, a committed deactivation, deletion or administrator's password set SHALL then revoke every provider grant of the user, offline grants included, with a cause naming the change; no other call of the user services SHALL. The importer revokes grants only under its own opt-in. A nil revoker SHALL fail construction. By default no grant SHALL be revoked.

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

## ADDED Requirements

### Requirement: An import that changes a password or deactivates can end sessions when the consumer opts in
A consumer SHALL be able to give the importer a session revoker and a grant revoker, each off by default. With one, an import that commits a changed password hash, or that changes the active flag from active to inactive, SHALL end the user's sessions, or revoke the user's grants, after the write commits. Any other import SHALL end nothing. A revocation failure SHALL be returned matching the sessions-not-revoked error, with the import kept. A nil revoker SHALL fail construction.

#### Scenario: New hash imported
- **WHEN** the importer is configured with a session revoker and `ada` is imported with a different password hash
- **THEN** her sessions are ended once and the outcome is updated

#### Scenario: Equal hash imported
- **WHEN** the same importer imports `ada` with the hash already stored and a new display name
- **THEN** no session is ended

#### Scenario: Deactivated by import
- **WHEN** the importer is configured with a grant revoker and `ada` is imported with the active flag false while stored as active
- **THEN** her provider grants are revoked

#### Scenario: Not opted in
- **WHEN** the importer is configured without revokers and `ada` is imported with a different password hash
- **THEN** her session still loads

### Requirement: An import reports which security-relevant fields it changed
An import's result and its event SHALL name which of the password hash, the active flag, the username and the email it changed. Values SHALL never appear, only field names. An unchanged import SHALL name none.

#### Scenario: Hash and email changed
- **WHEN** `ada` is imported with a new hash and a new email
- **THEN** the result and the import event name the password hash and the email, and carry neither value
