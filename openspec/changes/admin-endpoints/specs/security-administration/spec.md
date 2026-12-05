# Spec Delta

## MODIFIED Requirements

### Requirement: Administration is offered as services, never as endpoints
The library SHALL offer user, role, grant and assignment administration as services an application calls, and SHALL NOT serve any administration endpoint unless the consumer enables the chain's administration endpoints. The services SHALL work over the default identity store with no other configuration than the store, and SHALL accept any implementation of their store ports in its place.

#### Scenario: Default store
- **WHEN** an application builds the user administration service over the default identity store and creates a user
- **THEN** the user is stored and can be loaded by the identity loaders

#### Scenario: Consumer store
- **WHEN** an application builds the user administration service over its own implementation of the user administration port
- **THEN** every call reaches that implementation, and the service's rules and errors are unchanged

#### Scenario: No endpoint without the opt-in
- **WHEN** an application builds a chain without enabling administration endpoints
- **THEN** no administration request is answered by the library

### Requirement: Deactivation and deletion end the user's sessions when the consumer opts in
With a session revoker configured, a committed deactivation and a committed deletion SHALL then revoke every session of the user. A deactivation of a user who is already inactive SHALL write nothing and emit no event, but SHALL revoke again and report the outcome. A reactivation, and a refused or failed call, SHALL revoke nothing. A failed revocation SHALL leave the change committed and its event emitted, and SHALL return the sessions-not-revoked error. By default nothing SHALL be revoked.

#### Scenario: Deactivation ends sessions
- **WHEN** the service is configured with a session revoker and `ada`, signed in on two devices, is deactivated
- **THEN** neither session loads after the call returns, even after `ada` is reactivated

#### Scenario: Default keeps sessions stored
- **WHEN** `ada` is deactivated by a service configured with defaults and then reactivated
- **THEN** her session loads again, as before this change

#### Scenario: Repeat deactivation revokes nothing
- **WHEN** the service is configured without a session or grant revoker and an already inactive user is deactivated again
- **THEN** the call succeeds, nothing is written and no event is emitted

#### Scenario: Repeat deactivation revokes again
- **WHEN** the service is configured with a session revoker and an already inactive user is deactivated again
- **THEN** the call succeeds, the revoker is called once, nothing is written and no event is emitted

#### Scenario: Retry after a failed revocation
- **WHEN** `ada`'s deactivation committed but its revocation failed, and the deactivation is repeated after the revoker recovers
- **THEN** the second call succeeds and none of `ada`'s sessions loads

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

### Requirement: Before and after values go only to an optional audit port
A consumer MAY give the services an audit port. When given, each change SHALL also be delivered to it with the record before and after the change, with every password hash removed; an import is delivered with the imported values as the after record and no before record. Without one, no before or after values SHALL leave the service. Unless the consumer requires audit, an audit port failure SHALL be logged and SHALL NOT undo the change.

#### Scenario: Audit port
- **WHEN** an audit port is configured and `ada`'s password is reset
- **THEN** the port receives before and after records in which the password hash is absent

#### Scenario: Audit port fails
- **WHEN** audit is not required and the audit port returns an error for a committed change
- **THEN** the change stays committed and the failure is logged without the record's values

## ADDED Requirements

### Requirement: The services can require the audit port to succeed
A consumer SHALL be able to require, on the user, role and assignment services, that every change be delivered to the audit port inside the change's own transaction, before it takes effect. With the requirement, an audit port failure SHALL undo the change, emit no event and return the audit failure. Requiring audit without an audit port, or over a store that cannot run the delivery inside its transaction, SHALL fail construction.

#### Scenario: Audit required and failing
- **WHEN** audit is required and the audit port fails for `ada`'s deactivation
- **THEN** the call fails with the audit error, `ada` is still active and no event is emitted

#### Scenario: Required without a port
- **WHEN** the user service is built requiring audit and with no audit port
- **THEN** construction fails with a configuration error

### Requirement: A required audit delivery is bounded in time
When audit is required, a delivery that does not return within the audit timeout, 5 seconds by default and replaceable by the consumer with at least one second, SHALL count as an audit failure.

#### Scenario: Audit port hangs
- **WHEN** audit is required and the audit port does not return within the audit timeout for `ada`'s deactivation
- **THEN** the call fails with the audit error and `ada` is still active

#### Scenario: Store without in-transaction delivery
- **WHEN** the user service is built requiring audit over a store that cannot run the delivery inside its transaction
- **THEN** construction fails with a configuration error
