# Spec Delta

## MODIFIED Requirements

### Requirement: The enrolment path is off unless enabled on both the policy and the chain
The enrolment path SHALL be off by default. With it off, a required user with no usable enrolment SHALL be refused exactly as before this capability offered a path. A consumer SHALL turn it on explicitly, on the MFA requirement policy and on the chain. Chain assembly SHALL fail with a configuration error when only one side is configured:
- the policy side is on and nothing registered enforces the enrolment challenge;
- the chain side is on and no registered policy can raise the enrolment challenge.

It SHALL also fail when the chain side is on and no MFA method is enabled, or no enabled method can enrol, or a method the consumer names for the path is not enabled or cannot enrol, or the consumer names an empty list. Every enrolment store SHALL record a device proof, so every method that can enrol can enrol through the path. The methods that can be enrolled through the path SHALL be, by default, every enabled MFA method that can enrol, and a consumer SHALL be able to narrow them by naming them; no method outside the verify endpoint's methods SHALL be enrolled through the path.

#### Scenario: Default is off
- **WHEN** MFA is required for all users, the path is not enabled, and a user who has never enrolled logs in by password with a correct password
- **THEN** the login is refused with the enrolment-required reason
- **AND** no session is established

#### Scenario: Consumer enables the path
- **WHEN** the consumer enables the path on both the policy and the chain, and the same user logs in by password
- **THEN** the login is refused with an enrolment challenge carrying a session and a token

#### Scenario: Policy side only
- **WHEN** the path is enabled on the MFA requirement policy and the chain has no enrolment interceptor
- **THEN** chain assembly fails with a configuration error naming the enrolment challenge

#### Scenario: Chain side only
- **WHEN** the enrolment interceptor is enabled and no registered policy can raise the enrolment challenge
- **THEN** chain assembly fails with a configuration error

#### Scenario: Method that cannot enrol
- **WHEN** the enrolment interceptor is enabled and no enabled MFA method can enrol
- **THEN** chain assembly fails with a configuration error

#### Scenario: Consumer names a method that cannot enrol
- **WHEN** TOTP and a consumer's method that cannot enrol are enabled, and the enrolment interceptor is told to enrol the consumer's method
- **THEN** chain assembly fails with a configuration error

#### Scenario: Store that cannot record a device proof
- **WHEN** the enrolment interceptor is enabled and the TOTP method's enrolment store is a consumer's store
- **THEN** chain assembly succeeds, and that store records the device proof of each enrolment through the path

### Requirement: MFA enrolments take part in the authenticator reset of a recovery
The library SHALL provide an authenticator kind for the recovery reset port over a set of MFA methods. It SHALL list, as the authenticators a user holds, the methods the user is enrolled on, and SHALL remove an enrolment through the method that holds it. Every MFA method SHALL be able to remove a user's enrolments. After removing, the kind SHALL read the user's enrolments again, and a method that still holds an enrolment, or whose lookup fails, SHALL fail the reset with an error, never report it removed; the still-enrolled error SHALL be distinguishable from other removal failures. A failed enrolment lookup SHALL be returned as an error, never as holding nothing. An MFA method used as a proof in a recovery SHALL count as proven, so the default reset keeps it.

#### Scenario: Listing
- **WHEN** TOTP and `email-code` are configured and `u-1` is enrolled on TOTP only
- **THEN** the kind lists TOTP as held by `u-1`

#### Scenario: Method without a remover
- **WHEN** the kind is constructed over a consumer's MFA method and `u-1`'s enrolments are reset
- **THEN** construction succeeds, and the reset removes `u-1`'s enrolment through that method

#### Scenario: Method that does not remove
- **WHEN** a consumer's MFA method reports success removing `u-1`'s enrolment but `u-1` is still enrolled on it
- **THEN** the reset returns an error

#### Scenario: Lookup failure
- **WHEN** the TOTP enrolment lookup fails while `u-1`'s authenticators are listed
- **THEN** the listing returns an error

### Requirement: An operator reset removes the enrolment, ends sessions and notifies
The library SHALL offer an operation that resets a user's second factors. It SHALL be given every MFA method to reset, and SHALL remove the user's enrolment on each, in order, then delete every session of the user, then notify the user. After removing through a method, it SHALL read the user's enrolments on that method again, and a method that still holds an enrolment, or whose lookup fails, SHALL fail the reset as a removal failure, never report it removed; the still-enrolled error SHALL be distinguishable from other removal failures. Every dependency SHALL be checked before anything is written; an empty list of methods, or an absent method, SHALL be a configuration error. A removal failure, including a method that still holds an enrolment or whose lookup fails, SHALL stop further removals and be returned, joined with any failure of the steps that follow it. The steps that end the user's access SHALL still run, so a failed reset never leaves a session running: the user's sessions SHALL be deleted unless session deletion is off, and the user's provider grants SHALL be revoked unless the consumer keeps them. No removal event SHALL be reported, no notification SHALL be sent, and removals already done SHALL stay done. Any failure after the removals (deleting sessions, loading the user, resolving the address, sending) SHALL be returned after the removals, never swallowed. The user's MFA requirement SHALL be unchanged. A consumer SHALL be able to turn off session deletion and notification, each by an explicit option. A missing sender while notification is on SHALL be a configuration error, returned before any enrolment is removed. By default the notification SHALL name the time of the reset and carry no code, secret or identifier; a consumer SHALL be able to replace its subject and body by an option, while the library still sets the recipient. The operation SHALL NOT be exposed over HTTP by the library.

#### Scenario: Reset
- **WHEN** `u-1`, who holds two sessions and a confirmed enrolment, is reset
- **THEN** `u-1` is not enrolled, neither session handle loads, and a notification is queued
- **AND** `u-1` is still required to use MFA

#### Scenario: Reset across methods
- **WHEN** `u-1` is enrolled on TOTP and on a consumer's method, and is reset with both methods
- **THEN** `u-1` is enrolled on neither

#### Scenario: A removal fails
- **WHEN** a reset is given two methods and the second's removal fails
- **THEN** the reset returns that error, the first method's enrolment is removed, and neither of `u-1`'s sessions loads
- **AND** no removal event is reported and no notification is queued

#### Scenario: Method that does not remove
- **WHEN** a consumer's MFA method reports success removing `u-1`'s enrolment but `u-1` is still enrolled on it, and `u-1` is reset with that method
- **THEN** the reset returns an error matching the still-enrolled error
- **AND** `u-1`'s sessions do not load, no removal event is reported and no notification is queued

#### Scenario: Enrolment confirmed during the reset
- **WHEN** a session of `u-1` confirms a new TOTP enrolment after the reset removed the old one and before it reads the enrolments again
- **THEN** the reset returns an error matching the still-enrolled error
- **AND** that session, and every other session of `u-1`, no longer loads

#### Scenario: Removal fails with session deletion off
- **WHEN** session deletion is turned off and the only method's removal fails
- **THEN** the reset returns that error and `u-1`'s sessions still load

#### Scenario: Session store failure
- **WHEN** deleting `u-1`'s sessions fails during a reset
- **THEN** the reset returns that error
- **AND** the enrolments are already removed

#### Scenario: Consumer message
- **WHEN** a reset is run with a consumer's message builder
- **THEN** the notification carries the consumer's subject and body, addressed to the user's contact address

#### Scenario: Missing sender
- **WHEN** a reset is run with notification on and no sender
- **THEN** it fails with a configuration error
- **AND** the enrolment is still in place

#### Scenario: No removers
- **WHEN** a reset is run with an empty list of methods
- **THEN** it fails with a configuration error and nothing is written

#### Scenario: Consumer keeps sessions
- **WHEN** a reset is run with session deletion turned off
- **THEN** the enrolment is removed and `u-1`'s sessions still load

## ADDED Requirements

### Requirement: A public suite checks that an MFA method removes what it reports enrolled
The library SHALL publish a conformance suite that a consumer runs against their own MFA method, given a way to enrol a user on it. The suite SHALL fail a method whose `Enrolled` still reports a user enrolled after its `RemoveEnrolment` returned success, a method whose removal of a user who is not enrolled fails, and a method whose removal of one user changes another user's enrolment. The library's own MFA methods SHALL pass it, and a method with each of those defects SHALL be shown to fail it.

#### Scenario: Method that keeps the enrolment
- **WHEN** the suite runs against a method whose `RemoveEnrolment` returns nil and whose `Enrolled` keeps reporting the user enrolled
- **THEN** the suite fails, naming the removal case

#### Scenario: Library method
- **WHEN** the suite runs against the TOTP method over the memory enrolment store
- **THEN** every case passes
