## ADDED Requirements

### Requirement: A loader costs the same whether the user is found or not
The user-loader and email-loader contracts SHALL state that a loader should do the same work, and make the same number of store round trips, for a user it finds as for one it does not. The documentation SHALL state that a loader whose costs differ lets response time reveal which accounts exist in every flow that looks a user up (login, recovery, password reset, magic link), and that the library cannot correct for it.

#### Scenario: Documented on the ports
- **WHEN** a consumer reads the documentation of the user loader and the email loader
- **THEN** it states the equal-cost expectation and the consequence of a loader that breaks it

### Requirement: An unknown subject has a deterministic dummy subject
For a submitted identifier that names no usable account, the library SHALL derive a dummy subject: a user reference in a reserved form, computed by SHA-256 from a fixed domain string and the identifier as submitted, the same on every replica without configuration. A function SHALL report whether a reference is a dummy subject. The documentation SHALL state that consumer references in the reserved form are not supported.

#### Scenario: Deterministic
- **WHEN** the dummy subject of `nobody` is derived twice, in two processes
- **THEN** both derivations are equal, and the predicate reports each as a dummy subject

#### Scenario: Distinct identifiers
- **WHEN** the dummy subjects of `nobody` and `Nobody` are derived
- **THEN** they differ

#### Scenario: Real references are not dummy subjects
- **WHEN** the predicate is asked about a user reference the default store assigned
- **THEN** it reports false

### Requirement: A dummy subject never acts or appears as a user
No flow SHALL let a dummy subject authenticate, complete a recovery, be issued a token or code, or be sent a message. No event, notification or log record SHALL name a dummy subject as a user.

#### Scenario: A check that passes for a dummy subject
- **WHEN** a recovery against a dummy subject passes every check it runs
- **THEN** it is still refused with the recovery-refused error and nothing is spent
