# Spec Delta

## ADDED Requirements

### Requirement: Administration refusals become typed problems
Each administration refusal the status table recognises SHALL become a problem of its own sub-type under the configured prefix, with a fixed title and detail naming neither a user nor a value: `admin-not-found` 404, `admin-escalation` 403 with a member naming the rule, `admin-last-holder`, `admin-still-assigned` and `admin-conflict` 409, `admin-stale` 412, `admin-precondition-required` 428, `admin-invalid` 422, `admin-no-actor` 401 and `admin-sessions-not-revoked` 500.

#### Scenario: Stale write
- **WHEN** an administration update is refused as stale and resolved through the integration with the default prefix
- **THEN** the problem is a 412 of type `security/admin-stale`

#### Scenario: Unknown record names nothing
- **WHEN** a super administrator reads an identifier no user has, through the integration
- **THEN** the problem is a 404 of type `security/admin-not-found` whose members do not contain the identifier

#### Scenario: Escalation names no user
- **WHEN** an escalation refusal naming the rule `self` is resolved through the integration
- **THEN** the problem is a 403 of type `security/admin-escalation` whose members name the rule and no user

### Requirement: Administration request-form refusals become typed problems
Each administration request-form refusal SHALL become a problem of its own sub-type under the configured prefix, with a fixed title and detail naming no value: `admin-malformed` 400, `admin-body-too-large` 413, `admin-unsupported-media-type` 415 and `admin-list-limited` 429.

#### Scenario: Spent list budget
- **WHEN** an administrator's list budget is spent and the refusal is resolved through the integration with the default prefix
- **THEN** the problem is a 429 of type `security/admin-list-limited`

