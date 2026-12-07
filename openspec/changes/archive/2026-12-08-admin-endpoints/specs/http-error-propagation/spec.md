# Spec Delta

## ADDED Requirements

### Requirement: Administration refusals map to their own statuses
The public status table SHALL map administration refusals as follows: not found 404, escalation 403, last holder, still assigned and already exists 409, stale update 412, a missing write precondition 428, invalid input and a refused field 422, no actor 401, and sessions not revoked 500. A storage failure SHALL keep its existing status.

#### Scenario: Stale update
- **WHEN** the status of an error wrapping the administration stale-update reason is looked up
- **THEN** the status is 412 and the lookup reports it recognised

#### Scenario: Last holder
- **WHEN** the status of an error wrapping the last-holder reason is looked up
- **THEN** the status is 409

#### Scenario: Escalation
- **WHEN** the status of an error wrapping the escalation reason is looked up
- **THEN** the status is 403

### Requirement: Administration request-form refusals map to their own statuses
The public status table SHALL map a malformed administration body or precondition to 400, an oversized administration body to 413, an administration body that is not JSON to 415, and a spent administration list budget to 429, recognised before the general throttling refusal.

#### Scenario: List budget is not an authentication refusal
- **WHEN** the status of the administration list-budget refusal is looked up
- **THEN** the status is 429, not the 401 of the general throttling refusal

#### Scenario: Consumer handler still decides rendering
- **WHEN** the consumer installed an error handler and an administration write is refused as stale
- **THEN** the handler receives the error and the default 412 is not written
