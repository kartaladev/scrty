# Spec Delta

## ADDED Requirements

### Requirement: The password flows take a verification slot before judging the account
When the authenticator offers verification slots, form login, Basic authentication and re-proof SHALL take one after the source check and before the identifier is resolved or the account judged, and hold it through the verification and any hash-upgrade encode. A busy refusal SHALL answer 503 with `Retry-After: 1`, record nothing against the source or the username, emit no refusal event, be logged through the sampled refusal log, and be the same for every account and account state.

#### Scenario: Busy form login
- **WHEN** a form login is refused as busy
- **THEN** the response is 503 with `Retry-After: 1`, the user store is not called, and neither the source guard nor the username's failure count changes

#### Scenario: Busy Basic authentication
- **WHEN** a Basic-authenticated request is refused as busy
- **THEN** the response is 503 with `Retry-After: 1`, the handler does not run, and nothing is recorded

#### Scenario: Locked and free accounts look alike when busy
- **WHEN** every slot is held and one form login names a concealed locked account and another names an unlocked one
- **THEN** both responses have the same status, headers and body

#### Scenario: Source limit still applies first
- **WHEN** a source is over its login limit and a further attempt arrives while every slot is held
- **THEN** it is refused as throttled, without waiting for a slot

#### Scenario: Header survives problem rendering
- **WHEN** a busy refusal is rendered as problem details through net/http, gin or fiber
- **THEN** the response is 503 and carries `Retry-After: 1`
