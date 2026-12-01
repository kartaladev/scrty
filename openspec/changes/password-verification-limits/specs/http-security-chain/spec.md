# Spec Delta

## ADDED Requirements

### Requirement: The password flows take a verification slot before judging the account
Form login, Basic authentication and re-proof SHALL take a verification slot after the source check and the automation challenge, and before the identifier is resolved or the account judged, releasing it when the password judgement returns. A busy refusal SHALL answer 503 with `Retry-After: 1`, record nothing against the source or username, emit no refusal event, and log through the sampled refusal log, apart from a caller that hung up. It SHALL be the same for every account and account state.

#### Scenario: Busy form login
- **WHEN** a form login is refused as busy
- **THEN** the response is 503 with `Retry-After: 1`, the user store is not called, and neither the source guard nor the username's failure count changes

#### Scenario: Busy Basic authentication
- **WHEN** a Basic-authenticated request is refused as busy
- **THEN** the response is 503 with `Retry-After: 1`, the handler does not run, and nothing is recorded

#### Scenario: Locked and free accounts look alike when busy
- **WHEN** every slot is held and one form login names a concealed locked account and another names an unlocked one
- **THEN** both responses have the same status, headers and body

#### Scenario: Authenticator that hides its slots
- **WHEN** a consumer's wrapper around the built-in authenticator does not offer slots, and every slot is held
- **THEN** no request is answered as busy; locked and unlocked accounts both wait for a slot

#### Scenario: Source limit and challenge still apply first
- **WHEN** a source is over its login limit, or fails the automation challenge, while every slot is held
- **THEN** it is refused as throttled or by the challenge, without waiting for a slot

#### Scenario: Header survives problem rendering
- **WHEN** a busy refusal is rendered as problem details through net/http, gin or fiber
- **THEN** the response is 503 and carries `Retry-After: 1`
