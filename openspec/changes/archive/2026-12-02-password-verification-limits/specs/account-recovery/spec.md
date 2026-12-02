# Spec Delta

## ADDED Requirements

### Requirement: A recovery with a password proof takes a verification slot before the user is loaded
When a recovery completion carries a password proof, the recovery endpoint SHALL take a verification slot of the login authenticator before the user is loaded or any code checked, and release it when the completion returns. A busy refusal SHALL spend no code, SHALL NOT count against the recovery limit or the source, SHALL NOT mark the recovery refused, and SHALL answer alike for every user and code. A completion without a password proof SHALL take no slot.

#### Scenario: Busy recovery
- **WHEN** a recovery completion with a password proof is refused as busy
- **THEN** the endpoint answers 503 with `Retry-After: 1`, no code is spent, and neither the recovery limit nor the source is charged

#### Scenario: Nothing shows through busy
- **WHEN** every slot is held and completions arrive for an unknown user, a known user with invalid codes, and a known user with valid codes
- **THEN** all get the same busy response, and no user is loaded

#### Scenario: No password proof
- **WHEN** a recovery completes with codes and a second factor only, while every slot is held
- **THEN** it takes no slot and is judged normally

#### Scenario: Busy from a consumer's password check
- **WHEN** a consumer-supplied password check returns the busy error
- **THEN** the recovery is neither counted nor marked refused, and the error is returned
