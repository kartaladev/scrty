# Spec Delta

## ADDED Requirements

### Requirement: Recovery takes a verification slot before checking codes
When the recovery's authenticator offers verification slots, a recovery completion SHALL take one before the recovery codes are checked, and hold it through the password proof. A busy refusal SHALL NOT count against the user's recovery limit or the source, SHALL NOT mark the recovery as refused, SHALL spend no code, and SHALL answer the same whether the presented codes were valid.

#### Scenario: Busy recovery
- **WHEN** a recovery completion is refused as busy
- **THEN** the endpoint answers 503 with `Retry-After: 1`, no code is spent, and neither the recovery limit nor the source is charged

#### Scenario: Codes do not show through busy
- **WHEN** every slot is held and two completions arrive, one with valid codes and one with invalid codes
- **THEN** both get the same busy response, and the codes are not checked
