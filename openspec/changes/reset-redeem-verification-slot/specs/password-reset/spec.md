## ADDED Requirements

### Requirement: Redemption holds a verification slot
On a chain whose password sign-in bounds its key derivations, redeeming a reset or invitation token SHALL first take one of that sign-in's verification slots, before the token is checked, and SHALL release it when the redemption ends. When no slot can be taken in time, the redemption SHALL be refused as busy, the same way a password sign-in is: the token SHALL stay unspent, and nothing SHALL be charged to the source or reported as a refused redemption.

#### Scenario: Slots free
- **WHEN** a slot is free and `ada` redeems a valid reset token with a new password
- **THEN** the password is changed, and the slot is free again afterwards

#### Scenario: Slots busy
- **WHEN** every slot stays taken past the wait, and `ada` redeems a valid reset token
- **THEN** the answer is the busy refusal with `Retry-After`, and the same token then redeems successfully once a slot is free

#### Scenario: Busy is not charged
- **WHEN** a source's redemptions are refused as busy repeatedly
- **THEN** none of them counts against the source's redeem limit

#### Scenario: No bounded sign-in on the chain
- **WHEN** the chain enables password reset without form login
- **THEN** redemption takes no slot and behaves as before
