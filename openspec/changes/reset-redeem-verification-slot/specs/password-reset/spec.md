## MODIFIED Requirements

### Requirement: Redemption checks everything before it consumes the token
Redeeming SHALL, in order: check the token; when given verification slots, take one; load its user, who must exist and be active; refuse a token issued before the user's last password change or email verification; for an invitation, require no password; run the consumer's checks; check the new password against the policy; consume the token atomically; then write the password through the policy, and release the slot. A refusal before the consume SHALL leave the token usable. Of racing redemptions of one token, at most one SHALL succeed.

#### Scenario: Policy refuses the password
- **WHEN** a valid reset token is redeemed with a password the policy refuses as reused
- **THEN** the redemption fails with the password-rejected error naming the rule, and the same token later redeems with an acceptable password

#### Scenario: User deactivated after the request
- **WHEN** `ada` is deactivated after requesting a reset and the token is then redeemed
- **THEN** the redemption fails with the invalid-reset error and the password is unchanged

#### Scenario: Token used twice
- **WHEN** a reset token is redeemed successfully and then redeemed again
- **THEN** the second redemption fails with the invalid-reset error

#### Scenario: Other tokens of the same user after a reset
- **WHEN** `ada` requested two resets, redeemed the second, and then redeems the first
- **THEN** the first fails with the invalid-reset error, because it was issued before her password change

#### Scenario: Email changed after the request
- **WHEN** `ada` requested a reset, then changed and re-verified her email, and then redeems the token
- **THEN** the redemption fails with the invalid-reset error

#### Scenario: Racing redemptions
- **WHEN** two redemptions of one token with different acceptable passwords arrive at the same moment
- **THEN** exactly one succeeds and the stored password is the one it carried

#### Scenario: Busy slots leave the token usable
- **WHEN** a valid reset token is redeemed with verification slots that stay taken past their wait
- **THEN** the redemption fails with an error matching the verification-busy error, and the same token later redeems successfully

#### Scenario: An invalid token takes no slot
- **WHEN** an unknown token is redeemed with verification slots
- **THEN** the redemption fails with the invalid-reset error and no slot is taken

#### Scenario: Slot released before sign-ins end
- **WHEN** a redemption with verification slots succeeds and ending the user's sign-ins is slow
- **THEN** the slot is free again before the sign-ins end

## ADDED Requirements

### Requirement: Redemption on the chain holds a form-login verification slot
On a chain with form login, the redeem endpoint SHALL pass the form-login authenticator's verification slots to the redemption. A redemption refused as busy SHALL be answered as a busy password sign-in is, with `Retry-After`; nothing SHALL be charged to the source or reported as a refused redemption. A chain without form login SHALL pass no slots.

#### Scenario: Slots free
- **WHEN** a slot is free and `ada` redeems a valid reset token with a new password at the endpoint
- **THEN** the password is changed, and the slot is free again afterwards

#### Scenario: Slots busy
- **WHEN** every slot stays taken past the wait, and `ada` redeems a valid reset token at the endpoint
- **THEN** the answer is the busy refusal with `Retry-After`, and the same token then redeems successfully once a slot is free

#### Scenario: Busy is not charged
- **WHEN** a source's redemptions are refused as busy repeatedly
- **THEN** none of them counts against the source's redeem limit

#### Scenario: Request without a token
- **WHEN** every slot is taken and a redemption arrives with an empty body
- **THEN** it is answered as an invalid reset, not as busy

#### Scenario: No form login on the chain
- **WHEN** the chain enables password reset without form login
- **THEN** redemption takes no slot and behaves as before
