# Spec Delta

## ADDED Requirements

### Requirement: An administrator can trigger a user's reset by identifier and learn the outcome
The library SHALL offer a trigger that, for a user identifier and an actor, queues a reset link to a user with a password or an invitation to a user without one, and reports which was queued. An unknown user SHALL be not found, and a call with no actor SHALL fail with the no-actor error. The silent request by address SHALL be unchanged.

#### Scenario: User with a password
- **WHEN** an administrator triggers a reset for active `ada`, who has a password and a verified email
- **THEN** a reset link is queued for her address and the outcome says a reset was queued, with its expiry

#### Scenario: User without a password
- **WHEN** an administrator triggers a reset for active `bo`, who has no password and a verified email
- **THEN** an invitation is queued and the outcome says an invitation was queued

#### Scenario: Unknown user
- **WHEN** an administrator triggers a reset for an identifier no user has
- **THEN** the trigger fails with the user-not-found error

### Requirement: The trigger names the first reason that refuses it
The trigger SHALL refuse, naming the first reason that applies in this order, a user who is inactive, changed their email within the cool-down, has no verified email, or is refused by a consumer check, and SHALL issue nothing.

#### Scenario: No verified email
- **WHEN** an administrator triggers a reset for `cy`, whose email is unverified
- **THEN** the trigger is refused with the reason no verified email and nothing is issued

#### Scenario: Inactive and unverified
- **WHEN** an administrator triggers a reset for `di`, who is inactive and has no verified email
- **THEN** the trigger is refused with the reason inactive

### Requirement: The trigger refuses for a cool-down after an email change
The trigger SHALL refuse with the reason email recently changed while less than the cool-down has passed since the user's email last changed, 24 hours by default. The consumer SHALL be able to set a positive cool-down, or turn it off explicitly. A user whose email change time is unknown SHALL NOT be refused on this ground.

#### Scenario: Change an hour ago
- **WHEN** `ada`'s email was changed an hour ago, the new address has been verified, and an administrator triggers her reset
- **THEN** the trigger is refused with the reason email recently changed and nothing is issued

#### Scenario: Change not yet verified
- **WHEN** `ada`'s email was changed an hour ago and the new address is not yet verified
- **THEN** the trigger is refused with the reason email recently changed, not no verified email

#### Scenario: Change a day and a minute ago
- **WHEN** `ada`'s verified email was changed 24 hours and one minute ago
- **THEN** the reset is queued

#### Scenario: Consumer cool-down
- **WHEN** the consumer sets the cool-down to 72 hours and `ada`'s email changed 48 hours ago
- **THEN** the trigger is refused with the reason email recently changed

#### Scenario: Cool-down turned off
- **WHEN** the consumer turns the cool-down off and `ada`'s verified email changed a minute ago
- **THEN** the reset is queued

### Requirement: The trigger has its own budgets per user and per administrator
The trigger SHALL charge a budget per administrator, 30 per hour by default, and then one per target user, 3 per hour by default, each replaceable by the consumer, and SHALL refuse with the retry time once either is spent. A charge SHALL never be refunded. A budget that cannot be decided SHALL refuse the trigger as unavailable. These budgets SHALL be independent of the self-service request limits in both directions.

#### Scenario: Fourth trigger for one user
- **WHEN** administrators trigger `ada`'s reset four times within an hour
- **THEN** the fourth is refused as limited with a retry time, and three messages were queued

#### Scenario: Public form flooded
- **WHEN** the public reset form has been submitted for `ada`'s address until its limits are spent, and an administrator then triggers her reset
- **THEN** the reset is queued

#### Scenario: Triggers do not spend self-service quota
- **WHEN** administrators triggered `ada`'s reset three times in the last hour and she then requests a reset by address
- **THEN** a reset token is issued and her message is queued

#### Scenario: Budget unavailable
- **WHEN** the budget's store cannot be reached and an administrator triggers `ada`'s reset
- **THEN** the trigger fails as unavailable and nothing is issued

### Requirement: The trigger queues its message and revokes the token when it cannot
The trigger SHALL hand the message to the reset manager's sender before returning. When the sender refuses the message, the trigger SHALL revoke the token it issued and fail as unavailable, so that no unqueued link stays valid. A failure after the message was accepted SHALL be logged by the sender.

#### Scenario: Queue full
- **WHEN** the sender's queue is full while `ada`'s reset is triggered
- **THEN** the trigger fails as unavailable and the issued token is refused at redemption

### Requirement: Password reset provides a ready email-change notice
The password reset service SHALL provide an email-change notifier for the user administration service that renders a notice and sends it through the reset service's sender to the previous address, whatever recipient the renderer sets. The default notice SHALL name the time of the change and SHALL carry neither a link nor the new address. A consumer MAY replace the renderer.

#### Scenario: Default notice
- **WHEN** an administrator changes `ada`'s email from `ada@old.example` and the notifier is wired
- **THEN** one message is sent to `ada@old.example`, naming the time of the change, with no link and without the new address

#### Scenario: Consumer renderer
- **WHEN** the consumer supplies a renderer that addresses the message elsewhere
- **THEN** the consumer's content is sent, to the previous address

## MODIFIED Requirements

### Requirement: Reset tokens are single-use, bound to their purpose and short-lived
The reset manager SHALL issue its own one-time tokens over a consumer-given token store: reset tokens of purpose `password-reset`, and of purpose `password-reset-admin` for resets an administrator triggered, each expiring after 30 minutes by default, and invitation tokens of purpose `password-invitation`, expiring after 72 hours by default, each lifetime replaceable. Secrets SHALL be stored only as hashes. Redemption SHALL accept these three purposes alike, and a token of any other purpose SHALL NOT be accepted.

#### Scenario: Expired token
- **WHEN** a reset token issued 31 minutes ago is redeemed with the default lifetime
- **THEN** the redemption fails with the invalid-reset error and the password is unchanged

#### Scenario: Magic-link token presented
- **WHEN** a live magic-link token is presented to the redeem endpoint
- **THEN** the redemption fails with the invalid-reset error

#### Scenario: Consumer lifetime
- **WHEN** the consumer sets the reset lifetime to 10 minutes and a token issued 11 minutes ago is redeemed
- **THEN** the redemption fails with the invalid-reset error

#### Scenario: Invitation lifetime
- **WHEN** an invitation token issued 71 hours ago is redeemed with the default lifetime
- **THEN** the redemption succeeds

#### Scenario: Token not stored in the clear
- **WHEN** a reset token is issued
- **THEN** the token store holds a hash of its secret and not the secret

#### Scenario: Link outlived an email change
- **WHEN** a reset link is issued to `ada` at 10:00 and her email changes at 10:05
- **THEN** redeeming the link is refused as invalid, as it would be after a password change

#### Scenario: Administrator-triggered token redeemed
- **WHEN** a reset token an administrator triggered for `ada` 10 minutes ago is redeemed with a new password
- **THEN** the redemption succeeds and `ada`'s password is changed

### Requirement: Expired reset and invitation tokens can be swept
The library SHALL offer an expiry task per purpose, administrator-triggered resets included, that removes expired tokens without freeing issuance quota inside the issuance window.

#### Scenario: Sweep
- **WHEN** the reset expiry task runs after tokens issued two hours ago expired
- **THEN** those tokens are removed and the per-user issuance count of the last hour is unchanged

#### Scenario: Administrator-triggered tokens swept
- **WHEN** the administrator-triggered reset expiry task runs after such tokens issued two hours ago expired
- **THEN** those tokens are removed
