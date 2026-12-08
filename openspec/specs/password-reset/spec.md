# password-reset Specification

## Purpose
Lets a user who forgot their password set a new one through a single-use emailed link, and lets an administrator invite a user who has no password to set their first, without revealing which addresses have accounts and without signing the user in.

## Requirements

### Requirement: Requesting a reset is uniform
A reset request SHALL answer with the same status and empty body whether the address belongs to an active user with that verified email, or is unknown, unverified, inactive, deleted, within the email-change cool-down, refused by a consumer check, over the issuance limit, or failed by the lookup, token store or sender. It SHALL NOT pass the request to later handlers.

#### Scenario: Known and unknown addresses look alike
- **WHEN** a reset is requested for `ada@example.com`, which belongs to an active user, and for `nobody@example.com`, which belongs to no user
- **THEN** both requests are answered 202 with no body and the same headers

#### Scenario: Inactive user
- **WHEN** a reset is requested for the verified email of a deactivated user
- **THEN** the request is answered 202 and no message is sent

#### Scenario: Unverified email
- **WHEN** a reset is requested for an address stored on a user but not verified
- **THEN** the request is answered 202 and no message is sent

#### Scenario: Store outage
- **WHEN** the token store fails while issuing a reset for an active user
- **THEN** the request is answered 202, no message is sent, and the failure is logged without the address

#### Scenario: Malformed body
- **WHEN** a reset request carries a malformed body or no address
- **THEN** the request is answered 202 as for an unknown address

#### Scenario: Body above the bound
- **WHEN** a reset request's body is above the size bound
- **THEN** the request is answered as a request too large

### Requirement: Response time does not reveal whether an account exists
The reset manager SHALL require a sender that declares it does not wait for delivery. A consumer SHALL be able to opt into synchronous delivery instead; that option's documentation SHALL state that response time then reveals which addresses have accounts.

#### Scenario: Blocking sender refused
- **WHEN** the reset manager is built with a sender that does not declare it is non-blocking, and synchronous delivery is not chosen
- **THEN** construction fails with a configuration error

#### Scenario: Consumer opts into synchronous delivery
- **WHEN** the reset manager is built with a blocking sender and synchronous delivery chosen
- **THEN** construction succeeds and messages are sent before the request is answered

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

### Requirement: Issuance is limited per user and requests are limited per source
Reset issuance SHALL be bounded per user within an issuance window, three per hour by default, counted atomically. Reset requests SHALL be bounded per source, ten per hour by default; a throttled source SHALL receive the same 202 answer and SHALL cause no lookup. Both limits SHALL be replaceable. When the consumer configures an automation challenge for reset requests, a request that fails it SHALL be refused as the challenge requires.

#### Scenario: Fourth request in an hour
- **WHEN** three resets have been issued for `ada` in the last hour and a fourth is requested
- **THEN** the request is answered 202 and no token is issued and no message is sent

#### Scenario: Throttled source
- **WHEN** one source has sent ten reset requests in the last hour and sends an eleventh for a known address
- **THEN** the request is answered 202 and the user store is not called

#### Scenario: Concurrent requests do not exceed the limit
- **WHEN** ten reset requests for `ada` arrive at the same moment
- **THEN** at most three tokens are issued

### Requirement: The link carries the token where servers never see it
Messages SHALL link to the consumer's page at a configured absolute HTTPS origin (loopback HTTP excepted) and page path, never built from the request's host, with the token in the URL fragment. The redeem endpoint SHALL read the token only from the request body, never the query string, and its responses SHALL carry `Referrer-Policy: no-referrer`.

#### Scenario: Token in the fragment
- **WHEN** a reset is issued with origin `https://app.example` and the default page path
- **THEN** the message's link is `https://app.example/password-reset/confirm#token=<token>`

#### Scenario: Host header ignored
- **WHEN** a reset request arrives with the `Host` header `evil.example`
- **THEN** the link still uses the configured origin

#### Scenario: Token in the query string
- **WHEN** the redeem endpoint receives the token only in the query string
- **THEN** the redemption fails with the invalid-reset error and the token is not spent

#### Scenario: Non-HTTPS origin
- **WHEN** the reset manager is built with the origin `http://app.example`
- **THEN** construction fails with a configuration error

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

### Requirement: Failures after the consume spend the token and are reported as failures
A failure after the token is consumed, such as the encoder refusing the password, the password history or a breach lookup being unavailable, the stored password having changed meanwhile, or the write failing, SHALL leave the password unchanged, the token spent, and SHALL be returned as that failure, not as the invalid-reset error. A user whose loaded identifier differs from the token's SHALL fail the redemption without a write.

#### Scenario: Password changed meanwhile
- **WHEN** the token is consumed and the conditional write finds the stored password changed
- **THEN** the redemption fails with a conflict, the password is unchanged and the token is spent

#### Scenario: History unavailable
- **WHEN** the token is consumed and the policy cannot retire the old password into the history
- **THEN** the redemption fails as a dependency failure and the password is unchanged

### Requirement: Redemption failures reveal nothing about the cause
A malformed, unknown, expired, spent or wrong-purpose token, an unknown or inactive user, a token issued before the last password change or email verification, and an invitation for a user who has a password SHALL each fail with the same invalid-reset error, answered 400 with the same body. A password refused by the policy SHALL fail with the password-rejected error and its rule. A dependency failure SHALL be returned as such and SHALL NOT be charged to the source.

#### Scenario: Spent and unknown look alike
- **WHEN** a spent reset token and a well-formed token that was never issued are each redeemed
- **THEN** both answers have the same status, headers and body

#### Scenario: User store outage
- **WHEN** the user store fails while a valid token is redeemed
- **THEN** the answer is a dependency failure, the token is not spent, and the source is not charged

### Requirement: Refused redemptions count against the source
By default each redemption refused with the invalid-reset error or the password-rejected error SHALL count against the redeeming source's guard, ten per fifteen minutes by default, and a throttled source SHALL be refused with the invalid-reset error before any token check. A consumer SHALL be able to stop counting password-rejected refusals and to replace the limiter.

#### Scenario: Guessing tokens
- **WHEN** one source submits ten invalid tokens within fifteen minutes and then a valid one
- **THEN** the eleventh redemption is refused with the invalid-reset error and the valid token is not spent

#### Scenario: Probing the password history
- **WHEN** one source holding a valid token submits ten passwords the policy refuses within fifteen minutes
- **THEN** the eleventh attempt is refused with the invalid-reset error before the policy runs

#### Scenario: Consumer stops counting policy refusals
- **WHEN** the consumer stops counting password-rejected refusals and a source submits eleven refused passwords
- **THEN** the eleventh is refused by the policy, not by the guard

### Requirement: A completed reset ends sign-ins, clears lockout and does not sign in
After the password is written, every session of the user SHALL be ended, the user's lockout failures in the chain's password-login attempt stores SHALL be cleared, and the change SHALL be reported as a password-change event and credential-changed signal. The redemption SHALL answer 204 and create no session. The consumer SHALL be able to opt out of ending sessions. A failure in any of these steps SHALL be logged and reported as an event, and SHALL NOT undo the password change.

#### Scenario: Other devices signed out
- **WHEN** `ada` is signed in on two devices and completes a reset
- **THEN** neither session loads and the redemption answers 204 with no session credential

#### Scenario: Lockout cleared
- **WHEN** `ada` is held by the lockout policy and completes a reset
- **THEN** her next password sign-in with the new password succeeds

#### Scenario: Consumer opts out of ending sessions
- **WHEN** the consumer opts out of ending sessions and `ada` completes a reset
- **THEN** her existing sessions still load

#### Scenario: Session store fails
- **WHEN** ending `ada`'s sessions fails after her password is written
- **THEN** the redemption answers 204, her new password authenticates, and a security event reports that her sessions were not ended

### Requirement: A completed reset revokes the user's provider grants when the chain runs the provider
When the chain runs the OpenID Provider, a completed reset SHALL revoke every provider grant of the user with cause `password_reset`. A reset manager used on such a chain SHALL have decided whether to revoke grants, by being given a grant revoker or by opting out; an undecided manager SHALL fail chain construction with a configuration error.

#### Scenario: Provider grants revoked
- **WHEN** the reset manager was given the chain's provider as grant revoker and `ada`, holding an offline refresh token, completes a reset
- **THEN** the refresh token is refused

#### Scenario: Undecided manager
- **WHEN** a chain running the OpenID Provider enables password reset with a manager that neither has a grant revoker nor opted out
- **THEN** chain construction fails with a configuration error

### Requirement: The consumer decides who may get a password
A consumer SHALL be able to give refusal checks over the loaded user. Requesting, inviting and redeeming SHALL run them: a refused request SHALL answer as for an unknown address, a refused invitation SHALL fail with the invitation-not-allowed error, and a refused redemption SHALL fail with the invalid-reset error without spending the token. By default every active user with a verified email may, once the email-change cool-down has passed.

#### Scenario: Passwordless-by-design account
- **WHEN** the consumer's check refuses users who sign in only through SSO, and such a user requests a reset
- **THEN** the request is answered 202 and no message is sent

### Requirement: The user is told when their password changed
After a completed reset or accepted invitation, the user SHALL be sent a notice through the sending port, using a replaceable renderer whose default names no link and no password and tells the user what to do if they did not make the change. A send failure SHALL be logged and SHALL NOT change the outcome.

#### Scenario: Notice sent
- **WHEN** `ada` completes a reset
- **THEN** a notice is sent to her verified email saying her password was changed and what to do if she did not change it

#### Scenario: Notice fails
- **WHEN** sending the notice fails
- **THEN** the redemption still answers 204

### Requirement: An administrator can invite a user who has no password
Inviting SHALL issue an invitation token for an active user who has no password and send the invitation message to the user's verified email. Inviting a user who has a password, is inactive, is unknown, changed their email within the cool-down, has no verified email, or is refused by a consumer check SHALL fail with an error naming the reason to the administrator and SHALL issue nothing. Earlier invitations SHALL stay valid until one sets a password, after which every remaining one SHALL be refused.

#### Scenario: Invite a new user
- **WHEN** an administrator invites `ada`, who was created with no password
- **THEN** one invitation message is sent to her verified email, and redeeming its token with an acceptable password sets her password

#### Scenario: User already has a password
- **WHEN** an administrator invites `ada`, who already has a password
- **THEN** the call fails with the invitation-not-allowed error naming that the user has a password, and nothing is sent

#### Scenario: Second invitation after acceptance
- **WHEN** `ada` was invited twice and accepted the first invitation
- **THEN** redeeming the second invitation fails with the invalid-reset error

#### Scenario: Invitation send fails
- **WHEN** the sender fails while inviting `ada` with synchronous delivery
- **THEN** the call returns the send error to the administrator

### Requirement: Reset and invitation messages are rendered by replaceable renderers
The reset message, the invitation message and the changed-password notice SHALL each have a neutral default renderer and SHALL be replaceable by the consumer. The library SHALL set each message's recipient to the user's verified email whatever the renderer returns.

#### Scenario: Consumer wording
- **WHEN** the consumer supplies an invitation renderer that writes Indonesian text
- **THEN** the invitation is sent with that text to the user's verified email

#### Scenario: Renderer sets another recipient
- **WHEN** a consumer's renderer returns a message addressed to `attacker@example.com`
- **THEN** the message is sent to the user's verified email only

### Requirement: Password reset is off by default and its paths are documented
The chain SHALL answer no reset endpoint unless the consumer enables password reset. Enabled with default paths, a reset SHALL be requested at `POST /password-reset` and redeemed at `POST /password-reset/redeem`, and each path SHALL be replaceable. Other methods SHALL pass on.

#### Scenario: Not enabled
- **WHEN** a chain is built without password reset and a request is sent to `/password-reset`
- **THEN** the chain does not answer it

#### Scenario: Default paths
- **WHEN** password reset is enabled with default paths
- **THEN** resets are requested at `/password-reset` and redeemed at `/password-reset/redeem`

#### Scenario: Other method
- **WHEN** a `GET` request is sent to `/password-reset/redeem`
- **THEN** it passes on and no token is read

#### Scenario: Consumer paths
- **WHEN** the consumer sets the request path to `/auth/forgot` and the redeem path to `/auth/forgot/redeem`
- **THEN** resets are requested and redeemed at those paths

### Requirement: Expired reset and invitation tokens can be swept
The library SHALL offer an expiry task per purpose, administrator-triggered resets included, that removes expired tokens without freeing issuance quota inside the issuance window.

#### Scenario: Sweep
- **WHEN** the reset expiry task runs after tokens issued two hours ago expired
- **THEN** those tokens are removed and the per-user issuance count of the last hour is unchanged

#### Scenario: Administrator-triggered tokens swept
- **WHEN** the administrator-triggered reset expiry task runs after such tokens issued two hours ago expired
- **THEN** those tokens are removed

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

### Requirement: An administrator can trigger a user's reset by identifier and learn the outcome
The library SHALL offer a trigger that, for a user identifier and an actor, queues a reset link to a user with a password or an invitation to a user without one, and reports which was queued. An unknown user SHALL be not found, and a call with no actor SHALL fail with the no-actor error. The silent request by address SHALL keep its silent answer.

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

### Requirement: The email-change cool-down holds on every issuing path
While less than the cool-down has passed since a user's email last changed, the reset service SHALL issue no link to that user through the silent request, an invitation or the trigger. The request SHALL answer as it answers every refusal; the invitation SHALL be refused with the reason email recently changed. The cool-down, its clock and the consumer's setting SHALL be the same for every path, and turning it off SHALL turn it off for all of them.

#### Scenario: Request within the cool-down
- **WHEN** `ada`'s email was changed and marked verified an hour ago, and the silent request is made for the new address
- **THEN** the request answers as always and no message is sent

#### Scenario: Invitation within the cool-down
- **WHEN** `bo` has no password, his email was changed and marked verified an hour ago, and an invitation is sent
- **THEN** the invitation is refused with the reason email recently changed and nothing is sent

#### Scenario: Request after the cool-down
- **WHEN** `ada`'s email changed a day and a minute ago and the silent request is made for it
- **THEN** a reset link is sent

#### Scenario: Cool-down turned off
- **WHEN** the consumer turns the cool-down off and `ada`'s email changed a minute ago
- **THEN** the silent request sends a reset link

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
