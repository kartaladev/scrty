# Spec Delta

## Purpose

Lets a user who forgot their password set a new one through a single-use emailed link, and lets an administrator invite a user who has no password to set their first, without revealing which addresses have accounts and without signing the user in.

## ADDED Requirements

### Requirement: Requesting a reset is uniform
A reset request for a submitted address SHALL answer with the same status and the same empty body in every case: the address belongs to an active user with that verified email; the address is unknown, unverified, or belongs to an inactive or deleted user; the lookup fails; the user's issuance limit is reached; the token store fails; or the message cannot be sent. It SHALL NOT pass the request to later handlers.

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
- **WHEN** a reset request carries a malformed body, no address, or a body above the size bound
- **THEN** the request is answered 202 as for an unknown address, except a body above the bound, which is answered as a request too large

### Requirement: Response time does not reveal whether an account exists
The reset manager SHALL require a sender that declares it does not wait for delivery. A consumer SHALL be able to opt into synchronous delivery instead; that option's documentation SHALL state that response time then reveals which addresses have accounts.

#### Scenario: Blocking sender refused
- **WHEN** the reset manager is built with a sender that does not declare it is non-blocking, and synchronous delivery is not chosen
- **THEN** construction fails with a configuration error

#### Scenario: Consumer opts into synchronous delivery
- **WHEN** the reset manager is built with a blocking sender and synchronous delivery chosen
- **THEN** construction succeeds and messages are sent before the request is answered

### Requirement: Reset tokens are single-use, bound to their purpose and short-lived
A reset SHALL issue a one-time token bound to the user and to the purpose `password-reset`, stored only as a hash, expiring after 30 minutes by default. An invitation SHALL issue a token bound to the purpose `password-invitation`, expiring after 72 hours by default. A token of another purpose, including a magic-link token, SHALL NOT be accepted. Each lifetime SHALL be replaceable by the consumer.

#### Scenario: Expired token
- **WHEN** a reset token issued 31 minutes ago is confirmed with the default lifetime
- **THEN** the confirmation fails with the invalid-reset error and the password is unchanged

#### Scenario: Magic-link token presented
- **WHEN** a live magic-link token is presented to the confirm endpoint
- **THEN** the confirmation fails with the invalid-reset error

#### Scenario: Consumer lifetime
- **WHEN** the consumer sets the reset lifetime to 10 minutes and a token issued 11 minutes ago is confirmed
- **THEN** the confirmation fails with the invalid-reset error

#### Scenario: Token not stored in the clear
- **WHEN** a reset token is issued
- **THEN** the token store holds a hash of its secret and not the secret

### Requirement: Issuance is limited per user and requests are limited per source
Reset issuance SHALL be bounded per user within an issuance window, three per hour by default, counted atomically. Reset requests SHALL be bounded per source, ten per hour by default; a throttled source SHALL receive the same 202 answer and SHALL cause no lookup. Both limits SHALL be replaceable.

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
The reset and invitation messages SHALL carry a link to a consumer-configured absolute HTTPS confirm page, loopback HTTP excepted, with the token in the URL fragment. The link SHALL never be built from the request's host. The confirm endpoint SHALL read the token only from the request body, never from the query string, and its responses SHALL carry `Referrer-Policy: no-referrer`.

#### Scenario: Token in the fragment
- **WHEN** a reset is issued with the confirm page `https://app.example/reset-password`
- **THEN** the message's link is `https://app.example/reset-password#token=<token>`

#### Scenario: Host header ignored
- **WHEN** a reset request arrives with the `Host` header `evil.example`
- **THEN** the link still points at the configured confirm page

#### Scenario: Token in the query string
- **WHEN** the confirm endpoint receives the token only in the query string
- **THEN** the confirmation fails with the invalid-reset error and the token is not spent

#### Scenario: Non-HTTPS confirm page
- **WHEN** the reset manager is built with the confirm page `http://app.example/reset-password`
- **THEN** construction fails with a configuration error

### Requirement: Confirmation checks everything before it consumes the token
Confirming SHALL, in order: check the token; load its user, who must exist and be active; for an invitation, require that the user has no password; check the new password against the password policy; consume the token atomically, last; then write the password through the policy. A failure or refusal at any step before the consume SHALL leave the token usable until it expires. Of racing confirmations of one token, at most one SHALL succeed.

#### Scenario: Policy refuses the password
- **WHEN** a valid reset token is confirmed with a password the policy refuses as reused
- **THEN** the confirmation fails with the password-rejected error naming the rule, and the same token later confirms with an acceptable password

#### Scenario: User deactivated after the request
- **WHEN** `ada` is deactivated after requesting a reset and the token is then confirmed
- **THEN** the confirmation fails with the invalid-reset error and the password is unchanged

#### Scenario: Token used twice
- **WHEN** a reset token is confirmed successfully and then confirmed again
- **THEN** the second confirmation fails with the invalid-reset error

#### Scenario: Racing confirmations
- **WHEN** two confirmations of one token with different acceptable passwords arrive at the same moment
- **THEN** exactly one succeeds and the stored password is the one it carried

#### Scenario: Write fails after the consume
- **WHEN** the token is consumed and the password write then fails
- **THEN** the confirmation fails with the write's error, the password is unchanged, the token is spent, and a new reset can be requested

### Requirement: Confirmation failures reveal nothing about the cause
A malformed, unknown, expired, spent or wrong-purpose token, an unknown or inactive user, and an invitation for a user who already has a password SHALL each fail with the same invalid-reset error, answered with the same status and body. A password refused by the policy SHALL fail with the password-rejected error and its rule, since only a holder of a valid token reaches that check.

#### Scenario: Spent and unknown look alike
- **WHEN** a spent reset token and a well-formed token that was never issued are each confirmed
- **THEN** both answers have the same status, headers and body

### Requirement: Refused confirmations count against the source
Each confirmation that fails with the invalid-reset error SHALL count against the confirming source's guard, ten per fifteen minutes by default, and a throttled source SHALL be refused with the invalid-reset error before any token check. A consumer SHALL be able to replace the limiter.

#### Scenario: Guessing tokens
- **WHEN** one source submits ten invalid tokens within fifteen minutes and then a valid one
- **THEN** the eleventh confirmation is refused with the invalid-reset error and the valid token is not spent

### Requirement: A completed reset ends the user's sign-ins and does not sign in
After the password is written, every session of the user SHALL be ended, and, when the chain runs the OpenID Provider, every provider grant of the user SHALL be revoked. The confirmation SHALL answer without a body and SHALL NOT create a session. A consumer SHALL be able to opt out of ending sign-ins. A failure to end sign-ins SHALL be logged and SHALL NOT undo the password change.

#### Scenario: Other devices signed out
- **WHEN** `ada` is signed in on two devices and completes a reset
- **THEN** neither session loads and the confirmation answers 204 with no session credential

#### Scenario: Provider grants revoked
- **WHEN** the chain runs the OpenID Provider and `ada`, holding a refresh token, completes a reset
- **THEN** the refresh token is refused

#### Scenario: Consumer opts out
- **WHEN** the consumer opts out of ending sign-ins and `ada` completes a reset
- **THEN** her existing sessions still load

#### Scenario: Session store fails
- **WHEN** ending `ada`'s sessions fails after her password is written
- **THEN** the confirmation answers 204, her new password authenticates, and the failure is logged without her identifiers

### Requirement: The user is told when their password changed
After a completed reset or accepted invitation, the user SHALL be sent a notice through the sending port, using a replaceable renderer whose default names no link and no password. A send failure SHALL be logged and SHALL NOT change the outcome.

#### Scenario: Notice sent
- **WHEN** `ada` completes a reset
- **THEN** a notice is sent to her verified email saying her password was changed

#### Scenario: Notice fails
- **WHEN** sending the notice fails
- **THEN** the confirmation still answers 204

### Requirement: An administrator can invite a user who has no password
Inviting SHALL issue an invitation token for an active user who has no password and send the invitation message to the user's verified email. Inviting a user who already has a password, is inactive, is unknown, or has no verified email SHALL fail with an error that names the reason to the administrator and SHALL issue nothing. Issuing a new invitation SHALL NOT invalidate earlier ones; once any invitation or reset sets a password, every remaining invitation of that user SHALL be refused.

#### Scenario: Invite a new user
- **WHEN** an administrator invites `ada`, who was created with no password
- **THEN** one invitation message is sent to her verified email, and confirming its token with an acceptable password sets her password

#### Scenario: User already has a password
- **WHEN** an administrator invites `ada`, who already has a password
- **THEN** the call fails with the invitation-not-allowed error naming that the user has a password, and nothing is sent

#### Scenario: Second invitation after acceptance
- **WHEN** `ada` was invited twice and accepted the first invitation
- **THEN** confirming the second invitation fails with the invalid-reset error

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
The chain SHALL answer no reset endpoint unless the consumer enables password reset. Enabled with default paths, a reset SHALL be requested at `/password-reset` and confirmed at `/password-reset/confirm`, and both paths SHALL be replaceable. Only `POST` SHALL be answered.

#### Scenario: Not enabled
- **WHEN** a chain is built without password reset and a request is sent to `/password-reset`
- **THEN** the chain does not answer it

#### Scenario: Default paths
- **WHEN** password reset is enabled with default paths
- **THEN** resets are requested at `/password-reset` and confirmed at `/password-reset/confirm`

#### Scenario: Other method
- **WHEN** a `GET` request is sent to `/password-reset/confirm`
- **THEN** it is not treated as a confirmation and no token is read

#### Scenario: Consumer paths
- **WHEN** the consumer sets the paths to `/auth/forgot` and `/auth/forgot/confirm`
- **THEN** resets are requested and confirmed at those paths

### Requirement: Expired reset and invitation tokens can be swept
The manager SHALL offer an expiry task per purpose that removes expired tokens without freeing issuance quota inside the issuance window.

#### Scenario: Sweep
- **WHEN** the reset expiry task runs after tokens issued two hours ago expired
- **THEN** those tokens are removed and the per-user issuance count of the last hour is unchanged
