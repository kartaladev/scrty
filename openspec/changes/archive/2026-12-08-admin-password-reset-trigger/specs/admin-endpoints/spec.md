# Spec Delta

## ADDED Requirements

### Requirement: Administrators can trigger a user's password reset when the consumer opts in
With the consumer's opt-in, the administration endpoints SHALL serve `POST <admin>/users/{id}/password-reset`, requiring a super administrator and recent authentication, and refusing the administrator's own account. It SHALL answer 202 naming whether a reset or an invitation was queued, and SHALL never return the link. A non-empty body SHALL answer 422. By default it SHALL NOT be served.

#### Scenario: Not opted in
- **WHEN** administration endpoints are enabled without the reset trigger and an administrator posts to `/admin/users/42/password-reset`
- **THEN** no administration operation answers and the request reaches the consumer's handler

#### Scenario: Reset sent
- **WHEN** the trigger is enabled and a super administrator posts for a user with a password and a verified email
- **THEN** the response is 202 with `{"queued":"reset"}` and an expiry, and contains no link

#### Scenario: Caller without a super role
- **WHEN** a caller whose active role is not super posts for `ada`
- **THEN** the response is 403 and nothing is sent

#### Scenario: Own account
- **WHEN** a super administrator posts for their own account
- **THEN** the response is 403 and nothing is sent

### Requirement: The reset trigger route maps each refusal to its status
The route SHALL answer 404 for an unknown user, 409 naming the reason for an inactive user, a recent email change, no verified email or a consumer check, 429 with `Retry-After` when a budget is spent, and 503 when the message cannot be queued or a budget cannot be decided. It SHALL emit an event naming the administrator, the user's identifier and what was queued, or the refusal reason.

#### Scenario: Recent email change
- **WHEN** an administrator changed `ada`'s email an hour ago and then posts her reset
- **THEN** the response is 409 naming the reason email recently changed, and not the address

#### Scenario: Queue full
- **WHEN** the sender's queue is full and a super administrator posts `ada`'s reset
- **THEN** the response is 503 and the issued token is refused at redemption

#### Scenario: Event
- **WHEN** a reset is queued through the route
- **THEN** one event names the administrator, `ada`'s identifier and `reset`

### Requirement: The reset trigger route requires the email-change notice
Enabling the reset trigger SHALL fail construction unless the user service sends a notice to the previous address on every email change made through it.

#### Scenario: No notice
- **WHEN** the reset trigger is enabled with a user service that sends no email-change notice
- **THEN** construction fails with a configuration error
