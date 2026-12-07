# Spec Delta

## ADDED Requirements

### Requirement: Administrators can view a user's sign-ins when the consumer opts in
With the consumer's opt-in, the administration endpoints SHALL serve `GET <admin>/users/{id}/sessions`, requiring a super administrator, listing the user's sign-ins newest-used first. Each entry SHALL carry the handle, creation and last-use times, first factor, pending state, client address and user agent, the last two empty when the session manager does not collect them. The response SHALL never carry a session identifier or a current-session marker. By default the view SHALL NOT be served.

#### Scenario: Listing
- **WHEN** the view is enabled and a super administrator lists the sign-ins of `ada`, signed in on two devices
- **THEN** the response is 200 with two entries, each with a handle and no session identifier or current marker, and `Cache-Control: no-store`

#### Scenario: Metadata not collected
- **WHEN** the session manager does not collect client metadata
- **THEN** the entries carry an empty client address and user agent

#### Scenario: Not opted in
- **WHEN** the view is not enabled and an administrator sends `GET /admin/users/42/sessions`
- **THEN** no administration operation answers and the request reaches the consumer's handler

### Requirement: The session view refuses callers who may not administer and the administrator's own account
The session view SHALL answer 403 to a caller whose active role is not a super role, 404 for an unknown user, and 403 for the administrator's own identifier, and each 403 SHALL emit the administration-access-denied event.

#### Scenario: Caller without a super role
- **WHEN** a caller whose active role is not super lists the sign-ins of `ada`
- **THEN** the response is 403

#### Scenario: Unknown user
- **WHEN** a super administrator lists the sign-ins of an identifier no user has
- **THEN** the response is 404

#### Scenario: Own sign-ins
- **WHEN** a super administrator lists their own sign-ins through the view
- **THEN** the response is 403 and an administration-access-denied event names the rule `self`

### Requirement: No administration route ends another user's sign-in
The administration endpoints SHALL NOT serve any request that ends one or all of another user's sign-ins; deactivation and deletion SHALL remain the only administrative ways to end them.

#### Scenario: Delete on a sign-in
- **WHEN** the view is enabled and an administrator sends `DELETE /admin/users/42/sessions`
- **THEN** the response is 405 and no sign-in ends

### Requirement: Every session listing is recorded
Each successful listing SHALL emit an event naming the administrator and the user's identifier, and never a listed sign-in's handle, client address or user agent.

#### Scenario: Listing recorded
- **WHEN** an administrator lists `ada`'s two sign-ins
- **THEN** one sessions-listed-by-administrator event names the administrator and `ada`'s identifier

### Requirement: Session listings are charged to the administrator's list budget
Each session listing SHALL be charged to the same per-administrator budget as user and role listing, answering 429 with `Retry-After` when it is spent.

#### Scenario: Budget spent
- **WHEN** an administrator's list budget is spent and they list `ada`'s sign-ins
- **THEN** the response is 429 and no sign-in is listed

### Requirement: The consumer can replace the session view's answer
The consumer SHALL be able to replace how the session view's listing is written; a missing replacement SHALL fail construction.

#### Scenario: Consumer answer
- **WHEN** the consumer replaces the answer and a super administrator lists `ada`'s sign-ins
- **THEN** the consumer's function receives `ada`'s identifier and her sign-ins and writes the response

