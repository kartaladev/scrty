# admin-endpoints Specification

## Purpose
The HTTP endpoints through which a consumer, when it opts in, lets super administrators manage users, roles and role assignments from the chain: who may call them, the order a request is judged in, conditional writes and strict bodies, the listing budget, refusal events and the optional required audit, with the same answers on every supported framework.

## Requirements

### Requirement: Administration endpoints are served only when the consumer enables them
The chain SHALL serve administration endpoints only when the consumer enables them with the user, role and assignment services, under the base path and an administration prefix of `/admin` by default, replaceable by the consumer. Every administration operation SHALL be listed by the chain's endpoint inventory with a stable operation identifier.

#### Scenario: Not enabled
- **WHEN** a chain is built without administration endpoints and receives `GET /admin/users`
- **THEN** the request reaches the consumer's handler

#### Scenario: Enabled
- **WHEN** administration endpoints are enabled and the consumer lists the chain's endpoints
- **THEN** the list includes `GET /admin/users` with operation identifier `scrty.admin.users.list` and `POST /admin/users/{id}/deactivate` with `scrty.admin.users.deactivate`

#### Scenario: Consumer prefix and base path
- **WHEN** the base path is `/auth` and the administration prefix is `/manage`
- **THEN** user listing answers at `/auth/manage/users`

#### Scenario: Missing service
- **WHEN** administration endpoints are enabled without the role service
- **THEN** construction fails with a configuration error

### Requirement: An administration request needs a session or a provider access token
An administration endpoint SHALL serve only a caller authenticated by the chain's session cookie or by an access token the chain's own provider issued; a session-bearer reference or signed session bearer SHALL be refused unless the consumer opts in, and on a chain that confines session references every reference SHALL be refused. Any other credential, or none, SHALL be refused with 401.

#### Scenario: API key
- **WHEN** a valid API key calls `GET /admin/users`
- **THEN** the response is 401

#### Scenario: Session bearer by default
- **WHEN** a native app's live session reference calls `GET /admin/users`
- **THEN** the response is 401

#### Scenario: Session bearer opted in
- **WHEN** the consumer admits session bearers on administration endpoints and a super administrator's live, unconfined reference calls `GET /admin/users`
- **THEN** the request is served

#### Scenario: Confined reference
- **WHEN** session references are confined, the session-bearer opt-in is not given, and a super administrator's live reference calls `GET /admin/users`
- **THEN** the response is 401

### Requirement: Sessions owing a gate and other issuers' tokens never reach administration
A session that still owes a second factor, a password change, an enrolment or a recovery SHALL get that gate's refusal on every administration endpoint, and an access token from an issuer other than the chain's own provider SHALL be refused with 401, whatever principal its claims map to.

#### Scenario: External issuer's token
- **WHEN** an access token from another issuer, whose claims the consumer maps to a principal with a super role, calls `GET /admin/users`
- **THEN** the response is 401

#### Scenario: Session owing a second factor
- **WHEN** a super administrator's session that has passed the password but still owes its second factor calls `GET /admin/users`
- **THEN** the response is the second-factor gate's refusal and no user is listed

### Requirement: An administration token is key-bound and carries the administration scope
On the token path, an administration endpoint SHALL require the access token to carry the scope `scrty:admin`, replaceable by the consumer with a non-empty scope; a token without it SHALL be refused with an insufficient-scope challenge. A token source that accepts unbound tokens SHALL fail construction.

#### Scenario: Token for another API
- **WHEN** a super administrator's bound access token without `scrty:admin` calls `GET /admin/users`
- **THEN** the response is 403 with an `insufficient_scope` challenge

#### Scenario: Unbound source
- **WHEN** administration endpoints are enabled on a chain whose provider source accepts unbound tokens
- **THEN** construction fails with a configuration error

#### Scenario: Consumer scope
- **WHEN** the consumer sets the administration scope to `ops:admin` and a bound token carrying it calls `GET /admin/users`
- **THEN** the request is served

### Requirement: Administration writes need recent authentication
An administration write SHALL require a sign-in, or a token `auth_time`, within the recency window, 15 minutes by default and replaceable by the consumer with a duration of at least one second. A stale cookie session SHALL get the chain's reauthentication refusal; a stale token, or one without `auth_time`, SHALL get 401 with an `insufficient_user_authentication` challenge carrying `max_age`.

#### Scenario: Stale session on a write
- **WHEN** an administrator signed in 20 minutes ago deactivates a user
- **THEN** the call is refused with the reauthentication refusal and the user stays active

#### Scenario: Stale session on a read
- **WHEN** the same administrator lists users
- **THEN** the list is served

#### Scenario: Stale token
- **WHEN** a token whose `auth_time` is 20 minutes old deactivates a user
- **THEN** the response is 401 with an `insufficient_user_authentication` challenge and `max_age=900`

#### Scenario: Token without an authentication time
- **WHEN** a bound token carrying `scrty:admin` and no `auth_time` deactivates a user
- **THEN** the response is 401 with an `insufficient_user_authentication` challenge

#### Scenario: Consumer window
- **WHEN** the consumer sets the window to 5 minutes and an administrator signed in 6 minutes ago deactivates a user
- **THEN** the call is refused with the reauthentication refusal

### Requirement: Only a super administrator is served
Every administration operation SHALL require the caller's active role to be a super role with a name that is not blank after trimming, and SHALL answer 403 with the escalation reason naming `super-actor` to any other caller.

#### Scenario: Caller without a super role
- **WHEN** a signed-in user whose active role grants user reading but is not a super role lists users
- **THEN** the response is 403

#### Scenario: Super administrator
- **WHEN** a signed-in user whose active role is a super role lists users
- **THEN** the list is served

#### Scenario: Dormant super role
- **WHEN** a user holds a super role only as a non-primary assignment and has not switched to it, and lists users
- **THEN** the response is 403

### Requirement: A consumer can add a requirement that only narrows an operation
The consumer SHALL be able to add a requirement to one operation, judged after the super-role check with the chain's authorizer available to it, so that it can only narrow who is served. An added requirement naming an unknown operation, or a nil requirement, SHALL fail construction.

#### Scenario: Consumer narrows an operation
- **WHEN** the consumer adds to user deletion a requirement that the active role is named `owner`, and a super administrator whose active role is `ops` deletes a user
- **THEN** the response is 403 and the user is not deleted

#### Scenario: Added privilege requirement
- **WHEN** the chain has authorization enabled, the consumer adds to user deletion a requirement for privilege `ops/users:purge`, and a super administrator whose active role is a super role deletes a user
- **THEN** the deletion is served, because the authorizer judges a super role as holding every privilege

#### Scenario: Unknown operation
- **WHEN** the consumer adds a requirement to operation `scrty.admin.users.purge`
- **THEN** construction fails with a configuration error

### Requirement: An administration request is judged in one fixed order
The chain's own layers (path canonicalisation, authentication, gates, CSRF on cookie writes) SHALL judge an administration request first. The endpoints SHALL then judge, in order: method, caller and token scope, super role, added requirement, recency on writes, list budget, body, `If-Match` presence and form, the store's rules, existence and version, last-holder protection. The body SHALL NOT be read before the super-role check.

#### Scenario: CSRF before super role
- **WHEN** a cookie caller without a super role sends `POST /admin/users/42/deactivate` without a CSRF token
- **THEN** the response is 403 from CSRF protection, and the administration endpoints judge nothing

#### Scenario: Super role before body
- **WHEN** a caller without a super role sends a 1 MiB body to `PATCH /admin/users/42`
- **THEN** the response is 403, not 413

#### Scenario: Super role before precondition
- **WHEN** a caller without a super role deactivates a user without `If-Match`
- **THEN** the response is 403

#### Scenario: Missing precondition before existence
- **WHEN** a super administrator deactivates an identifier no user has, without `If-Match`
- **THEN** the response is 428

#### Scenario: Own record before version
- **WHEN** a super administrator deactivates their own account with a stale `If-Match`
- **THEN** the response is 403

### Requirement: Writes are conditional on the version the administrator read
Reads and successful writes of a user or role SHALL answer a strong `ETag` of its version. A write to a versioned user, role or user's assignments SHALL require `If-Match` with that version, compared strongly: a missing or `*` precondition SHALL answer 428, a malformed one 400, and a stale or weak one 412 with nothing written.

#### Scenario: Concurrent edits
- **WHEN** two administrators read `ada` at version 3 and both update her, each with `If-Match: "3"`
- **THEN** one update answers 200 with `ETag: "4"` and the other answers 412

#### Scenario: Missing precondition
- **WHEN** an administrator updates `ada` without `If-Match`
- **THEN** the response is 428 and `ada` is unchanged

#### Scenario: Weak tag
- **WHEN** an administrator updates `ada` at version 3 with `If-Match: W/"3"`
- **THEN** the response is 412 and `ada` is unchanged

### Requirement: Bodies accept only listed fields and never an email verification time
Create and update bodies SHALL hold only the fields listed for the operation. An unknown, forbidden or duplicated field, or a value of the wrong type, SHALL answer 422 naming the field and not its value. `email_verified_at`, a password, the active flag and the version SHALL never be accepted. A role name containing `/` SHALL be refused at creation with 422.

#### Scenario: Verification time
- **WHEN** an administrator updates `ada` with `{"email":"x@example.com","email_verified_at":"2026-01-01T00:00:00Z"}`
- **THEN** the response is 422 naming `email_verified_at` and `ada` is unchanged

#### Scenario: Email change clears verification
- **WHEN** an administrator changes `ada`'s email to a different address
- **THEN** the update succeeds and `ada`'s email is unverified

#### Scenario: Role name with a slash
- **WHEN** a super administrator creates a role named `ops/eu`
- **THEN** the response is 422 naming `name` and no role is created

### Requirement: A body that is not one bounded JSON object is refused by its form
Create and update bodies SHALL be one JSON object sent as `application/json`: a leading byte-order mark, a body that is not a JSON object, or trailing data SHALL answer 400; another media type SHALL answer 415; a body over the limit, 64 KiB by default and replaceable by the consumer, SHALL answer 413.

#### Scenario: Trailing data
- **WHEN** an update body is a JSON object followed by `{}`
- **THEN** the response is 400

#### Scenario: Not JSON
- **WHEN** an update is sent as `application/x-www-form-urlencoded`
- **THEN** the response is 415

#### Scenario: Oversized body
- **WHEN** an update body is 65 KiB
- **THEN** the response is 413

### Requirement: Administration writes are judged again by the guarded store
Administration endpoints SHALL fail construction unless the identity store reports write guards on, so that every administration write is judged again inside the store's transaction: the actor's role must still be a super role, the actor may not change their own record or assignments, and the last super-role holder may not be removed. A refusal by the guard SHALL answer 403, and a last-holder refusal 409.

#### Scenario: Unguarded store
- **WHEN** administration endpoints are enabled over a store without write guards
- **THEN** construction fails with a configuration error

#### Scenario: Own record
- **WHEN** a super administrator updates their own email through `PATCH /admin/users/{id}`
- **THEN** the response is 403 and the email is unchanged

#### Scenario: Demoted during the request
- **WHEN** the super flag of a super administrator's active role is cleared after the request passed the super-role check and before its write
- **THEN** the response is 403 and nothing is written

#### Scenario: Last super-role holder
- **WHEN** roles are switchable, `root` is the only super-role holder through primary role `ops`, and a super administrator who switched to `ops`, held through a non-primary assignment, deactivates `root`
- **THEN** the response is 409 and `root` stays active

### Requirement: Deactivation and deletion over HTTP always end the user's sessions
Administration endpoints SHALL fail construction unless the user service revokes sessions, and, on a chain running the provider, provider grants. Deleting a user SHALL first deactivate it, active or not, so that a failed revocation leaves the user undeleted and the deletion can be repeated.

#### Scenario: No session revocation
- **WHEN** administration endpoints are enabled with a user service that revokes no sessions
- **THEN** construction fails with a configuration error

#### Scenario: Provider without grant revocation
- **WHEN** administration endpoints are enabled on a chain running the provider with a user service that revokes no grants
- **THEN** construction fails with a configuration error

#### Scenario: Concurrent write between the steps
- **WHEN** `ada` is updated by another administrator after a deletion's deactivation step and before its delete step
- **THEN** the deletion answers 412, `ada` is inactive and not deleted, and repeating the deletion with her new version deletes her

#### Scenario: Delete retried after a failed revocation
- **WHEN** deleting active `ada` fails because session revocation failed, and the administrator repeats the deletion after the revoker recovers
- **THEN** the first call answers 500 with `ada` inactive and not deleted, and the second answers 204 with `ada` deleted and her sessions ended

### Requirement: Listing is bounded per administrator
User and role listing SHALL be charged to a per-administrator budget, 60 per minute by default and replaceable by the consumer, answering 429 with `Retry-After` equal to the budget's window when spent. A charge SHALL never be refunded. A budget that cannot be decided SHALL refuse the listing with 503. The consumer SHALL be able to turn the budget off explicitly.

#### Scenario: Budget spent
- **WHEN** one administrator lists users 61 times within a minute
- **THEN** the 61st response is 429 with `Retry-After`

#### Scenario: Limiter unavailable
- **WHEN** the budget's store cannot be reached and an administrator lists users
- **THEN** the response is 503 and no user is listed

#### Scenario: Another administrator
- **WHEN** a second administrator lists users during that minute
- **THEN** the list is served

### Requirement: A wrong method on an administration path is refused
A request to an administration path in a method the path does not answer SHALL answer 405 and SHALL NOT reach the consumer's handler.

#### Scenario: PUT on a user
- **WHEN** a request `PUT /admin/users/42` arrives
- **THEN** the response is 405

### Requirement: Refused administration requests are recorded
A refusal by the super-role check, by the consumer's added requirement or by the guarded store's rules SHALL emit an administration-access-denied event naming the actor, the target identifier when the route names one, the operation identifier and the refusing rule (`super-actor`, `self` or `requirement`), and never a username, email or value.

#### Scenario: Non-super caller refused
- **WHEN** a caller without a super role deactivates user 42
- **THEN** one administration-access-denied event names the caller, `42`, `scrty.admin.users.deactivate` and `super-actor`

#### Scenario: Own record refused
- **WHEN** a super administrator's update of their own record is refused
- **THEN** one administration-access-denied event names the administrator, their identifier, `scrty.admin.users.update` and `self`

### Requirement: Administration writes can be made to fail when the audit port fails
With the consumer's opt-in, an administration write whose audit delivery fails SHALL be undone and answer 500. By default an audit failure SHALL be logged and the write SHALL stand.

#### Scenario: Default
- **WHEN** the audit port fails for a committed deactivation
- **THEN** the response is 200 and the failure is logged

#### Scenario: Audit required
- **WHEN** audit is required and the audit port fails for a deactivation
- **THEN** the response is 500 and the user is still active

### Requirement: Unsafe administration wiring fails at construction
Enabling administration endpoints SHALL fail construction on a cookie chain without CSRF protection or framing-forbidding security headers, when a CSRF exemption covers an administration operation, when the chain offers no credential an administration endpoint admits, when the session-bearer opt-in can never admit anything, and with an empty administration scope, a recency or budget window below one second, a non-positive body limit, or both a listing budget and its removal.

#### Scenario: Cookie chain without security headers
- **WHEN** administration endpoints are enabled on a cookie chain built with security headers turned off
- **THEN** construction fails with a configuration error

#### Scenario: CSRF exemption over administration
- **WHEN** administration endpoints are enabled on a cookie chain with a CSRF exemption for `POST /admin/*`
- **THEN** construction fails with a configuration error

#### Scenario: Session-bearer opt-in on a confining chain
- **WHEN** administration endpoints admit session bearers on a chain that confines session references
- **THEN** construction fails with a configuration error

#### Scenario: CSRF turned off
- **WHEN** administration endpoints are enabled on a cookie chain built with CSRF protection turned off
- **THEN** construction fails with a configuration error

### Requirement: Administration responses are never stored by caches
Every administration response, refusals included, SHALL carry `Cache-Control: no-store`.

#### Scenario: User read
- **WHEN** a super administrator reads `ada`
- **THEN** the response carries `Cache-Control: no-store`

#### Scenario: Refusal
- **WHEN** a caller without a super role lists users
- **THEN** the 403 response carries `Cache-Control: no-store`

### Requirement: Administration endpoints answer alike on every supported framework
Every administration route SHALL give the same status, headers and body for the same request through the net/http, gin and fiber adapters.

#### Scenario: Route table on three adapters
- **WHEN** the integration suite sends every route's success and refusal requests through each adapter
- **THEN** each adapter's answers match the net/http answers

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

### Requirement: A name repeated in any object of a body is refused
An administration request body in which any JSON object, at any depth, holds the same member name twice SHALL be answered 422, naming the top-level field that contains the repetition and never the nested name. Nothing SHALL be written. Names are compared after JSON unescaping. This includes the `attributes` object, whose names are otherwise the consumer's data.

#### Scenario: Repeated attribute name
- **WHEN** a user update body carries `{"attributes":{"tier":"basic","tier":"gold"}}`
- **THEN** the request is answered 422 naming `attributes`, and the user's attributes are unchanged

#### Scenario: Escaped repetition
- **WHEN** a user update body carries `{"attributes":{"tier":"basic","ti\u0065r":"gold"}}`
- **THEN** the request is answered 422 naming `attributes`

#### Scenario: Distinct names
- **WHEN** a user update body carries `{"attributes":{"tier":"gold","Tier":"basic"}}`
- **THEN** both attributes are stored as given
