# Spec Delta

## RENAMED Requirements

- FROM: `### Requirement: Only a super administrator is served`
- TO: `### Requirement: Only a super administrator is served unless delegation is enabled`

## MODIFIED Requirements

### Requirement: Administration responses are never stored by caches
Every administration response, refusals included, SHALL carry `Cache-Control: no-store`.

#### Scenario: User read
- **WHEN** a super administrator reads `ada`
- **THEN** the response carries `Cache-Control: no-store`

#### Scenario: Refusal
- **WHEN** delegation is not enabled and a caller without a super role lists users
- **THEN** the 403 response carries `Cache-Control: no-store`

### Requirement: Only a super administrator is served unless delegation is enabled
Every administration operation SHALL require the caller's active role to be a super role with a name that is not blank after trimming, and SHALL answer 403 with the escalation reason naming `super-actor` to any other caller. With delegation enabled on the endpoints, a caller whose active role is not super SHALL instead be served when their active role grants the administration privilege the operation maps to, at either scope, and SHALL otherwise be answered 403 with the escalation reason naming `privilege`. Whether the call needs the privilege at all scope, or a further privilege, SHALL be judged by the guarded store.

#### Scenario: Caller without a super role
- **WHEN** delegation is not enabled and a signed-in user whose active role grants user reading but is not a super role lists users
- **THEN** the response is 403

#### Scenario: Super administrator
- **WHEN** a signed-in user whose active role is a super role lists users
- **THEN** the list is served

#### Scenario: Dormant super role
- **WHEN** delegation is not enabled, and a user holds a super role only as a non-primary assignment and has not switched to it, and lists users
- **THEN** the response is 403

#### Scenario: Delegated caller with the privilege
- **WHEN** delegation is enabled and a caller whose active role grants `scrty` `admin.users` read lists users
- **THEN** the list is served

#### Scenario: Delegated caller without the privilege
- **WHEN** delegation is enabled and a caller whose active role grants `admin.users` read but not write deactivates a user
- **THEN** the response is 403 naming `privilege`, and the body is not read

#### Scenario: Further privilege judged by the store
- **WHEN** delegation is enabled and a caller holding role delete at all scope but not force delete deletes an assigned role with `?force=true`
- **THEN** the response is 403 naming `privilege`, from the store

#### Scenario: Deletion needs write too
- **WHEN** delegation is enabled and a caller holding user delete but not user write sends `DELETE /admin/users/42`
- **THEN** the response is 403 naming `privilege` and the user is unchanged

#### Scenario: Several tags need read
- **WHEN** delegation is enabled and a caller holding user write but not user read deactivates user 42 with `If-Match: "3", "4"`
- **THEN** the response is 403 naming `privilege`; the same request with one strong tag is served

#### Scenario: Role writes need read for any other precondition
- **WHEN** delegation is enabled and a caller holding role write but not role read updates role `editor` with a weak tag
- **THEN** the response is 403 naming `privilege`

#### Scenario: Help desk sends reset links only
- **WHEN** delegation and the reset trigger are enabled, and a caller whose active role grants only the users reset-password privilege posts a reset for a weaker user, then updates that user's email
- **THEN** the reset answers 202 and the update answers 403 naming `privilege`

### Requirement: A consumer can add a requirement that only narrows an operation
The consumer SHALL be able to add a requirement to one operation, judged after the super-role check, or under delegation after the privilege check, with the chain's authorizer available to it, so that it can only narrow who is served. An added requirement naming an unknown operation, or a nil requirement, SHALL fail construction.

#### Scenario: Consumer narrows an operation
- **WHEN** the consumer adds to user deletion a requirement that the active role is named `owner`, and a super administrator whose active role is `ops` deletes a user
- **THEN** the response is 403 and the user is not deleted

#### Scenario: Added privilege requirement
- **WHEN** the chain has authorization enabled, the consumer adds to user deletion a requirement for privilege `ops/users:purge`, and a super administrator whose active role is a super role deletes a user
- **THEN** the deletion is served, because the authorizer judges a super role as holding every privilege

#### Scenario: Unknown operation
- **WHEN** the consumer adds a requirement to operation `scrty.admin.users.purge`
- **THEN** construction fails with a configuration error

#### Scenario: Narrowing a delegated operation
- **WHEN** delegation is enabled, the consumer adds to user deactivation a requirement for privilege `ops/users:offboard`, and a delegated caller holding `admin.users` write but not `ops/users:offboard` deactivates a user
- **THEN** the response is 403 and the user stays active

### Requirement: An administration request is judged in one fixed order
The chain's own layers (path canonicalisation, authentication, gates, CSRF on cookie writes) SHALL judge an administration request first. The endpoints SHALL then judge, in order: method, caller and token scope, super role (or, under delegation, the operation's privilege), added requirement, recency on writes, list budget, body, `If-Match` presence and form, the store's rules, existence and version, last-holder protection. The body SHALL NOT be read before the super-role or privilege check.

#### Scenario: CSRF before super role
- **WHEN** a cookie caller without a super role sends `POST /admin/users/42/deactivate` without a CSRF token
- **THEN** the response is 403 from CSRF protection, and the administration endpoints judge nothing

#### Scenario: Super role before body
- **WHEN** delegation is not enabled and a caller without a super role sends a 1 MiB body to `PATCH /admin/users/42`
- **THEN** the response is 403, not 413

#### Scenario: Super role before precondition
- **WHEN** delegation is not enabled and a caller without a super role deactivates a user without `If-Match`
- **THEN** the response is 403

#### Scenario: Missing precondition before existence
- **WHEN** a super administrator deactivates an identifier no user has, without `If-Match`
- **THEN** the response is 428

#### Scenario: Own record before version
- **WHEN** a super administrator deactivates their own account with a stale `If-Match`
- **THEN** the response is 403

#### Scenario: Privilege before body under delegation
- **WHEN** delegation is enabled and a caller without `admin.users` write sends a 1 MiB body to `PATCH /admin/users/42`
- **THEN** the response is 403, not 413

#### Scenario: Out-of-scope before version under delegation
- **WHEN** delegation is enabled and an own-scoped caller of `acme` deactivates a user of `globex` with a stale `If-Match`
- **THEN** the response is 404, as for an unknown identifier

### Requirement: Administration writes are judged again by the guarded store
Administration endpoints SHALL fail construction unless the identity store reports write guards on, so that every administration write is judged again inside the store's transaction: the actor's role must still be a super role, or under delegation must still grant the operation's privilege and pass the delegation rules; the actor may not change their own record or assignments; and the last super-role holder may not be removed. A refusal by the guard SHALL answer 403, a user outside an own-scoped actor's organizations 404, and a last-holder refusal 409.

#### Scenario: Unguarded store
- **WHEN** administration endpoints are enabled over a store without write guards
- **THEN** construction fails with a configuration error

#### Scenario: Own record
- **WHEN** a super administrator updates their own email through `PATCH /admin/users/{id}`
- **THEN** the response is 403 and the email is unchanged

#### Scenario: Demoted during the request
- **WHEN** delegation is not enabled and the super flag of a super administrator's active role is cleared after the request passed the super-role check and before its write
- **THEN** the response is 403 and nothing is written

#### Scenario: Last super-role holder
- **WHEN** roles are switchable, `root` is the only super-role holder through primary role `ops`, and a super administrator who switched to `ops`, held through a non-primary assignment, deactivates `root`
- **THEN** the response is 409 and `root` stays active

#### Scenario: Stronger target under delegation
- **WHEN** delegation is enabled and a caller holding `admin.users` write deactivates a user who holds payment approval
- **THEN** the response is 403 naming `target` and the user stays active

#### Scenario: Out of scope under delegation
- **WHEN** delegation is enabled and an own-scoped caller of `acme` reads a user of `globex`
- **THEN** the response is 404

#### Scenario: Organizations cannot be decided
- **WHEN** delegation is enabled and the consumer's organizations hook fails during a delegated caller's request
- **THEN** the response is 500, nothing is written, and no administration-access-denied event is emitted

### Requirement: Refused administration requests are recorded
A refusal by the super-role or privilege check, by the consumer's added requirement or by the guarded store's rules SHALL emit an administration-access-denied event naming the actor, the target identifier when the route names one, the operation identifier and the refusing rule (`super-actor`, `self`, `requirement`, or under delegation `privilege`, `target`, `grants`, `super-role`, `validity`, `tenant`, `organization`, `no-organization` or `move`), and never a username, email or value. A user answered as not found SHALL NOT emit the event.

#### Scenario: Non-super caller refused
- **WHEN** delegation is not enabled and a caller without a super role deactivates user 42
- **THEN** one administration-access-denied event names the caller, `42`, `scrty.admin.users.deactivate` and `super-actor`

#### Scenario: Own record refused
- **WHEN** a super administrator's update of their own record is refused
- **THEN** one administration-access-denied event names the administrator, their identifier, `scrty.admin.users.update` and `self`

#### Scenario: Delegated refusal
- **WHEN** delegation is enabled and a delegated caller's deactivation of user 42 is refused because 42 holds a privilege the caller lacks
- **THEN** one administration-access-denied event names the caller, `42`, `scrty.admin.users.deactivate` and `target`, and one change-refused event names the same caller, target and rule

#### Scenario: Out-of-scope read
- **WHEN** delegation is enabled and an own-scoped caller reads a user of another organization
- **THEN** the response is 404 and no administration-access-denied event is emitted

### Requirement: Administrators can view a user's sign-ins when the consumer opts in
With the consumer's opt-in, the administration endpoints SHALL serve `GET <admin>/users/{id}/sessions`, requiring a super administrator, or under delegation the sessions read privilege, listing the user's sign-ins newest-used first. Each entry SHALL carry the handle, creation and last-use times, first factor, pending state, client address and user agent, the last two empty when the session manager does not collect them. The response SHALL never carry a session identifier or a current-session marker. By default the view SHALL NOT be served.

#### Scenario: Listing
- **WHEN** the view is enabled and a super administrator lists the sign-ins of `ada`, signed in on two devices
- **THEN** the response is 200 with two entries, each with a handle and no session identifier or current marker, and `Cache-Control: no-store`

#### Scenario: Metadata not collected
- **WHEN** the session manager does not collect client metadata
- **THEN** the entries carry an empty client address and user agent

#### Scenario: Not opted in
- **WHEN** the view is not enabled and an administrator sends `GET /admin/users/42/sessions`
- **THEN** no administration operation answers and the request reaches the consumer's handler

#### Scenario: Delegated listing
- **WHEN** the view and delegation are enabled and a caller holding `admin.sessions` read lists the sign-ins of `ada`, who holds no privilege
- **THEN** the response is 200

### Requirement: The session view refuses callers who may not administer and the administrator's own account
The session view SHALL answer 403 to a caller whose active role is not a super role, 404 for an unknown user, and 403 for the administrator's own identifier, and each 403 SHALL emit the administration-access-denied event. Under delegation, it SHALL instead answer a caller whose active role is not super 403 without the sessions read privilege or for a stronger user, and 404 for a user outside an own-scoped caller's organizations.

#### Scenario: Caller without a super role
- **WHEN** delegation is not enabled and a caller whose active role is not super lists the sign-ins of `ada`
- **THEN** the response is 403

#### Scenario: Unknown user
- **WHEN** a super administrator lists the sign-ins of an identifier no user has
- **THEN** the response is 404

#### Scenario: Own sign-ins
- **WHEN** a super administrator lists their own sign-ins through the view
- **THEN** the response is 403 and an administration-access-denied event names the rule `self`

#### Scenario: Stronger user under delegation
- **WHEN** delegation is enabled and a caller holding `admin.sessions` read lists the sign-ins of a user who holds payment approval
- **THEN** the response is 403 and an administration-access-denied event names the rule `target`

#### Scenario: Out of scope under delegation
- **WHEN** delegation is enabled and an own-scoped caller of `acme` lists the sign-ins of a user of `globex`
- **THEN** the response is 404

### Requirement: Administrators can trigger a user's password reset when the consumer opts in
With the consumer's opt-in, the administration endpoints SHALL serve `POST <admin>/users/{id}/password-reset`, requiring a super administrator, or under delegation the users reset-password privilege, and recent authentication, and refusing the administrator's own account. Under delegation it SHALL also refuse with 403 a stronger user, and a user whose roles outlive the caller's own, and answer a user outside an own-scoped caller's organizations 404. It SHALL answer 202 naming whether a reset or an invitation was queued, and SHALL never return the link. A non-empty body SHALL answer 422. By default it SHALL NOT be served.

#### Scenario: Not opted in
- **WHEN** administration endpoints are enabled without the reset trigger and an administrator posts to `/admin/users/42/password-reset`
- **THEN** no administration operation answers and the request reaches the consumer's handler

#### Scenario: Reset sent
- **WHEN** the trigger is enabled and a super administrator posts for a user with a password and a verified email
- **THEN** the response is 202 with `{"queued":"reset"}` and an expiry, and contains no link

#### Scenario: Caller without a super role
- **WHEN** delegation is not enabled and a caller whose active role is not super posts for `ada`
- **THEN** the response is 403 and nothing is sent

#### Scenario: Own account
- **WHEN** a super administrator posts for their own account
- **THEN** the response is 403 and nothing is sent

#### Scenario: Stronger user under delegation
- **WHEN** delegation is enabled and a caller holding the reset-password privilege posts for a user who holds payment approval
- **THEN** the response is 403 naming `target` and nothing is sent

## ADDED Requirements

### Requirement: Endpoint delegation is an opt-in that needs the store's
The consumer SHALL be able to enable delegation on the administration endpoints. By default only super administrators SHALL be served. Enabling it SHALL fail construction unless every administration service reports delegation on.

#### Scenario: Store without delegation
- **WHEN** endpoint delegation is enabled over a guarded store without delegation
- **THEN** construction fails with a configuration error

#### Scenario: Store delegation alone
- **WHEN** the store has delegation on and the endpoints do not enable it, and a caller whose active role grants `admin.users` read but is not super lists users
- **THEN** the response is 403 naming `super-actor`
