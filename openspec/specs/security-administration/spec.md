# security-administration Specification

## Purpose

Lets an application manage users, roles, grants and role assignments through ready-to-use services
over scrty's identity store, or over its own store behind the same ports, without scrty serving any
administration endpoint.

## Requirements

### Requirement: Administration is offered as services, never as endpoints
The library SHALL offer user, role, grant and assignment administration as services an application calls, and SHALL NOT serve any administration endpoint unless the consumer enables the chain's administration endpoints. The services SHALL work over the default identity store with no other configuration than the store, and SHALL accept any implementation of their store ports in its place.

#### Scenario: Default store
- **WHEN** an application builds the user administration service over the default identity store and creates a user
- **THEN** the user is stored and can be loaded by the identity loaders

#### Scenario: Consumer store
- **WHEN** an application builds the user administration service over its own implementation of the user administration port
- **THEN** every call reaches that implementation, and the service's rules and errors are unchanged

#### Scenario: No endpoint without the opt-in
- **WHEN** an application builds a chain without enabling administration endpoints
- **THEN** no administration request is answered by the library

### Requirement: Construction refuses a missing store or a missing catalogue
Building an administration service without its store SHALL fail with a configuration error. Building the grant administration service without a resource catalogue SHALL fail with a configuration error, because grants could otherwise name privileges nobody declared.

#### Scenario: Grant service without a catalogue
- **WHEN** the grant administration service is built with a store and no catalogue
- **THEN** construction fails with a configuration error

### Requirement: Every administrative call names its actor
Each administrative write SHALL take its actor from the request context: the authenticated principal, or a system actor the caller attached explicitly. A write with neither SHALL be refused with a no-actor error before anything is written. Without the write guards, the services SHALL NOT decide whether the actor may make the change; that is the application's authorization. With the write guards on, the guard rules decide it as specified for them.

#### Scenario: No actor
- **WHEN** a user is deactivated with a context that carries no principal and no system actor
- **THEN** the call fails with the no-actor error and the user stays active

#### Scenario: System actor
- **WHEN** an import runs with a context carrying the system actor `sync`
- **THEN** the write succeeds and its event names `sync` as the actor

### Requirement: Users can be listed with search, filters and bounded pages
Listing users SHALL accept a search text, an active filter, a role filter, an attribute filter by exact match, an organization filter, a group filter, and a page size. Search SHALL match username, display name and email, ignoring case, with the search text's wildcard characters taken literally. The organization filter SHALL keep users whose organization is the one named; the group filter SHALL keep users whose organization belongs to the group named. By default, pages SHALL be continued by an opaque cursor; a caller MAY instead page by offset. Deleted users SHALL NOT be listed.

#### Scenario: Search is literal
- **WHEN** users `a_b` and `axb` exist and the list is searched for `a_b`
- **THEN** only `a_b` is listed

#### Scenario: Filter by role and attribute
- **WHEN** the list is filtered to role `sales` and attribute `job_title` equal to `Manager`
- **THEN** only live users holding a `sales` grant and that attribute value are listed

#### Scenario: Paging
- **WHEN** 120 users match and the page size is 50
- **THEN** three pages are returned in a stable order, and the third holds 20 users and no cursor

#### Scenario: Filter by organization
- **WHEN** `ada` belongs to organization `acme`, `bob` to `globex` and `cy` to none, and the list is filtered to `acme`
- **THEN** only `ada` is listed

#### Scenario: Filter by group
- **WHEN** organizations `acme` and `initech` belong to group `suppliers`, and the list is filtered to group `suppliers`
- **THEN** exactly the live users of `acme` and `initech` are listed

#### Scenario: Organization and group that do not meet
- **WHEN** the list is filtered to organization `acme` and to group `surveyors`, which `acme` is not in
- **THEN** the list is empty and the call succeeds

#### Scenario: Unknown organization filter
- **WHEN** the list is filtered to an organization identifier that names no organization
- **THEN** the list is empty and the call succeeds

#### Scenario: Identifier the store cannot represent
- **WHEN** the list is filtered to an organization identifier the store cannot represent
- **THEN** the call fails with the invalid-input error

### Requirement: Page sizes are bounded
A page size of zero SHALL use the default of 50. A page size above the maximum of 500, or below zero, SHALL be refused with an invalid-input error. A consumer SHALL be able to change the default and the maximum at construction, and a default above the maximum SHALL fail construction.

#### Scenario: Oversized page
- **WHEN** a list asks for 10 000 users per page
- **THEN** the call fails with the invalid-input error

#### Scenario: Consumer maximum
- **WHEN** the service is built with a maximum page size of 1000 and a list asks for 800
- **THEN** up to 800 users are returned

#### Scenario: A malformed cursor
- **WHEN** a list is continued with a cursor that does not decode
- **THEN** the call fails with the invalid-input error, not with a storage failure

### Requirement: A user is read with its roles, email and attributes
Getting a user by identifier SHALL return the user's details, email, email verification time, profile attributes, version, creation and update times, and every role grant with its dates and primary mark. An unknown or deleted user SHALL fail with the not-found error.

#### Scenario: Get with roles
- **WHEN** a user with grants `sales` (primary) and `audit` (ending 2027-01-01) is read
- **THEN** both grants are returned with their primary mark and dates

#### Scenario: Deleted user
- **WHEN** a soft-deleted user is read by identifier
- **THEN** the call fails with the not-found error

### Requirement: Creating a user generates its identifier and refuses a taken name or email
Creating a user SHALL generate the identifier, and SHALL fail with the already-exists error, naming the field, when the username is taken by any user, deleted or not, ignoring case, or the email is taken by a live user, ignoring case. The collision SHALL be decided by the write, so concurrent creations produce one user.

#### Scenario: Deleted user's username
- **WHEN** user `ada` was soft-deleted and a new user `ada` is created
- **THEN** the call fails with the already-exists error for the username

#### Scenario: Username differing only in case
- **WHEN** user `ada` exists and a new user `Ada` is created
- **THEN** the call fails with the already-exists error for the username

#### Scenario: Deleted user's email
- **WHEN** a deleted user had email `ada@example.com` and a new user is created with `ADA@example.com`
- **THEN** the user is created

#### Scenario: Concurrent creations
- **WHEN** eight callers create a user with the same email at once
- **THEN** exactly one succeeds and every other call fails with the already-exists error

### Requirement: A username and another user's email never coincide
A write SHALL be refused with the already-exists error when it sets a username equal to the email of another live user, or an email equal to another live user's username, ignoring case. Concurrent writes that would create such a pair SHALL NOT both succeed.

#### Scenario: Username equal to another email
- **WHEN** user `bob` has email `carol@example.com` and a user `carol@example.com` is created
- **THEN** the call fails with the already-exists error and no user is created

#### Scenario: Racing pair
- **WHEN** one caller creates user `x@example.com` while another sets the email `x@example.com` on a different user
- **THEN** at most one of the two writes succeeds

### Requirement: Updates are conditional on the version the caller read
Every update of a user or a role SHALL name the version the caller read. When the stored version differs, the update SHALL change nothing and fail with the stale-update error. A successful update SHALL increase the version. Only the fields the caller names SHALL change.

#### Scenario: Stale update
- **WHEN** two administrators read user `ada` at version 3, and the first renames her
- **THEN** the second's update fails with the stale-update error and changes nothing

#### Scenario: Unnamed fields kept
- **WHEN** an update names only the display name
- **THEN** the email, attributes, roles and password are unchanged

### Requirement: An email keeps its verification only while it is unchanged
An update that names the email without a verification time SHALL keep the stored verification time when the email equals the stored one ignoring case, and SHALL clear it otherwise. The comparison SHALL be made under the user's row lock. A verification time SHALL be refused with an invalid-input error for a user who has no email.

#### Scenario: The current email is re-sent
- **WHEN** an administrator updates `ada`'s display name and re-sends her verified email unchanged
- **THEN** her email stays verified

#### Scenario: Only the case changes
- **WHEN** `ada`'s verified email `Ada@Example.com` is updated to `ada@example.com`
- **THEN** her email stays verified and is stored as `ada@example.com`

#### Scenario: A different email
- **WHEN** `ada`'s verified email is updated to another address without a verification time
- **THEN** the new email is unverified

#### Scenario: A verification time without an email
- **WHEN** an update names a verification time for a user who has no email
- **THEN** it fails with an invalid-input error and nothing is written

### Requirement: Deactivation and reactivation change only the active flag
Deactivating a user SHALL clear the active flag, and reactivating SHALL set it, each conditional on the version. Deactivating an inactive user, or reactivating an active one, SHALL succeed without a write or an event.

#### Scenario: Deactivated user cannot authenticate
- **WHEN** user `ada` is deactivated and her session is used on the next request
- **THEN** that request is refused as unauthenticated

#### Scenario: Repeat deactivation
- **WHEN** an inactive user is deactivated again
- **THEN** the call succeeds and no event is emitted

### Requirement: Soft deletion hides the user and keeps the username
Deleting a user SHALL mark the user deleted and inactive, keep the record and its username, release its email, and remove its profile attributes and password history. A deleted user SHALL load as not found and SHALL NOT be undeleted.

#### Scenario: Deleted user cannot log in
- **WHEN** user `ada` is deleted and her username and correct password are presented
- **THEN** the uniform authentication failure is returned

#### Scenario: Delete twice
- **WHEN** an already deleted user is deleted again
- **THEN** the call fails with the not-found error

### Requirement: Passwords are set through the configured policy and history
Setting a user's password SHALL take a plain password, check it against the configured password policy, including its reuse rule against the current hash and the history, encode it with the policy's encoder, retire the replaced hash through the policy's history when the policy has a reuse rule, and store the new hash with the change time. A refused password SHALL change nothing.

#### Scenario: Reused password
- **WHEN** an administrator resets `ada`'s password to the one she had before
- **THEN** the call fails with the policy's reuse error and the stored hash is unchanged

#### Scenario: Reset records the change
- **WHEN** an administrator resets `ada`'s password to an acceptable one
- **THEN** her password-changed time is the service clock's time, and, with a reuse rule configured, her old hash is in the history

### Requirement: Import writes given values by identifier and is idempotent
Importing a user SHALL take an identifier, username, display name, email, email verification time, password hash, active flag, creation and update times, roles and attributes. It SHALL create the user when the identifier is unknown and update it when known, and SHALL report created, updated or unchanged. Equal values SHALL write nothing and emit no event.

#### Scenario: First import
- **WHEN** a user with identifier `0192…01`, a bcrypt hash and creation time 2021-03-04 is imported
- **THEN** the user is created with exactly that identifier, hash and creation time, and the outcome is created

#### Scenario: Re-import of equal values
- **WHEN** the same user is imported again with equal values
- **THEN** the outcome is unchanged, nothing is written and the update time is unchanged

#### Scenario: Imported hash logs in
- **WHEN** an imported bcrypt hash's password is presented at login, with bcrypt among the recognised encodings
- **THEN** the login succeeds

### Requirement: Import never takes over another user
Import SHALL match users by identifier only. A username or email that belongs to a different identifier SHALL fail with the already-exists error and write nothing. Import SHALL NOT check the password policy, because it stores a hash it is given, and SHALL store the hash unchanged.

#### Scenario: Username held by another identifier
- **WHEN** a user is imported with username `ada` and a new identifier while `ada` exists under another identifier
- **THEN** the import fails with the already-exists error and both users are unchanged

### Requirement: Profile attributes belong to the application
A user SHALL carry named profile attributes with text values that the application defines. They SHALL be stored and returned unchanged, replaced as a set when named in an update, and searchable by exact match of name and value. Names SHALL be non-empty, at most 64 bytes; values at most 1024 bytes; at most 64 attributes per user. Larger input SHALL be refused with the invalid-input error.

#### Scenario: Attributes round-trip
- **WHEN** a user is created with attributes `phone` = `+62 21 555` and `job_title` = `Manager`
- **THEN** reading the user returns both values exactly

#### Scenario: Too many attributes
- **WHEN** a user is created with 65 attributes
- **THEN** the call fails with the invalid-input error and no user is created

### Requirement: Roles carry a display name, a description and labels under an immutable name
Creating a role SHALL take a name, a display name, a description, labels and the super-role flag. The name SHALL be unique and SHALL NOT change after creation. Updating a role SHALL change its display name, description, labels or super-role flag, conditional on its version.

#### Scenario: Rename changes the display name
- **WHEN** role `sales` is updated with display name `Sales (Partner)`
- **THEN** its name stays `sales`, every grant and assignment still applies, and listing shows the new display name

#### Scenario: Duplicate role
- **WHEN** a role `sales` is created while one exists
- **THEN** the call fails with the already-exists error

### Requirement: Roles can be listed and read
Listing roles SHALL return every role with its display name, description, labels, super-role flag, version and the number of live users assigned to it, filterable by label. Reading a role by name SHALL return the same; an unknown role SHALL fail with the not-found error.

#### Scenario: Filter by label
- **WHEN** roles are listed with label `Partner`
- **THEN** only roles carrying that label are returned

### Requirement: Deleting an assigned role is refused unless forced
Deleting a role that is assigned to any live user SHALL fail with the still-assigned error and change nothing. A forced delete SHALL remove the role, its grants and its assignments in one transaction, keep each affected user's remaining grants, and make another remaining grant primary where the removed one was.

#### Scenario: Assigned role
- **WHEN** role `sales` is assigned to two users and is deleted without force
- **THEN** the call fails with the still-assigned error and the role and assignments remain

#### Scenario: Forced delete
- **WHEN** role `sales` is primary for `ada`, who also holds `audit`, and `sales` is deleted with force
- **THEN** `sales`, its grants and its assignments are gone, and `audit` is `ada`'s primary role

### Requirement: A role's grants are read and replaced per resource in one transaction
Reading a role's grants SHALL return every privilege with its group, resource, granted flag and scope. Replacing grants SHALL take one or more resources with their complete privilege lists and the role version, and SHALL replace exactly those resources' grants in one transaction, leaving other resources unchanged.

#### Scenario: Replace one resource
- **WHEN** role `sales` holds grants on `crm/lead` and `crm/deal`, and `crm/lead` is replaced with `view` (all) and `update` (own)
- **THEN** `crm/lead` holds exactly those two grants and `crm/deal` is unchanged

#### Scenario: Failure mid-write
- **WHEN** the store fails after deleting a resource's old grants and before writing the new ones
- **THEN** the role's grants are exactly as they were before the call

### Requirement: Grants are checked against the catalogue
Replacing grants SHALL be refused with the unknown-privilege error, writing nothing, when it grants on a resource the catalogue does not list, grants a privilege the catalogue does not list for that resource, or grants a scope that privilege may not be granted with. Replacing a resource's grants with none SHALL be allowed whether or not the catalogue lists the resource, so grants on a resource the catalogue dropped can be cleared.

#### Scenario: Unlisted privilege
- **WHEN** a grant names privilege `purge` on `crm/lead`, which the catalogue does not list
- **THEN** the call fails with the unknown-privilege error and no grant is written

#### Scenario: Scope not allowed
- **WHEN** the catalogue allows `create` on `crm/lead` only with scope `all`, and a grant names it with `own`
- **THEN** the call fails with the unknown-privilege error

### Requirement: Assignments are added, removed, listed and marked primary
A user's role grants SHALL be listed, added with an optional start and end date, removed, and one SHALL be marked primary, each conditional on the user's version. Adding a role the role catalogue of the store does not hold SHALL fail with the not-found error. An end date not after the start date SHALL be refused with the invalid-input error.

#### Scenario: Primary grant with no dates
- **WHEN** `sales` is assigned to `ada` as primary with neither a start nor an end date
- **THEN** the assignment is stored with no dates and authorizes `ada` until it is removed

#### Scenario: Mark primary
- **WHEN** `ada` holds `sales` (primary) and `audit`, and `audit` is marked primary
- **THEN** `audit` is her only primary grant and her primary role is `audit`

#### Scenario: Remove the primary grant
- **WHEN** `ada`'s primary grant `sales` is removed while she holds `audit`
- **THEN** `audit` becomes primary

#### Scenario: Unknown role
- **WHEN** role `ghost` is assigned to `ada` and no role `ghost` exists
- **THEN** the call fails with the not-found error

### Requirement: Writes to one role's grants or one user's roles are serialised
Concurrent writes to the same role's grants, or to the same user's role grants, SHALL be applied one after another, and each SHALL be checked against the version current when it is applied.

#### Scenario: Concurrent grant replacements
- **WHEN** two callers replace `sales`'s grants at once, both naming version 4
- **THEN** exactly one succeeds and the other fails with the stale-update error

### Requirement: Administration errors carry one reason each
Every administration failure the application can act on SHALL be identifiable by exactly one reason: not found, already exists (naming the field), still assigned, stale update, unknown privilege, invalid input, no actor, sessions not revoked (for a committed rename, deactivation, deletion or administrator's password set whose opted-in session or grant revocation failed), last holder (for a change refused by last-holder protection or by the write guards' protection of the last super-role holder), or escalation (for a change refused by the write guards, naming the rule). A storage failure SHALL match none of them. Error text SHALL NOT contain a username, email, attribute value or password hash.

#### Scenario: Storage outage
- **WHEN** the store's connection fails during an update
- **THEN** the error matches none of the administration reasons

#### Scenario: No identifiers in text
- **WHEN** creating `ada@example.com` fails because the email is taken
- **THEN** the error text does not contain `ada@example.com`

#### Scenario: Sessions not revoked
- **WHEN** a rename commits and the configured session revoker then fails
- **THEN** the error matches the sessions-not-revoked reason and the revoker's error, and the text contains neither username

#### Scenario: Sessions not revoked after a deletion
- **WHEN** the deletion of `ada` commits and the configured session revoker then fails
- **THEN** the error matches the sessions-not-revoked reason and the revoker's error, `ada` loads as not found, and one user-deleted event was emitted

#### Scenario: Last holder
- **WHEN** deactivating `root` is refused by the protection of group `settings`, resource `roles`, privilege `update`
- **THEN** the error matches the last-holder reason and no other, names `settings/roles/update`, and does not contain `root`

#### Scenario: Last super-role holder
- **WHEN** deactivating `root`, the only super-role holder, is refused by the write guards
- **THEN** the error matches the last-holder reason and no other, carries the last-holder refusal whose text is exactly `admin: the change would remove the last super-role holder`, and names no user

#### Scenario: Escalation
- **WHEN** the write guards refuse `alice`'s update of `bob` because `alice`'s active role is not a super role
- **THEN** the error matches the escalation reason and no other, names the rule `super-actor`, and contains neither `alice` nor `bob`

### Requirement: Every administrative change emits an event
Each change a service makes SHALL emit one event naming the actor, the target and the names of the fields that changed, after the change commits. A refused or failed call, and a call that wrote nothing, SHALL emit none. A call that wrote only a new version SHALL emit its event with no changed field. A call whose change committed SHALL emit its event even when a step after the commit fails. An event SHALL never carry a password, a hash or an attribute value.

#### Scenario: Update event
- **WHEN** an administrator changes `ada`'s email
- **THEN** one user-updated event names the administrator, `ada`'s identifier and the field `email`, and not the address

#### Scenario: Committed change with a failed follow-up
- **WHEN** a rename of `ada` commits and the configured session revoker then fails
- **THEN** one user-updated event names the field `username`, and the call returns the sessions-not-revoked error

### Requirement: Before and after values go only to an optional audit port
A consumer MAY give the services an audit port. When given, each change SHALL also be delivered to it with the record before and after the change, with every password hash removed; an import is delivered with the imported values as the after record and no before record. Without one, no before or after values SHALL leave the service. Unless the consumer requires audit, an audit port failure SHALL be logged and SHALL NOT undo the change.

#### Scenario: Audit port
- **WHEN** an audit port is configured and `ada`'s password is reset
- **THEN** the port receives before and after records in which the password hash is absent

#### Scenario: Audit port fails
- **WHEN** audit is not required and the audit port returns an error for a committed change
- **THEN** the change stays committed and the failure is logged without the record's values

### Requirement: An update may change the username under the rules of creation
An update SHALL change the username when the caller names one, alone or with other fields, under the version check every update makes. A username SHALL be refused with the invalid-input error as creation refuses one, and with the already-exists error for the username when another user holds it, deleted or not, ignoring case, or when it equals another live user's email ignoring case. The user's own username and email SHALL NOT count as a clash.

#### Scenario: Rename
- **WHEN** an administrator updates `ada` at her current version with the username `ada.lovelace` and no other field
- **THEN** she loads as `ada.lovelace`, her version has increased, and the username `ada` names no live user

#### Scenario: Username held by a deleted user
- **WHEN** user `bob` was soft-deleted and `ada` is renamed to `bob`
- **THEN** the call fails with the already-exists error for the username and nothing is written

#### Scenario: Username held by another user in another case
- **WHEN** user `bob` exists and `ada` is renamed to `BOB`
- **THEN** the call fails with the already-exists error for the username and nothing is written

#### Scenario: Username equal to another user's email
- **WHEN** user `carol` has email `carol@example.com` and `ada` is renamed to `CAROL@example.com`
- **THEN** the call fails with the already-exists error for the username and nothing is written

#### Scenario: Only the case changes
- **WHEN** `ada` is renamed to `Ada`
- **THEN** the update succeeds and the username is stored as `Ada`

#### Scenario: Stale rename
- **WHEN** an administrator deactivates `ada` after another caller read her, and that caller then renames her at the version it read
- **THEN** the rename fails with the stale-update error, and `ada` stays inactive with her username unchanged

#### Scenario: Surrounding white space
- **WHEN** `ada` is renamed to ` ada.lovelace`
- **THEN** the call fails with the invalid-input error and the store is not called

### Requirement: A re-sent username is not checked again
A username equal to the user's stored username, byte for byte, renames nothing. An update that re-sends it SHALL NOT check it for clashes, so the update is not refused over data that broke the clash rule before the rule existed.

#### Scenario: Re-sent username over existing clashing data
- **WHEN** `ada`'s stored username `ada@example.com` already equals live user `bob`'s email `ADA@example.com`, in data written before the rule, and an administrator updates `ada` with her current username and the name `Ada Lovelace`
- **THEN** the update succeeds, and `ada` loads with the name `Ada Lovelace` and the username `ada@example.com`

### Requirement: A username and an email change in one write
An update that names both the username and the email SHALL apply both or neither, in one write under one version check. The email's verification SHALL follow the rules of an email update. A user MAY take a username equal to the email set in the same update, in any case. Concurrent writes that would leave two live users with a clashing username and email SHALL NOT both succeed.

#### Scenario: Username follows a new email
- **WHEN** `ada@example.com`, whose username is her email, is updated with username and email `ada@lovelace.dev`
- **THEN** both are stored, the new email is unverified, and the version has increased once

#### Scenario: One field clashes
- **WHEN** an update names a free username and an email another live user holds
- **THEN** the call fails with the already-exists error for the email, and neither the username nor the email changes

#### Scenario: Racing rename
- **WHEN** one caller renames `ada` to `x@example.com` while another sets the email `x@example.com` on a different user
- **THEN** at most one of the two writes succeeds

### Requirement: A rename is reported as an update
A committed rename SHALL emit one user-updated event naming the actor, the target and the field `username` among the changed fields, never the old or the new username. An audit port, when configured, SHALL receive the records before and after the rename. A refused rename SHALL emit nothing. An update that re-sends the current username renames nothing, and its event SHALL NOT name `username` among the changed fields.

#### Scenario: Rename event
- **WHEN** an administrator renames `ada` to `ada.lovelace` and changes her email in the same update
- **THEN** one user-updated event names the fields `username` and `email`, and contains neither username nor the address

#### Scenario: Re-sent username
- **WHEN** an administrator updates `ada` with her current username and a new name
- **THEN** one user-updated event names the field `name` and not `username`

#### Scenario: Only the current username re-sent
- **WHEN** an administrator updates `ada` naming only her current username
- **THEN** the version increases and one user-updated event is emitted with no changed field

#### Scenario: Refused rename
- **WHEN** a rename fails with the already-exists error
- **THEN** no event is emitted and the error text contains neither username

### Requirement: Import is unchanged by renames
Import SHALL keep matching users by identifier and writing the given username, with the rules it has today. A rename through an update SHALL NOT change how a later import of the same identifier behaves.

#### Scenario: Import after a rename
- **WHEN** `ada` is renamed through an update to `ada.lovelace` and her identifier is then imported with the username `ada.lovelace` and every other value equal to what is stored for her
- **THEN** the import reports unchanged and emits no event

#### Scenario: Import that changes the username ends no session
- **WHEN** the session service holds a live session for `ada`, and her identifier is imported with the username `ada.lovelace`
- **THEN** the import reports updated and her session still loads, whether or not the user service is configured with a session revoker

### Requirement: A rename can end the user's sessions when the consumer opts in
By default a rename SHALL end no session. With a session revoker configured, a committed update that changed the stored username SHALL then revoke every session of the user; any other update SHALL revoke nothing. A failed revocation SHALL return the updated user with an error matching the sessions-not-revoked error and its cause, the update committed and its event emitted. A nil revoker SHALL fail construction.

#### Scenario: Default
- **WHEN** `ada`, signed in with a live session, is renamed to `ada.lovelace` by a service configured with defaults
- **THEN** her session still loads

#### Scenario: Consumer opts in
- **WHEN** the service is configured with a session revoker and `ada`, signed in on two devices, is renamed
- **THEN** neither session loads after the update returns

#### Scenario: No username in the update
- **WHEN** the service is configured with a session revoker and an update changes only `ada`'s display name
- **THEN** the revoker is not called and her sessions still load

#### Scenario: Store reports a rename for an update naming no username
- **WHEN** the service is configured with a session revoker and its store reports a rename for an update that names no username
- **THEN** the revoker is not called

#### Scenario: Current username re-sent
- **WHEN** the service is configured with a session revoker and `ada` is updated with the username `ada` and a new display name
- **THEN** the update succeeds, the revoker is not called, and her sessions still load

#### Scenario: Refused rename revokes nothing
- **WHEN** the service is configured with a session revoker and a rename of `ada` fails with the already-exists error
- **THEN** the revoker is not called

#### Scenario: Revocation fails
- **WHEN** the revoker returns an error after `ada` is renamed
- **THEN** the call returns `ada` as `ada.lovelace` with an error matching the sessions-not-revoked error and the revoker's error, `ada` loads as `ada.lovelace`, and one user-updated event was emitted

#### Scenario: Nil revoker
- **WHEN** the service is constructed with a nil session revoker
- **THEN** construction fails with an error matching the configuration error

### Requirement: A rename's session revocation outlives its caller
With a session revoker or a grant revoker configured, every revocation that follows a committed change, whether a rename, a deactivation, a deletion or an administrator's password set, SHALL run detached from the caller's cancellation and under its own bound. A revocation ended by the bound SHALL be reported as a failed revocation.

#### Scenario: Caller hangs up after the commit
- **WHEN** the service is configured with a session revoker and the caller's context is cancelled after the store commits the rename of `ada`, before the revoker runs
- **THEN** the revoker runs on a context that is not cancelled and carries a deadline, and none of `ada`'s sessions loads after the call returns

#### Scenario: Revoker never returns
- **WHEN** the configured session revoker blocks until its context ends, after `ada` is renamed
- **THEN** the call returns within the revocation bound with `ada` as `ada.lovelace` and an error matching the sessions-not-revoked error and the deadline-exceeded error

#### Scenario: Caller hangs up after a deactivation commits
- **WHEN** the service is configured with a session revoker and the caller's context is cancelled after the store commits the deactivation of `ada`, before the revoker runs
- **THEN** the revoker runs on a context that is not cancelled and carries a deadline, and none of `ada`'s sessions loads after the call returns

#### Scenario: Caller hangs up after a deletion commits
- **WHEN** the service is configured with a session revoker and the caller's context is cancelled after the store commits the deletion of `ada`, before the revoker runs
- **THEN** the revoker runs on a context that is not cancelled and carries a deadline

#### Scenario: Grant revoker never returns after a password set
- **WHEN** the configured grant revoker blocks until its context ends, after administrator `root` sets `ada`'s password
- **THEN** the call returns within the revocation bound with an error matching the sessions-not-revoked error and the deadline-exceeded error, and the new password is stored

### Requirement: Every user store applies renames
Every user store SHALL apply a username named in an update, and SHALL report whether the stored username changed, decided under the update's row lock. The store conformance suite SHALL run its rename cases against every store.

#### Scenario: Library stores
- **WHEN** the `database/sql`, pgx and GORM user stores are each given a rename
- **THEN** each applies it

#### Scenario: Conformance suite on a store that ignores renames
- **WHEN** the store conformance suite runs against a store that leaves the username unchanged
- **THEN** the rename cases fail

#### Scenario: Conformance suite on a store that misreports a rename
- **WHEN** the store conformance suite runs against a store that always reports the username as unchanged
- **THEN** the rename cases fail

#### Scenario: Conformance suite on a store that reports renames it did not make
- **WHEN** the store conformance suite runs against a store that always reports the username as changed
- **THEN** the cases for an update naming no username, and for the current username re-sent, fail

### Requirement: Users can be listed from an offset
Listing users SHALL accept an offset: the number of users to skip, in the list's order, before the page starts. The order SHALL match cursor listing, so consecutive offsets of an unchanged list neither overlap nor leave a gap. A non-zero offset SHALL NOT be combined with a cursor, and its page SHALL carry no cursor. An offset of zero SHALL leave the listing as it is without one. An offset past the last match SHALL give an empty page.

#### Scenario: Jump to a page
- **WHEN** 120 users match, the page size is 50 and the list is asked for offset 100
- **THEN** the 20 users that the third cursor page would hold are returned, in the same order, and the page carries no cursor

#### Scenario: Offset past the end
- **WHEN** 120 users match and the list is asked for offset 500
- **THEN** an empty page is returned without error

#### Scenario: Offset zero
- **WHEN** 120 users match, the page size is 50 and the list is asked for offset 0
- **THEN** the first 50 users are returned with a cursor, as the first cursor page is

#### Scenario: Offset and cursor together
- **WHEN** a list names both an offset and a cursor
- **THEN** the call fails with the invalid-input error

#### Scenario: Negative offset
- **WHEN** a list asks for offset -1
- **THEN** the call fails with the invalid-input error

### Requirement: Offsets are bounded
An offset above the maximum of 10 000 SHALL be refused with the invalid-input error; an offset equal to the maximum SHALL be accepted. A consumer SHALL be able to change the maximum at construction. A maximum below zero SHALL fail construction.

#### Scenario: Offset beyond the maximum
- **WHEN** a list asks for offset 10 001 from a service built with defaults
- **THEN** the call fails with the invalid-input error and the store is not called

#### Scenario: Offset at the maximum
- **WHEN** a list asks for offset 10 000 from a service built with defaults
- **THEN** the list is returned from that offset

#### Scenario: Consumer maximum
- **WHEN** the service is built with a maximum offset of 50 000 and a list asks for offset 40 000
- **THEN** the list is returned from that offset

#### Scenario: Negative maximum
- **WHEN** the service is built with a maximum offset of -1
- **THEN** construction fails with an error matching the configuration error

### Requirement: Matching users can be counted
The service SHALL count the live users that match a filter's search, active, role, attribute, organization and group criteria, by the same rules as listing. A filter's page size, offset and cursor SHALL NOT affect the count. Deleted users SHALL NOT be counted.

#### Scenario: Count beside a page
- **WHEN** 999 live users match a search and the list is asked for offset 0 with a page size of 10
- **THEN** the page holds 10 users and the count of the same filter is 999

#### Scenario: Deleted users are not counted
- **WHEN** 3 users match a search and one of them is soft-deleted
- **THEN** the count is 2

#### Scenario: Count by group
- **WHEN** group `suppliers` has two organizations with 4 and 3 live users
- **THEN** the count filtered to group `suppliers` is 7

### Requirement: Every user store lists from an offset and counts
Every user store SHALL list users from an offset, in the order of the cursor listing, and SHALL count the live users a filter matches, by the same filters as the listing. A store SHALL refuse a negative offset, or a non-zero offset together with a cursor, with the invalid-input error. The store conformance suite SHALL run its offset and count cases against every store.

#### Scenario: Library stores
- **WHEN** the `database/sql`, pgx and GORM user stores are each asked to list from an offset and to count
- **THEN** each answers by the same rules as the cursor listing

#### Scenario: Conformance suite on a store that applies the offset wrongly
- **WHEN** the store conformance suite runs against a store that skips twice the asked offset
- **THEN** the offset cases fail

#### Scenario: Store asked for a negative offset
- **WHEN** a user store is asked directly to list from offset -1
- **THEN** it refuses with the invalid-input error

#### Scenario: Conformance suite on a store that orders offset pages differently
- **WHEN** the store conformance suite runs against a store whose offset listing orders users by identifier only
- **THEN** the offset cases fail

#### Scenario: Conformance suite on a store that counts deleted users
- **WHEN** the store conformance suite runs against a store whose count includes soft-deleted users
- **THEN** the count cases fail

### Requirement: A renamed-away username is reserved when the consumer opts in
By default a rename SHALL release the old username at once. With a reservation period configured, a committed update that changed the stored username SHALL reserve the old username for the renamed user until the service's current time plus the period, in the same write as the rename. A period of zero or less SHALL fail construction with the configuration error.

#### Scenario: Default
- **WHEN** a service built with defaults renames `ada` to `ada.lovelace`, and a user is then created with the username `ada`
- **THEN** the creation succeeds

#### Scenario: Consumer opts in
- **WHEN** a service configured with a reservation period of one hour renames `ada` to `ada.lovelace`, and a user is created with the username `ada` ten minutes later
- **THEN** the creation fails with the already-exists error for the username, and the error text does not contain `ada`

#### Scenario: Re-sent username reserves nothing
- **WHEN** a service with a reservation period updates `ada` with the username `ada` and a new display name
- **THEN** no reservation is recorded

#### Scenario: Refused rename reserves nothing
- **WHEN** a service with a reservation period attempts a rename of `ada` that fails with the stale-update error
- **THEN** no reservation is recorded and the username `ada` is unchanged

#### Scenario: Import that renames
- **WHEN** the importer is constructed with a one-hour reservation period, and an import renames `ada` to `ada.lovelace`
- **THEN** creating another user named `ada` within the hour fails with the already-exists error for the username

#### Scenario: Invalid period
- **WHEN** the service is constructed with a reservation period of zero
- **THEN** construction fails with an error matching the configuration error

### Requirement: A reserved username is refused to every other user until it expires
While a reservation is live, every user store write that would give the username to a user other than the one who released it SHALL fail with the already-exists error for the username and write nothing: a creation, a rename and an import. The user who released it SHALL be able to take it back, in any case, which ends the reservation. A reservation SHALL be live only while its end is after the store's current time. Usernames SHALL be compared ignoring case, as for every other username uniqueness rule.

#### Scenario: Another user renamed onto it
- **WHEN** `ada` was renamed to `ada.lovelace` under a one-hour reservation, and `bob` is renamed to `ada` within the hour
- **THEN** the rename fails with the already-exists error for the username and `bob` keeps his username

#### Scenario: The releaser takes it back
- **WHEN** `ada` was renamed to `ada.lovelace` under a one-hour reservation, and she is renamed back to `ada` within the hour
- **THEN** the rename succeeds, and the username `ada` is no longer reserved

#### Scenario: The releaser takes it back in another case
- **WHEN** `ada` was renamed to `ada.lovelace` under a one-hour reservation, and she is renamed to `Ada` within the hour
- **THEN** the rename succeeds, and neither `ada` nor `Ada` is reserved any longer

#### Scenario: Import of another identifier
- **WHEN** `ada` was renamed under a live reservation, and another identifier is imported with the username `ada`
- **THEN** the import fails with the already-exists error for the username and writes nothing

#### Scenario: Expired reservation
- **WHEN** the reservation of `ada` ended one second ago by the store's clock, and a user is created with the username `ada`
- **THEN** the creation succeeds

#### Scenario: Case differs
- **WHEN** `ada` is reserved, and a user is created with the username `Ada`
- **THEN** the creation fails with the already-exists error for the username

#### Scenario: Racing creation
- **WHEN** a rename of `ada` under a reservation period races a creation of a new user named `ada`
- **THEN** the creation fails with the already-exists error for the username, whichever commits first

### Requirement: Expired username reservations are purged
The service SHALL purge reservations whose end is at or before its current time, through the user store, and SHALL offer that purge as an expiry task with a stable default name. A store SHALL refuse a purge with a zero cutoff and delete nothing. A reservation that has expired but has not been purged SHALL refuse nothing.

#### Scenario: Purge
- **WHEN** one reservation ended an hour ago and another ends in an hour, and the purge runs
- **THEN** one reservation is removed and the live one still refuses its username

#### Scenario: Zero cutoff
- **WHEN** a user store is asked to purge reservations before the zero time
- **THEN** it refuses with the invalid-input error and deletes nothing

### Requirement: Every user store records and honours reservations
Every user store SHALL record a reservation it is given with a rename, honour live reservations in creation, rename and import, and purge expired ones. The store conformance suite SHALL run its reservation cases against every store.

#### Scenario: Library stores
- **WHEN** the `database/sql`, pgx and GORM user stores are each given a rename with a reservation, and then a creation of the old username
- **THEN** each refuses the creation with the already-exists error for the username

#### Scenario: Conformance suite on a store that ignores reservations
- **WHEN** the store conformance suite runs against a store that records no reservation
- **THEN** the reservation cases fail

#### Scenario: Conformance suite on a store that never lets the releaser back
- **WHEN** the store conformance suite runs against a store that refuses a reserved username to the user who released it
- **THEN** the take-back case fails

### Requirement: Deactivation and deletion end the user's sessions when the consumer opts in
With a session revoker configured, a committed deactivation and a committed deletion SHALL then revoke every session of the user. A deactivation of a user who is already inactive SHALL write nothing and emit no event, but SHALL revoke again and report the outcome. A reactivation, and a refused or failed call, SHALL revoke nothing. A failed revocation SHALL leave the change committed and its event emitted, and SHALL return the sessions-not-revoked error. By default nothing SHALL be revoked.

#### Scenario: Deactivation ends sessions
- **WHEN** the service is configured with a session revoker and `ada`, signed in on two devices, is deactivated
- **THEN** neither session loads after the call returns, even after `ada` is reactivated

#### Scenario: Default keeps sessions stored
- **WHEN** `ada` is deactivated by a service configured with defaults and then reactivated
- **THEN** her session loads again, as before this change

#### Scenario: Repeat deactivation revokes nothing
- **WHEN** the service is configured without a session or grant revoker and an already inactive user is deactivated again
- **THEN** the call succeeds, nothing is written and no event is emitted

#### Scenario: Repeat deactivation revokes again
- **WHEN** the service is configured with a session revoker and an already inactive user is deactivated again
- **THEN** the call succeeds, the revoker is called once, nothing is written and no event is emitted

#### Scenario: Retry after a failed revocation
- **WHEN** `ada`'s deactivation committed but its revocation failed, and the deactivation is repeated after the revoker recovers
- **THEN** the second call succeeds and none of `ada`'s sessions loads

#### Scenario: Reactivation revokes nothing
- **WHEN** the service is configured with a session revoker and `ada` is reactivated
- **THEN** the revoker is not called

#### Scenario: Deletion ends sessions
- **WHEN** the service is configured with a session revoker and `ada` is deleted
- **THEN** none of her sessions loads after the call returns

#### Scenario: Stale deactivation revokes nothing
- **WHEN** the service is configured with a session revoker and a deactivation of `ada` fails with the stale-update error
- **THEN** the revoker is not called and her sessions still load

#### Scenario: Deactivation revocation fails
- **WHEN** the revoker returns an error after `ada`'s deactivation commits
- **THEN** the call returns `ada` as inactive with an error matching the sessions-not-revoked error and the revoker's error, and one user-archived event was emitted

### Requirement: An administrator's password set ends the user's sessions when the consumer opts in
With a session revoker configured, a committed password set SHALL then revoke every session of the target user unless the caller's principal is that user. A password set by the user themselves SHALL revoke nothing, so the caller's own sign-in survives; a system actor never counts as the user. A refused password, a stale version or a failed write SHALL revoke nothing. By default nothing SHALL be revoked.

#### Scenario: Administrator reset signs the user out
- **WHEN** the service is configured with a session revoker and administrator `root` sets `ada`'s password
- **THEN** none of `ada`'s sessions loads after the call returns

#### Scenario: Self-service change keeps the caller signed in
- **WHEN** the service is configured with a session revoker and `ada`, as the signed-in principal, sets her own password
- **THEN** the revoker is not called and her sessions still load

#### Scenario: System actor counts as an administrator
- **WHEN** the service is configured with a session revoker and a system actor sets `ada`'s password
- **THEN** none of `ada`'s sessions loads after the call returns

#### Scenario: Refused password revokes nothing
- **WHEN** the service is configured with a session revoker and administrator `root` sets `ada`'s password to one the policy refuses
- **THEN** the call fails with the policy's error and the revoker is not called

#### Scenario: Stale password set revokes nothing
- **WHEN** the service is configured with a session revoker and administrator `root` sets `ada`'s password with a stale version
- **THEN** the call fails with the stale-update error and the revoker is not called

#### Scenario: Password revocation fails
- **WHEN** the revoker returns an error after administrator `root` sets `ada`'s password
- **THEN** the call returns `ada` with an error matching the sessions-not-revoked error and the revoker's error, her new password authenticates, and one password-change event was emitted

### Requirement: The consumer can also revoke the user's provider grants
A consumer SHALL be able to give the user services a grant revoker, independent of the session revoker. With one, a committed deactivation, deletion or administrator's password set SHALL then revoke every provider grant of the user, offline grants included, with a cause naming the change; no other call of the user services SHALL. The importer revokes grants only under its own opt-in. A nil revoker SHALL fail construction. By default no grant SHALL be revoked.

#### Scenario: Offline grant ended on deactivation
- **WHEN** the service is configured with the OpenID Provider as grant revoker and `ada`, holding an offline refresh token, is deactivated
- **THEN** her refresh token is refused after the call returns

#### Scenario: Grant revoker without session revoker
- **WHEN** the service is configured with a grant revoker and no session revoker, and `ada` is deleted
- **THEN** her provider grants are revoked and the session revoker is not required

#### Scenario: Rename revokes no grant
- **WHEN** the service is configured with a grant revoker and `ada` is renamed
- **THEN** the grant revoker is not called

#### Scenario: Grant revocation fails
- **WHEN** the grant revoker returns an error after `ada`'s deletion commits
- **THEN** the call returns an error matching the sessions-not-revoked error and the revoker's error, and `ada` loads as not found

#### Scenario: Nil grant revoker
- **WHEN** the service is constructed with a nil grant revoker
- **THEN** construction fails with an error matching the configuration error

### Requirement: Groups and organizations are administered as services
The library SHALL offer a group service and an organization service that create, read, list, update and delete records. A group SHALL carry an identifier, a name and whether it is internal; an organization SHALL carry an identifier, a name and an optional group. Each record SHALL carry a version. Every write SHALL name its actor. Identifiers SHALL be opaque to the services; the store decides which it can represent.

#### Scenario: Create a group
- **WHEN** an administrator creates a group named `Suppliers` that is not internal, giving no identifier
- **THEN** the group is stored with a generated identifier and version 1, and is returned

#### Scenario: Create with a given identifier
- **WHEN** an administrator creates an organization with identifier `6f1c2a52-6a3e-4c55-9d1e-0c1f3b5a7e21`
- **THEN** the organization is stored under that identifier

#### Scenario: Identifier taken
- **WHEN** an administrator creates a group with an identifier another group already has
- **THEN** the call fails with the already-exists error naming the identifier field and nothing is written

#### Scenario: Identifier the store cannot represent
- **WHEN** an organization is created with the identifier `acme-1` on a store whose identifiers are UUIDs
- **THEN** the call fails with the invalid-input error and nothing is written

#### Scenario: Read an unknown record
- **WHEN** a group is read by an identifier no group has
- **THEN** the call fails with the not-found error

#### Scenario: Write without an actor
- **WHEN** an organization is created with no actor in the context
- **THEN** the call fails with the no-actor error and nothing is written

#### Scenario: Invalid name
- **WHEN** a group is created with a blank name, a name longer than the library's text bound, or a name containing a NUL character
- **THEN** the call fails with the invalid-input error and nothing is written

#### Scenario: Names are not unique
- **WHEN** two organizations are created with the name `Acme`
- **THEN** both are stored with distinct identifiers

#### Scenario: Consumer identifier generator and page bounds
- **WHEN** the consumer gives the services its own identifier generator and page bounds
- **THEN** created records use the generator's identifiers and lists use those bounds

### Requirement: Group and organization updates are conditional on the version the caller read
Every update or delete of a group or an organization SHALL name the version the caller read. When the stored version differs, the call SHALL change nothing and fail with the stale-update error. An update that names no field SHALL fail with the invalid-input error. A committed update SHALL raise the version by one, and when it changed no stored value SHALL emit its event with no changed field.

#### Scenario: Stale rename
- **WHEN** two administrators read group `Suppliers` at version 3 and both rename it
- **THEN** the first rename succeeds at version 4 and the second fails with the stale-update error

#### Scenario: Empty change
- **WHEN** an organization is updated with a change that names no field
- **THEN** the call fails with the invalid-input error and nothing is written

#### Scenario: Same values re-sent
- **WHEN** an organization at version 2 is updated with its current name and group
- **THEN** the call succeeds at version 3 and one organization-updated event names no field

### Requirement: An organization names only an existing group
Creating or updating an organization with a group SHALL succeed only when that group exists at the time of the write; an empty group SHALL mean none. A group that does not exist SHALL fail the call with the invalid-input error and change nothing.

#### Scenario: Unknown group
- **WHEN** an organization is created naming a group identifier no group has
- **THEN** the call fails with the invalid-input error and nothing is written

#### Scenario: Clearing the group
- **WHEN** organization `acme` in group `suppliers` is updated with no group
- **THEN** `acme` is stored with no group, and a user of `acme` loads with an organization that has no group

### Requirement: A group or organization still referenced cannot be deleted
Deleting a group that a stored organization names, or an organization that a live user names, SHALL fail with the still-assigned error and change nothing. A soft-deleted user SHALL NOT count as a reference. Deletion SHALL remove the record; there is no forced deletion.

#### Scenario: Organization with users
- **WHEN** an administrator deletes organization `acme` while live user `ada` belongs to it
- **THEN** the call fails with the still-assigned error and `acme` still exists

#### Scenario: Organization with live and deleted users
- **WHEN** organization `acme` has one soft-deleted user and one live user, and it is deleted
- **THEN** the call fails with the still-assigned error

#### Scenario: Group with organizations
- **WHEN** an administrator deletes group `suppliers` while organization `acme` names it
- **THEN** the call fails with the still-assigned error

#### Scenario: Only deleted users remain
- **WHEN** the only users of organization `acme` are soft-deleted and `acme` is deleted
- **THEN** the deletion succeeds

#### Scenario: Delete then read
- **WHEN** an unreferenced organization is deleted
- **THEN** reading it fails with the not-found error and one organization-deleted event was emitted

### Requirement: Groups and organizations can be listed with search and bounded pages
Listing groups and listing organizations SHALL accept a search text matching the name, ignoring case, with wildcard characters taken literally and bounded as user searches are, and a page size bounded as user pages are, continued by an opaque cursor that only the same kind of list accepts. Listing organizations SHALL also accept a group filter. Lists SHALL be returned in a stable order.

#### Scenario: Organizations of a group
- **WHEN** organizations `acme` and `initech` belong to `suppliers` and `globex` to `surveyors`, and organizations are listed filtered to `suppliers`
- **THEN** exactly `acme` and `initech` are listed

#### Scenario: Literal search
- **WHEN** groups `a_b` and `axb` exist and groups are searched for `a_b`
- **THEN** only `a_b` is listed

#### Scenario: Page size above the bound
- **WHEN** groups are listed with a page size above the service's maximum
- **THEN** the call fails with the invalid-input error

#### Scenario: Cursor of another list
- **WHEN** a cursor returned by a group list is given to the organization list
- **THEN** the call fails with the invalid-input error

### Requirement: Group and organization changes reach signed-in users on their next request
A committed change to a group or an organization SHALL be visible in the principal of every user of that organization from the next time the user's identity is loaded. No session SHALL be ended by such a change.

#### Scenario: Group becomes internal
- **WHEN** group `suppliers` is updated to internal while `ada` of `acme` in `suppliers` is signed in
- **THEN** `ada`'s next request carries an organization whose group is internal, and her session is unchanged

### Requirement: The last holder of a protected privilege cannot be removed
A consumer SHALL be able to name protected privileges, each a group, a resource and a privilege. When at least one user holds a protected privilege, any administrative change that would leave none holding it SHALL fail with the last-holder error and change nothing. By default no privilege SHALL be protected.

#### Scenario: Default protects nothing
- **WHEN** no privilege is protected and the only user holding group `settings`, resource `roles`, privilege `update` is deactivated
- **THEN** the deactivation succeeds

#### Scenario: Last holder deactivated
- **WHEN** that privilege is protected, `root` is its only holder, and an administrator deactivates `root`
- **THEN** the call fails with the last-holder error and `root` is still active

#### Scenario: Another holder remains
- **WHEN** that privilege is protected, `root` and `ops` both hold it, and `root` is deactivated
- **THEN** the deactivation succeeds

#### Scenario: Protected and unprotected privileges
- **WHEN** one privilege is protected and a change removes the last holder of another, unprotected privilege
- **THEN** the change succeeds

#### Scenario: Second of two protected privileges
- **WHEN** two privileges are protected and a change removes the last holder of the second only
- **THEN** the call fails with the last-holder error naming the second

### Requirement: A holder is judged as the default privilege authorizer judges a request
A user SHALL count as a holder when active and not deleted, and the first primary assignment in force at the time of the change, by assignment order, has a non-blank role that is a super role or grants the privilege with scope all. Names SHALL be compared as the default authorizer does, trimming and folding ASCII only; scope and role names exactly. Non-primary or out-of-force assignments and own scope SHALL NOT count.

#### Scenario: Super role counts
- **WHEN** `admin` holds a super role and `root` holds a granting role, and `root` is deactivated
- **THEN** the deactivation succeeds

#### Scenario: Own scope does not count
- **WHEN** the only other user with the privilege holds it with scope own, and the last scope-all holder is deactivated
- **THEN** the call fails with the last-holder error

#### Scenario: Non-primary grant does not count
- **WHEN** `ops` holds the granting role only as a non-primary assignment, and the only primary holder is deleted
- **THEN** the call fails with the last-holder error

#### Scenario: Assignment window boundaries
- **WHEN** at the time of the change one assignment's end equals that time and another's start equals that time
- **THEN** the first does not count and the second counts

#### Scenario: Names folded as ASCII only
- **WHEN** the protected privilege is `update` and the only granting row stores `Update\t`, and another stores `update` spelled with a non-ASCII letter that folds to `u`
- **THEN** the first row's holders count and the second row's do not

### Requirement: Every administrative change that can remove a holder is judged
The protection SHALL judge every change that can remove a holder: replacing a role's grants, clearing a role's super flag, deleting a role with force, removing an assignment, adding a primary assignment, marking another assignment primary, deactivating a user, deleting a user, importing a user, and an identity-port update that names roles. A change that cannot remove a holder SHALL NOT be judged and SHALL NOT wait on the protection.

#### Scenario: Grant replacement removes the privilege
- **WHEN** role `admin` is the only granting role, its only user is `root`, and its grants are replaced without the privilege
- **THEN** the call fails with the last-holder error and the role's grants and version are unchanged

#### Scenario: Scope downgraded to own
- **WHEN** role `admin`'s grant of the protected privilege is replaced with scope own, and no other holder exists
- **THEN** the call fails with the last-holder error

#### Scenario: Same grants re-sent
- **WHEN** role `admin`'s grants are replaced with exactly the grants it has, and `root` is its only holder
- **THEN** the call succeeds

#### Scenario: Primary moved away
- **WHEN** `root`'s primary assignment is the only holding one, and another of `root`'s assignments is marked primary
- **THEN** the call fails with the last-holder error

#### Scenario: Super flag cleared
- **WHEN** the only holder holds a super role that grants nothing else, and the role's super flag is cleared
- **THEN** the call fails with the last-holder error

#### Scenario: Import deactivates the last holder
- **WHEN** an import writes `root` as inactive and `root` is the only holder
- **THEN** the import fails with the last-holder error and `root` is unchanged

#### Scenario: Unrelated change does not wait
- **WHEN** a judged change of the protected privilege holds its serialisation point, and an administrator changes `root`'s display name
- **THEN** the display-name change completes without waiting for the judged change

### Requirement: An installation with no holder is not blocked
When no user holds a protected privilege before a change, the protection SHALL NOT refuse the change, and the store SHALL log, without user identifiers, that the protected privilege has no holder.

#### Scenario: Fresh installation
- **WHEN** a privilege is protected and no user holds it yet, and an administrator removes an unrelated assignment
- **THEN** the change succeeds and a log line names the privilege as having no holder

#### Scenario: Already-inactive last holder deleted
- **WHEN** the only user with the granting role is already inactive, and that user is deleted
- **THEN** the deletion succeeds

### Requirement: Last-holder protection holds under concurrency
Changes that can remove a holder of the same protected privilege SHALL be judged one after another, so that concurrent changes can never together leave no holder when each alone would have left one.

#### Scenario: Two administrators remove the two last holders at once
- **WHEN** `root` and `ops` are the only holders, and `root` is deactivated and `ops`'s holding assignment is removed at the same time, repeated over many rounds
- **THEN** in every round exactly one change succeeds, the other fails with the last-holder error, and at least one holder remains

### Requirement: The protection judges holders at the time of each change
Holders SHALL be counted at the store's clock time of the change. An assignment that stops being in force later, because its end date passes, SHALL NOT be prevented by the protection.

#### Scenario: Holder's assignment expires
- **WHEN** `root` is the only holder through an assignment ending at a time T, and the store's clock is later than T when an unrelated assignment is removed
- **THEN** the removal succeeds, since no holder was in force before it

### Requirement: New usernames pass a replaceable username policy
Creating a user, or renaming one to a username other than the stored one, SHALL check it against a username policy, and SHALL fail with the invalid-input error, writing nothing, on refusal; import SHALL NOT. By default the policy SHALL refuse a Unicode Cf character anywhere, or text not in NFC. The error text SHALL NOT hold the username. A consumer SHALL be able to replace the policy, which SHALL NOT relax case-insensitive uniqueness.

#### Scenario: Zero-width space
- **WHEN** a user is created with the username `alice` followed by U+200B
- **THEN** the call fails with the invalid-input error and no user is created

#### Scenario: Decomposed accent
- **WHEN** a user is created with `jose` followed by U+0301 COMBINING ACUTE ACCENT, which is not in NFC
- **THEN** the call fails with the invalid-input error

#### Scenario: Composed accent
- **WHEN** a user is created with `josé` written with U+00E9
- **THEN** the user is created

#### Scenario: Re-sent username not checked again
- **WHEN** a user stored before this policy holds a username the policy refuses, and an update re-sends that same username
- **THEN** the update succeeds

#### Scenario: Consumer policy
- **WHEN** the consumer replaces the policy with one that allows U+200D ZERO WIDTH JOINER, and a user is created with a username holding it
- **THEN** the user is created

#### Scenario: Consumer policy cannot relax uniqueness
- **WHEN** the consumer's policy accepts everything, `ada` exists, and a user `ADA` is created
- **THEN** the call fails with the already-exists error for the username

#### Scenario: Import is not checked by the policy
- **WHEN** a user is imported with a username holding U+200B, and no other user's username equals it ignoring case
- **THEN** the import succeeds

#### Scenario: Consumer policy error quoting the username
- **WHEN** the consumer's policy refuses `alice` with an error whose text contains `alice`
- **THEN** the call fails with the invalid-input error, whose text does not contain `alice`

### Requirement: Every user store compares usernames ignoring case
Every user store given to the service SHALL refuse a username equal to another user's username ignoring at least ASCII letter case, deleted users included, and SHALL compare reservations the same way. The service's public conformance suite SHALL check it.

#### Scenario: Consumer store that compares exactly
- **WHEN** a consumer's user store accepts `Ada` beside `ada`, and the conformance suite runs against it
- **THEN** the suite reports the case-variant creation as a failure

### Requirement: Write guards judge administrative changes made under a principal when the consumer opts in
A consumer SHALL be able to turn on write guards for the identity store. When on, every write of the administration store ports made under a signed-in principal SHALL be judged by the guard rules before it takes effect, and a refused change SHALL change nothing. By default no change SHALL be judged.

#### Scenario: Default judges nothing
- **WHEN** the guards are off and `alice`, whose active role is not super, deactivates `bob`
- **THEN** the deactivation succeeds

#### Scenario: Guarded refusal changes nothing
- **WHEN** the guards are on and the same deactivation is attempted
- **THEN** the call fails with the escalation reason naming `super-actor`, `bob` is still active, and no event is emitted

### Requirement: Reads, maintenance, sign-in writes and system actors are outside the super-actor and own-record rules
Under the guards, reads, the purge of ended username reservations, writes through the identity port, and calls made under a system actor SHALL NOT be judged by the super-actor and own-record rules. The protection of the last super-role holder SHALL still apply to them.

#### Scenario: Reads not judged
- **WHEN** the guards are on and `alice` lists users
- **THEN** the list is returned

#### Scenario: Sign-in writes not judged
- **WHEN** the guards are on and `alice`, whose active role is not super, signs in and her password hash is upgraded through the identity port
- **THEN** the upgrade is stored

#### Scenario: System actor
- **WHEN** the guards are on and an import runs under a system actor
- **THEN** the import succeeds without the super-actor or own-record rule being applied

### Requirement: A guarded store refuses a write that names no actor
Under the guards, a write of the administration store ports with neither a principal nor a system actor in its context SHALL be refused with the no-actor error before anything is written, even when it reaches the store without passing through a service.

#### Scenario: Direct store call with no actor
- **WHEN** the guards are on and the store's user deactivation is called directly with a context that carries no principal and no system actor
- **THEN** the call fails with the no-actor error and the user stays active

### Requirement: Only an actor whose active role is a super role administers under the guards
Under the guards, a change SHALL be refused with the escalation reason naming `super-actor` unless the actor's principal has an active role whose name is not blank after trimming, and the role of that name is stored with the super flag at the time of the change. Other roles the actor holds SHALL NOT count. The rule SHALL be judged before the change's existence and version checks, including any read of the target the service makes before writing.

#### Scenario: Super administrator
- **WHEN** `root`'s active role is the super role `ops` and `root` deactivates `carol`
- **THEN** the deactivation succeeds

#### Scenario: Dormant super role does not count
- **WHEN** `ed`'s active role is `help-desk`, which is not super, and he also holds a non-primary assignment of `ops`, and he deactivates `carol`
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Switched to the super role
- **WHEN** roles are switchable, `ed` switched his session to `ops`, and he deactivates `carol`
- **THEN** the deactivation succeeds

#### Scenario: Demoted during the request
- **WHEN** `ann` holds super role `sec`, and she clears the super flag of `ops` after `root`'s request began and before his update of `carol`
- **THEN** `root`'s update fails with the escalation reason naming `super-actor`

#### Scenario: No active role
- **WHEN** a principal with no active role deactivates `carol`
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Unknown user
- **WHEN** an actor whose active role is not super deactivates an identifier no user has
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Audited service call
- **WHEN** the user service records audit entries, and an actor whose active role is not super deactivates an identifier no user has, or a user with a stale version
- **THEN** both calls fail with the escalation reason naming `super-actor`

### Requirement: The actor's role is matched exactly and read as stored
Under the guards, the actor's active role SHALL be matched to a stored role only by an exactly equal name; a name that differs in letter case or surrounding whitespace SHALL NOT match. A storage failure while reading the role SHALL fail the change with that failure, matching no administration reason, and SHALL change nothing.

#### Scenario: Look-alike role
- **WHEN** roles `ops`, a super role, and `OPS`, which is not, both exist, and an actor whose active role is `OPS` deactivates `carol`
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Unknown role
- **WHEN** an actor whose active role names a role that is not stored deactivates `carol`
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Storage failure while reading the role
- **WHEN** the store's connection fails while the actor's role is read for `root`'s deactivation of `carol`
- **THEN** the call fails with a storage error that matches no administration reason, and `carol` stays active

### Requirement: No administrative change to one's own record or assignments
Under the guards, an update, password set, activation change, deletion, assignment change or import whose target is the actor SHALL be refused with the escalation reason naming `self`, after the super-actor rule and before any existence or version check, the service's own reads included. A password set refused before it reaches the store SHALL hash nothing and record nothing in the password history.

#### Scenario: Own email
- **WHEN** `root`, a super administrator, updates his own email through the administration service under the guards
- **THEN** the call fails with the escalation reason naming `self`

#### Scenario: Own assignment
- **WHEN** `root` removes one of his own role assignments
- **THEN** the call fails with the escalation reason naming `self`

#### Scenario: Own import
- **WHEN** `root` imports a record carrying his own identifier and a new email
- **THEN** the call fails with the escalation reason naming `self` and his email is unchanged

#### Scenario: Own password
- **WHEN** `root` sets his own password through the administration service
- **THEN** the call fails with the escalation reason naming `self` and his password history is unchanged

#### Scenario: Own record with a stale version
- **WHEN** `root` updates his own record with a version that is no longer current
- **THEN** the call fails with the escalation reason naming `self`

#### Scenario: Not super first
- **WHEN** `alice`, whose active role is not super, updates her own email
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Own role
- **WHEN** `root` updates the description of `ops`, the role he holds
- **THEN** the update succeeds

### Requirement: The last super-role holder cannot be removed under the guards
Under the guards, a change that would leave no active super-role holder, when at least one existed before it, SHALL be refused with the last-holder reason, carrying a refusal whose text is exactly `admin: the change would remove the last super-role holder`, and SHALL change nothing, whoever the actor is and whichever port carries the change.

#### Scenario: Last holder deactivated
- **WHEN** roles are switchable, `root` is the only super-role holder, and `ann`, who switched her session to a super role she holds only through a non-primary assignment, deactivates him
- **THEN** the call fails with the last-holder reason and `root` stays active

#### Scenario: Super flag cleared on the last holder's role
- **WHEN** `root` is the only super-role holder, through `ops`, and `ops` has its super flag cleared
- **THEN** the call fails with the last-holder reason and `ops` stays super

#### Scenario: Another holder remains
- **WHEN** `root` and `ann` both hold `ops` as their primary role and `root` deactivates `ann`
- **THEN** the deactivation succeeds

#### Scenario: System actor
- **WHEN** an import under a system actor would remove `root`'s only primary assignment while he is the only super-role holder
- **THEN** the import fails with the last-holder reason

#### Scenario: Identity-port role sync
- **WHEN** a sign-in's role synchronisation through the identity port would replace `root`'s super role while he is the only super-role holder
- **THEN** the update fails with the last-holder reason and `root` keeps the super role

### Requirement: Super-role holders are counted by their primary assignment, and only changes that can remove one are judged
Under the guards, a user SHALL count as a super-role holder when active and not deleted, and the first primary assignment in force at the time of the change has a non-blank role with the super flag. Only a change that can remove a super-role holder SHALL be judged by the last-super protection or wait on it. An installation with no super-role holder SHALL NOT be blocked, and the store SHALL log that no holder exists.

#### Scenario: Unrelated change does not wait
- **WHEN** the guards are on and one change holds the super-holder protection, and `carol`'s display name is updated by a super administrator meanwhile
- **THEN** the display-name update completes without waiting for the first change

#### Scenario: No holder yet
- **WHEN** no user holds a super role and a user is deactivated
- **THEN** the deactivation is not refused on this ground and the store logs that no super-role holder exists

### Requirement: A target can be checked without a change
The user service SHALL offer a check that, for one user, applies the super-actor rule, then existence, then the own-record rule, without changing anything, returning the same reasons a guarded change would. Under a system actor it SHALL check existence only; with no actor it SHALL fail with the no-actor reason. Without the guards it SHALL succeed. Constructing the user service over a store that reports the guards on but cannot perform the check SHALL fail with a configuration error.

#### Scenario: Non-super actor
- **WHEN** under the guards `alice`, whose active role is not super, checks `bob`
- **THEN** the check fails with the escalation reason naming `super-actor`

#### Scenario: Own record
- **WHEN** under the guards `root` checks himself
- **THEN** the check fails with the escalation reason naming `self`

#### Scenario: Unknown user
- **WHEN** under the guards `root` checks an identifier no user has
- **THEN** the check fails with the not-found reason

#### Scenario: No actor
- **WHEN** under the guards the check runs with a context that carries no principal and no system actor
- **THEN** the check fails with the no-actor reason

#### Scenario: Store without the check
- **WHEN** the user service is built over a store that reports the guards on and does not offer the target check
- **THEN** construction fails with a configuration error

### Requirement: The services report how they are guarded
Each administration service SHALL report whether its store judges changes with the write guards and which privileges it protects as last holders. The user service SHALL also report whether it revokes sessions and provider grants on deactivation, deletion and password set. A store that cannot report SHALL be reported as unguarded.

#### Scenario: Guarded store
- **WHEN** the identity store has the guards on and protects `settings/roles/update`
- **THEN** the services report the guards on and that one protected privilege

#### Scenario: Consumer store without the report
- **WHEN** the services run over a consumer store that does not report
- **THEN** they report the guards off and no protected privilege

### Requirement: The services can require the audit port to succeed
A consumer SHALL be able to require, on the user, role and assignment services, that every change be delivered to the audit port inside the change's own transaction, before it takes effect. With the requirement, an audit port failure SHALL undo the change, emit no event and return the audit failure. Requiring audit without an audit port, or over a store that cannot run the delivery inside its transaction, SHALL fail construction.

#### Scenario: Audit required and failing
- **WHEN** audit is required and the audit port fails for `ada`'s deactivation
- **THEN** the call fails with the audit error, `ada` is still active and no event is emitted

#### Scenario: Required without a port
- **WHEN** the user service is built requiring audit and with no audit port
- **THEN** construction fails with a configuration error

### Requirement: A required audit delivery is bounded in time
When audit is required, a delivery that does not return within the audit timeout, 5 seconds by default and replaceable by the consumer with at least one second, SHALL count as an audit failure.

#### Scenario: Audit port hangs
- **WHEN** audit is required and the audit port does not return within the audit timeout for `ada`'s deactivation
- **THEN** the call fails with the audit error and `ada` is still active

#### Scenario: Store without in-transaction delivery
- **WHEN** the user service is built requiring audit over a store that cannot run the delivery inside its transaction
- **THEN** construction fails with a configuration error

### Requirement: The previous address is told of an email change when the consumer opts in
A consumer SHALL be able to give the user service an email-change notifier. With one, a committed change of a user's email through the user service, to an address differing by more than letter case, SHALL call it with the user's identifier, the address the change replaced and the time of the change. Email changes through import or the identity port SHALL NOT be noticed. By default no notice SHALL be sent.

#### Scenario: Email changed
- **WHEN** the notifier is configured and an administrator changes `ada`'s email from `ada@old.example` to `ada@new.example`
- **THEN** the notifier is called once with `ada`'s identifier and `ada@old.example`

#### Scenario: Letter case only
- **WHEN** the email changes from `Ada@old.example` to `ada@old.example`
- **THEN** the notifier is not called

#### Scenario: Import changes the email
- **WHEN** the notifier is configured and an import changes `ada`'s email
- **THEN** the notifier is not called

### Requirement: A failed email-change notice never undoes the change
The notice SHALL be bounded in time and detached from the caller's cancellation. A failed, timed-out or panicking notice SHALL be logged without either address and SHALL NOT undo the change.

#### Scenario: Notifier fails
- **WHEN** the notifier returns an error
- **THEN** the update succeeds, `ada`'s new email is stored, and the failure is logged without either address

### Requirement: An import that changes a password or deactivates can end sessions when the consumer opts in
A consumer SHALL be able to give the importer a session revoker and a grant revoker, each off by default. With one, an import that commits a changed password hash, or that changes the active flag from active to inactive, SHALL end the user's sessions, or revoke the user's grants, after the write commits. Any other import SHALL end nothing. A revocation failure SHALL be returned matching the sessions-not-revoked error, with the import kept. A nil revoker SHALL fail construction.

#### Scenario: New hash imported
- **WHEN** the importer is configured with a session revoker and `ada` is imported with a different password hash
- **THEN** her sessions are ended once and the outcome is updated

#### Scenario: Equal hash imported
- **WHEN** the same importer imports `ada` with the hash already stored and a new display name
- **THEN** no session is ended

#### Scenario: Deactivated by import
- **WHEN** the importer is configured with a grant revoker and `ada` is imported with the active flag false while stored as active
- **THEN** her provider grants are revoked

#### Scenario: Not opted in
- **WHEN** the importer is configured without revokers and `ada` is imported with a different password hash
- **THEN** her session still loads

### Requirement: An import reports which security-relevant fields it changed
An import's result and its event SHALL name which of the password hash, the active flag, the username and the email it changed. Values SHALL never appear, only field names. An unchanged import SHALL name none.

#### Scenario: Hash and email changed
- **WHEN** `ada` is imported with a new hash and a new email
- **THEN** the result and the import event name the password hash and the email, and carry neither value
