# security-administration Specification

## Purpose

Lets an application manage users, roles, grants and role assignments through ready-to-use services
over scrty's identity store, or over its own store behind the same ports, without scrty serving any
administration endpoint.

## Requirements

### Requirement: Administration is offered as services, never as endpoints
The library SHALL offer user, role, grant and assignment administration as services an application calls, and SHALL NOT serve any administration endpoint. The services SHALL work over the default identity store with no other configuration than the store, and SHALL accept any implementation of their store ports in its place.

#### Scenario: Default store
- **WHEN** an application builds the user administration service over the default identity store and creates a user
- **THEN** the user is stored and can be loaded by the identity loaders

#### Scenario: Consumer store
- **WHEN** an application builds the user administration service over its own implementation of the user administration port
- **THEN** every call reaches that implementation, and the service's rules and errors are unchanged

### Requirement: Construction refuses a missing store or a missing catalogue
Building an administration service without its store SHALL fail with a configuration error. Building the grant administration service without a resource catalogue SHALL fail with a configuration error, because grants could otherwise name privileges nobody declared.

#### Scenario: Grant service without a catalogue
- **WHEN** the grant administration service is built with a store and no catalogue
- **THEN** construction fails with a configuration error

### Requirement: Every administrative call names its actor
Each administrative write SHALL take its actor from the request context: the authenticated principal, or a system actor the caller attached explicitly. A write with neither SHALL be refused with a no-actor error before anything is written. The services SHALL NOT decide whether the actor may make the change; that is the application's authorization.

#### Scenario: No actor
- **WHEN** a user is deactivated with a context that carries no principal and no system actor
- **THEN** the call fails with the no-actor error and the user stays active

#### Scenario: System actor
- **WHEN** an import runs with a context carrying the system actor `sync`
- **THEN** the write succeeds and its event names `sync` as the actor

### Requirement: Users can be listed with search, filters and bounded pages
Listing users SHALL accept a search text, an active filter, a role filter, an attribute filter by exact match, and a page size. Search SHALL match username, display name and email, ignoring case, with the search text's wildcard characters taken literally. By default, pages SHALL be continued by an opaque cursor; a caller MAY instead page by offset. Deleted users SHALL NOT be listed.

#### Scenario: Search is literal
- **WHEN** users `a_b` and `axb` exist and the list is searched for `a_b`
- **THEN** only `a_b` is listed

#### Scenario: Filter by role and attribute
- **WHEN** the list is filtered to role `sales` and attribute `job_title` equal to `Manager`
- **THEN** only live users holding a `sales` grant and that attribute value are listed

#### Scenario: Paging
- **WHEN** 120 users match and the page size is 50
- **THEN** three pages are returned in a stable order, and the third holds 20 users and no cursor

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
Creating a user SHALL generate the identifier, and SHALL fail with the already-exists error, naming the field, when the username is taken by any user, deleted or not, compared exactly, or the email is taken by a live user, ignoring case. The collision SHALL be decided by the write, so concurrent creations produce one user.

#### Scenario: Deleted user's username
- **WHEN** user `ada` was soft-deleted and a new user `ada` is created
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
Every administration failure the application can act on SHALL be identifiable by exactly one reason: not found, already exists (naming the field), still assigned, stale update, unknown privilege, invalid input, no actor, or sessions not revoked (for a committed rename whose opted-in session revocation failed). A storage failure SHALL match none of them. Error text SHALL NOT contain a username, email, attribute value or password hash.

#### Scenario: Storage outage
- **WHEN** the store's connection fails during an update
- **THEN** the error matches none of the administration reasons

#### Scenario: No identifiers in text
- **WHEN** creating `ada@example.com` fails because the email is taken
- **THEN** the error text does not contain `ada@example.com`

#### Scenario: Sessions not revoked
- **WHEN** a rename commits and the configured session revoker then fails
- **THEN** the error matches the sessions-not-revoked reason and the revoker's error, and the text contains neither username

### Requirement: Every administrative change emits an event
Each change a service makes SHALL emit one event naming the actor, the target and the names of the fields that changed, after the change commits. A refused or failed call, and a call that wrote nothing, SHALL emit none. A call that wrote only a new version SHALL emit its event with no changed field. A call whose change committed SHALL emit its event even when a step after the commit fails. An event SHALL never carry a password, a hash or an attribute value.

#### Scenario: Update event
- **WHEN** an administrator changes `ada`'s email
- **THEN** one user-updated event names the administrator, `ada`'s identifier and the field `email`, and not the address

#### Scenario: Committed change with a failed follow-up
- **WHEN** a rename of `ada` commits and the configured session revoker then fails
- **THEN** one user-updated event names the field `username`, and the call returns the sessions-not-revoked error

### Requirement: Before and after values go only to an optional audit port
A consumer MAY give the services an audit port. When given, each change SHALL also be delivered to it with the record before and after the change, with every password hash removed; an import is delivered with the imported values as the after record and no before record. Without one, no before or after values SHALL leave the service. An audit port failure SHALL be logged and SHALL NOT undo the change.

#### Scenario: Audit port
- **WHEN** an audit port is configured and `ada`'s password is reset
- **THEN** the port receives before and after records in which the password hash is absent

#### Scenario: Audit port fails
- **WHEN** the audit port returns an error for a committed change
- **THEN** the change stays committed and the failure is logged without the record's values

### Requirement: An update may change the username under the rules of creation
An update SHALL change the username when the caller names one, alone or with other fields, under the version check every update makes. A username SHALL be refused with the invalid-input error as creation refuses one, and with the already-exists error for the username when another user holds it, deleted or not, compared exactly, or when it equals another live user's email ignoring case. The user's own username and email SHALL NOT count as a clash.

#### Scenario: Rename
- **WHEN** an administrator updates `ada` at her current version with the username `ada.lovelace` and no other field
- **THEN** she loads as `ada.lovelace`, her version has increased, and the username `ada` names no live user

#### Scenario: Username held by a deleted user
- **WHEN** user `bob` was soft-deleted and `ada` is renamed to `bob`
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
With a session revoker configured, the revocation after a committed rename SHALL run detached from the caller's cancellation and under its own bound. A revocation ended by the bound SHALL be reported as a failed revocation.

#### Scenario: Caller hangs up after the commit
- **WHEN** the service is configured with a session revoker and the caller's context is cancelled after the store commits the rename of `ada`, before the revoker runs
- **THEN** the revoker runs on a context that is not cancelled and carries a deadline, and none of `ada`'s sessions loads after the call returns

#### Scenario: Revoker never returns
- **WHEN** the configured session revoker blocks until its context ends, after `ada` is renamed
- **THEN** the call returns within the revocation bound with `ada` as `ada.lovelace` and an error matching the sessions-not-revoked error and the deadline-exceeded error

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
The service SHALL count the live users that match a filter's search, active, role and attribute criteria, by the same rules as listing. A filter's page size, offset and cursor SHALL NOT affect the count. Deleted users SHALL NOT be counted.

#### Scenario: Count beside a page
- **WHEN** 999 live users match a search and the list is asked for offset 0 with a page size of 10
- **THEN** the page holds 10 users and the count of the same filter is 999

#### Scenario: Deleted users are not counted
- **WHEN** 3 users match a search and one of them is soft-deleted
- **THEN** the count is 2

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
While a reservation is live, every user store write that would give the username to a user other than the one who released it SHALL fail with the already-exists error for the username and write nothing: a creation, a rename and an import. The user who released it SHALL be able to take it back, which ends the reservation. A reservation SHALL be live only while its end is after the store's current time. Usernames SHALL be compared exactly, as for every other username rule.

#### Scenario: Another user renamed onto it
- **WHEN** `ada` was renamed to `ada.lovelace` under a one-hour reservation, and `bob` is renamed to `ada` within the hour
- **THEN** the rename fails with the already-exists error for the username and `bob` keeps his username

#### Scenario: The releaser takes it back
- **WHEN** `ada` was renamed to `ada.lovelace` under a one-hour reservation, and she is renamed back to `ada` within the hour
- **THEN** the rename succeeds, and the username `ada` is no longer reserved

#### Scenario: Import of another identifier
- **WHEN** `ada` was renamed under a live reservation, and another identifier is imported with the username `ada`
- **THEN** the import fails with the already-exists error for the username and writes nothing

#### Scenario: Expired reservation
- **WHEN** the reservation of `ada` ended one second ago by the store's clock, and a user is created with the username `ada`
- **THEN** the creation succeeds

#### Scenario: Case differs
- **WHEN** `ada` is reserved, and a user is created with the username `Ada`
- **THEN** the creation succeeds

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
