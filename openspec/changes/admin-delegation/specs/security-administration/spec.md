# Spec Delta

## RENAMED Requirements

- FROM: `### Requirement: Only an actor whose active role is a super role administers under the guards`
- TO: `### Requirement: Under the guards a super actor administers, and other actors only under delegation`

## MODIFIED Requirements

### Requirement: The actor's role is matched exactly and read as stored
Under the guards, the actor's active role SHALL be matched to a stored role only by an exactly equal name; a name that differs in letter case or surrounding whitespace SHALL NOT match. A storage failure while reading the role SHALL fail the change with that failure, matching no administration reason, and SHALL change nothing.

#### Scenario: Look-alike role
- **WHEN** delegation is off, roles `ops`, a super role, and `OPS`, which is not, both exist, and an actor whose active role is `OPS` deactivates `carol`
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Unknown role
- **WHEN** delegation is off and an actor whose active role names a role that is not stored deactivates `carol`
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Storage failure while reading the role
- **WHEN** the store's connection fails while the actor's role is read for `root`'s deactivation of `carol`
- **THEN** the call fails with a storage error that matches no administration reason, and `carol` stays active

#### Scenario: Look-alike role under delegation
- **WHEN** delegation is on, roles `ops`, a super role, and `OPS`, which grants nothing, both exist, and an actor whose active role is `OPS` deactivates `carol`
- **THEN** the call fails with the escalation reason naming `privilege`

### Requirement: Under the guards a super actor administers, and other actors only under delegation
Under the guards, a change SHALL be refused with the escalation reason naming `super-actor` unless the actor's principal has an active role whose name is not blank after trimming, and the role of that name is stored with the super flag at the time of the change. Other roles the actor holds SHALL NOT count. The rule SHALL be judged before the change's existence and version checks, including any read of the target the service makes before writing. With delegation on, a change to users, roles, grants or assignments by an actor whose active role is not super SHALL instead be judged by the delegation rules, and a change to groups or organizations, or an import, SHALL still need a super actor.

#### Scenario: Super administrator
- **WHEN** `root`'s active role is the super role `ops` and `root` deactivates `carol`
- **THEN** the deactivation succeeds

#### Scenario: Dormant super role does not count
- **WHEN** delegation is off, `ed`'s active role is `help-desk`, which is not super, and he also holds a non-primary assignment of `ops`, and he deactivates `carol`
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Switched to the super role
- **WHEN** roles are switchable, `ed` switched his session to `ops`, and he deactivates `carol`
- **THEN** the deactivation succeeds

#### Scenario: Demoted during the request
- **WHEN** delegation is off, `ann` holds super role `sec`, and she clears the super flag of `ops` after `root`'s request began and before his update of `carol`
- **THEN** `root`'s update fails with the escalation reason naming `super-actor`

#### Scenario: No active role
- **WHEN** delegation is off and a principal with no active role deactivates `carol`
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Unknown user
- **WHEN** delegation is off and an actor whose active role is not super deactivates an identifier no user has
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Audited service call
- **WHEN** delegation is off, the user service records audit entries, and an actor whose active role is not super deactivates an identifier no user has, or a user with a stale version
- **THEN** both calls fail with the escalation reason naming `super-actor`

#### Scenario: Delegated administrator
- **WHEN** delegation is on, `ed`'s active role `help-desk` grants user write at all scope, and he deactivates `carol`, who holds no privilege
- **THEN** the deactivation succeeds

#### Scenario: Delegated actor without the privilege on an unknown user
- **WHEN** delegation is on and an actor whose active role grants only user read deactivates an identifier no user has
- **THEN** the call fails with the escalation reason naming `privilege`

#### Scenario: Groups stay super-only under delegation
- **WHEN** delegation is on and `ed`, whose active role is not super, renames organization `acme`
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Imports stay super-only under delegation
- **WHEN** delegation is on and `ed`, whose active role is not super and grants user write, imports a record
- **THEN** the call fails with the escalation reason naming `super-actor`

### Requirement: Reads, maintenance, sign-in writes and system actors are outside the super-actor and own-record rules
Under the guards, reads, the purge of ended username reservations, writes through the identity port, and calls made under a system actor SHALL NOT be judged by the super-actor and own-record rules. The protection of the last super-role holder SHALL still apply to them. With delegation on, a principal's read of users, assignments or roles, when the actor's active role is not super, SHALL be judged by the privilege rule and, for users and assignments, by the organization-scope rule; a role's user count SHALL count only the users the actor may read.

#### Scenario: Reads not judged
- **WHEN** the guards are on, delegation is off, and `alice` lists users
- **THEN** the list is returned

#### Scenario: Sign-in writes not judged
- **WHEN** the guards are on and `alice`, whose active role is not super, signs in and her password hash is upgraded through the identity port
- **THEN** the upgrade is stored

#### Scenario: System actor
- **WHEN** the guards are on and an import runs under a system actor
- **THEN** the import succeeds without the super-actor or own-record rule being applied

#### Scenario: Delegated read without the read privilege
- **WHEN** delegation is on and `alice`, whose active role is not super and grants no user read, lists users
- **THEN** the call fails with the escalation reason naming `privilege`

#### Scenario: Role user counts follow the user read scope
- **WHEN** delegation is on and `dana`, holding role read at all scope and user read at own scope in `acme`, lists roles, and `editor` is held by two users of `acme` and three of `globex`
- **THEN** `editor`'s user count is two

#### Scenario: Super actor reads under delegation
- **WHEN** delegation is on and `root`, whose active role is super, lists users
- **THEN** every live user is listed, whatever their organization

### Requirement: A target can be checked without a change
The user service SHALL offer a check that, for one user, applies the super-actor rule, then existence, then the own-record rule, without changing anything, returning the same reasons a guarded change would. With delegation on, an actor whose active role is not super SHALL instead be checked by the privilege rule for user write, then the no-organization, organization-scope, own-record and target rules, in that order. The service SHALL also offer the same check for a named administration call, judging that call's privilege in place of user write and, for a call that hands over the account, the validity rule before the target rule. A held failure to decide the actor's organizations SHALL be raised before the organization-scope rule. Under a system actor it SHALL check existence only; with no actor it SHALL fail with the no-actor reason. Without the guards it SHALL succeed. Constructing the user service over a store that reports the guards on but cannot perform the check SHALL fail with a configuration error.

#### Scenario: Non-super actor
- **WHEN** under the guards, delegation off, `alice`, whose active role is not super, checks `bob`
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

#### Scenario: Delegated actor checks a stronger user
- **WHEN** delegation is on and `alice`, holding user write, checks `bob`, who holds payment approval
- **THEN** the check fails with the escalation reason naming `target`

#### Scenario: Delegated actor checks a user of another organization
- **WHEN** delegation is on and `dana`, holding user write at own scope in `acme`, checks `gus` of `globex`
- **THEN** the check fails with the not-found reason, as for an unknown identifier

#### Scenario: Read privilege is not enough for the plain check
- **WHEN** delegation is on and `ann`, holding only user read, checks `carol`, who holds no privilege
- **THEN** the check fails with the escalation reason naming `privilege`

#### Scenario: Check for a named call
- **WHEN** delegation is on and `hal`, holding only user reset-password, checks `carol` for the reset-password call
- **THEN** the check succeeds

### Requirement: The services report how they are guarded
Each administration service SHALL report whether its store judges changes with the write guards, whether delegation is on, and which privileges it protects as last holders. The user service SHALL also report whether it revokes sessions and provider grants on deactivation, deletion and password set. A store that cannot report SHALL be reported as unguarded and without delegation.

#### Scenario: Guarded store
- **WHEN** the identity store has the guards on and protects `settings/roles/update`
- **THEN** the services report the guards on and that one protected privilege

#### Scenario: Consumer store without the report
- **WHEN** the services run over a consumer store that does not report
- **THEN** they report the guards off, delegation off and no protected privilege

#### Scenario: Delegation reported
- **WHEN** the identity store has the guards and delegation on
- **THEN** the services report delegation on

### Requirement: Write guards judge administrative changes made under a principal when the consumer opts in
A consumer SHALL be able to turn on write guards for the identity store. When on, every write of the administration store ports made under a signed-in principal SHALL be judged by the guard rules before it takes effect, and a refused change SHALL change nothing. By default no change SHALL be judged.

#### Scenario: Default judges nothing
- **WHEN** the guards are off and `alice`, whose active role is not super, deactivates `bob`
- **THEN** the deactivation succeeds

#### Scenario: Guarded refusal changes nothing
- **WHEN** the guards are on, delegation is off, and the same deactivation is attempted
- **THEN** the call fails with the escalation reason naming `super-actor`, `bob` is still active, and no event is emitted

#### Scenario: Delegated refusal changes nothing
- **WHEN** the guards and delegation are on, `alice` holds user write, and she deactivates `bob`, who holds payment approval
- **THEN** the call fails with the escalation reason naming `target`, `bob` is still active, and no change event is emitted

### Requirement: No administrative change to one's own record or assignments
Under the guards, an update, password set, activation change, deletion, assignment change or import whose target is the actor SHALL be refused with the escalation reason naming `self`, after the super-actor rule and before any existence or version check, the service's own reads included. Under delegation, for an actor whose active role is not super, it SHALL be judged after the privilege, no-organization and organization-scope rules instead of the super-actor rule. A password set refused before it reaches the store SHALL hash nothing and record nothing in the password history.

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
- **WHEN** delegation is off and `alice`, whose active role is not super, updates her own email
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Own role
- **WHEN** `root` updates the description of `ops`, the role he holds
- **THEN** the update succeeds

#### Scenario: Delegated actor's own record
- **WHEN** delegation is on and `dana`, holding user write at own scope in `acme`, of which she is a member, updates her own email
- **THEN** the call fails with the escalation reason naming `self`

#### Scenario: Own record outside the actor's organizations
- **WHEN** delegation is on and `dana`, whose organizations decided by the consumer exclude her own, updates her own email
- **THEN** the call fails with the not-found reason

### Requirement: Every administrative change emits an event
Each change a service makes SHALL emit one event naming the actor, the target and the names of the fields that changed, after the change commits. A refused or failed call, and a call that wrote nothing, SHALL emit no change event; with delegation on, a refused call SHALL instead emit the change-refused event as specified for it. A call that wrote only a new version SHALL emit its event with no changed field. A call whose change committed SHALL emit its event even when a step after the commit fails. An event SHALL never carry a password, a hash or an attribute value.

#### Scenario: Update event
- **WHEN** an administrator changes `ada`'s email
- **THEN** one user-updated event names the administrator, `ada`'s identifier and the field `email`, and not the address

#### Scenario: Committed change with a failed follow-up
- **WHEN** a rename of `ada` commits and the configured session revoker then fails
- **THEN** one user-updated event names the field `username`, and the call returns the sessions-not-revoked error

#### Scenario: Delegated refusal emits no change event
- **WHEN** delegation is on and `ed`'s deactivation of `bob` is refused with `target`
- **THEN** no user-archived event is emitted, and one change-refused event is

## ADDED Requirements

### Requirement: Delegated administration is an opt-in on top of the write guards
A consumer SHALL be able to turn on delegation for a guarded identity store. Without it, the guards SHALL admit only super actors, as specified for them. Delegation without the write guards SHALL fail construction with a configuration error.

#### Scenario: Default
- **WHEN** the guards are on, delegation is off, and an actor whose active role grants user write but is not super deactivates a user
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Delegation without the guards
- **WHEN** an identity store is built with delegation and without the write guards
- **THEN** construction fails with a configuration error

#### Scenario: Delegating store without the delegated checks
- **WHEN** the user service is built over a store that reports delegation on and does not offer the delegated checks
- **THEN** construction fails with a configuration error

### Requirement: A delegated actor holds what their active role grants, as stored
Under delegation, an actor whose active role is not super SHALL hold the privileges, with their scopes, that the stored role named exactly by the active role grants at the time of the change. An actor whose role is not stored SHALL hold nothing. Other roles SHALL NOT count. A refused grant, or a scope the library does not define, SHALL NOT be held. Names SHALL be compared as the default authorizer compares them.

#### Scenario: Dormant role does not count
- **WHEN** `ed`'s active role is `help-desk` and he also holds a non-primary assignment of `finance-admin`, and he assigns `finance` to `carol`
- **THEN** the call fails with the escalation reason naming `grants`

#### Scenario: Switched role counts
- **WHEN** roles are switchable, `ed` switched his session to `finance-admin`, which grants assignment write and every privilege of `finance`, and he assigns `finance` to `carol`
- **THEN** the assignment succeeds

#### Scenario: Refused grant is not held
- **WHEN** `ed`'s active role stores user write as refused, and he deactivates `carol`
- **THEN** the call fails with the escalation reason naming `privilege`

#### Scenario: Grants read at the time of the change
- **WHEN** `ed`'s active role lost user write a moment before his update of `carol` began
- **THEN** the update fails with the escalation reason naming `privilege`

### Requirement: A delegated actor still holds their active role at the time of the change
Under delegation, an actor whose active role is not super SHALL hold nothing unless, at the time of the change, they are active and not deleted and have an assignment of that role in force; that assignment's end date SHALL be the actor's validity end.

#### Scenario: Assignment removed during the session
- **WHEN** `root` removed `ed`'s assignment of `help-desk` after `ed` signed in, and `ed` then deactivates `carol`
- **THEN** the call fails with the escalation reason naming `privilege`

#### Scenario: Deactivated or deleted actor
- **WHEN** `root` deactivated, or deleted, `ed` after `ed` signed in, and `ed`'s session still deactivates `carol`
- **THEN** the call fails with the escalation reason naming `privilege`

#### Scenario: Assignment ended during the session
- **WHEN** `ed`'s assignment of `help-desk` ended at noon, after he signed in, and he deactivates `carol` at one o'clock
- **THEN** the call fails with the escalation reason naming `privilege`

#### Scenario: Assignment shortened during the session
- **WHEN** `root` shortened `tim`'s assignment of his active role to end on 2027-01-15, and `tim` then assigns a role ending on 2027-01-31
- **THEN** the call fails with the escalation reason naming `validity`

### Requirement: The administration privilege of each call is checked under delegation
Under delegation, a call by an actor whose active role is not super SHALL be refused with the escalation reason naming `privilege` unless the actor holds the administration privilege the call maps to, at either scope; a call that needs it at all scope SHALL be judged on that by the tenant and move rules. The administration resources SHALL be named in group `scrty` as `admin.users`, `admin.roles`, `admin.assignments` and `admin.sessions`.

#### Scenario: No user write
- **WHEN** an actor holding only user read deactivates a user
- **THEN** the call fails with the escalation reason naming `privilege`

#### Scenario: Write without read
- **WHEN** the user service records audit entries, and `ed`, whose active role grants user write but not user read, sets the password of and then deactivates `carol`, who holds no privilege
- **THEN** both calls succeed

#### Scenario: A consumer port's read is judged as itself
- **WHEN** `ed`, whose active role grants user write only, sets `carol`'s password, and the audit sink reads the assignments of `dave` through the same context
- **THEN** that read fails with the escalation reason naming `privilege`

#### Scenario: Super actor needs no administration grant
- **WHEN** `root`'s active role is super and grants nothing explicitly, and he deactivates `carol`
- **THEN** the deactivation succeeds

### Requirement: A delegated administrator acts only on users weaker than themselves
Under delegation, an update, password set, activation change, deletion or assignment change of a user SHALL be refused with the escalation reason naming `target` unless every privilege the target holds through any assignment that has not ended, started or not, primary or not, and whether the user is active or not, is held by the actor at the same or a wider scope.

#### Scenario: Stronger target
- **WHEN** `alice` holds user write only and updates the email of `bob`, who holds payment approval
- **THEN** the call fails with the escalation reason naming `target` and `bob`'s email is unchanged

#### Scenario: Weaker target
- **WHEN** `alice` holds user write and updates `carol`, who holds no privilege
- **THEN** the update succeeds

#### Scenario: Dormant stronger role of the target
- **WHEN** `dave`'s primary role grants nothing but he holds a non-primary assignment granting payment approval, and `alice` deactivates him
- **THEN** the call fails with the escalation reason naming `target`

#### Scenario: Wider scope required
- **WHEN** the actor holds report reading at own scope and the target holds it at all scope
- **THEN** any change to the target fails with the escalation reason naming `target`

#### Scenario: Ended assignment not counted
- **WHEN** `dave`'s only stronger assignment ended yesterday, and `alice` deactivates him
- **THEN** the deactivation succeeds

### Requirement: Only a super actor acts on administrators and super-role holders
Under delegation, a change that the target rule judges SHALL be refused with the escalation reason naming `target`, when the actor's active role is not super, if the target holds a super role or any `scrty` administration privilege through an assignment that has not ended, started or not, whether the user is active or not.

#### Scenario: Super target
- **WHEN** a delegated actor holding every other privilege deactivates a holder of a non-primary super-role assignment
- **THEN** the call fails with the escalation reason naming `target`

#### Scenario: Future assignment counted
- **WHEN** `carol`'s assignment of the super role `ops` starts tomorrow, and `alice` sets her password today
- **THEN** the call fails with the escalation reason naming `target`

#### Scenario: Inactive super holder
- **WHEN** `root2` holds the super role `ops` and is deactivated, and `alice` sets his password or reactivates him
- **THEN** the call fails with the escalation reason naming `target`

#### Scenario: Another administrator
- **WHEN** `dana` and `rae` hold the same role, which grants user write at own scope in `acme`, and `dana` sets `rae`'s password
- **THEN** the call fails with the escalation reason naming `target`

### Requirement: Only a super actor appoints administrators
Under delegation, assigning or marking primary a role that grants any `scrty` administration privilege SHALL be refused with the escalation reason naming `grants` when the actor's active role is not super, even when the actor holds every privilege the role grants.

#### Scenario: Delegated actor assigns their own role
- **WHEN** `ed`, whose active role `help-desk` grants user write and assignment write at all scope, assigns `help-desk` to `carol`, who holds no privilege
- **THEN** the call fails with the escalation reason naming `grants`

#### Scenario: Super actor appoints an administrator
- **WHEN** `root`, whose active role is super, assigns `help-desk` to `carol`
- **THEN** the assignment succeeds

### Requirement: A delegated administrator grants only what they hold
Under delegation, assigning a role, marking it primary, or replacing a role's grants SHALL be refused with the escalation reason naming `grants` unless the actor holds every privilege the role grants after the change, at the same or a wider scope. A grant replacement or a forced role deletion SHALL also be refused with `grants` when the role has a holder and either a holder holds a privilege the actor lacks, or the role grants a `scrty` administration privilege before or after the change.

#### Scenario: Assigning a stronger role
- **WHEN** `alice` holds user write and assignment write and assigns `finance` to `carol`
- **THEN** the call fails with the escalation reason naming `grants`

#### Scenario: Replacing grants beyond the actor
- **WHEN** `alice` holds role write at all scope and adds payment approval to the `editor` role
- **THEN** the call fails with the escalation reason naming `grants` and the role's grants are unchanged

#### Scenario: Weakening a stronger holder's role
- **WHEN** `alice` holds role write at all scope and every privilege of `editor`, and removes a grant from `editor`, which `bob`, who also holds payment approval, holds
- **THEN** the call fails with the escalation reason naming `grants` and the role's grants are unchanged

#### Scenario: Demoting peer administrators through their role
- **WHEN** `alice` holds role write at all scope and every privilege of `org-admin`, which grants user write and is held by `dana`, and she removes user write from `org-admin`
- **THEN** the call fails with the escalation reason naming `grants`

#### Scenario: Within the actor's privileges
- **WHEN** `alice` holds assignment write and report reading, and assigns `reader`, which grants only report reading, to `carol`
- **THEN** the assignment succeeds

### Requirement: Only a super actor grants a super role
Under delegation, any write to a role that is a super role before or after the write, whether it sets or clears the flag, changes its other fields or grants, or deletes it, and assigning or marking primary a super role, SHALL be refused with the escalation reason naming `super-role` when the actor's active role is not super.

#### Scenario: Setting the super flag
- **WHEN** a delegated actor holding role write at all scope sets the super flag of `ops`
- **THEN** the call fails with the escalation reason naming `super-role`

#### Scenario: Clearing the super flag
- **WHEN** a delegated actor holding role write at all scope clears the super flag of `ops`
- **THEN** the call fails with the escalation reason naming `super-role` and `ops` stays super

#### Scenario: Describing a super role
- **WHEN** a delegated actor holding role write at all scope changes the description of `ops`
- **THEN** the call fails with the escalation reason naming `super-role`

#### Scenario: Assigning a super role
- **WHEN** a delegated actor holding assignment write assigns `ops`, a super role, to `carol`
- **THEN** the call fails with the escalation reason naming `super-role`

### Requirement: A delegated assignment ends no later than the actor's own role
Under delegation, an assignment SHALL be refused with the escalation reason naming `validity` when the actor's active role has an end date and the assignment has none or ends later.

#### Scenario: Open-ended grant by a temporary administrator
- **WHEN** `tim`'s active role ends on 2027-01-31 and he assigns a role with no end date
- **THEN** the call fails with the escalation reason naming `validity`

#### Scenario: Within the actor's window
- **WHEN** `tim` assigns the role ending on 2027-01-15
- **THEN** the assignment succeeds

### Requirement: Organization administrators neither write roles nor assign instance-wide ones
Under delegation, a role or grant write by an actor whose role administration privilege is only at own scope, and an assignment by an own-scoped actor of a role granting anything at all scope, SHALL be refused with the escalation reason naming `tenant`.

#### Scenario: Own-scoped role write
- **WHEN** `dana` holds role write at own scope and changes the `editor` role's description
- **THEN** the call fails with the escalation reason naming `tenant`

#### Scenario: Instance-wide role assigned by an organization administrator
- **WHEN** `dana` holds assignment write at own scope and assigns a role granting report reading at all scope
- **THEN** the call fails with the escalation reason naming `tenant`

### Requirement: An organization administrator stays within their organizations
Under delegation, an actor whose administration privilege for the call is only at own scope SHALL read and change only users whose organization is in the actor's organizations, judged before and after the change; any other user SHALL be not found, as an unknown identifier is. Lists, counts and role user counts SHALL include only those users, and a list filtered to another organization SHALL be empty.

#### Scenario: User of another organization
- **WHEN** `dana` holds user write at own scope in `acme` and reads or updates `gus` of `globex`
- **THEN** the call fails with the not-found reason, as for an unknown identifier

#### Scenario: Lists are confined
- **WHEN** `dana` lists users filtered to organization `globex`
- **THEN** the list is empty and the count is zero

#### Scenario: Assignments of another organization's user
- **WHEN** `dana` holds assignment read at own scope in `acme` and lists the assignments of `gus` of `globex`
- **THEN** the call fails with the not-found reason, as for an unknown identifier

#### Scenario: User with no organization
- **WHEN** `dana` holds user write at own scope in `acme` and deactivates `nia`, who belongs to no organization
- **THEN** the call fails with the not-found reason

#### Scenario: Change that leaves the organizations is undone
- **WHEN** `dana` holds user write at own scope in `acme` and user move at all scope, and moves `carol` to `globex`
- **THEN** the call fails with the not-found reason and `carol` stays in `acme`

### Requirement: A user created by an organization administrator is placed in one of their organizations
Under delegation, a user created by an own-scoped actor SHALL be placed in the organization the create names when it is one of the actor's organizations, and in the actor's only organization when the create names none. A create naming another organization, or naming none when the actor has several, SHALL be refused with the escalation reason naming `organization`.

#### Scenario: Create in another organization
- **WHEN** `dana`, of `acme` only, creates a user naming organization `globex`
- **THEN** the call fails with the escalation reason naming `organization`

#### Scenario: Create with no organization named
- **WHEN** `dana`, of `acme` only, creates a user naming no organization
- **THEN** the user is created in `acme`

#### Scenario: Several organizations, none named
- **WHEN** `rae`'s organizations are `acme` and `initech`, and she creates a user naming none
- **THEN** the call fails with the escalation reason naming `organization`

### Requirement: An organization administrator with no organization is refused
Under delegation, any call by an own-scoped actor whose organizations are empty SHALL be refused with the escalation reason naming `no-organization`, lists and counts included.

#### Scenario: No organization
- **WHEN** an actor with own-scoped user read has no organization and lists users
- **THEN** the call fails with the escalation reason naming `no-organization`

### Requirement: Moving a user between organizations needs the move privilege at all scope
Under delegation, a change of a user's organization, clearing it included, SHALL be refused with the escalation reason naming `move` unless the actor holds user move at all scope.

#### Scenario: Organization administrator moves a user
- **WHEN** `dana` holds user write at own scope and changes `carol`'s organization to `globex`
- **THEN** the call fails with the escalation reason naming `move` and `carol` stays in `acme`

#### Scenario: Clearing the organization
- **WHEN** `dana` holds user write at own scope and clears `carol`'s organization
- **THEN** the call fails with the escalation reason naming `move` and `carol` stays in `acme`

#### Scenario: Instance administrator moves a user
- **WHEN** an actor holding user write and user move at all scope moves `carol`, who holds no privilege, to `globex`
- **THEN** the move succeeds

### Requirement: An organization administrator's organizations are replaceable
Under delegation, an own-scoped actor's organizations SHALL by default be the one organization stored for the actor at the time of the change, or none. A consumer SHALL be able to supply instead how they are decided, as a set, once per call by any principal and before the change.

#### Scenario: Default
- **WHEN** delegation is on with no consumer hook, and `dana` is stored in organization `acme`
- **THEN** `dana`'s organizations are `acme` alone

#### Scenario: Actor moved during the session
- **WHEN** `root` moved `dana` from `acme` to `globex` after she signed in, and her session then updates `carol` of `acme`
- **THEN** the call fails with the not-found reason

#### Scenario: Consumer set
- **WHEN** the consumer decides that `rae`'s organizations are `acme` and `initech`, and `rae` lists users
- **THEN** exactly the live users of `acme` and `initech` are listed

#### Scenario: Empty set
- **WHEN** the consumer's hook decides no organization for `rae` and she lists users
- **THEN** the call fails with the escalation reason naming `no-organization`

### Requirement: A failure to decide the organizations stops only own-scoped calls
Under delegation, a failure to decide an actor's organizations, or a set beyond the documented bound, SHALL fail a call by an own-scoped actor without changing anything, matching no administration reason, and SHALL NOT affect a super or all-scoped actor. A cancelled call SHALL fail with its cancellation.

#### Scenario: Consumer hook fails
- **WHEN** the consumer's hook fails while `rae` deactivates `carol`
- **THEN** the call fails with an error that matches no administration reason, and `carol` stays active

#### Scenario: Hook failure while counting role holders
- **WHEN** the consumer's hook fails while `dana`, holding role read at all scope and user read at own scope, lists roles
- **THEN** the call fails with an error that matches no administration reason

#### Scenario: Hook failure does not stop a super actor
- **WHEN** the consumer's hook fails while `root`, whose active role is super, deactivates `carol`
- **THEN** the deactivation succeeds

#### Scenario: Cancelled while deciding
- **WHEN** `rae`'s request is cancelled while the consumer's hook runs
- **THEN** the call fails with the cancellation and changes nothing

### Requirement: A temporary administrator does not take over a longer-lived account
Under delegation, a password set, a username or email change, a reactivation, or a password-reset trigger SHALL be refused with the escalation reason naming `validity` when the target holds an assignment that has not ended and that ends later than the actor's own assignment, or never ends while the actor's does.

#### Scenario: Temporary administrator resets a permanent user
- **WHEN** `tim`'s assignment of `help-desk` ends on 2027-01-31, and he sets the password of `carol`, whose `reader` assignment never ends
- **THEN** the call fails with the escalation reason naming `validity`

#### Scenario: Ordinary edit allowed
- **WHEN** `tim` changes `carol`'s display name, or deactivates her
- **THEN** the call succeeds

#### Scenario: Shorter-lived target
- **WHEN** `tim` sets the password of `cy`, whose only assignment ends on 2027-01-15
- **THEN** the call succeeds

### Requirement: A change under the guards records the basis it was made on
With delegation on, every change event and audit record of a change made under a principal SHALL carry the actor's active role and the scope the change was made at, super, all or own; a change made under a system actor, or with delegation off, SHALL carry neither.

#### Scenario: Delegated change
- **WHEN** delegation is on and `dana`, whose active role `org-admin` grants user write at own scope, deactivates `carol`
- **THEN** the user-deactivated event and the audit record name `org-admin` and own scope

#### Scenario: Super change
- **WHEN** delegation is on and `root`, whose active role is super, deactivates `carol`
- **THEN** the event names `root`'s role and super scope

#### Scenario: Delegation off
- **WHEN** the guards are on, delegation is off, and `root` deactivates `carol`
- **THEN** the event carries no role and no scope, as today

### Requirement: A refused administrative call is recorded
With delegation on, a write refused by an escalation rule SHALL emit a change-refused event naming the actor, their active role and scope, the target identifier, the call and the rule, and never a value. A refused read or check, a call answered as not found, and any call with delegation off SHALL NOT emit it.

#### Scenario: In-process refusal
- **WHEN** delegation is on and `ed`, holding user write, sets the password of `bob`, who holds payment approval, through the user service directly
- **THEN** one change-refused event names `ed`, `bob`'s identifier, the password-set call and `target`

#### Scenario: Refused read not recorded
- **WHEN** delegation is on and `ed`, who holds no user read, lists users
- **THEN** the call fails with the escalation reason naming `privilege` and no change-refused event is emitted

#### Scenario: Out-of-scope miss not recorded
- **WHEN** `dana` of `acme` updates `gus` of `globex`
- **THEN** no change-refused event is emitted

