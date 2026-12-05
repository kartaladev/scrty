# Spec Delta

## MODIFIED Requirements

### Requirement: Administration errors carry one reason each
Every administration failure the application can act on SHALL be identifiable by exactly one reason: not found, already exists (naming the field), still assigned, stale update, unknown privilege, invalid input, no actor, sessions not revoked (for a committed rename, deactivation, deletion or administrator's password set whose opted-in session or grant revocation failed), last holder (for a change refused by last-holder protection), or escalation (for a change refused by the write guards, naming the rule). A storage failure SHALL match none of them. Error text SHALL NOT contain a username, email, attribute value or password hash.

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

#### Scenario: Escalation
- **WHEN** the write guards refuse `alice`'s update of `bob` because `bob` holds a privilege `alice` lacks
- **THEN** the error matches the escalation reason and no other, names the rule `target`, and contains neither `alice` nor `bob`

## ADDED Requirements

### Requirement: Write guards judge administrative changes made under a principal when the consumer opts in
A consumer SHALL be able to turn on write guards for the identity store. When on, every administrative read and write made under a signed-in principal SHALL be judged by the guard rules before it takes effect, and a refused change SHALL change nothing. By default no change SHALL be judged. A call made under a system actor SHALL NOT be judged.

#### Scenario: Default judges nothing
- **WHEN** the guards are off and `alice`, holding only user write, deactivates `bob`, who holds payment approval
- **THEN** the deactivation succeeds

#### Scenario: Guarded refusal changes nothing
- **WHEN** the guards are on and the same deactivation is attempted
- **THEN** the call fails with the escalation reason naming `target`, `bob` is still active, and no event is emitted

#### Scenario: System actor
- **WHEN** the guards are on and an import runs under a system actor
- **THEN** no guard rule is applied

### Requirement: The actor holds what the role the request is authorized under grants
Under the guards, the actor SHALL hold the privileges, with their scopes, that their principal's active role grants as stored at the time of the change. A super active role SHALL hold every privilege at all scope; an actor with no active role SHALL hold nothing. Other roles the actor holds SHALL NOT count.

#### Scenario: Dormant role does not count
- **WHEN** `ed`'s active role is `help-desk` and he also holds a non-primary `super` assignment, and he assigns the `finance` role to `carol`
- **THEN** the call fails with the escalation reason naming `grants`

#### Scenario: Switched role counts
- **WHEN** roles are switchable, `ed` switched his session to `finance-admin`, which grants every privilege of `finance`, and he assigns `finance` to `carol`
- **THEN** the assignment succeeds

#### Scenario: Grants read at the time of the change
- **WHEN** `ed`'s active role lost user write a moment before his update of `carol` began
- **THEN** the update fails with the escalation reason naming `privilege`

### Requirement: An administrator acts only on users weaker than themselves
Under the guards, an update, password set, activation change, deletion or assignment change of a user SHALL be refused with the escalation reason naming `target` unless every privilege the target holds through any assignment in force is held by the actor at the same or a wider scope. A target holding a super role SHALL be acted on only by an actor whose active role is super.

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
- **THEN** any guarded change to the target fails with the escalation reason naming `target`

#### Scenario: Super target
- **WHEN** a non-super actor holding every other privilege deactivates a super-role holder
- **THEN** the call fails with the escalation reason naming `target`

### Requirement: An administrator grants only what they hold
Under the guards, assigning a role, marking it primary, or replacing a role's grants SHALL be refused with the escalation reason naming `grants` unless the actor holds every privilege the role grants after the change at the same or a wider scope; a grant replacement SHALL also be refused when a current holder of the role would then hold a privilege the actor lacks. Granting, setting or assigning a super role SHALL need a super active role (`super-role`).

#### Scenario: Assigning a stronger role
- **WHEN** `alice` holds user write and assignment write and assigns `finance` to `carol`
- **THEN** the call fails with the escalation reason naming `grants`

#### Scenario: Replacing grants beyond the actor
- **WHEN** `alice` holds role write and adds payment approval to the `editor` role
- **THEN** the call fails with the escalation reason naming `grants` and the role's grants are unchanged

#### Scenario: Setting the super flag
- **WHEN** a non-super actor holding role write sets the super flag of `ops`
- **THEN** the call fails with the escalation reason naming `super-role`

### Requirement: A granted assignment ends no later than the actor's own role
Under the guards, an assignment SHALL be refused with the escalation reason naming `validity` when the actor's active role has an end date and the assignment has none or ends later.

#### Scenario: Open-ended grant by a temporary administrator
- **WHEN** `tim`'s active role ends on 2027-01-31 and he assigns a role with no end date
- **THEN** the call fails with the escalation reason naming `validity`

#### Scenario: Within the actor's window
- **WHEN** `tim` assigns the role ending on 2027-01-15
- **THEN** the assignment succeeds

### Requirement: No administrative change to one's own record or assignments
Under the guards, an update, password set, activation change, deletion or assignment change whose target is the actor SHALL be refused with the escalation reason naming `self`.

#### Scenario: Own email
- **WHEN** `alice` updates her own email through the administration service under the guards
- **THEN** the call fails with the escalation reason naming `self`

### Requirement: An organization administrator stays within their organization
Under the guards, an actor whose administration privilege for the call is only at own scope SHALL read and change only users of their own organization, judged before and after the change; any other user SHALL be not found. A user created by such an actor SHALL be placed in the actor's organization. An actor with no organization SHALL be refused with the escalation reason naming `no-organization`.

#### Scenario: User of another organization
- **WHEN** `dana` holds user write at own scope in `acme` and reads or updates `gus` of `globex`
- **THEN** the call fails with the not-found reason, as for an unknown identifier

#### Scenario: Lists are confined
- **WHEN** `dana` lists users filtered to organization `globex`
- **THEN** the list is empty and the count is zero

#### Scenario: Create in another organization
- **WHEN** `dana` creates a user naming organization `globex`
- **THEN** the call fails with the escalation reason naming `organization`

#### Scenario: Create with no organization named
- **WHEN** `dana` creates a user naming no organization
- **THEN** the user is created in `acme`

#### Scenario: No organization
- **WHEN** an actor with own-scoped user read has no organization and lists users
- **THEN** the call fails with the escalation reason naming `no-organization`

### Requirement: Moving a user between organizations needs the move privilege at all scope
Under the guards, a change of a user's organization SHALL be refused with the escalation reason naming `move` unless the actor holds user move at all scope. A change whose result lies outside an own-scoped actor's organization SHALL be undone and the call SHALL fail with the not-found reason.

#### Scenario: Organization administrator moves a user
- **WHEN** `dana` holds user write at own scope and changes `carol`'s organization to `globex`
- **THEN** the call fails with the escalation reason naming `move` and `carol` stays in `acme`

#### Scenario: Instance administrator moves a user
- **WHEN** an actor holding user write and user move at all scope moves `carol` to `globex`
- **THEN** the move succeeds

### Requirement: Organization administrators neither write roles nor assign instance-wide ones
Under the guards, a role write by an actor whose role administration privilege is only at own scope, and an assignment by an own-scoped actor of a role granting anything at all scope, SHALL be refused with the escalation reason naming `tenant`.

#### Scenario: Own-scoped role write
- **WHEN** `dana` holds role write at own scope and changes the `editor` role's description
- **THEN** the call fails with the escalation reason naming `tenant`

#### Scenario: Instance-wide role assigned by an organization administrator
- **WHEN** `dana` assigns a role granting report reading at all scope
- **THEN** the call fails with the escalation reason naming `tenant`

### Requirement: The administration privilege of each call is checked again under the guards
Under the guards, a call whose actor does not hold the scrty administration privilege the call maps to SHALL be refused with the escalation reason naming `privilege`. The administration resources SHALL be named in group `scrty` as `admin.users`, `admin.roles`, `admin.assignments` and `admin.sessions`.

#### Scenario: No user write
- **WHEN** an actor holding only user read deactivates a user
- **THEN** the call fails with the escalation reason naming `privilege`

### Requirement: A target can be checked without a change
The user service SHALL offer a check that applies the privilege, organization, own-record and target rules to one user without changing anything, returning the same reasons a guarded change would. Without the guards it SHALL succeed.

#### Scenario: Stronger target checked
- **WHEN** under the guards `alice` checks `bob`, who holds payment approval
- **THEN** the check fails with the escalation reason naming `target`

#### Scenario: Out of scope
- **WHEN** under the guards `dana` checks `gus` of another organization
- **THEN** the check fails with the not-found reason

### Requirement: The services report how they are guarded
Each administration service SHALL report whether its store judges changes with the write guards and which privileges it protects as last holders. The user service SHALL also report whether it revokes sessions and provider grants on deactivation and deletion. A store that cannot report SHALL be reported as unguarded.

#### Scenario: Guarded store
- **WHEN** the identity store has the guards on and protects `scrty/admin.roles/write`
- **THEN** the services report the guards on and that one protected privilege

#### Scenario: Consumer store without the report
- **WHEN** the services run over a consumer store that does not report
- **THEN** they report the guards off and no protected privilege
