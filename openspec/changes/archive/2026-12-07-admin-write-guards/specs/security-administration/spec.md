# Spec Delta

## MODIFIED Requirements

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

### Requirement: Every administrative call names its actor
Each administrative write SHALL take its actor from the request context: the authenticated principal, or a system actor the caller attached explicitly. A write with neither SHALL be refused with a no-actor error before anything is written. Without the write guards, the services SHALL NOT decide whether the actor may make the change; that is the application's authorization. With the write guards on, the guard rules decide it as specified for them.

#### Scenario: No actor
- **WHEN** a user is deactivated with a context that carries no principal and no system actor
- **THEN** the call fails with the no-actor error and the user stays active

#### Scenario: System actor
- **WHEN** an import runs with a context carrying the system actor `sync`
- **THEN** the write succeeds and its event names `sync` as the actor

## ADDED Requirements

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
