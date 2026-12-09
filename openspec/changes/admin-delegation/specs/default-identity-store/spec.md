# Spec Delta

## MODIFIED Requirements

### Requirement: Guarded writes hold under concurrency
Under the guards, a write SHALL be serialised with a concurrent clearing of its actor's role's super flag, committing before it or being judged after it; two writes that each remove one of the last two super-role holders SHALL NOT both commit; and concurrent writes locking the same or several roles SHALL complete without a deadlock between them.

#### Scenario: Demotion races a write that removes no holder
- **WHEN** delegation is off, `ann` holds super role `sec` and `root`'s active role is super role `ops`, and `ann` clears the super flag of `ops` while `root` updates `carol`'s display name
- **THEN** either `root`'s update commits before the clearing, or it is judged after the clearing and fails with the escalation reason naming `super-actor`

#### Scenario: Last two super-role holders removed at once
- **WHEN** `ann` and `ben` are the only super-role holders, and `ann` deactivates `ben` while `ben` deactivates `ann`
- **THEN** exactly one deactivation commits and the other fails with the last-holder reason

#### Scenario: Super administrators update each other's roles
- **WHEN** `ann`, whose active role is super role `ops`, updates the description of role `sec` while `ben`, whose active role is super role `sec`, updates the description of role `ops`
- **THEN** both updates complete and neither fails with a deadlock

#### Scenario: Super administrators update their shared role
- **WHEN** `ann` and `ben`, both with active role `ops`, update the description of `ops` at the same time
- **THEN** neither fails with a deadlock: both commit, or one commits and the other fails with the stale-update reason

### Requirement: The store enforces the write guards when configured
The shipped identity stores SHALL accept the write guards at identity-store construction only, and SHALL judge every write of their administration store ports inside its own transaction, beside last-holder protection. The option given to a store that is not an identity store SHALL fail construction with a configuration error. A guarded store SHALL also offer the target check and report the guards on.

#### Scenario: Option on another store
- **WHEN** the session store is constructed with the write guards
- **THEN** construction fails with a configuration error

#### Scenario: Every write path judged
- **WHEN** the guards are on, delegation is off, and a non-super actor calls each write of the user, import, role, grant, assignment, group and organization ports in turn, except the purge of ended username reservations
- **THEN** every call fails with the escalation reason naming `super-actor` and nothing is written

#### Scenario: Every delegated write path judged
- **WHEN** the guards and delegation are on, and an actor whose active role is not super and grants no administration privilege calls each write of the user, role, grant and assignment ports in turn
- **THEN** every call fails with the escalation reason naming `privilege` and nothing is written

#### Scenario: Caller's transaction
- **WHEN** the guards are on and a guarded write runs inside a caller's transaction at an isolation stricter than read committed
- **THEN** the write fails with the isolation error and changes nothing

## ADDED Requirements

### Requirement: The store enforces delegation when configured
The shipped identity stores SHALL accept delegation and its organizations hook at identity-store construction only, together with the write guards, and SHALL judge the delegation rules inside the guarded write's transaction, beside the settled guard rules. Delegation given without the write guards, or to a store that is not an identity store, SHALL fail construction with a configuration error. A store with delegation on SHALL report it.

#### Scenario: Delegation without the guards
- **WHEN** the identity store is constructed with delegation and without the write guards
- **THEN** construction fails with a configuration error

#### Scenario: Option on another store
- **WHEN** the session store is constructed with delegation
- **THEN** construction fails with a configuration error

#### Scenario: Reported
- **WHEN** the identity store has the guards and delegation on
- **THEN** the administration services report delegation on

### Requirement: Delegated writes hold under concurrency
Under delegation, an assignment of a role and a replacement of that role's grants running at once SHALL be judged one after the other, so that the later is judged against the result of the earlier. A delegated write SHALL also be serialised with a concurrent replacement of its actor's own role's grants.

#### Scenario: Assignment races a grant replacement
- **WHEN** `alice` may assign `editor` as it is, and `root` adds payment approval to `editor` while `alice`'s assignment of `editor` to `carol` runs
- **THEN** either the assignment commits first and `root`'s replacement is judged with `carol` as a holder, or the replacement commits first and `alice`'s assignment fails with the escalation reason naming `grants`

#### Scenario: Actor's own grants replaced in flight
- **WHEN** `root` removes user write from `help-desk` while `ed`, whose active role is `help-desk`, deactivates `carol`
- **THEN** either the deactivation commits before the replacement, or it is judged after it and fails with the escalation reason naming `privilege`

### Requirement: An out-of-scope user and an unknown user are the same miss
Under delegation, a read or write of one user by an own-scoped actor SHALL load the user with the actor's organizations as a condition of the same statement, so that a user of another organization and an unknown identifier are not distinguished by the store's answer or by the statements it runs.

#### Scenario: Same statement
- **WHEN** `dana` of `acme` reads `gus` of `globex`, and then an identifier no user has
- **THEN** both calls fail with the not-found reason after the same single lookup statement

#### Scenario: An empty set matches nothing
- **WHEN** an own-scoped read reaches the store's lookup with an empty organization set
- **THEN** no user is returned, whatever their organization

### Requirement: The guard conformance suite covers delegation
The test module SHALL publish delegation cases, sequential and concurrent, as an entry point of their own that the existing write-guard entry point does not run; they SHALL run against any implementation whose fixture offers delegation, and a fixture that does not SHALL fail the delegation run before any case. The shipped stores SHALL pass them on every supported PostgreSQL version.

#### Scenario: Implementation that judges outside the transaction
- **WHEN** the cases run against an implementation that judges an assignment without serialising with grant replacements
- **THEN** the concurrent case fails

#### Scenario: Implementation that counts only the target's primary role
- **WHEN** the cases run against an implementation that judges the target by its primary assignment alone
- **THEN** the dormant-stronger-role case fails

#### Scenario: Implementation without the after-check
- **WHEN** the cases run against an implementation that judges the organization only before the write
- **THEN** the organization case fails

#### Scenario: Fixture without delegation
- **WHEN** the delegation cases run with a fixture that cannot build a store with delegation
- **THEN** the run fails before any case with the hook-unsupported error

#### Scenario: Existing guard suite unaffected
- **WHEN** a consumer's guarded fixture without delegation runs the existing write-guard entry point
- **THEN** no delegation case runs and the run is not failed for the missing hook

#### Scenario: Implementation that counts refused grants
- **WHEN** the cases run against an implementation that counts a refused grant as held
- **THEN** the refused-grant case fails

#### Scenario: Shipped stores
- **WHEN** the cases run against the sqlstore, pgxstore and gormstore identity stores
- **THEN** every case passes on the oldest and newest supported PostgreSQL versions
