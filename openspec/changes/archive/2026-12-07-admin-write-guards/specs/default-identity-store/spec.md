# Spec Delta

## ADDED Requirements

### Requirement: The store enforces the write guards when configured
The shipped identity stores SHALL accept the write guards at identity-store construction only, and SHALL judge every write of their administration store ports inside its own transaction, beside last-holder protection. The option given to a store that is not an identity store SHALL fail construction with a configuration error. A guarded store SHALL also offer the target check and report the guards on.

#### Scenario: Option on another store
- **WHEN** the session store is constructed with the write guards
- **THEN** construction fails with a configuration error

#### Scenario: Every write path judged
- **WHEN** the guards are on and a non-super actor calls each write of the user, import, role, grant, assignment, group and organization ports in turn, except the purge of ended username reservations
- **THEN** every call fails with the escalation reason naming `super-actor` and nothing is written

#### Scenario: Caller's transaction
- **WHEN** the guards are on and a guarded write runs inside a caller's transaction at an isolation stricter than read committed
- **THEN** the write fails with the isolation error and changes nothing

### Requirement: Guarded writes hold under concurrency
Under the guards, a write SHALL be serialised with a concurrent clearing of its actor's role's super flag, committing before it or being judged after it; two writes that each remove one of the last two super-role holders SHALL NOT both commit; and concurrent writes locking the same or several roles SHALL complete without a deadlock between them.

#### Scenario: Demotion races a write that removes no holder
- **WHEN** `ann` holds super role `sec` and `root`'s active role is super role `ops`, and `ann` clears the super flag of `ops` while `root` updates `carol`'s display name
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

### Requirement: The administration conformance suite covers the write guards
The test module SHALL publish write-guard cases, sequential and concurrent, as an entry point of their own that the existing conformance entry points do not run; they SHALL run against any implementation whose fixture offers the guards, and a fixture that does not SHALL fail the run before any case. The shipped stores SHALL pass them on every supported PostgreSQL version.

#### Scenario: Implementation that trusts the principal
- **WHEN** the cases run against an implementation that judges the actor by the principal's super flag instead of the stored one
- **THEN** the demotion case fails

#### Scenario: Implementation that reads the actor's role without a lock
- **WHEN** the cases run against an implementation that reads the actor's role flag without locking its row
- **THEN** the demotion race case fails

#### Scenario: Implementation that folds role names
- **WHEN** the cases run against an implementation that matches the actor's role name ignoring letter case
- **THEN** the look-alike case fails

#### Scenario: Implementation that leaves a write path unjudged
- **WHEN** the cases run against an implementation that does not judge one of the ports' write methods
- **THEN** that method's case fails

#### Scenario: Implementation without last-super protection
- **WHEN** the cases run against an implementation that lets the last super-role holder be deactivated
- **THEN** the last-super case fails

#### Scenario: Fixture without the guards
- **WHEN** the write-guard cases run with a fixture that cannot build a guarded store
- **THEN** the run fails before any case with the hook-unsupported error

#### Scenario: Existing suites unaffected
- **WHEN** a consumer's fixture without the guard hook runs the existing administration conformance entry point
- **THEN** no write-guard case runs and the run is not failed for the missing hook

#### Scenario: Shipped stores
- **WHEN** the cases run against the sqlstore, pgxstore and gormstore identity stores
- **THEN** every case passes on the oldest and newest supported PostgreSQL versions
