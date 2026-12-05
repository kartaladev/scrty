# Spec Delta

## ADDED Requirements

### Requirement: The store enforces the write guards when configured
The shipped identity stores SHALL accept the write guards at identity-store construction only, and SHALL judge every guarded write inside its own transaction, before and after the write, beside last-holder protection. The option given to a store that is not an identity store SHALL fail construction with a configuration error.

#### Scenario: Option on another store
- **WHEN** the session store is constructed with the write guards
- **THEN** construction fails with a configuration error

#### Scenario: After-check undoes the write
- **WHEN** `dana` holds user write at own scope in `acme` and user move at all scope, and moves `carol` to `globex`
- **THEN** the update fails with the not-found reason and `carol` stays in `acme`

#### Scenario: Caller's transaction
- **WHEN** the guards are on and a guarded write runs inside a caller's transaction at an isolation stricter than read committed
- **THEN** the write fails with the isolation error and changes nothing

### Requirement: Guarded writes hold under concurrency
Under the guards, an assignment of a role and a replacement of that role's grants running at once SHALL be judged one after the other, so that the later is judged against the result of the earlier.

#### Scenario: Assignment races a grant replacement
- **WHEN** `alice` may assign `editor` as it is, and `root` adds payment approval to `editor` while `alice`'s assignment of `editor` to `carol` runs
- **THEN** either the assignment commits first and `root`'s replacement is judged with `carol` as a holder, or the replacement commits first and `alice`'s assignment fails with the escalation reason naming `grants`

### Requirement: An out-of-scope user and an unknown user are the same miss
Under the guards, a read or write of one user by an own-scoped actor SHALL load the user with the actor's organization as a condition of the same statement, so that a user of another organization and an unknown identifier are not distinguished by the store's answer or by the statements it runs.

#### Scenario: Same statement
- **WHEN** `dana` of `acme` reads `gus` of `globex`, and then an identifier no user has
- **THEN** both calls fail with the not-found reason after the same single lookup statement

### Requirement: The administration conformance suite covers the write guards
The test module SHALL publish write-guard cases, sequential and concurrent, that run against any implementation whose fixture offers the guards; a fixture that does not SHALL fail the run before any case. The shipped stores SHALL pass them on every supported PostgreSQL version.

#### Scenario: Implementation that judges outside the transaction
- **WHEN** the cases run against an implementation that judges an assignment without serialising with grant replacements
- **THEN** the concurrent case fails

#### Scenario: Implementation without the after-check
- **WHEN** the cases run against an implementation that judges the organization only before the write
- **THEN** the organization case fails

#### Scenario: Fixture without the guards
- **WHEN** the write-guard cases run with a fixture that cannot build a guarded store
- **THEN** the run fails before any case with the hook-unsupported error

#### Scenario: Shipped stores
- **WHEN** the cases run against the sqlstore, pgxstore and gormstore identity stores
- **THEN** every case passes on the oldest and newest supported PostgreSQL versions
