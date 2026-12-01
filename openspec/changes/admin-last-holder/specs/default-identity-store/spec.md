# Spec Delta

## ADDED Requirements

### Requirement: The store enforces configured last-holder protection
The shipped identity stores SHALL accept a set of protected privileges at identity-store construction only, and SHALL enforce last-holder protection inside the transaction of every judged write. A blank group, resource or privilege, or the option given to a store that is not an identity store, SHALL fail construction with a configuration error; privileges equal under the default authorizer's name comparison SHALL be treated as one.

#### Scenario: Blank privilege name
- **WHEN** an identity store is constructed with a protected privilege whose resource is blank
- **THEN** construction fails with a configuration error

#### Scenario: Option on another store
- **WHEN** the session store is constructed with protected privileges
- **THEN** construction fails with a configuration error

#### Scenario: Role rebuild through the identity port
- **WHEN** a privilege is protected, `root` is its only holder, and an identity-port update names roles for `root` that do not include the holding role
- **THEN** the update fails with the last-holder error and `root`'s grants are unchanged

#### Scenario: Caller's transaction
- **WHEN** protection is configured and a judged write runs inside a caller's transaction at an isolation stricter than read committed
- **THEN** the write fails with the isolation error and changes nothing

### Requirement: The administration conformance suite covers last-holder protection
The test module SHALL publish last-holder cases, sequential and concurrent, that run against any implementation whose fixture offers protection; a fixture that does not SHALL fail the last-holder run before any case. The shipped stores SHALL pass them on every supported PostgreSQL version.

#### Scenario: Implementation without serialisation
- **WHEN** the cases run against an implementation that counts holders without a serialisation point
- **THEN** the concurrent case fails

#### Scenario: Fixture without protection
- **WHEN** the last-holder cases run with a fixture that cannot build a protected store
- **THEN** the run fails before any case with the hook-unsupported error

#### Scenario: Shipped stores
- **WHEN** the cases run against the sqlstore, pgxstore and gormstore identity stores
- **THEN** every case passes on the oldest and newest supported PostgreSQL versions
