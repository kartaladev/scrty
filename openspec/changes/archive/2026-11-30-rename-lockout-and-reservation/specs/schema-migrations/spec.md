# Spec Delta

## ADDED Requirements

### Requirement: Lockout records written before account keying are kept as identifier records
A security-state migration SHALL rewrite every stored login failure and consecutive-failure count into the identifier form of the lockout key, keeping its time, count and hold. Rolling it back SHALL restore the earlier form of identifier records and remove account records, which hold no username to restore. The documentation SHALL state that state recorded under an existing account's username no longer applies to that account after the upgrade.

#### Scenario: Unknown identifier's hold survives the upgrade
- **WHEN** `nobody` is held and the migration is applied to the populated database
- **THEN** pre-authentication for `nobody`, which names no user, is denied as held

#### Scenario: Account state recorded under a username
- **WHEN** `ada`, which names a user, is held and the migration is applied
- **THEN** pre-authentication for `ada` is allowed, and the record of the hold is kept under the identifier `ada`

#### Scenario: Rollback
- **WHEN** the migration is applied, failures are recorded for `ada`'s account and for the unknown `nobody`, and the migration is rolled back
- **THEN** the failures of `nobody` read back under `nobody`, and no account record remains

#### Scenario: Rollback after a mixed-version rollout
- **WHEN** the migration is applied, `nobody` is held under its migrated key, an earlier version then records a consecutive failure for `nobody` under the bare key, and the migration is rolled back
- **THEN** the rollback succeeds, and `nobody` reads back held, with the larger of the two failure counts
