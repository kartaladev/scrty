## MODIFIED Requirements

### Requirement: The security-state set is one baseline migration
The security-state set SHALL consist of one baseline migration, followed by the migrations added after it. The baseline creates every relation of the set directly under its `scrty_` name. No migration of the set SHALL create a relation under an unprefixed name at any point, so the set applies to a schema that already holds a consumer's `sessions` or `users` table. Later schema changes SHALL be added as new migrations after the baseline.

#### Scenario: Beside a consumer's tables of the same names
- **WHEN** the set is applied to a schema that already holds the consumer's own `sessions` and `users` tables
- **THEN** applying succeeds and every `scrty_` table exists
- **AND** the consumer's tables and their rows are unchanged

#### Scenario: One migration recorded
- **WHEN** the set is applied to an empty database
- **THEN** its version table records the baseline and each later migration exactly once, in order

## ADDED Requirements

### Requirement: The security-state set records handoff bindings and attempt retention
A migration after the baseline SHALL add the handoff binding's kind and digest, the flow's verifier challenge, and the retention of each attempt and consecutive-failure count. It SHALL apply to a populated database without shortening what a lockout still counts, and rolling it back SHALL remove only what it added.

#### Scenario: Populated database
- **WHEN** the migration is applied to a database holding login attempts and an unexpired handoff
- **THEN** the migration applies, every attempt reads back with a retention of its attempt time plus 24 hours, and redeeming the handoff fails with the invalid-handoff outcome

#### Scenario: Existing consecutive counts keep the default retention
- **WHEN** the migration is applied to a database holding a consecutive-failure count whose newest failure is 3 days old, and a purge runs right after
- **THEN** the count reads back with a retention of its newest failure plus 30 days, and the purge keeps it

#### Scenario: Rollback
- **WHEN** the migration is applied and then rolled back
- **THEN** the handoff, flow and attempt tables have exactly the columns the baseline created
