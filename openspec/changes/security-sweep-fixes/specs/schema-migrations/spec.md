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
A migration after the baseline SHALL add the handoff binding's kind and digest to the handoff table, the handoff verifier's challenge to the flow table, and each attempt row's and consecutive-failure count's retention to the attempt tables. It SHALL apply to a database whose tables hold rows: existing attempts SHALL keep the retention the lockout's longest default window gives them, and an existing handoff, which has no binding, SHALL be refused when redeemed. Rolling it back SHALL remove only what it added.

#### Scenario: Populated database
- **WHEN** the migration is applied to a database holding login attempts and an unexpired handoff
- **THEN** the migration applies, every attempt reads back with a retention, and redeeming the handoff fails with the invalid-handoff outcome

#### Scenario: Rollback
- **WHEN** the migration is applied and then rolled back
- **THEN** the handoff, flow and attempt tables have exactly the columns the baseline created
