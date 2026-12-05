# Spec Delta

## ADDED Requirements

### Requirement: The identity set records when an email changed
The identity set SHALL add a migration, ordered after every earlier identity migration, that adds a nullable email-change time to users without a default and without rewriting existing rows. Its down step SHALL remove the column if present and change nothing else.

#### Scenario: Applied to existing users
- **WHEN** the migration is applied to a database holding users `ada` and `bo`
- **THEN** it applies, and both users read back with no email change time

#### Scenario: Rolled back
- **WHEN** the migration is applied and then rolled back
- **THEN** the column is gone and every user reads back as before
