# Spec Delta

## MODIFIED Requirements

### Requirement: The baseline does not adopt existing relations
The security-state baseline SHALL fail when the schema already holds any relation it creates, and SHALL then leave no relation of its own behind and record no applied version. It SHALL NOT detect or upgrade a database migrated by an earlier release; such a database is recreated. A database migrated by the previous release's baseline SHALL be refused in the same way, never read as already migrated.

#### Scenario: Relation already present
- **WHEN** the set is applied to a database that already holds a relation the baseline creates late in its order, such as `scrty_rate_limit_buckets`
- **THEN** applying fails
- **AND** none of the set's other relations exists and no version is recorded

#### Scenario: Database migrated by the previous release
- **WHEN** the set is applied to a database that the previous release's security-state migrations were applied to, holding rows
- **THEN** applying fails, and no new version is recorded
- **AND** the existing relations and their rows are unchanged

## ADDED Requirements

### Requirement: The security-state baseline records how each sign-in was proved
The security-state baseline SHALL create nullable columns for a sign-in's second-factor marker and federated evidence (provider, issuer, `amr`, `acr`) on grants, authorization codes and browser sessions. Pending requests and device authorizations SHALL gain no such column, and SHALL carry the values in their stored sign-in documents.

#### Scenario: Records without a proof
- **WHEN** a grant, an authorization code and a browser session are stored without a second-factor marker or federated evidence
- **THEN** each reads back with no marker and no federated evidence

#### Scenario: Sign-in documents need no column
- **WHEN** the baseline is applied
- **THEN** pending requests and device authorizations have no proof column, and carry the values in their stored sign-in documents

## REMOVED Requirements

### Requirement: The security-state set records how each sign-in was proved
**Reason**: The sign-in proof migration is folded into the security-state baseline; the columns are now required of the baseline ("The security-state baseline records how each sign-in was proved"), and a single migration's populated-database and rollback behaviour no longer applies.
**Migration**: Recreate a database migrated by v0.6.0; the baseline creates the same columns.

### Requirement: Lockout records written before account keying are kept as identifier records
**Reason**: The key-rewrite migration is dropped. A recreated database holds no lockout rows written before account keying, so there is nothing to rewrite or roll back.
**Migration**: Recreate a database migrated by v0.6.0. Lockout counts and holds recorded before the upgrade are not kept; window counts would have aged out within a day.
