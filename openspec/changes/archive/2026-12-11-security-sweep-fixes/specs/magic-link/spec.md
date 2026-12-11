## ADDED Requirements

### Requirement: A confirmation path carrying a query or fragment fails construction
The configured confirmation page path SHALL be a path only. A path containing `?` or `#` SHALL fail construction with the configuration error, because the link appends its own query, and a fragment would carry the token where the page never receives it.

#### Scenario: Fragment in the confirmation path
- **WHEN** the link service is constructed with the confirmation path `/confirm#done`
- **THEN** construction fails with an error matching the configuration error

#### Scenario: Query in the confirmation path
- **WHEN** the link service is constructed with the confirmation path `/confirm?step=1`
- **THEN** construction fails with an error matching the configuration error

#### Scenario: Plain path
- **WHEN** the link service is constructed with the confirmation path `/confirm`
- **THEN** an emailed link carries the token and the redirect target in its query
