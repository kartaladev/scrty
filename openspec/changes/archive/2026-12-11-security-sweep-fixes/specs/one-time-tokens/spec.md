## ADDED Requirements

### Requirement: An explicitly empty binding is refused
A token issued with a binding the caller gives explicitly SHALL be refused with the configuration error when that binding is empty, and nothing SHALL be stored. A token issued without any binding stays unbound, as binding is optional.

#### Scenario: Empty binding given
- **WHEN** a token is issued with an explicitly given empty binding
- **THEN** issuance fails with an error matching the configuration error and no token is stored

#### Scenario: No binding given
- **WHEN** a token is issued without a binding
- **THEN** it is issued unbound and can be redeemed without one
