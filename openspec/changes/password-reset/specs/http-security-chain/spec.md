# Spec Delta

## ADDED Requirements

### Requirement: Password reset endpoints plug into the chain
When password reset is enabled, the chain SHALL list its request and confirm endpoints among the endpoints it answers, as requiring nothing, at their paths resolved under the base path, and SHALL include them in the single collision check. A collision with another endpoint's path SHALL fail construction with a configuration error. A chain SHALL enable password reset at most once.

#### Scenario: Listed endpoints
- **WHEN** password reset is enabled under base path `/api/v1/auth`
- **THEN** the endpoint list includes `POST /api/v1/auth/password-reset` and `POST /api/v1/auth/password-reset/confirm`, each requiring nothing

#### Scenario: Collision
- **WHEN** the consumer sets the reset request path to `/sign-in/password` while form login uses that path
- **THEN** construction fails with a configuration error

#### Scenario: Enabled twice
- **WHEN** a chain is built with password reset enabled twice
- **THEN** construction fails with a configuration error

#### Scenario: Session reference not needed
- **WHEN** a reset is confirmed with no `Authorization` header
- **THEN** the confirmation is processed as for any caller
