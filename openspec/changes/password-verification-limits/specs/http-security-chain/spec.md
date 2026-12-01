# Spec Delta

## ADDED Requirements

### Requirement: A busy password verification is answered as unavailable and records nothing
When the password authenticator refuses an attempt as busy, form login, Basic authentication, re-proof and recovery's password proof SHALL answer 503 with `Retry-After: 1`. Nothing SHALL be recorded against the source or the username, the refusal SHALL be logged through the sampled refusal log, and the response SHALL be the same whether the username exists.

#### Scenario: Busy form login
- **WHEN** a form login is refused as busy
- **THEN** the response is 503 with `Retry-After: 1`, and neither the source guard nor the username's failure count changes

#### Scenario: Busy Basic authentication
- **WHEN** a Basic-authenticated request is refused as busy
- **THEN** the response is 503 with `Retry-After: 1`, the handler does not run, and nothing is recorded

#### Scenario: Busy does not reveal the account
- **WHEN** two attempts are refused as busy, one for a known username and one for an unknown one
- **THEN** both responses have the same status, headers and body

#### Scenario: Source limit still applies first
- **WHEN** a source is over its login limit and a further attempt arrives while every slot is held
- **THEN** it is refused as throttled, without waiting for a slot
