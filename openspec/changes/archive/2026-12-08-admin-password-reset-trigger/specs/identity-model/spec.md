# Spec Delta

## ADDED Requirements

### Requirement: User details carry when the email last changed
A user's details SHALL carry the time the email last changed by more than letter case, as the store records it, and the zero time when the store records none. The library SHALL treat the zero time as unknown, never as a recent change.

#### Scenario: Recorded change
- **WHEN** a store recorded that `ada`'s email changed at 2026-12-04T10:00Z and her details are loaded
- **THEN** the details carry that time

#### Scenario: Unknown
- **WHEN** a consumer store records no change time
- **THEN** the details carry the zero time
