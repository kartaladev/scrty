## ADDED Requirements

### Requirement: The attempt-store suite proves concurrent recording and the charge
The attempt-store suite SHALL record 32 failures for one identifier concurrently and assert that all 32 are counted. It SHALL prove the lockout charge: racing charges at a lapse record exactly one failure, a refund restores the count, and a purge keeps rows another retention still needs. It SHALL include a broken store that loses contended writes and show the suite fails it. The in-memory default SHALL run the suite with its reaper required.

#### Scenario: Lossy store rejected
- **WHEN** the suite runs against a store that drops a failure when two are recorded at once
- **THEN** the suite fails

#### Scenario: Shipped stores pass
- **WHEN** the suite runs against the in-memory store with its reaper required, and against each durable store
- **THEN** it passes
