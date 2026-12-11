## ADDED Requirements

### Requirement: A consumer error handler sees the chain's request values
When the chain refuses or fails a request, the consumer's error handler SHALL receive the request with the values the chain had resolved by then: the resolved client, the request logger and the content-security-policy nonce. The request SHALL carry the run's values, never the run's cancellation or deadline. A refusal at chain entry, before anything is resolved, SHALL carry what exists. Every adapter SHALL hand its error path the same values.

#### Scenario: Refusal behind a trusted proxy
- **WHEN** a trusted proxy at 10.20.0.2 forwards a request from client 203.0.113.7, and the chain refuses it
- **THEN** the consumer's error handler reads client 203.0.113.7 from the request's context

#### Scenario: Nonce available to an error page
- **WHEN** the strict header profile sets a nonce, and a refused request reaches the consumer's error handler
- **THEN** the handler reads the same nonce that the response's policy names

#### Scenario: Handler outlives the run's cancellation
- **WHEN** the chain's run context is cancelled after a refusal and before the error handler finishes writing
- **THEN** the handler's request context is not cancelled by it
