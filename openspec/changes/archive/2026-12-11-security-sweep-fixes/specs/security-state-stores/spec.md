## ADDED Requirements

### Requirement: A handle that is not a transaction is refused as the caller's transaction
A durable store SHALL refuse an attached handle, or a handle a transaction resolver reports as current, that is not a transaction, with an error naming the wiring mistake. It SHALL write nothing, because its bounded and serialised operations rely on locks that last until the transaction ends. A resolver that reports no current transaction still runs on the constructed handle.

#### Scenario: Plain database handle attached
- **WHEN** a caller attaches the store's own database handle, not a transaction, and issues a password-reset token with a bound of one per subject
- **THEN** the issuance fails with an error naming a handle that is not a transaction, and nothing is stored

#### Scenario: Resolver returning the pool as current
- **WHEN** a resolver reports the database pool itself as the current transaction, and 16 issuances with a bound of one race for one subject
- **THEN** every issuance fails with that error, and no token is stored

#### Scenario: A real transaction keeps the bound
- **WHEN** each of 16 racing issuances with a bound of one runs in its own attached transaction for one subject
- **THEN** at most one token is stored for the subject

### Requirement: Durable attempt stores charge a failure atomically
Every durable attempt store SHALL offer the lockout's charge: one atomic operation, serialised per identifier across store instances, that records a failure only while the identifier owes no wait and its window is below the ceiling, and otherwise records nothing and reports the refusal. A charge SHALL be refundable by the identifier it returned. It SHALL hold at the database's weaker default isolations.

#### Scenario: Racing charges at a lapse
- **WHEN** an identifier has five failures whose wait has passed, and 32 charges for it race through two store instances on one database
- **THEN** exactly one charge records a failure and the other 31 are refused

#### Scenario: Refund
- **WHEN** a charge recorded a failure and is then refunded
- **THEN** the identifier's failure count is what it was before the charge

### Requirement: A handoff record keeps its binding as a digest
Durable handoff stores SHALL store and return unchanged the digest of a handoff's binding and its kind, cookie or verifier. A record SHALL never hold the binder or the verifier itself. A record without a binding SHALL be refused when it is inserted.

#### Scenario: Binding round trip across backends
- **WHEN** a handoff bound by a verifier is stored through one supported backend and found through another
- **THEN** the record found carries the same binding kind and digest

#### Scenario: Unbound record refused
- **WHEN** a handoff record with no binding is inserted
- **THEN** the insert fails and nothing is stored
