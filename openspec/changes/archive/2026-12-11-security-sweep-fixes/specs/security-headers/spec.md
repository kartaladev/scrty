## ADDED Requirements

### Requirement: A policy keeps its own copy of the consumer's sources
A content-security-policy directive SHALL keep its own copy of the sources the consumer gives it, and deriving a policy from another SHALL copy every directive. A change the consumer makes to its own slice after construction, or to a policy derived from this one, SHALL NOT change the policy the chain sends.

#### Scenario: Consumer slice changed after construction
- **WHEN** the consumer builds a `frame-ancestors` directive from its own slice holding `'none'`, builds the chain, and then sets the slice's element to `*`
- **THEN** responses still carry `frame-ancestors 'none'`

#### Scenario: Source smuggled in after the check
- **WHEN** the consumer changes a source in its slice to `'self'; script-src *` after construction
- **THEN** the header the chain sends is unchanged, and carries no `script-src *`

#### Scenario: Derived policy changed
- **WHEN** the consumer derives a second policy from the first with `With` and changes a directive of the second
- **THEN** the first policy's header is unchanged
