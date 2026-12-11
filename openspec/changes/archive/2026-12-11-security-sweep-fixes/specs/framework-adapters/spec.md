## ADDED Requirements

### Requirement: A privilege guard naming no usable privilege fails at wiring
On every adapter, building a privilege guard that requires all or any of no privileges, of a blank privilege, or for a blank group or resource SHALL panic at wiring time with a message naming the mistake and matching the configuration error, as the ownership guards do. It SHALL NOT build a guard that fails each request.

#### Scenario: No privileges named
- **WHEN** a resource-privilege guard is built with `RequireAll` and no privileges
- **THEN** building it panics before any request is served

#### Scenario: Blank privilege
- **WHEN** a resource-privilege guard is built with `RequireAny` naming one empty privilege
- **THEN** building it panics before any request is served

### Requirement: Request values the chain keeps beyond the request are copies
On every adapter, a header, query, cookie, path or body value the chain or a library store keeps after the request returns SHALL be a copy. A later request on the same connection, which may reuse the adapter's buffers, SHALL never change it.

#### Scenario: Sign-in user agent on a reused connection
- **WHEN** on the fiber adapter's default configuration, with the in-memory session store and session metadata enabled, a client signs in with user agent `A…A`, then sends a request with user agent `B…B` of the same length on the same connection
- **THEN** the stored session's user agent is still `A…A`

#### Scenario: Post-login destination on a reused connection
- **WHEN** on the fiber adapter's default configuration a federated login starts with `next=/a…a`, and a request with a query of the same length follows on the same connection
- **THEN** the flow's stored destination is still `/a…a`
