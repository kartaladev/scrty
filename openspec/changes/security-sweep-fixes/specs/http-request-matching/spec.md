## ADDED Requirements

### Requirement: The host matcher folds ASCII letter case only
The host matcher SHALL ignore ASCII letter case and no other case mapping. A host containing any non-ASCII byte SHALL never match a rule written in ASCII. This holds on every adapter and protocol, including HTTP/2, whose `:authority` can carry bytes HTTP/1.1 refuses.

#### Scenario: Kelvin sign
- **WHEN** a rule matches host `kartala.example` and a request arrives over HTTP/2 with host `Kartala.example`, spelled with U+212A KELVIN SIGN
- **THEN** the rule does not match

#### Scenario: Long s on a permit rule
- **WHEN** a permit rule matches host `docs.example`, every other request needs authentication, and an anonymous request arrives with host `docſ.example`, spelled with U+017F
- **THEN** the permit rule does not match and the request is refused as unauthenticated

#### Scenario: ASCII case still ignored
- **WHEN** a rule matches host `docs.example` and a request arrives with host `DOCS.Example`
- **THEN** the rule matches

### Requirement: The chain normalises the request host before the rules and the handler see it
On net/http and gin, the chain SHALL hand its rules and the consumer's handler a request whose host has its ASCII letters lower-cased and one trailing dot removed, so the rules and a host router match the same host. The port SHALL be kept, a host holding a non-ASCII byte SHALL be left unchanged, and the caller's own request value SHALL NOT be mutated. On fiber, the host fasthttp already lower-cases SHALL be used as it is.

#### Scenario: Upper-case host behind a case-sensitive router
- **WHEN** a permit rule matches host `docs.example`, every other request needs authentication, the consumer's `ServeMux` routes `docs.example/` to a public handler and `/` to a private one, and an anonymous request arrives with host `DOCS.example`
- **THEN** the request reaches the public handler, not the private one

#### Scenario: Trailing dot behind a case-sensitive router
- **WHEN** the same chain and router receive an anonymous request with host `docs.example.`
- **THEN** the request reaches the public handler, not the private one

#### Scenario: Protected host with a folding router
- **WHEN** a rule requires authentication for host `admin.example`, every other request is permitted, and an anonymous request arrives with host `ADMIN.example:8443`
- **THEN** the rule matches and the request is refused as unauthenticated, and a handler reached after sign-in reads host `admin.example:8443`

#### Scenario: Caller's request left as it was
- **WHEN** a request with host `DOCS.example` passes through the chain
- **THEN** the handler reads `docs.example`, and the request value the caller passed in still reads `DOCS.example`
