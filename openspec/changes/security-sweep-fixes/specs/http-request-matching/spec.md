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
On net/http and gin, the chain SHALL hand its rules and the consumer's handler a request whose host has its ASCII letters lower-cased and every trailing dot removed, so the rules and a host router match the same host, and normalising twice changes nothing. The port SHALL be kept, a host holding a non-ASCII byte SHALL be left unchanged, and the caller's own request value SHALL NOT be mutated. On fiber, the rules SHALL see the host normalised the same way.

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

#### Scenario: Several trailing dots through nested chains
- **WHEN** an outer chain's rule requires authentication for host `admin.example`, an inner chain mounted under it has no host rule, the inner router sends `admin.example/` to an admin handler, and an anonymous request arrives with host `admin.example..`
- **THEN** the outer rule matches and the request is refused as unauthenticated

#### Scenario: Same-origin check after normalisation
- **WHEN** a browser that sends no Fetch Metadata posts from a page at `https://docs.example.` to the same host, carrying `Origin: https://docs.example.`
- **THEN** the cross-site check treats it as same-origin, as it does for `https://docs.example`

## MODIFIED Requirements

### Requirement: The host matcher
The host matcher SHALL match a request whose resolved host equals the given host. The comparison SHALL ignore ASCII letter case, and a single trailing dot on the given host. The request's host SHALL be compared as the chain hands it: normalised by the adapter, with no further trailing dot removed, so the matcher sees the host the router sees. When the given host carries no port, the request's port SHALL be ignored. When it carries a port, the request's host SHALL carry that same port. An argument that is empty, holds a scheme, a path or user information, or ends in more than one dot, SHALL be refused at construction.

#### Scenario: Case and port
- **WHEN** the host matcher is built for `Example.COM`, and requests for host `example.com:8443` and `api.example.com` arrive
- **THEN** only `example.com:8443` matches

#### Scenario: Port required
- **WHEN** the host matcher is built for `example.com:8443`, and requests for host `example.com` and `example.com:8443` arrive
- **THEN** only `example.com:8443` matches

#### Scenario: Not a host
- **WHEN** the host matcher is built with `https://example.com/`
- **THEN** building it panics with an error matching the configuration error

#### Scenario: Rule host with several trailing dots
- **WHEN** the host matcher is built with `example.com..`
- **THEN** building it panics with an error matching the configuration error

#### Scenario: Trailing dot on the rule
- **WHEN** the host matcher is built for `example.com.`, and a request for host `example.com` arrives
- **THEN** it matches

#### Scenario: Trailing dot left on a request that was not normalised
- **WHEN** the host matcher is built for `example.com`, and it is given a request built with `NewHTTPRequest` alone, outside the chain, whose host is `example.com.`
- **THEN** it does not match

#### Scenario: Trailing dot behind fiber's host router
- **WHEN** a fiber chain's rule requires authentication for host `admin.example`, every other request is permitted, fiber's `Domain("admin.example")` routes to a private handler, and an anonymous request arrives with host `admin.example.`
- **THEN** the rule matches and the request is refused as unauthenticated

