# http-request-matching Specification

## Purpose
Lets a consumer select HTTP requests with one composable predicate over the chain's request abstraction. The same predicate drives centralized authorization rules, header profiles and the consumer's own code, behind every framework adapter.

## Requirements

### Requirement: A request matcher is a predicate usable wherever the library selects requests
The library SHALL provide a request matcher type: a predicate over the chain's request. It SHALL be accepted, without conversion, as the matcher of a centralized authorization rule and of a header profile. A consumer's own predicate over the request SHALL be usable as a request matcher.

#### Scenario: Built-in matcher in an authorization rule
- **WHEN** an authorization rule uses the built-in path-prefix matcher for `/admin/` and requires denial, and a request for `/admin/users` arrives
- **THEN** that rule decides and the request is refused with the access-denied error

#### Scenario: Consumer predicate as a matcher
- **WHEN** a consumer passes their own predicate, which matches requests carrying a given query parameter, where a request matcher is expected
- **THEN** it selects exactly the requests its predicate accepts

### Requirement: Matchers compose with And, Or and Not
A request matcher SHALL compose:
- `And` matches only when both operands match, and does not evaluate the right operand when the left does not match;
- `Or` matches when either operand matches, and does not evaluate the right operand when the left matches;
- `Not` matches exactly when its operand does not.

A composed matcher SHALL NOT change after it is built.

#### Scenario: And
- **WHEN** the method matcher for `POST` is combined with `And` with the path matcher for `/orders`, and `GET /orders` and `POST /orders` arrive
- **THEN** only `POST /orders` matches

#### Scenario: Or short-circuits
- **WHEN** a matcher that matches is combined with `Or` with a consumer predicate that records being called, and a request is matched
- **THEN** the combination matches and the consumer predicate is not called

#### Scenario: Not
- **WHEN** `Not` is applied to the path-prefix matcher for `/public/`, and `/public/a` and `/private/a` arrive
- **THEN** only `/private/a` matches

### Requirement: A wiring mistake in a matcher fails when the matcher is built
Building a matcher with a nil operand, or with an argument a built-in matcher refuses, SHALL panic when it is built, before any request is matched. The panic value SHALL be an error that matches the chain's configuration error and names the mistake. A refused matcher SHALL never be replaced by one that matches nothing or everything.

#### Scenario: Nil operand
- **WHEN** a consumer combines a matcher with `And` and a nil matcher
- **THEN** the call panics with an error matching the configuration error, and no matcher is returned

#### Scenario: Nil receiver
- **WHEN** `Or` or `Not` is called on a nil matcher
- **THEN** the call panics with an error matching the configuration error

#### Scenario: Refused argument
- **WHEN** the method matcher is built with no method
- **THEN** building it panics with an error matching the configuration error

### Requirement: The match-everything matcher
The library SHALL provide a matcher that matches every request. It is meant for the trailing rule with which a consumer deliberately permits whatever earlier rules did not decide.

#### Scenario: Trailing permit rule
- **WHEN** the rules are "the path prefix `/admin/` requires denial" followed by "every request is permitted", and `/home` arrives
- **THEN** the trailing rule decides and the request is permitted

### Requirement: Method matching follows the method names as routed
The method matcher SHALL match a request whose method is exactly one of the given names, compared case-sensitively. A matcher that names `GET` SHALL also match `HEAD`, because routers answer `HEAD` from a `GET` route. The matcher SHALL refuse construction when it is given no method, an empty name, or a name that is not an HTTP token. A consumer who needs `GET` without `HEAD` uses their own predicate.

#### Scenario: Exact name
- **WHEN** the method matcher is built for `POST` and `PUT`, and `POST`, `PUT`, `post` and `DELETE` requests arrive
- **THEN** only `POST` and `PUT` match

#### Scenario: GET covers HEAD
- **WHEN** the method matcher is built for `GET`, and a `HEAD` request arrives
- **THEN** it matches

#### Scenario: HEAD does not cover GET
- **WHEN** the method matcher is built for `HEAD` only, and a `GET` request arrives
- **THEN** it does not match

#### Scenario: Consumer override for GET alone
- **WHEN** a consumer predicate that compares the method with `GET` exactly is used as the matcher, and a `HEAD` request arrives
- **THEN** it does not match

#### Scenario: Invalid name
- **WHEN** the method matcher is built with `"GE T"` or `""`
- **THEN** building it panics with an error matching the configuration error

### Requirement: Path matchers read the decoded request path
Every path matcher SHALL compare against the request's decoded path. By default the comparison SHALL be case-sensitive, and a trailing slash SHALL be significant except where a matcher's own requirement says otherwise. When the request declares that its router folds letter case or trailing slashes, the comparison SHALL follow that declaration, as the requirement "Path matchers follow the router's declared folding" states. A path or pattern argument SHALL be refused at construction when it is empty, does not start with `/`, or holds a `.` or `..` segment.

#### Scenario: Percent-encoding is decoded
- **WHEN** the exact path matcher is built for `/api/orders`, and a request for `/api/ord%65rs` arrives
- **THEN** it matches

#### Scenario: Letter case
- **WHEN** the exact path matcher is built for `/admin`, and a request that declares no folding arrives for `/ADMIN`
- **THEN** it does not match

#### Scenario: Relative argument
- **WHEN** a path matcher is built with `api/orders`
- **THEN** building it panics with an error matching the configuration error

#### Scenario: Dot segment argument
- **WHEN** a path matcher is built with `/api/../admin`
- **THEN** building it panics with an error matching the configuration error

### Requirement: The exact path matcher
The exact path matcher SHALL match a request whose decoded path is exactly the given path.

#### Scenario: Exact
- **WHEN** the exact path matcher is built for `/orders`, and `/orders`, `/orders/` and `/orders/1` arrive
- **THEN** only `/orders` matches

### Requirement: The path-prefix matcher matches whole segments
The path-prefix matcher SHALL match a request whose decoded path is the prefix or lies under it, comparing whole path segments. A trailing slash on the prefix SHALL NOT change what it matches. The prefix `/` SHALL match every path.

#### Scenario: Whole segments
- **WHEN** the path-prefix matcher is built for `/api/`, and `/api`, `/api/orders` and `/apix` arrive
- **THEN** `/api` and `/api/orders` match and `/apix` does not

#### Scenario: Trailing slash on the prefix
- **WHEN** path-prefix matchers are built for `/api` and for `/api/`
- **THEN** both match exactly the same requests

#### Scenario: Root
- **WHEN** the path-prefix matcher is built for `/`
- **THEN** every request matches

### Requirement: The path-pattern matcher matches segment wildcards
The path-pattern matcher SHALL compare the decoded path with the pattern segment by segment:
- a literal segment matches only itself;
- `*` matches exactly one non-empty segment;
- `**` matches zero or more segments of any content.

A wildcard SHALL be a whole segment. A pattern with `*` inside a segment, or `***`, SHALL be refused at construction.

#### Scenario: Single segment
- **WHEN** the pattern `/users/*/orders` is built, and `/users/42/orders`, `/users/42/7/orders` and `/users//orders` arrive
- **THEN** only `/users/42/orders` matches

#### Scenario: Any depth
- **WHEN** the pattern `/api/**` is built, and `/api`, `/api/a` and `/api/a/b/` arrive
- **THEN** all three match

#### Scenario: Partial-segment wildcard refused
- **WHEN** the pattern `/files/*.pdf` is built
- **THEN** building it panics with an error matching the configuration error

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

### Requirement: The header matcher
The header matcher SHALL match a request that carries the named header with a line exactly equal to the given value. The name SHALL be compared case-insensitively and the value case-sensitively. Any one of the header's lines SHALL suffice. A name that is not an HTTP token, or a value holding a control character, SHALL be refused at construction.

#### Scenario: Any line
- **WHEN** the header matcher is built for `X-Tenant: blue`, and a request carries `x-tenant: red` and `x-tenant: blue` as two lines
- **THEN** it matches

#### Scenario: Value is exact
- **WHEN** the header matcher is built for `X-Tenant: blue`, and a request carries `X-Tenant: Blue`
- **THEN** it does not match

#### Scenario: Invalid name
- **WHEN** the header matcher is built with the name `X Tenant`
- **THEN** building it panics with an error matching the configuration error

### Requirement: The secure-request matcher
The secure-request matcher SHALL match a request whose resolved scheme is HTTPS: over TLS, under the HTTPS deployment option, or through a trusted proxy's forwarded scheme.

#### Scenario: Plain HTTP
- **WHEN** the secure-request matcher judges a plain HTTP request from a peer that is not a trusted proxy
- **THEN** it does not match

#### Scenario: Trusted proxy forwards HTTPS
- **WHEN** trusted proxies are enabled and trust the forwarded scheme, and a trusted proxy forwards a request it received over HTTPS
- **THEN** it matches

### Requirement: Built-in matchers are safe for concurrent use and read no body
A built-in matcher, and any composition of built-in matchers, SHALL be safe to call from concurrent requests. It SHALL read only the request's method, path, host, scheme and headers, never its body or form.

#### Scenario: Concurrent matching
- **WHEN** one composed matcher judges many requests concurrently under the race detector
- **THEN** each request gets the answer it gets alone, and no race is reported

#### Scenario: Body untouched
- **WHEN** a composition of every built-in matcher judges a request whose body is never readable
- **THEN** the answer is returned and the body is not read

### Requirement: Path matchers follow the router's declared folding
A request SHALL be able to declare that its router folds ASCII letter case, trailing slashes, or both. Under case folding, the path matchers SHALL fold only `A`–`Z`. Under trailing-slash folding, they SHALL drop the trailing slashes of the path the router routes on (as sent, or decoded if so declared), keeping `/`. A request declaring nothing SHALL be compared exactly. The chain's request wrappers SHALL forward the declaration, and a consumer predicate SHALL be able to read it.

#### Scenario: Case folded
- **WHEN** a request that declares case folding arrives for `/ADMIN/users`, and the prefix matcher was built for `/admin`
- **THEN** it matches

#### Scenario: Argument written in capitals
- **WHEN** a request that declares case folding arrives for `/admin`, and the exact matcher was built for `/Admin`
- **THEN** it matches

#### Scenario: Only ASCII is folded
- **WHEN** a request that declares case folding arrives for `/Key` spelled with U+212A KELVIN SIGN in place of `K`, and the exact matcher was built for `/key`
- **THEN** it does not match

#### Scenario: Trailing slash folded
- **WHEN** a request that declares trailing-slash folding arrives for `/admin/users/`, and the exact matcher was built for `/admin/users`
- **THEN** it matches

#### Scenario: Encoded trailing slash is not folded
- **WHEN** a request that declares trailing-slash folding arrives for `/public%2F`, and the exact matcher was built for `/public`
- **THEN** it does not match

#### Scenario: Encoded trailing slash on a router that decodes
- **WHEN** a request that declares trailing-slash folding on the decoded path arrives for `/admin%2F`, and the exact matcher was built for `/admin`
- **THEN** it matches

#### Scenario: Root keeps its slash
- **WHEN** a request that declares trailing-slash folding arrives for `/`, and the exact matcher was built for `/`
- **THEN** it matches

#### Scenario: Nothing declared
- **WHEN** a request declares no folding and arrives for `/admin/`, and the exact matcher was built for `/admin`
- **THEN** it does not match

#### Scenario: Declaration survives client resolution
- **WHEN** the chain resolves the client (trusted proxies or the HTTPS deployment option) for a request that declares case folding, and a rule's prefix matcher was built for `/admin`
- **THEN** a request for `/ADMIN/users` is selected by the rule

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
