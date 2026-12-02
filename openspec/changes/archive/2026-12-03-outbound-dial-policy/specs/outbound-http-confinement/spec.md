## ADDED Requirements

### Requirement: A client can refuse non-public destinations at connect time
An outbound client SHALL accept a destination policy that judges every address it connects to, after resolution and before connecting, fallbacks included. A refused or panicking judgement SHALL fail the request with a refusal error that does not name the address. A built-in policy SHALL refuse every address not globally reachable, any IPv6 outside global unicast and any zoned address, judging mapped and NAT64 forms by their IPv4 address. By default a client SHALL have no policy.

#### Scenario: Loopback refused
- **WHEN** a client with the built-in policy requests `https://localhost:<port>/` on a server listening on `127.0.0.1`
- **THEN** the request fails with the destination-refused error, the server sees no connection, and the error text does not contain `127.0.0.1`

#### Scenario: Each resolved address is judged
- **WHEN** a name resolves to `127.0.0.1` and `127.0.0.2`, and a consumer policy allows only `127.0.0.2`
- **THEN** no connection is made to `127.0.0.1`, and the request completes through `127.0.0.2`

#### Scenario: Metadata address
- **WHEN** a client with the built-in policy requests `https://169.254.169.254/`
- **THEN** the request fails with the destination-refused error

#### Scenario: Mapped and NAT64 forms
- **WHEN** the built-in policy judges `::ffff:10.0.0.5`, `64:ff9b::a00:5` or `64:ff9b:1::a00:5`
- **THEN** each is refused

#### Scenario: Outside global unicast
- **WHEN** the built-in policy judges `fe80::1%eth0`, `fc00::1` or `5f00::1`
- **THEN** each is refused

#### Scenario: Public address
- **WHEN** the built-in policy judges `8.8.8.8` or `2606:4700::1111`
- **THEN** each is allowed

#### Scenario: Policy panics
- **WHEN** a consumer policy panics while a request connects
- **THEN** the request fails with the destination-refused error, and the process keeps running

### Requirement: A destination policy refuses a transport it cannot guard
Building an outbound client with a destination policy SHALL fail with a configuration error when its HTTP client's transport would bypass the policy: a transport the library cannot install a dialer on, one with its own dial or TLS dial function, or one that sends requests through a proxy. When the library builds the transport for a policy itself, it SHALL use no proxy.

#### Scenario: Proxy configured
- **WHEN** a client is built with the built-in policy and an HTTP client whose transport has a proxy
- **THEN** construction fails with a configuration error naming the proxy

#### Scenario: Custom round tripper
- **WHEN** a client is built with the built-in policy and an HTTP client whose transport is not the standard transport
- **THEN** construction fails with a configuration error

#### Scenario: Own dial function
- **WHEN** a client is built with the built-in policy and an HTTP client whose transport sets its own dial or TLS dial function
- **THEN** construction fails with a configuration error

#### Scenario: Library-built transport
- **WHEN** a client is built with the built-in policy and no HTTP client, while `HTTPS_PROXY` is set in the environment
- **THEN** construction succeeds, and its transport uses no proxy
