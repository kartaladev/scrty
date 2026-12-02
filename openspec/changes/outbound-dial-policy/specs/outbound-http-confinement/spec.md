## ADDED Requirements

### Requirement: A client can refuse non-public destinations at connect time
An outbound client SHALL accept a destination policy that judges every address it connects to, after resolution and before connecting, fallbacks included. A refused address SHALL fail the request with an error that does not name the address. The library SHALL offer a built-in policy refusing every address that is not globally reachable, judging IPv4-mapped and NAT64 forms by their IPv4 address. By default a client SHALL have no policy.

#### Scenario: Loopback refused
- **WHEN** a client with the built-in policy requests `https://localhost:8443/` and the name resolves to `127.0.0.1`
- **THEN** the request fails, no connection is made, and the error text does not contain `127.0.0.1`

#### Scenario: Name rebinding to a private address
- **WHEN** a name passes the URL checks and resolves, at connect time, to `10.0.0.5`
- **THEN** the request fails, and no connection is made

#### Scenario: Metadata address
- **WHEN** a client with the built-in policy requests `https://169.254.169.254/`
- **THEN** the request fails

#### Scenario: Mapped and NAT64 forms
- **WHEN** a client with the built-in policy connects to `::ffff:10.0.0.5` or to `64:ff9b::a00:5`
- **THEN** the request fails

#### Scenario: Public address
- **WHEN** a client with the built-in policy requests a URL resolving to a globally reachable address
- **THEN** the request proceeds under the client's other checks

#### Scenario: Consumer policy
- **WHEN** a consumer gives a policy that allows only `192.0.2.10`, and a request resolves to `192.0.2.10`
- **THEN** the request proceeds

### Requirement: A destination policy refuses a transport it cannot guard
Building an outbound client with a destination policy SHALL fail with a configuration error when its HTTP client's transport would bypass the policy: a transport the library cannot install a dialer on, one with its own TLS dial function, or one that sends requests through a proxy. When the library builds the transport for a policy itself, it SHALL use no proxy.

#### Scenario: Proxy configured
- **WHEN** a client is built with the built-in policy and an HTTP client whose transport has a proxy
- **THEN** construction fails with a configuration error naming the proxy

#### Scenario: Custom round tripper
- **WHEN** a client is built with the built-in policy and an HTTP client whose transport is not the standard transport
- **THEN** construction fails with a configuration error

#### Scenario: Library-built transport
- **WHEN** a client is built with the built-in policy and no HTTP client, while `HTTPS_PROXY` is set in the environment
- **THEN** construction succeeds, and requests connect directly and are judged by the policy
