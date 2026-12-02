# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (finding F12, Info) found that scrty's OIDC provider sends requests to URLs that a client's registration names:

- logout tokens to `BackChannelLogoutURI`;
- key-set fetches to `JWKSURI`.

Its outbound client confines them by URL (scheme, origin, redirects), never by the address the name resolves to. A client record pointing at `https://10.0.0.5/`, at `127.0.0.1`, at `169.254.169.254` (cloud metadata), or at a name that resolves there, makes the provider reach into its own network. That is server-side request forgery (CWE-918). The `BackChannelLogoutURI` godoc already states this line and how to close it with a custom dialer. The owner has chosen to close it by default instead.

- **Who supplies the URLs.** Client records come from the consumer's registry, which can be fed by tenants or a self-service UI.
- **The proxy gap.** The logout transport follows the proxy environment variables (`http.ProxyFromEnvironment`). Through a proxy, a dial-time check sees only the proxy, so the policy must not silently sit behind one.

OWASP's SSRF guidance:
- check every resolved address at connect time, which also defeats DNS rebinding;
- block loopback, link-local, private, metadata and IPv6 equivalents, unwrapping IPv4-mapped and NAT64 forms;
- treat this block-list as defence in depth beside an allowlist, which ASVS asks for (4.0.3 12.6.1, 5.0 1.3.6) and `outbound.WithAllowedOrigins` already offers.

## What Changes

- **`outbound` gains a connect-time destination policy:**
  - `outbound.WithDialPolicy(p DialPolicy)` installs a `net.Dialer` `ControlContext` that judges every resolved address before connecting, including each happy-eyeballs fallback;
  - `outbound.PublicDestinationsOnly()` is the built-in policy. It refuses addresses that are not globally reachable, from an explicit prefix table taken from the IANA special-purpose registries (dated), plus multicast, with IPv4-mapped and NAT64 forms unwrapped and judged as IPv4;
  - a refusal is a dial error with fixed text that never names the resolved address.
- **A policy is refused at construction when it could be bypassed:**
  - the HTTP client's transport is not an `*http.Transport`;
  - it sets its own `DialContext`, `DialTLSContext` or `DialTLS`;
  - it has a `Proxy`.

  When `outbound` builds its own transport for a policy, it sets no proxy.
- **The provider uses the policy by default for client-registered destinations:**
  - back-channel logout delivery: its own transport drops `ProxyFromEnvironment`;
  - client key-set fetches.
- **A consumer-supplied provider client** (`WithOutbound`, `WithLogoutOutbound(outbound.WithHTTPClient(...))`) must carry a dial policy, or the provider fails construction.
- **Opt-out:** `oidcprovider.WithPrivateClientDestinations()`, for an internal deployment whose relying parties live on private addresses. Its godoc states what it gives up.
- **Operator-trusted outbound is unchanged and can opt in:** relying-party discovery and tokens, introspection, breach lookup and WebAuthn metadata.
- **Documentation:**
  - `outbound` package godoc (confinement is by URL, plus an optional destination policy);
  - `Client.BackChannelLogoutURI` and `Client.JWKSURI` godoc;
  - `WithOutbound`, `WithLogoutOutbound` and the opt-out godoc;
  - `CHANGELOG.md`, under **Security** and **Breaking**.
- **BREAKING (0.x):**
  - a provider whose clients' logout or key-set URLs resolve to private addresses now fails those calls, unless opted out;
  - a provider given its own outbound client without a policy fails construction;
  - logout delivery no longer follows proxy environment variables.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `outbound-http-confinement`: new requirements, a client can refuse non-public destinations at connect time, and a destination policy refuses a transport it cannot guard.
- `oidc-provider-logout`: new requirement, logout delivery refuses non-public destinations by default.
- `oidc-provider-clients`: new requirement, client key-set fetches refuse non-public destinations by default.

## Impact

- **Code:**
  - `outbound/` (policy type, option, built-in policy, prefix table, transport install);
  - `oidcprovider/backchannel.go` (`newLogoutTransport`, `buildLogoutDelivery`);
  - `oidcprovider/options.go` (default client, the check of a consumer client, the opt-out);
  - `oidcprovider/clientkeys.go` (wiring).
- **Tests:**
  - `outbound` unit tables (the prefix table against the IANA ranges, and mapped and NAT64 forms);
  - a loopback listener used to show refusal;
  - `oidcprovider` delivery and key-fetch tests;
  - existing tests that deliver to `httptest` servers on loopback need the opt-out, or a test policy.
- **API:**
  - new `outbound.DialPolicy`, `outbound.WithDialPolicy` and `outbound.PublicDestinationsOnly`;
  - new `oidcprovider.WithPrivateClientDestinations`.
- **Dependencies:** none (`net/netip` from the standard library).
