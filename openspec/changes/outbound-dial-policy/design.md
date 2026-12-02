# Design

## Context

- **What `outbound` confines today** (`outbound/client.go`): schemes, optional allowed origins, redirect origin and count, the final URL, a time bound and a size bound. It does this by URL, never by the address a name resolves to. Its default `http.Client` uses `http.DefaultTransport`, which follows `ProxyFromEnvironment`.
- **The provider's two client-registered destinations:**
  - **Logout delivery** (`oidcprovider/backchannel.go`, `buildLogoutDelivery`). It uses:
    - the consumer's `LogoutDelivery`; or
    - the `WithOutbound` client, without redirects; or
    - a client of its own over `newLogoutTransport()`, which is `&http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}`, plus any `WithLogoutOutbound` options.
  - **Client key-set fetches** (`oidcprovider/clientkeys.go`) use the `WithOutbound` client, by default `outbound.New()`.
- **Where the URLs come from.** Client records come from the consumer's registry, which can be fed by tenants. Both URLs must be `https`; nothing checks the address.
- **No other client-supplied URLs.** There is no dynamic registration, `request_uri` or `sector_identifier_uri`. The provider answers `request_uri_not_supported`.
- **Operator-trusted destinations are out of scope.** The `Provider` godoc already says private and loopback hosts are accepted for relying-party providers, because internal identity providers live there.
- **Go mechanics:**
  - `net.Dialer.ControlContext` runs after resolution and before connecting, once per candidate address, fallbacks included. It sees literal-IP URLs too.
  - Through an HTTP proxy, the dialer only reaches the proxy.
  - The `net/netip` godoc warns that `IsPrivate` "should not be used for access control", so an explicit prefix table is the basis.

## Goals / Non-Goals

**Goals:**
- By default, a client registration cannot make the provider connect to a non-global address.
- The guard cannot be silently bypassed by a proxy, a custom dialer, or a consumer-supplied client.
- A reusable policy that operator-trusted outbound clients can opt into.

**Non-Goals:**
- **Turning the policy on for operator-trusted outbound.** It would break internal identity providers, which the `Provider` godoc promises to support.
- **Checking the destination behind a proxy.** It is refused instead (D2).
- **Replacing allowlists.** `WithAllowedOrigins` stays the primary control where a consumer can list its relying parties.

## Decisions

### D1. A connect-time destination policy in `outbound`

- **Mechanism.**

  ```go
  // DialPolicy judges an address the client is about to connect to.
  type DialPolicy func(ctx context.Context, network string, addr netip.AddrPort) error

  func WithDialPolicy(p DialPolicy) Option   // nil is ErrConfig
  func PublicDestinationsOnly() DialPolicy
  ```

  - `install` builds the transport:
    - with no consumer client, a clone of `http.DefaultTransport` with `Proxy: nil`;
    - otherwise a clone of the consumer's `*http.Transport`.

    In both, `DialContext` is replaced with a `net.Dialer` whose `ControlContext` parses the address into a `netip.AddrPort` and calls the policy.
  - The dialer keeps the transport's timeouts.
  - A refusal returns `ErrDestinationRefused` (new, exported). Its fixed text names no address, and the outbound error wraps it.
- **The built-in policy.**
  - `addr.Unmap()`.
  - Then decode NAT64 `64:ff9b::/96` and `64:ff9b:1::/48` to their embedded IPv4.
  - Then refuse if the address is in the table, or is multicast, unspecified, or invalid. The table comes from the IANA IPv4 and IPv6 special-purpose registries, entries with "Globally Reachable = False" plus not-applicable entries, dated in a comment:
    - IPv4: 0.0.0.0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24, 192.88.99/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 240/4 and 255.255.255.255/32;
    - IPv6: ::/128, ::1/128, 100::/64, 2001::/23, 2001:db8::/32, 2002::/16, 3fff::/20, 5f00::/16, fc00::/7 and fe80::/10.
  - The globally reachable anycast exceptions inside 192.0.0/24 and 2001::/23 are refused too. That is stricter, and harmless for logout and key sets.
  - Teredo (2001::/32) and 6to4 (2002::/16) are refused whole, because they can carry any IPv4 address.
- **Default:** an `outbound.Client` has no policy unless given one. That is today's behaviour for every existing outbound use.
- **Override:** `WithDialPolicy` accepts any consumer function, for example an allowlist of internal IPs.
- **Rejected:**
  - **Taking `code.dny.dev/ssrf`:** 11 stars, a single maintainer, read 2026-12-02 (drifts).
  - **Taking `doyensec/safeurl`:** it had a stale-blocklist advisory, GO-2026-5997, for missing IPv6 ranges.

  A small table owned by scrty and tested against IANA avoids a supply-chain dependency in a security library.

### D2. A policy refuses a transport it cannot guard

- **Mechanism.** In `config.resolve`, when a policy is set and a consumer client is given, the following are each `ErrConfig`, naming the cause:
  - its `Transport` is neither nil nor an `*http.Transport`;
  - it sets its own `DialContext`, `DialTLSContext` or `DialTLS`, which the policy cannot wrap and must not silently replace;
  - its `Proxy` is non-nil.
- **Default:** a library-built transport for a policy uses no proxy.
- **Override:** none that keeps the policy. A consumer who needs a proxy turns the policy off for that client and relies on the proxy's own egress rules. The godoc states this line (`library-design.md` rule 4).

### D3. The provider uses the policy for client-registered destinations

- **Mechanism.**
  - **The default key-fetch client:** `outbound.New(outbound.WithDialPolicy(outbound.PublicDestinationsOnly()))`.
  - **The default logout client:** `newLogoutTransport()` drops `ProxyFromEnvironment`, and the policy is added before the consumer's `WithLogoutOutbound` options. A consumer's `WithHTTPClient` with a proxy then fails construction (D2), and the error is wrapped as `ErrConfig: WithLogoutOutbound: …`.
  - **A consumer `WithOutbound` client:** construction checks `client.HasDialPolicy()`, a new read-only accessor, and refuses a client without one.
  - **A consumer `LogoutDelivery`:** it is the consumer's code and stays theirs (`library-design.md` rule 5). The godoc says the policy does not apply to it.
- **Default:** on.
- **Override:** `oidcprovider.WithPrivateClientDestinations()`. It skips both the policy and the consumer-client check, for internal deployments. Its godoc states that a client's registration can then reach the provider's network, and recommends `WithAllowedOrigins` instead where the relying parties can be listed.

### D4. Documentation

- The `outbound` package godoc: confinement by URL, plus the optional destination policy and its proxy line.
- `Client.BackChannelLogoutURI` and `Client.JWKSURI`: replace "a private or loopback host is accepted" with the new default and the opt-out.
- `WithOutbound`, `WithLogoutOutbound` and `WithPrivateClientDestinations`.
- The CHANGELOG gets **Security** (F12) and **Breaking** (private destinations refused, consumer clients need a policy, no proxy for logout delivery).

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| A name resolves to a private, loopback, link-local or metadata address | Handled, tested (1.2) | The request fails with `ErrDestinationRefused`, and no connection is made |
| DNS rebinding between the URL check and the connect | Handled, tested (1.3) | Judged at connect time, per address |
| One resolved address is public and a fallback is private | Handled, tested (1.3) | The private candidate is refused. A public one may connect |
| IPv4-mapped (`::ffff:10.0.0.5`) or NAT64 (`64:ff9b::a00:5`) address | Handled, tested (1.2) | Refused as the embedded IPv4 address |
| Teredo or 6to4 address | Handled, tested (1.2) | Refused whole |
| Literal IP in the URL | Handled, tested (1.2) | Judged the same way |
| Proxy on a consumer transport with a policy | Handled, tested (2.1) | `ErrConfig` naming the proxy |
| `HTTPS_PROXY` set, library-built transport | Handled, tested (2.1) | Connects directly, under the policy |
| Consumer transport not an `*http.Transport`, or with its own dialer or TLS dialer | Handled, tested (2.1) | `ErrConfig` |
| `WithDialPolicy(nil)` | Handled, tested (2.1) | `ErrConfig` |
| The consumer's policy panics | Accepted | It propagates as the consumer's defect on the dialing goroutine, as for any consumer dialer |
| The refusal text leaks the internal address | Handled, tested (1.2) | Fixed text only |
| The IANA table goes stale | Handled, tested (1.1) | The table test pins each registry entry by date. An update is a reviewed change |
| A provider `WithOutbound` client without a policy | Handled, tested (3.2) | `ErrConfig`, unless `WithPrivateClientDestinations` is given |
| A consumer `LogoutDelivery` | Accepted, documented (D3) | Not guarded. It is the consumer's code |
| Internal relying parties stop receiving logout tokens after upgrading | Handled by override (D3) | Delivery reported failed. `WithPrivateClientDestinations` restores it |

## Risks / Trade-offs

- [Existing tests deliver to `httptest` servers on 127.0.0.1] → They use `WithPrivateClientDestinations()`, or a test policy allowing loopback, in the same change.
- [Over-blocking anycast exceptions] → Harmless for these two destinations. A consumer policy can allow them.

## Migration Plan

- Internal deployments add `WithPrivateClientDestinations()`.
- Consumers passing their own outbound clients add `outbound.WithDialPolicy(outbound.PublicDestinationsOnly())`.

## References

### Researched (accessed 2026-12-02)

- **D1, connect-time checks.** [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html):
  - check every resolved address at connect time;
  - checking DNS answers separately does not stop rebinding;
  - block metadata and private ranges, IPv6 included, unwrapping mapped and NAT64 forms;
  - a block-list is "not an impenetrable wall".
- **D1, the ranges.**
  - [IANA IPv4 Special-Purpose Address Registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml);
  - [IANA IPv6 Special-Purpose Address Registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml).
- **Allowlist first.**
  - [ASVS 4.0.3 V12.6.1](https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/en/0x20-V12-Files-Resources.md);
  - [ASVS 5.0.0 1.3.6](https://github.com/OWASP/ASVS/tree/v5.0.0).

  These ask for an allowlist. The block-list is defence in depth beside `WithAllowedOrigins`.
- **D3, the spec says nothing on addresses.** [OpenID Connect Back-Channel Logout 1.0 §2.2, §4](https://openid.net/specs/openid-connect-backchannel-1_0.html) gives only URI rules.
- **D1, libraries considered and not taken.**
  - [daenney/ssrf v0.3.0](https://github.com/daenney/ssrf): 11 stars, last push 2026-07-07, no OSV entries;
  - [doyensec/safeurl v0.2.6](https://github.com/doyensec/safeurl): 116 stars, advisory GHSA-xgch-x3mx-cm3c / GO-2026-5997.

  Read 2026-12-02; these live figures drift.

### Primary documentation

- **D1, Go mechanics.** The Go standard library godoc for `net.Dialer.ControlContext`, `net/netip.Addr.Unmap` and `net/netip.Addr.IsPrivate` (its access-control warning), and `net/http.Transport.Proxy`.
- **D3, what stays operator-trusted.** Reasoned from scrty's own settled specs (`outbound-http-confinement`, `oidc-provider-logout`, `oidc-provider-clients`).
