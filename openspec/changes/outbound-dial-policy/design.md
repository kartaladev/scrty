# Design

## Context

- **What `outbound` confines today** (`outbound/client.go`): schemes, optional allowed origins, redirect origin and count, the final URL, a time bound and a size bound. It does this by URL, never by the address a name resolves to. Its default `http.Client` uses `http.DefaultTransport`, which follows `ProxyFromEnvironment`.
- **The provider's two client-registered destinations:**
  - **Logout delivery** (`oidcprovider/backchannel.go`, `buildLogoutDelivery`). It uses:
    - the consumer's `LogoutDelivery`; or
    - the `WithOutbound` client, without redirects; or
    - a client of its own over `newLogoutTransport()`, which is `&http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}`, plus any `WithLogoutOutbound` options.
  - **Client key-set fetches** (`oidcprovider/clientkeys.go`) use the `WithOutbound` client, by default `outbound.New()`, whose transport follows `ProxyFromEnvironment`.
- **How `outbound` reports a transport error.** `exchange` wraps the transport's error (`outbound/client.go:550`): `outbound: <method> <url>: <*url.Error>`, and a dial error's text names the resolved address (`dial tcp 127.0.0.1:443: …`).
- **Who passes their own client today.** The conformance OP (`test/cmd/conformanceop/op.go:111`, `WithLogoutOutbound(outbound.WithHTTPClient(trustingClient()))`), and seven `oidcprovider` test sites that pass `httptest`'s `srv.Client()`, whose transport sets its own `DialContext`.
- **Where the URLs come from.** Client records come from the consumer's registry, which can be fed by tenants. Both URLs must be `https`; nothing checks the address.
- **No other client-supplied URLs.** There is no dynamic registration, `request_uri` or `sector_identifier_uri`. The provider answers `request_uri_not_supported`.
- **Operator-trusted destinations are out of scope.** The `Provider` godoc already says private and loopback hosts are accepted for relying-party providers, because internal identity providers live there.
- **Go mechanics:**
  - `net.Dialer.ControlContext` runs after resolution and before connecting, once per candidate address, fallbacks included. It sees literal-IP URLs too.
  - Through an HTTP proxy, the dialer only reaches the proxy.
  - Setting a custom `DialContext` on a transport turns off automatic HTTP/2 unless `ForceAttemptHTTP2` is true.
  - A link-local IPv6 address can carry a zone (`fe80::1%eth0`), which `netip.Addr` keeps.
  - The `net/netip` godoc warns that `IsPrivate` "should not be used for access control", so an explicit prefix table is the basis.

## Goals / Non-Goals

**Goals:**
- By default, a client registration cannot make the provider connect to a non-global address.
- The guard cannot be silently bypassed by a proxy, a custom dial or TLS dial function, or a consumer-supplied client.
- A reusable policy that operator-trusted outbound clients can opt into.

**Non-Goals:**
- **Turning the policy on for operator-trusted outbound.** It would break internal identity providers, which the `Provider` godoc promises to support.
- **Checking the destination behind a proxy.** It is refused instead (D2).
- **Replacing allowlists.** `WithAllowedOrigins` stays the primary control where a consumer can list its relying parties.

## Decisions

### D1. A connect-time destination policy in `outbound`

- **Mechanism.**

  ```go
  // DialPolicy judges an address the client is about to connect to. It may
  // be called concurrently, and must be safe for that.
  type DialPolicy func(ctx context.Context, network string, addr netip.AddrPort) error

  func WithDialPolicy(policy DialPolicy) Option // nil is ErrConfig
  func PublicDestinationsOnly() DialPolicy

  // ErrDestinationRefused wraps ErrRefused.
  var ErrDestinationRefused = fmt.Errorf("%w: destination not allowed", ErrRefused)

  func (c *Client) HasDialPolicy() bool
  ```

  - **Building the transport, in `New`:**
    - no consumer client, or a consumer client with a nil `Transport`: a transport with net/http's documented defaults and no proxy (`internal/stdtransport`), because the stock `http.DefaultTransport` sets its own dial function and so cannot be cloned under a policy. Only an application's replacement `*http.Transport` with no dial hook is cloned, without its proxy;
    - otherwise a clone of the consumer's `*http.Transport`, checked first (D2).
  - **The dialer** replaces `DialContext`. It is a `net.Dialer` with `Timeout: 30s` and `KeepAlive: 30s`, the values `http.DefaultTransport` uses, and a `ControlContext` that parses the address into a `netip.AddrPort` and calls the policy. A parse failure is a refusal.
  - **HTTP/2** stays as the consumer's transport had it. Installing a `DialContext` turns off net/http's automatic HTTP/2, so the clone gets HTTP/2 exactly where the consumer's transport had it: when net/http's own setup enabled it (the consumer forced it, or set neither `TLSClientConfig` nor `TLSNextProto`), or when the consumer's own `TLSNextProto` has an `"h2"` entry. A consumer transport with its own `TLSClientConfig` and no `ForceAttemptHTTP2` keeps speaking HTTP/1, and a `TLSNextProto` with no `"h2"` entry keeps HTTP/2 off. The library-built transport keeps HTTP/2, whether it is built from net/http's documented defaults or cloned from an application's replacement default. A consumer transport keeps HTTP/2 when it had it, judged from what the consumer configured, not from fields net/http fills in on first use (a used transport's `TLSNextProto` holds net/http's own `h2` entry). The consumer's transport is cloned first, which runs net/http's one-time HTTP/2 setup under its own `sync.Once`, and only then judged, so nothing reads a field net/http may be writing for a concurrent request. The clone never keeps a consumer `TLSNextProto` entry: an x/net `ConfigureTransports` "h2" entry hands connections to a pool shared with the original transport, which can then serve requests over connections the policy never judged. A clone that had HTTP/2 gets a nil `TLSNextProto` and `ForceAttemptHTTP2`, so net/http builds HTTP/2 on the clone alone; one that had it off gets an empty map. (Amended 2026-12-03 after `/code-review`, reproduced: a used transport's requests failed with a malformed response, a consumer h2 entry carried a request over an unjudged connection, and `-race` reported the pre-clone read.) A `Transport.Protocols` the consumer set takes precedence, as in net/http; `Clone` copies it. (Amended 2026-12-03 after review: the first implementation forced HTTP/2 on every policy transport.)
  - **A panicking policy** is recovered in `ControlContext` and treated as a refusal, logged at ERROR without the address, once per refused connection attempt. A name with several candidates can log more than once for one request: `ControlContext` has no per-request hook to deduplicate on. A guard that crashes must not let the dial through or take the process down.
  - **Cancellation:** `ControlContext` passes the dial's context to the policy. net/http detaches a dial from its request (`Transport` dials on `context.WithoutCancel` of the request's context), so cancelling a request returns the context's error at once, while the dial, and a policy still judging it, runs on until the dialer's 30 s timeout or until the transport cancels the orphaned dial (`CloseIdleConnections`). The `DialPolicy` godoc says so and asks a policy to return promptly. (Amended 2026-12-03: the first wording said a cancelled request cancels the policy's context.)
  - **The refusal error.** `exchange` checks `errors.Is(err, ErrDestinationRefused)`. If it matches, it returns a fresh `fmt.Errorf("outbound: %s %s: %w", method, rawURL, ErrDestinationRefused)`, dropping the `*url.Error` whose text names the resolved address. The URL the caller gave is kept. A literal-IP URL therefore shows its own address, which the caller already holds.
- **The built-in policy.** In order:
  1. A zoned address is refused.
  2. `addr.Unmap()`.
  3. `64:ff9b::/96` (well-known NAT64) is decoded to its embedded IPv4 address.
  4. An IPv6 address outside `2000::/3`, the global unicast space, is refused.
  5. The address is refused if it is in the table, multicast, unspecified or invalid.

  The table comes from the IANA IPv4 and IPv6 special-purpose registries, entries with "Globally Reachable = False" plus not-applicable entries, dated in a comment:
  - IPv4: 0.0.0.0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24, 192.88.99/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 240/4 and 255.255.255.255/32;
  - IPv6 inside `2000::/3`: 2001::/23, 2001:db8::/32, 2002::/16 and 3fff::/20. `64:ff9b:1::/48` (local-use NAT64, which can embed any address) lies outside `2000::/3`, so step 4 refuses it whole; it stays in the table as well, explicitly. The other entries outside `2000::/3` (::/128, ::1/128, 100::/64, 100:0:0:1::/64, 5f00::/16, fc00::/7, fe80::/10) are covered by step 4 and still listed in the table test.
  - The globally reachable anycast exceptions inside 192.0.0/24 and 2001::/23 are refused too. That is stricter, and harmless for logout and key sets.
  - Teredo (2001::/32) and 6to4 (2002::/16) are refused whole, because they can carry any IPv4 address.
- **Default:** an `outbound.Client` has no policy unless given one. That is today's behaviour for every existing outbound use.
- **Override:** `WithDialPolicy` accepts any consumer function, for example an allowlist of internal IPs.
- **Decided in implementation** (2026-12-03):
  - **A replaced `http.DefaultTransport`.** An application may replace the global transport with one that is not an `*http.Transport`, or one with its own dial hook (a tracing wrapper, say). A policy client then builds its transport from net/http's documented defaults instead of failing in `New`, because the consumer did not hand that transport to this client, and the policy still guards every connection. What the consumer gives up: the global wrapper does not see this client's traffic. The godoc states it. Rejected: refusing at construction, which would break every provider in such an application for a wrapper unrelated to the client.
  - **The policy's own error is dropped.** The caller sees only `ErrDestinationRefused`, so a consumer policy's error text cannot leak the address. A policy that needs its reasons records them itself; the godoc says so.
  - **The panic record carries the panic's type only**, never its value, which may hold the address.
- **Rejected:**
  - **Taking `code.dny.dev/ssrf`:** 11 stars, a single maintainer, read 2026-12-02 (drifts).
  - **Taking `doyensec/safeurl`:** it had a stale-blocklist advisory, GO-2026-5997, for missing IPv6 ranges.
  - **A deny-list for IPv6 only.** New special-purpose IPv6 blocks keep being assigned, which is the defect behind GO-2026-5997. Allowing only global unicast fails safe when the registry grows.

  A small table owned by scrty and tested against IANA avoids a supply-chain dependency in a security library.

### D2. A policy refuses a transport it cannot guard

- **Mechanism.** In `New`, when a policy is set and a consumer client is given, each of the following is `ErrConfig`, naming the cause:
  - its `Transport` is neither nil nor an `*http.Transport` (any other `RoundTripper`);
  - it sets its own `Dial`, `DialContext`, `DialTLS` or `DialTLSContext`, which the policy cannot wrap and must not silently replace. `httptest`'s `srv.Client()` is one such client;
  - its `Proxy` is non-nil.
- **Default:** a library-built transport for a policy uses no proxy.
- **Override:** none that keeps the policy. A consumer who needs a proxy turns the policy off for that client and relies on the proxy's own egress rules. A test that trusts an `httptest` server builds an `*http.Transport` with the server's `srv.Certificate()` in its root pool. The godoc states this line (`library-design.md` rule 4).

### D3. The provider uses the policy for client-registered destinations

- **Mechanism.**
  - **The default key-fetch client:** `outbound.New(outbound.WithDialPolicy(outbound.PublicDestinationsOnly()))`, built in `oidcprovider.New`. It no longer follows proxy environment variables.
  - **The default logout client:** `newLogoutTransport()` drops `ProxyFromEnvironment`, and the policy is added before the consumer's `WithLogoutOutbound` options. A consumer's `WithHTTPClient` with a proxy then fails construction (D2), and the error is wrapped as `ErrConfig: WithLogoutOutbound: …`.
  - **A consumer `WithOutbound` client:** construction checks `client.HasDialPolicy()` and refuses a client without one. A nil client is already `ErrConfig`.
  - **A consumer `LogoutDelivery`:** it is the consumer's code and stays theirs (`library-design.md` rule 5). The godoc says the policy does not apply to it.
- **Default:** on.
- **Override:** `oidcprovider.WithPrivateClientDestinations()`. It skips both the policy and the consumer-client check, for internal deployments. The provider's own clients still follow no proxy environment variables under it: the logout transport never does, and the default key-fetch client is built on a transport without a proxy in both modes (decided 2026-12-03, so D4's CHANGELOG line holds whatever the mode). A consumer who needs a proxy passes their own `WithOutbound` client, which the opt-out accepts. Its godoc states that a client's registration can then reach the provider's network, and recommends `WithAllowedOrigins` instead where the relying parties can be listed.
- **The conformance OP** delivers to relying parties on the Docker network's private addresses, so it adds `WithPrivateClientDestinations()`. `make conformance` runs in the gate.

### D4. Documentation

- The `outbound` package godoc: confinement by URL, plus the optional destination policy and its proxy line.
- `Client.BackChannelLogoutURI` and `Client.JWKSURI`: replace "a private or loopback host is accepted" with the new default and the opt-out.
- `WithOutbound`, `WithLogoutOutbound` and `WithPrivateClientDestinations`.
- The CHANGELOG gets `### Security` (F12) and `### BREAKING`:
  - private destinations are refused;
  - a consumer `WithOutbound` client needs a policy (`outbound.New` itself refuses one on a transport it cannot guard); a transport given through `WithLogoutOutbound` gets the provider's policy, and one with a custom `RoundTripper`, its own dial function (such as `srv.Client()`) or a proxy fails construction. Neither check applies under `WithPrivateClientDestinations()`;
  - neither logout delivery nor the default key-set fetch follows proxy environment variables.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| A name resolves to a loopback, private, link-local or metadata address | Handled, tested (1.2) | `ErrDestinationRefused`, which is `ErrRefused`; no connection is made |
| The refusal text leaks the resolved address | Handled, tested (1.2) | A fresh error without the `*url.Error`; a request to `localhost` never shows `127.0.0.1` |
| DNS rebinding between the URL check and the connect | Handled, tested (1.3) | Judged at connect time, per address |
| One resolved candidate is allowed and another refused | Handled, tested (1.3) | The refused candidate never connects; the allowed one may |
| IPv4-mapped (`::ffff:10.0.0.5`) or NAT64 (`64:ff9b::a00:5`) address | Handled, tested (1.1) | Judged as the embedded IPv4 address |
| Local-use NAT64, Teredo or 6to4 address | Handled, tested (1.1) | Refused whole |
| An IPv6 address outside global unicast, including a block assigned after the table | Handled, tested (1.1) | Refused |
| A zoned link-local address (`fe80::1%eth0`) | Handled, tested (1.1) | Refused |
| Literal IP in the URL | Handled, tested (1.2) | Judged the same way |
| The policy panics | Handled, tested (1.2) | Recovered; the dial is refused and one ERROR per refused connection attempt is logged without the address |
| The policy is called concurrently | Handled, tested (1.2 under `-race`) | The built-in policy is pure; the godoc requires the same of a consumer's |
| The dial's context is cancelled | Handled, tested (1.2) | The request fails with the context's error, as before |
| HTTP/2 lost, or turned on, by installing a dialer | Handled, tested (1.2) | The consumer's protocol choice is kept: HTTP/2 where net/http would have negotiated it, HTTP/1 for a transport with its own `TLSClientConfig` and no `ForceAttemptHTTP2` |
| A NAT64 network-specific prefix (RFC 6052) inside `2000::/3` embeds a private IPv4 address | Accepted, documented | Allowed as global unicast; the library cannot know an operator's prefix. Override: a consumer `DialPolicy` that decodes its own prefix and delegates to `PublicDestinationsOnly()`, stated in its godoc |
| `New` runs net/http's first-use setup on the consumer's transport | Accepted, documented | `Clone` runs it under net/http's own `sync.Once`, so after `New` the consumer's transport is configured as if it had been used: a later change to its `TLSNextProto` is ignored, as for any used transport. A transport must be fully configured before it is given to `New`; the `WithDialPolicy` godoc says so. Rejected: copying the fields by hand instead of `Clone`, which would drift from net/http |
| A refusal by the policy of a consumer's `WithOutbound` client | Accepted, documented | Delivery through that client is the provider's own, so it reports `refused`; the opt-out does not lift the consumer client's own policy, and the event's godoc says the refusal comes from the provider's policy or the policy of the client given to `WithOutbound` |
| A consumer transport's own `TLSNextProto` entries (an x/net HTTP/2 transport, a custom ALPN handler) | Accepted, documented, tested (1.2) | Dropped, never used: they could carry requests over connections the policy did not judge. HTTP/2 is rebuilt by net/http on the clone, so x/net settings such as `ReadIdleTimeout` do not carry over. Rejected: refusing such transports with `ErrConfig`, which would reject common `ConfigureTransport` users. An "h2" key with a nil value counts as HTTP/2 off, as in net/http; `GODEBUG=http2client=0` gives HTTP/1 |
| A consumer transport's `RegisterProtocol` registrations (an HTTP/3 or alternative round tripper) | Accepted, documented | `Transport.Clone` does not copy them, so a policy client does not use them. Nothing bypasses the dialer; the `WithDialPolicy` godoc states it |
| A refused first candidate masks a later candidate's own connect failure | Accepted | The caller sees `ErrDestinationRefused` rather than the later failure's reason |
| The request cancelled while the policy runs | Handled, tested (1.2) | The request fails with the context's error at once, no connection, not `ErrDestinationRefused`; the policy's own context is cancelled only when the transport cancels the orphaned dial, and the test pins that it then returns |
| Proxy on a consumer transport with a policy | Handled, tested (2.1) | `ErrConfig` naming the proxy |
| `HTTPS_PROXY` set, library-built transport | Handled, tested (2.1) | The installed transport's `Proxy` is nil |
| Consumer client with a nil `Transport` | Handled, tested (2.1) | Builds the library transport: net/http's documented defaults, or a clone of an application's replacement default with no dial hook; no proxy either way |
| Consumer transport not an `*http.Transport`, or with its own dial or TLS dial function | Handled, tested (2.1) | `ErrConfig` |
| `WithDialPolicy(nil)` | Handled, tested (2.1) | `ErrConfig` |
| The IANA table goes stale | Handled, tested (1.1) | The table test pins each registry entry by date; IPv6 fails safe through step 4 |
| A provider `WithOutbound` or `WithLogoutOutbound` client without a policy | Handled, tested (3.2) | `ErrConfig`, unless `WithPrivateClientDestinations` is given |
| A consumer `LogoutDelivery` | Accepted, documented (D3) | Not guarded. It is the consumer's code |
| Internal relying parties stop receiving logout tokens after upgrading | Handled by override (D3), tested (3.1) | Delivery reported failed under its own reason, `refused`, kept even when the delivery's bound or `Shutdown` ends the context after the refusal; a consumer's own `LogoutDelivery` failing on its own policy is reported as `delivery`, since the opt-out does not reach it (log record and event cause), never naming the address, so an operator can tell a policy refusal from an outage. `WithPrivateClientDestinations` restores delivery |
| Opt-out, with the global `http.DefaultTransport` replaced by an application wrapper | Handled, tested (3.4) | The default key-fetch client is built on a transport with net/http's documented defaults (time bounds and idle limits included) and no proxy, from the same internal helper `outbound` uses for its own fallback; the global wrapper does not see that traffic, as for a policy client |
| Each provider's key-fetch client keeps its own idle connections | Accepted | One idle pool per provider instead of the shared default transport; `Shutdown` does not close it, and idle connections expire after net/http's 90 s idle timeout |
| The global `http.DefaultTransport` replaced by an unguardable one | Handled, tested (`TestNew_DialPolicyWhenDefaultTransportIsReplaced`) | A policy client builds its own transport from net/http's defaults; the global wrapper does not see its traffic |
| A refused IPv4 fallback and an ordinary IPv6 connect failure in one dial | Accepted | Go returns the primary family's error, whose text can name that address, as for any dial error today |
| A consumer policy that ignores `ctx` and blocks | Accepted, documented | Its dial goroutine is held past the request; the godoc requires a prompt policy that honours `ctx` |
| A deployment that reached key sets through a proxy | Accepted, documented (D4) | Fetches go direct; the consumer supplies a client and opts out, or drops the proxy |

## Risks / Trade-offs

- [Existing tests deliver to `httptest` servers on 127.0.0.1 through `srv.Client()`] → They use `WithPrivateClientDestinations()`, or a transport built from `srv.Certificate()` with a test policy allowing loopback, in the same change.
- [The conformance OP stops delivering] → It opts out (D3), and `make conformance` is in the gate.
- [Over-blocking anycast exceptions] → Harmless for these two destinations. A consumer policy can allow them.

## Migration Plan

- Internal deployments add `WithPrivateClientDestinations()`.
- Consumers passing their own outbound clients add `outbound.WithDialPolicy(outbound.PublicDestinationsOnly())`, and drop any proxy or custom dial function from that client.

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

- **D1, Go mechanics.** The Go standard library godoc for `net.Dialer.ControlContext`, `net/netip.Addr.Unmap`, `net/netip.Addr.Zone` and `net/netip.Addr.IsPrivate` (its access-control warning), `net/http.Transport.Proxy` and `ForceAttemptHTTP2`, and `net/http/httptest.Server.Client` and `Certificate`.
- **D3, what stays operator-trusted.** Reasoned from scrty's own settled specs (`outbound-http-confinement`, `oidc-provider-logout`, `oidc-provider-clients`).
