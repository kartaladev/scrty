# Outbound Dial Policy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** a connect-time destination policy in `outbound`, refusing non-public addresses and unguardable transports, used by default for the provider's two client-registered destinations, with an opt-out.

**Architecture:**

- `outbound.New` installs a `net.Dialer` whose `ControlContext` calls the policy. A refusal error never carries the resolved address. Proxies, custom round trippers and custom dial functions are refused at construction.
- `oidcprovider` builds its key-fetch and logout clients with the built-in policy and no proxy, refuses consumer clients without one, and offers `WithPrivateClientDestinations()`.

**Tech Stack:** Go 1.27, `net/netip`, `net/http/httptest`, testify, `table-test`.

**Spec:** `outbound-dial-policy/specs/{outbound-http-confinement,oidc-provider-logout,oidc-provider-clients}/spec.md` and `design.md` D1–D4.

## Global Constraints

- **API:**
  - `type DialPolicy func(ctx context.Context, network string, addr netip.AddrPort) error`;
  - `func WithDialPolicy(policy DialPolicy) Option` (nil is `ErrConfig`); `func PublicDestinationsOnly() DialPolicy`;
  - `var ErrDestinationRefused`, which wraps `ErrRefused`; `func (c *Client) HasDialPolicy() bool`;
  - `func oidcprovider.WithPrivateClientDestinations() Option`.
- **Built-in policy order:** zone → refuse; `Unmap`; decode `64:ff9b::/96`; IPv6 outside `2000::/3` → refuse; table, multicast, unspecified, invalid → refuse.
- **Dialer:** `Timeout: 30s`, `KeepAlive: 30s`; `ForceAttemptHTTP2: true` unless `TLSNextProto` is non-nil; library-built transport `Proxy: nil`.
- **Refusal text:** `outbound: <method> <url>: <ErrDestinationRefused>`, built fresh. A panicking policy refuses and logs one ERROR without the address.
- **Unguardable:** a non-`*http.Transport` round tripper, any of `Dial`, `DialContext`, `DialTLS`, `DialTLSContext`, or a non-nil `Proxy` → `ErrConfig`.
- **Tests never use `srv.Client()` with a policy.** They build an `*http.Transport` with `srv.Certificate()` in its root pool, and reach the server as `localhost`.

## Review Focus

1. **A URL whose host is an IPv6 literal with a zone (`https://[fe80::1%25eth0]/`).** Expected: refused. Add a row to 1.2.
2. **A redirect from a public host to a loopback host.** Expected: the redirect target is judged at its own connect and refused. A cross-origin redirect is refused by the origin check before any connect, so the row is a same-origin redirect whose name now resolves to loopback, through 1.3's resolver seam. Add a row to 1.3.
3. **A reused keep-alive connection after the policy changed.** Expected: not applicable, since a client's policy is fixed at `New`; the godoc says so. Covered by review.
4. **`WithLogoutOutbound` options given together with `WithPrivateClientDestinations()`.** Expected: the consumer's options apply, and no policy is added. Add a row to 3.2.
5. **The provider's logout pool delivering to many clients when one is refused.** Expected: only that client's delivery fails. Add a row to 3.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.4, 2.1–2.2 | `outbound/client.go`, the new `outbound/dialpolicy.go`, `outbound/dialpolicy_prefixes.go`, their tests | Opus | security-critical refusal logic written for the first time, with panic recovery and concurrency, used by an interface other lanes compile against |
| B (after A) | 3.1–3.4 | `oidcprovider/backchannel.go`, `options.go`, `clientkeys.go`, `provider.go`, `client.go` (godoc only, if gopls finds a caller), the `oidcprovider` tests listed in 3.4, `test/cmd/conformanceop/op.go`, and `httpsec` or `test/` tests gopls finds building a provider over loopback | Opus | a breaking change across several modules, where a test moved to the opt-out could hide a real regression |
| C (after B) | 4.1 | godoc in `outbound` and `oidcprovider`, `CHANGELOG.md` | Sonnet | documentation |

**Review after each dispatch:** A and B get fresh Opus reviewers; C a Sonnet reviewer. Before 5.2, one whole-branch review on Opus.

### Tasks 1.1–1.4, 2.1–2.2: outbound

**Interfaces:**

- Produces: the `outbound` API from the Global Constraints.

**Steps:**

- [ ] **Step 1:** Write 1.1 against a `PublicDestinationsOnly` stub that allows everything. `3ffe::1` is an allowed row (inside `2000::/3`, in no special-purpose entry); `4000::1` and `1fff:ffff:…:ffff` are refused by the global-unicast rule. Run `go test -run TestPublicDestinationsOnly -count=1 ./outbound/`. Expected: FAIL.
- [ ] **Step 2:** Implement the table and the judge. Expected: PASS.
- [ ] **Step 3:** Write 1.2 and 1.3, plus Review Focus rows 1–2 (row 1 in 1.2, row 2 in 1.3). 1.2's concurrency row asserts connections equal judgements; its HTTP/2 rows pin that the consumer's protocol choice is kept, and a cancel-while-judging row pins the context's error. 1.3 resolves `localhost` to `127.0.0.1` then `127.0.0.2`, or to `::1` then `127.0.0.1` where `127.0.0.2` is not on loopback, and fails when neither pair is available. Expected: FAIL, because it connects and no policy is called. Implement the install, the resolver seam, the recovery and the fresh error. Expected: PASS.
- [ ] **Step 4:** Write 2.1. Expected: FAIL. Implement the checks. Expected: PASS. Run the `outbound` scope with `-race`. Commit: `feat(outbound): refuse non-public destinations at connect time`.

### Tasks 3.1–3.4: provider

**Interfaces:**

- Consumes: `outbound.WithDialPolicy`, `PublicDestinationsOnly`, `HasDialPolicy`, `ErrDestinationRefused`.
- Produces: `oidcprovider.WithPrivateClientDestinations()`.

**Steps:**

- [ ] **Step 1:** Write 3.1–3.3 plus Review Focus rows 4–5. Expected: FAIL; delivered, built, fetched.
- [ ] **Step 2:** Implement D3. Expected: PASS.
- [ ] **Step 3:** Move the existing loopback tests and the conformance OP. Run the full scope. Expected: PASS. Commit: `feat(oidcprovider): refuse private client destinations by default`.

### Task 4.1

- [ ] **Step 1:** Write the D4 docs. Commit.
- [ ] **Step 2 (5.1, 5.2):** The main session runs the scoped verification, the whole-branch review, and the full gate with `make conformance`.
