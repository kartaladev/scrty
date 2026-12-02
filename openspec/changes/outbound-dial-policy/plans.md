# Outbound Dial Policy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** add a connect-time destination policy to `outbound`, refusing unguardable transports, and turn it on by default for the provider's client-registered destinations (back-channel logout, client key sets), with one opt-out.

**Architecture:**

- `outbound.WithDialPolicy` installs a `net.Dialer.ControlContext` on a cloned `*http.Transport`.
- `PublicDestinationsOnly` judges unmapped, NAT64-decoded addresses against a dated IANA prefix table.
- `oidcprovider` uses it by default and requires it on consumer-supplied clients.

**Tech Stack:** Go 1.27, `net/netip`, `net/http`, testify, `table-test`.

**Spec:** `outbound-dial-policy/specs/{outbound-http-confinement,oidc-provider-logout,oidc-provider-clients}/spec.md` and `design.md` D1–D4.

## Global Constraints

- **API:**
  - `type DialPolicy func(ctx context.Context, network string, addr netip.AddrPort) error`;
  - `func WithDialPolicy(p DialPolicy) Option`, where nil is `ErrConfig`;
  - `func PublicDestinationsOnly() DialPolicy`;
  - `var ErrDestinationRefused`;
  - `func (c *Client) HasDialPolicy() bool`;
  - `oidcprovider.WithPrivateClientDestinations() Option`.
- **The prefix table** is exactly D1's list, in one file, with a comment dating it to the IANA registries (2026-12-02).
  - Addresses are unmapped first.
  - NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) is decoded to its embedded IPv4 address.
  - Multicast and unspecified addresses are refused.
- **Refusal text** never contains an address.
- **`ErrConfig` when a policy is set and the consumer's client has:**
  - a non-`*http.Transport` transport;
  - its own `DialContext`, `DialTLS` or `DialTLSContext`;
  - a non-nil `Proxy`.
- **A library-built transport** for a policy is a clone of `http.DefaultTransport` with `Proxy: nil`.
- **`newLogoutTransport`** has no `Proxy`.

## Review Focus

1. **An IPv6 zone in the address** (`fe80::1%eth0`). Expected: refused as link-local. Add a row to 1.1.
2. **A consumer transport with its own `DialContext`.** Expected: `ErrConfig`, because the policy cannot wrap a dialer it does not own, and replacing it would silently drop the consumer's dialer. Add a row to 2.1.
3. **`HTTP_PROXY` set and `NO_PROXY` irrelevant, with a library-built transport.** Expected: a direct connect. Add a row to 2.1.
4. **A consumer `LogoutDelivery` given beside the default.** Expected: no policy check, since it is consumer code. Add a row to 3.2: it builds.
5. **`WithOutbound` given a policy client and `WithLogoutOutbound` given a proxy.** Expected: `ErrConfig` from the logout client only. Add a row to 3.2.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.4, 2.1–2.2 | `outbound/client.go`, the new `outbound/dialpolicy.go`, `outbound/dialpolicy_prefixes.go`, their tests | Opus | security-critical refusal logic written for the first time, used by an interface other lanes compile against |
| B (after A) | 3.1–3.4 | `oidcprovider/backchannel.go`, `oidcprovider/options.go`, `oidcprovider/clientkeys.go`, `oidcprovider/provider.go`, and the `oidcprovider` tests (including existing loopback-delivery tests); `httpsec` and `test/` tests that build a provider over loopback | Sonnet | wiring a known policy, plus a test sweep |
| C (after B) | 4.1 | godoc in `outbound` and `oidcprovider`, `CHANGELOG.md` | Sonnet | documentation |

### Tasks 1.1–1.4, 2.1–2.2: outbound

**Interfaces:**

- Produces: the API from the Global Constraints.

**Steps:**

- [ ] **Step 1:** Write 1.1 plus Review Focus row 1, against a `PublicDestinationsOnly` stub that allows everything. Run `go test -run TestPublicDestinationsOnly_Table -count=1 ./outbound/`. Expected: FAIL.
- [ ] **Step 2:** Implement the table and the judge. Expected: PASS.
- [ ] **Step 3:** Write 1.2 and 1.3, with an `httptest.NewTLSServer` on loopback and a connection counter. Expected: FAIL, because it connects. Implement the install. Expected: PASS.
- [ ] **Step 4:** Write 2.1 plus Review Focus rows 2–3 (`t.Setenv("HTTPS_PROXY", ...)`). Expected: FAIL. Implement the checks. Expected: PASS. Run the `outbound` scope with `-race`. Commit: `feat(outbound): refuse non-public destinations at connect time`.

### Tasks 3.1–3.4: Provider

**Interfaces:**

- Consumes: `WithDialPolicy`, `PublicDestinationsOnly` and `HasDialPolicy`.

**Steps:**

- [ ] **Step 1:** Write 3.1, 3.2 and 3.3, plus Review Focus rows 4–5. Expected: FAIL. Delivery and the fetch reach loopback, and the consumer client is accepted.
- [ ] **Step 2:** Implement D3. Sweep the existing loopback tests to `WithPrivateClientDestinations()`. Run the full scope. Expected: PASS. Commit.

### Task 4.1

- [ ] **Step 1:** Write the D4 docs, replacing the "private or loopback host is accepted" sentences. Commit.
- [ ] **Step 2 (5.1):** The main session runs the scoped verification.
