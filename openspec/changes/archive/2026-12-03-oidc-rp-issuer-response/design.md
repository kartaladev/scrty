# Design

## Context

- **The callback today.**
  - `httpsec`'s handler (`httpsec/oidc_login.go`) picks the provider from the path segment and refuses a repeated `code`, `state` or `error`. It calls `RelyingParty.Callback(ctx, provider, code, state, handle)` (`authenticate/oidc/login.go:151`) for a code.
  - For an `error` response it calls the public `AbortFlowNext` (`login.go:276`; `httpsec/oidc_login.go:356`), and `AbortFlow` (`login.go:303`) wraps it. Neither takes an `iss`.
  - `Callback` looks the provider up, completes the flow (`completeFlow`, bound to provider, state and handle), then exchanges the code at that provider's token endpoint.
  - A refusal before completion returns `ErrFlowUnspent`, which keeps the victim's flow and cookie in place.
- **The existing mix-up defence.** Distinct callback paths per provider are enforced by `checkRedirectPaths` (`httpsec/oidc_options.go:295`), which can be waived with `WithoutOIDCRedirectPathCheck`. `RelyingParty.Callback` itself does not enforce them.
- **Metadata.** Discovery (`authenticate/oidc/remote.go`) does not parse `authorization_response_iss_parameter_supported`. It already requires the document's `issuer` to equal `Provider.Issuer` exactly (`remote.go:314`), so comparing `iss` with `Provider.Issuer` is comparing with the metadata issuer. Pinned providers skip discovery. The metadata cache is in-process memory.
- **Issuer uniqueness.** `NewRegistry` refuses duplicate provider names, not duplicate issuers (`registry.go:168-186`). `Provider.Issuer` is required to be non-empty (`registry.go:230-235`).
- **Error mapping.** `httpsec`'s `emitCallbackRefused` and `logCallbackFailure` (`httpsec/oidc_login.go:283-335`) classify the library's named authentication failures (`authenticate/oidc/errors.go:21`). `callbackCode` (`:326`) returns no redirect for an unspent flow, under the settled "Failures outside the closed set keep their answer".
- **Response modes.** The relying party sends no `response_mode`, and the callback is a GET with a query, so `iss` always arrives in the query.
- **Our provider sends it.** scrty's provider sends `iss` on success (`oidcprovider/code.go:82`) and on error (`oidcprovider/authorize.go:235`), and advertises the flag (`httpsec/oidc_metadata.go:237`).

## Goals / Non-Goals

**Goals:**
- RFC 9207 §2.4 client validation, enforced in the library core, for code and error responses alike, so every caller gets it.
- A forged or mixed-up response never spends the victim's flow.

**Non-Goals:**
- **Removing the distinct-callback-path defence.** It stays as defence in depth.
- **JARM or FAPI profiles.**

## Decisions

### D1. One parameters value carries `iss`, for code and error responses alike

- **Mechanism.**

  ```go
  type CallbackParams struct {
      Provider, Code, State, Handle string
      // Issuer is the response's "iss". A non-empty Issuer is present.
      // IssuerPresent marks a present but empty "iss=", which a caller
      // reading a query's key set can tell apart from no iss at all.
      Issuer        string
      IssuerPresent bool
  }

  func (m *RelyingParty) Callback(ctx context.Context, p CallbackParams) (CallbackResult, error)
  func (m *RelyingParty) AbortFlowNext(ctx context.Context, p CallbackParams) (AbortedFlow, error)
  func (m *RelyingParty) AbortFlow(ctx context.Context, p CallbackParams) (bool, error)
  ```

  - **Presence:** `iss` is present when `Issuer != "" || IssuerPresent`. A caller who sets `Issuer` and forgets `IssuerPresent` is checked, never skipped; the zero value means "absent" only when both are empty.
  - **`Callback`** takes a code response (`Code` set). **`AbortFlowNext` / `AbortFlow`** take an error response, with `Code` empty. Each runs the same issuer check (D2) before it touches the flow. Their returned contracts are unchanged: `CallbackResult`, and the parked request's `next` for an ended flow.
  - Every caller moves in the same change. gopls finds them: `httpsec/oidc_login.go:162, :356`, `test/httpsecconformance/oidc_scenarios.go:161, :346`, `oidc_assurance_scenarios.go:79`, `httpsec/chain_test.go:1689, :1737, :1870`, `test/oidc/brokered_signin_test.go:290`, and 26 tests in `authenticate/oidc`.
- **Rejected:**
  - **A new method beside the old `Callback`** (non-breaking): the old signature can only check-if-present, so the weaker path stays reachable for exactly the consumers who call it directly.
  - **Checking in `httpsec` only**: it leaves direct callers unprotected.
  - **Separate `Issuer` and `IssuerPresent` with presence taken from the flag alone**: its zero value skips the check for a caller who forgets the flag.
  - **An `Error` field in `CallbackParams` routed through `Callback`**: `Callback`'s result has no place for the parked request's `next`, and the abort functions already carry that contract.

### D2. Check before the flow is spent

- **Mechanism.** In `Callback` and `AbortFlowNext`, after the provider lookup and before `completeFlow`:
  1. `IssuerResponseIgnored` → no check.
  2. `iss` present → it must equal `provider.Issuer` exactly, else refuse with `ErrIssuerMismatch`. No metadata is read: discovery already pins the metadata issuer to `provider.Issuer`.
  3. `iss` absent and `IssuerResponseRequired` → refuse with `ErrIssuerMissing`.
  4. `iss` absent and `IssuerResponseAuto` → read the provider's metadata through the existing cache. When it advertises the flag, refuse with `ErrIssuerMissing`. A pinned provider has no metadata and never advertises.
  5. Otherwise continue.
- **The errors.** `ErrIssuerMismatch` and `ErrIssuerMissing` are new named authentication failures (`authFailure(...)` in `errors.go`), each joined with `ErrFlowUnspent`. `httpsec` answers them as other authentication failures, with one sampled WARN carrying the reason `issuer-mismatch` or `issuer-missing`, following the existing hyphenated reasons. It emits no `authn_login_fail`: the check runs before the flow is looked up, so a refusal does not show that a login was in progress, and a forged callback with a made-up state would otherwise raise the failed-login count. That follows the settled treatment of an invalid state, a forged or stale callback rather than a login attempt. The cost is that a mix-up attempt against a live flow is visible in the log only. The received value is never logged or returned.
- **A metadata outage in step 4.** The fetch failure is returned as the existing discovery outage (`ErrDiscoveryFailed`, not an authentication failure), joined with `ErrFlowUnspent`. Before this change the same callback failed as an outage at the exchange, after the flow was spent; now it is unspent and the user can retry.
- **Load.** Step 4 is the only fetch, and only for an `Auto` provider receiving no `iss`. A forged callback triggers at most the fetch `Authorize` already exposes, and the fetch is cached, coalesced and backed off (settled "Provider metadata is cached, coalesced and backed off").
- **Rejected: checking after `completeFlow`.** A forged response carrying the victim's cookie would then end the victim's login. That is the property the requirement "A flow is completed only by a caller who knows its provider and state" protects.

### D3. Per-provider issuer-response setting

- **Mechanism.** `Provider.IssuerResponse`, of type `IssuerResponsePolicy`:
  - `IssuerResponseAuto` is the zero value and the default;
  - `IssuerResponseRequired`;
  - `IssuerResponseIgnored`.

  An unknown value is `ErrConfig` from `NewRegistry`.
- **Default:** `Auto`. For a pinned provider, `Auto` checks only when the response carries `iss`, as RFC 9207 §2.4 allows ("deployment-specific ways, for example static configuration").
- **A departure from a SHOULD.** RFC 9207 §2.4 says clients SHOULD discard responses carrying `iss` from servers that do not advertise support. scrty instead checks such an `iss` and accepts it when it matches. Reason: pinned providers never advertise, and a matching `iss` is positive evidence, never weaker than none. A mismatching one is refused either way.
- **One issuer, one authorization server.** RFC 9207 §4 requires that a client "MUST NOT allow multiple authorization servers to use the same issuer identifier". Several client registrations at one server legitimately share its issuer (for example several clients of one Keycloak realm), so `NewRegistry` does not refuse a shared issuer as such. It refuses, with `ErrConfig` naming both providers, two providers that share an issuer and pin conflicting server metadata (authorization endpoint, token endpoint or key-set URI): that is two servers claiming one issuer. Discovered providers sharing an issuer read the same metadata, so they are one server. `iss` identifies the server, not the registration; the per-provider flow state binds a response to its registration. Endpoints are compared as exact strings, as `iss` is: a pair that differs only in spelling (an explicit default port) is refused rather than guessed equal, and writing the same string fixes it. Decided by the owner on 2026-12-02, narrowing the proposal's blanket refusal, which would have broken several clients at one server.
- **Override:**
  - `Required` makes a pinned provider, or any provider, demand `iss`.
  - `Ignored` is for a provider that sends a non-matching `iss`. It skips every issuer check; a repeated `iss` is still refused at the handler. Its godoc states what it gives up: mix-up protection then rests on the distinct callback path alone, and that path can be waived. This follows `library-design.md` rule 4.
  - The `Auto` godoc states the combination with `WithoutOIDCRedirectPathCheck`: a pinned or non-advertising provider under `Auto`, with the path check waived, has no mix-up defence when the response omits `iss`. `Required` closes it.
- **Metadata.** `remote.go` keeps the flag's raw value in the cached metadata, decoded apart from the rest of the document, and reads it only at step 4 of D2. A document that omits it, or gives `null`, reads as false. A value that is not a boolean never fails discovery itself, so `Authorize`, the key-set fetch and every provider that does not read the flag (`Required`, `Ignored`, or `Auto` receiving `iss`) work as before. When step 4 does read a mistyped value, the check fails as the discovery outage (`ErrDiscoveryFailed`, with the fixed "wrong type" text, joined with `ErrFlowUnspent`): the flag is never read silently as false, and the documented escapes stay real. Decided by the owner on 2026-12-02, after review showed that failing the whole document left no `IssuerResponse` setting that recovers the provider.

### D4. `httpsec` reads and passes `iss`

- **Mechanism.** `repeatedQuery(ex.Request, "code", "state", "error", "iss")`. `Issuer` is the query value; `IssuerPresent` is the key's presence in the query's key set. A throwaway test confirmed net/http and fasthttp parse `?iss`, `?iss=` and a repeat alike, so the fiber adapter behaves the same.
- **Parked requests.** A refusal before completion leaves the flow unspent, so `callbackCode` returns no redirect and the request is answered with the plain refusal, cookie kept, under the settled "Failures outside the closed set keep their answer".
- **Default:** no new option. It follows D3's per-provider setting.

### D5. Documentation

- **Godoc:** `Callback`, `AbortFlowNext`, `AbortFlow`, `CallbackParams`, `ErrIssuerMismatch`, `ErrIssuerMissing`, `Provider.IssuerResponse` and its constants; the `Callback` list of unspent failures.
- **`httpsec/doc.go`:** the SSO callback section.
- **The CHANGELOG** gets `### Security` (F6) and `### BREAKING` (the three signatures, and that `AbortFlow` and `AbortFlowNext` can now return the issuer refusals or the discovery outage joined with `ErrFlowUnspent` where they returned no error; refusal of advertised-but-absent; a mistyped flag failing the `Auto` check without `iss`; and duplicate issuers refused). The `CallbackParams` godoc and the migration snippet tell a direct caller to refuse a repeated `iss` before calling, as `httpsec` does.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| `iss` differs from the issuer (including only a trailing slash) | Handled, tested (1.2) | `ErrIssuerMismatch`, an authentication failure. The flow is unspent |
| Advertised, but `iss` absent | Handled, tested (1.2) | `ErrIssuerMissing`. The flow is unspent |
| Not advertised, and `iss` absent | Handled, tested (1.2) | Completes, as before |
| Not advertised, matching `iss` present | Handled, tested (1.2) | Completes (the SHOULD departure of D3) |
| `iss=` present but empty | Handled, tested (1.2) | `ErrIssuerMismatch` |
| `Issuer` set but `IssuerPresent` false | Handled, tested (1.2) | Checked as present |
| `iss` repeated | Handled, tested (2.1) | Refused at the handler, whatever the policy |
| `iss` percent-encoded in the query | Handled, tested (2.1) | Decoded once by query parsing, then compared |
| Error response with another issuer's `iss` | Handled, tested (1.3) | `ErrIssuerMismatch`. The flow and its cookie stay |
| Error response from an advertising provider without `iss` | Handled, tested (1.3) | `ErrIssuerMissing`. The flow stays live; a parked request gets the plain refusal, not a return |
| Error response with no `state`, or without the flow cookie | Handled, tested (2.1) | `ErrInvalidState` at the handler, before the relying party is asked, as before this change. No store operation, so nothing is spent and no issuer check runs |
| Metadata fetch fails during step 4 | Handled, tested (1.4) | The discovery outage, not an authentication failure. The flow is unspent |
| A forged callback with no `iss` for an `Auto` provider | Accepted, documented (D2) | At most one cached, coalesced metadata fetch |
| Stale cached metadata (flag flipped) | Accepted | The cache's TTL governs. A flip to true is enforced at the next refresh, a flip to false relaxes at the next refresh |
| Pinned provider and a forged response without `iss` | Accepted under `Auto`, documented (D3) | Completes, as before. Set `Required` to refuse |
| Path check waived, pinned or non-advertising provider under `Auto` | Accepted, documented (D3) | No mix-up defence when `iss` is absent; `Required` closes it |
| Provider sends a non-matching `iss` legitimately | Handled by override (D3) | The consumer sets `Ignored`, with the cost documented |
| `Ignored` and `iss=` | Handled, tested (1.2) | No check |
| A discovery document's `authorization_response_iss_parameter_supported` is not a boolean | Handled, tested (1.6) | Discovery and every reader that does not need the flag work as before. An `Auto` callback without `iss` fails as the discovery outage with the fixed "wrong type" text, the flow unspent; the flag is never read silently as false. Missing or `null` reads as false |
| A matching `iss` while discovery is down | Handled, tested (1.4) | The check itself fetches nothing; the code exchange then needs the token endpoint from metadata, so the callback fails after the spend as any exchange outage does |
| A very large `authorization_response_iss_parameter_supported` value | Accepted | Its raw bytes stay in the cached metadata, bounded by the outbound client's response-body limit that bounds the whole document; it reads as the wrong type |
| Two providers with the same issuer and conflicting pinned endpoints or key-set URI | Handled, tested (1.1) | `ErrConfig` from `NewRegistry`, naming both |
| Two registrations at one server (same issuer, discovered or same pinned metadata) | Handled, tested (1.1) | Accepted; `iss` is checked against the shared issuer, and the flow state ties the response to its registration |
| A pinned provider and a discovered provider share an issuer, and the server's discovered metadata differs from the pinned values | Accepted (D3) | Not detectable at construction without fetching discovery; the pinned provider's own endpoints and keys still verify its tokens |
| Received `iss` logged | Handled, tested (2.1) | The log names the reason only, never the value |
| A forged callback (made-up cookie and state) with a foreign `iss` | Handled, tested (2.1) | Refused as `ErrIssuerMismatch`, with a WARN and no `authn_login_fail`, so forged requests cannot raise the failed-login count |
| An issuer refusal joined with another refusal (`ErrInvalidIDToken`, `ErrNoLinkedAccount`, `ErrProvisioningRefused`) | Accepted, unreachable | The issuer check runs before the flow is touched and returns its sentinel joined only with `ErrFlowUnspent`, so no other refusal can join it. Were it reachable, the other refusal would count and log as it does today |
| A very long or non-UTF-8 `iss` | Accepted | Compared exactly and never logged or echoed, so it is refused as a mismatch; the request's own size limits bound it |
| Unknown `IssuerResponse` value | Handled, tested (1.1) | `ErrConfig` from `NewRegistry` |

## Risks / Trade-offs

- [A real provider advertises the flag but omits `iss`] → It is refused. The log reason names `issuer-missing`, and `Ignored` is the documented escape.
- [Breaking signatures] → Two production callers in scrty. The CHANGELOG shows the mechanical rewrite.
- [A deployment whose providers share an issuer but pin conflicting endpoints stops building] → Intended: that is two servers claiming one issuer, which `iss` cannot tell apart. The error names both providers. Several registrations at one server keep building.

## Migration Plan

Callers of `RelyingParty.Callback`, `AbortFlowNext` and `AbortFlow` pass `oidc.CallbackParams{...}`. `httpsec` users change nothing, unless two of their providers share an issuer while pinning conflicting endpoints.

## References

### Researched (accessed 2026-12-02)

- **D2, the client validation rules.** [RFC 9207 §2.4](https://www.rfc-editor.org/rfc/rfc9207.html):
  - reject a mismatching `iss`;
  - reject a missing `iss` from a server that supports it;
  - compare against the metadata `issuer`;
  - use static configuration without metadata;
  - do not trust an error response's origin.
- **D3, the metadata flag.** [RFC 9207 §2.3, §3](https://www.rfc-editor.org/rfc/rfc9207.html).
- **Why `iss` over distinct redirect URIs.** [RFC 9700 §2.1, §4.4.2.2](https://www.rfc-editor.org/rfc/rfc9700.html): clients must defend against mix-up, `iss` is preferred, and distinct redirect URIs are a fallback "only … if other options are not available".
- **D3, the SHOULD departure and issuer uniqueness.** [RFC 9207 §2.4, §4](https://www.rfc-editor.org/rfc/rfc9207.html): clients SHOULD discard `iss` from non-advertising servers; clients MUST NOT allow multiple authorization servers to share an issuer identifier.
- **The FAPI requirement.** [FAPI 2.0 Security Profile §5.3.3.2](https://openid.net/specs/fapi-security-profile-2_0-final.html): clients shall check `iss`.
- **OIDC Core.** [OpenID Connect Core §3.1.2.5](https://openid.net/specs/openid-connect-core-1_0.html) defines no response `iss`, so the rule comes from RFC 9207.
- **Practice.**
  - [oauth4webapi v3.8.9](https://github.com/panva/oauth4webapi) checks `iss`, requiring it when advertised.
  - [coreos/go-oidc](https://github.com/coreos/go-oidc), [zitadel/oidc](https://github.com/zitadel/oidc) and [Spring Security](https://github.com/spring-projects/spring-security) do not (source searched). scrty would be ahead of Go practice.

### Primary documentation

- **D2, the order of check and spend.** Reasoned from scrty's own settled specs (`oidc-login` "A flow is completed only by a caller who knows its provider and state", "A provider error redirect cannot cancel someone else's login").
