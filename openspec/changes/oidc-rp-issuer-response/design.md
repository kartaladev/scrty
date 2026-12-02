# Design

## Context

- **The callback today.**
  - `httpsec`'s handler (`httpsec/oidc_login.go`) picks the provider from the path segment and refuses a repeated `code`, `state` or `error`. It handles `error` responses through `providerError`, and calls `RelyingParty.Callback(ctx, provider, code, state, handle)` (`authenticate/oidc/login.go:151`).
  - `Callback` looks the provider up, completes the flow (`completeFlow`, bound to provider, state and handle), then exchanges the code at that provider's token endpoint.
  - A refusal before completion returns `ErrFlowUnspent`, which keeps the victim's flow and cookie in place.
- **The existing mix-up defence.** Distinct callback paths per provider are enforced by `checkRedirectPaths` (`httpsec/oidc_options.go:293`), which can be waived with `WithoutOIDCRedirectPathCheck`. `RelyingParty.Callback` itself does not enforce them.
- **Metadata.** Discovery (`authenticate/oidc/remote.go`) does not parse `authorization_response_iss_parameter_supported`. Pinned providers skip discovery.
- **Our provider sends it.** scrty's provider sends `iss` on success (`oidcprovider/code.go:82`) and on error (`oidcprovider/authorize.go:235`), and advertises the flag (`httpsec/oidc_metadata.go:237`).

## Goals / Non-Goals

**Goals:**
- RFC 9207 §2.4 client validation, enforced in the library core, so every caller of `Callback` gets it.
- A forged or mixed-up response never spends the victim's flow.

**Non-Goals:**
- **Removing the distinct-callback-path defence.** It stays as defence in depth.
- **JARM or FAPI profiles.**

## Decisions

### D1. `Callback` takes a parameters value carrying `iss` and its presence

- **Mechanism.**

  ```go
  type CallbackParams struct {
      Provider, Code, State, Handle string
      // Issuer is the response's "iss"; IssuerPresent says whether the
      // parameter was sent at all, so "iss=" is told apart from no iss.
      Issuer        string
      IssuerPresent bool
      // Error is the response's "error", when the provider sent one
      // instead of a code.
      Error string
  }

  func (m *RelyingParty) Callback(ctx context.Context, p CallbackParams) (CallbackResult, error)
  ```

  - Every caller moves in the same change: one production caller and three conformance callers, plus the tests. gopls found them all; see the proposal's Impact.
  - The error path (`providerError`) also goes through the core, so the issuer check is applied to error responses there too.
  - Whether `Error` is folded into `CallbackParams` or the error path calls a second core function that shares the check is left to implementation. Either way, the check sits in `authenticate/oidc`, never only in `httpsec`.
- **Rejected:**
  - **A new method beside the old `Callback`** (non-breaking): the old signature can only check-if-present, so the weaker path stays reachable for exactly the consumers who call it directly.
  - **Checking in `httpsec` only**: it leaves direct callers unprotected.

### D2. Check before the flow is spent

- **Mechanism.** In `Callback`, after the provider lookup and before `completeFlow`:
  1. resolve the issuer-response setting (D3) and, for `Auto`, the provider's cached metadata flag;
  2. present → `p.Issuer == provider.Issuer` exactly, else refuse;
  3. required and absent → refuse;
  4. present and empty → refuse.

  A refusal is the authentication-failure outcome joined with `ErrFlowUnspent`, with a sampled WARN that names the reason (`iss_mismatch`, `iss_missing`) and never the received value.
- **Metadata for `Auto`.** The check reads metadata through the existing cache. That is an outbound call before completion, but `Callback` needs the metadata for the exchange anyway.
  - **Metadata fetch failure:** before this change the callback would fail as an outage at the exchange. Now it fails as an outage before completion, which is unspent, and the user can retry.
- **Default and override:** D3.
- **Rejected: checking after `completeFlow`.** A forged response carrying the victim's cookie would then end the victim's login. That is the property the requirement "A flow is completed only by a caller who knows its provider and state" protects.

### D3. Per-provider issuer-response setting

- **Mechanism.** `Provider.IssuerResponse`, of type `IssuerResponsePolicy`:
  - `IssuerResponseAuto` is the zero value and the default;
  - `IssuerResponseRequired`;
  - `IssuerResponseIgnored`.

  An unknown value is `ErrConfig` from `NewRegistry`.
- **Default:** `Auto`. For a pinned provider, `Auto` checks only when the response carries `iss`, as RFC 9207 §2.4 allows ("deployment-specific ways, for example static configuration").
- **Override:**
  - `Required` makes a pinned provider, or any provider, demand `iss`.
  - `Ignored` is for a provider that sends a non-matching `iss`. Its godoc states what it gives up: mix-up protection then rests on the distinct callback path alone, and that path can be waived. This follows `library-design.md` rule 4.
- **Metadata.** `remote.go` parses the flag into the cached metadata. A document that omits it reads as false.

### D4. `httpsec` reads and passes `iss`

- **Mechanism.** `repeatedQuery(ex.Request, "code", "state", "error", "iss")`. The presence test uses the query's key set, not an empty value.
- **Default:** no new option. It follows D3's per-provider setting.

### D5. Documentation

- **Godoc:** `Callback`, `CallbackParams`, `Provider.IssuerResponse` and its constants.
- **`httpsec/doc.go`:** the SSO callback section.
- **The CHANGELOG** gets **Security** (F6) and **Breaking** (the signature, and refusal of advertised-but-absent).

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| `iss` differs from the issuer | Handled, tested (1.2) | Authentication failure. The flow is unspent |
| Advertised, but `iss` absent | Handled, tested (1.2) | Authentication failure. The flow is unspent |
| Not advertised, and `iss` absent | Handled, tested (1.2) | Completes, as before |
| `iss=` present but empty | Handled, tested (1.2) | Authentication failure |
| `iss` repeated | Handled, tested (2.1) | Refused at the handler, with the invalid-state log reason |
| Error response with another issuer's `iss` | Handled, tested (1.3) | Refused. The flow and its cookie stay |
| Metadata fetch fails during the check | Handled, tested (1.4) | Outage answer. The flow is unspent |
| Stale cached metadata (flag flipped) | Accepted | The cache's TTL governs. A flip to true is enforced at the next refresh, and a flip to false relaxes at the next refresh |
| Pinned provider and a forged response without `iss` | Accepted under `Auto`, documented (D3) | Completes, as before. Set `Required` to refuse |
| Provider sends a non-matching `iss` legitimately | Handled by override (D3) | The consumer sets `Ignored`, with the cost documented |
| Received `iss` logged | Handled, tested (1.2) | The log names the reason only, never the value |
| Unknown `IssuerResponse` value | Handled, tested (1.1) | `ErrConfig` from `NewRegistry` |

## Risks / Trade-offs

- [A real provider advertises the flag but omits `iss`] → It is refused. The error log reason names `iss_missing`, and `Ignored` is the documented escape.
- [Breaking signature] → One production caller in scrty. The CHANGELOG shows the mechanical rewrite.

## Migration Plan

Callers of `RelyingParty.Callback` pass `oidc.CallbackParams{...}`. `httpsec` users change nothing.

## References

### Researched (accessed 2026-12-02)

- **D2, the client validation rules.** [RFC 9207 §2.4](https://www.rfc-editor.org/rfc/rfc9207.html):
  - reject a mismatching `iss`;
  - reject a missing `iss` from a server that supports it;
  - compare against the metadata `issuer`;
  - use static configuration without metadata;
  - do not trust an error response's origin.
- **D3, the metadata flag.** [RFC 9207 §2.3, §3](https://www.rfc-editor.org/rfc/rfc9207.html).
- **Why `iss` over distinct redirect URIs.** [RFC 9700 §2.1, §4.4.2](https://www.rfc-editor.org/rfc/rfc9700.html): clients must defend against mix-up, `iss` is preferred, and distinct redirect URIs are a fallback "only … if other options are not available".
- **The FAPI requirement.** [FAPI 2.0 Security Profile §5.3.3.2](https://openid.net/specs/fapi-security-profile-2_0-final.html): clients shall check `iss`.
- **OIDC Core.** [OpenID Connect Core §3.1.2.5](https://openid.net/specs/openid-connect-core-1_0.html) defines no response `iss`, so the rule comes from RFC 9207.
- **Practice.**
  - [oauth4webapi v3.8.9](https://github.com/panva/oauth4webapi) checks `iss`, requiring it when advertised.
  - [coreos/go-oidc](https://github.com/coreos/go-oidc), [zitadel/oidc](https://github.com/zitadel/oidc) and [Spring Security](https://github.com/spring-projects/spring-security) do not (source searched). scrty would be ahead of Go practice.

### Primary documentation

- **D2, the order of check and spend.** Reasoned from scrty's own settled specs (`oidc-login` "A flow is completed only by a caller who knows its provider and state", "A provider error redirect cannot cancel someone else's login").
