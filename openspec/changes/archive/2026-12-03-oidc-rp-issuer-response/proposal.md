# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (finding F6, Info/Low) found that the relying party never reads the `iss` parameter an authorization server returns under RFC 9207. `RelyingParty.Callback(ctx, provider, code, state, handle)` has no place for it. Status: **UNREPRODUCED**; the first task is the failing test.

Mix-up attacks are mitigated today:
- the callback path carries the provider name;
- `checkRedirectPaths` requires each provider's redirect URL to end in it;
- the flow is bound to its provider, state and cookie (`completeFlow`).

That is the distinct-redirect-URI countermeasure. RFC 9700 §4.4.2 allows it but says it "SHOULD therefore only be used if other options are not available". `iss` is the preferred defence, and FAPI 2.0 requires it. The current defence also has gaps:
- the redirect-path check can be waived (`WithoutOIDCRedirectPathCheck`);
- a consumer calling `RelyingParty.Callback` from its own handler gets no path binding at all.

scrty's own provider already sends `iss` and advertises `authorization_response_iss_parameter_supported`.

## What Changes

- **`Callback`, `AbortFlowNext` and `AbortFlow` take the authorization response's parameters as one value.** A new `oidc.CallbackParams` carries the provider, code, state, flow handle and issuer. A non-empty `Issuer` counts as present, and `IssuerPresent` marks an empty `iss=`, so a caller who forgets the flag is still checked.
- **The issuer is checked before the flow is spent**, following RFC 9207 §2.4:
  - **mismatch:** when `iss` is present, it must equal the provider's issuer exactly, or the callback is refused with the new `ErrIssuerMismatch`;
  - **required by discovery:** when the provider's discovery document advertises `authorization_response_iss_parameter_supported: true`, a response without `iss` is refused with the new `ErrIssuerMissing`;
  - **unspent on refusal:** the refusal leaves the flow in place (`ErrFlowUnspent`), so a forged response cannot end a victim's sign-in.
- **Error responses are checked the same way**, through the abort functions, before the flow is ended, since RFC 9207 says an error must not be assumed to come from the intended server.
- **Two authorization servers cannot share an issuer** (RFC 9207 §4): `NewRegistry` refuses providers that share an issuer while pinning conflicting endpoints; several registrations at one server are allowed.
- **Repeated `iss` is refused**, as repeated `code`, `state` and `error` already are.
- **Per-provider setting `Provider.IssuerResponse`:**
  - `IssuerResponseAuto` (the default): check if present, and require when advertised;
  - `IssuerResponseRequired`, for pinned providers, which skip discovery and so never learn the flag;
  - `IssuerResponseIgnored`, a documented escape for a provider whose response `iss` differs from its issuer.
- **`httpsec`** reads `iss` from the callback query and passes it through.
- **Documentation:**
  - `Callback`, `AbortFlowNext`, `AbortFlow`, `CallbackParams`, the two errors and `Provider.IssuerResponse` godoc;
  - the SSO callback section of `httpsec/doc.go`;
  - `CHANGELOG.md`, under `### Security` and `### BREAKING`.
- **BREAKING (0.x):**
  - `RelyingParty.Callback`'s, `AbortFlowNext`'s and `AbortFlow`'s signatures change;
  - a provider that advertises the parameter but does not send it is now refused;
  - two providers sharing an issuer while pinning conflicting endpoints fail construction.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `oidc-login`:
  - new requirements: the callback checks the authorization server's `iss` response parameter; a provider can require or ignore it; two authorization servers cannot share an issuer;
  - "A provider error redirect cannot cancel someone else's login" ends a flow only for a response that passes the issuer check;
  - "Endpoints fail in a way that separates bad input from outages" names the two new authentication failures.

## Impact

- **Code:**
  - `authenticate/oidc/login.go` (`Callback`, `AbortFlowNext`, `AbortFlow`);
  - `authenticate/oidc/errors.go` (`ErrIssuerMismatch`, `ErrIssuerMissing`);
  - `authenticate/oidc/registry.go` (the `Provider` field, its validation, unique issuers);
  - `authenticate/oidc/remote.go` (parse and cache the metadata flag);
  - `httpsec/oidc_login.go` (read `iss`, refuse a repeat, map the errors).
- **Callers:** found with gopls: `httpsec/oidc_login.go:162, :356`, `httpsec/chain_test.go:1689, :1737, :1870`, `test/httpsecconformance/oidc_scenarios.go:161, :346`, `test/httpsecconformance/oidc_assurance_scenarios.go:79`, `test/oidc/brokered_signin_test.go:290`, and 26 test call sites in `authenticate/oidc`. They move with the signatures, in the same dispatch.
- **Tests:** `authenticate/oidc` tables, `httpsec` callback tests, the test identity provider kit (`test/oidc/idp.go`), and a conformance case against it.
- **API:** three signatures; the new `CallbackParams`, two errors, `Provider.IssuerResponse` and its three constants.
- **Dependencies:** none.
