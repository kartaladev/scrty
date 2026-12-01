# Design

## Context

See proposal.md for the findings and their reproductions.

- **Where origins are validated.** `httpsec/cors.go` normalises and validates origins and patterns at construction. `httpsec/csrf.go` validates consumer-listed trusted origins "as CORS origins are", and inherits CORS origins unless `WithoutCORSOriginsTrustedForCSRF` is set.
- **Where provider settings are validated.** `authenticate/oidc` validates the signature algorithms at registry construction. It already refuses `none`, an unconfigured symmetric algorithm, and a symmetric algorithm with an empty secret.

## Goals / Non-Goals

**Goals:** the two weakening configurations fail at construction, with a message naming the fix, and each keeps one explicit, documented way to proceed where a legitimate deployment needs it.

**Non-Goals:**

- **Refusing `http` origins without credentials and without CSRF trust.** An uncredentialed CORS answer from a cleartext page exposes nothing the page could not fetch itself.
- **Changing the magic-link and OIDC redirect allowlists.** They already refuse non-loopback `http` (`httpsec/oidc_options_test.go:299-300`), with the same loopback definition this change reuses.
- **Address-based confinement of back-channel logout (F12).** It stays the consumer's dialer, by design. Only the godoc changes.

## Decisions

### D1. A cleartext origin is refused where it is trusted

**Choice.** A non-loopback `http` origin, exact or pattern, is refused at construction in two places:

- in the CORS allowlist when `AllowCredentials` is set;
- in the CSRF trusted set, whether listed or inherited.

Loopback is decided on the normalised host, by the helper the magic-link and OIDC allowlists already use (`internal/origin`, exported for reuse). It is `localhost`, or an IP literal for which Go's `IsLoopback` holds, which includes IPv4-mapped forms such as `::ffff:127.0.0.1`. The check is on the literal host, never on DNS. A name ending in `.localhost` is not loopback here. W3C Secure Contexts would allow it, but one chain must have one definition, and widening it would also widen the redirect allowlists. A pattern's host is never an IP literal and never `localhost`, so an `http` pattern is never loopback.

**Where the checks run.** CORS validates its own options inside `EnableCORS`, before later chain options have been applied. Both checks therefore run in an error-returning post-option step beside `wireCSRF` (`httpsec/options.go`), so `WithCleartextOrigins()` works in any argument order. The CSRF check runs on the final trusted set, after inheritance.

```
  origin --normalise--> scheme,host
     scheme == https ............................ accepted
     scheme == http, loopback host ............... accepted
     scheme == http, other host:
        credentialed CORS? ---- yes --> refuse unless WithCleartextOrigins
        trusted for CSRF?  ---- yes --> refuse unless WithCleartextOrigins
        neither ..................................... accepted (no trust given)
```

**Why only these two places.** A credentialed CORS answer and a CSRF trust grant are the two places where an origin is allowed to act *as the user*. A page served over HTTP can be rewritten by anyone on the path, so trusting it extends the user's authority to the network.

**Why loopback is exempt.**

- Browsers treat `http://localhost` as potentially trustworthy (W3C Secure Contexts), and it is the normal development setup.
- The existing tests use `http://localhost:8080`.

**Default and override.**

- **Default:** refuse.
- **Override:** the chain option `WithCleartextOrigins()`, which applies to both places. Its godoc states what it gives up.
- **Why one option, not one per layer.** The two grants are one decision about the deployment ("our frontend is served over plain HTTP inside a trusted network"). Two options would let the consumer accept it for CORS and then hit the CSRF error.

**A meaningless opt-in.** `WithCleartextOrigins()` on a chain with neither CORS nor CSRF protection enabled fails construction (library-design rule 6). On a chain where those layers are enabled but no non-loopback `http` origin is configured, it is accepted: an environment-shared base configuration can carry it ahead of the origin list.

**Error text.** For example: `httpsec: invalid configuration: CSRF trusted origin "http://app.example.com" is cleartext; serve it over https, pass WithCleartextOrigins, or stop inheriting CORS origins with WithoutCORSOriginsTrustedForCSRF`. It wraps `ErrConfig`. `WithoutCORSOriginsTrustedForCSRF` is named only for an inherited origin, since it does not help for one the consumer listed.

**Alternatives considered:**

- **Warn and continue.** Rejected: library-design rule 4 says limits are never silently relaxed.
- **Silently skip inheriting cleartext origins into CSRF.** Rejected: also silent, and it would break the sibling-frontend flow with no explanation.

### D2. HMAC keys at least as long as the hash

**Choice.**

- When `SigningAlgs` includes `HS256`, `HS384` or `HS512`, `len(ClientSecret)` in bytes must be at least 32, 48 or 64 respectively. The largest requirement among the listed algorithms applies.
- There is no opt-out.
- The error names the provider and the required length, never the secret.

**Why.** RFC 7518 §3.2 says "A key of the same size as the hash output … or larger MUST be used". OpenID Connect Core §10.1 makes the key the octets of the UTF-8 `client_secret`, so the length is counted in bytes. Whether common providers generate secrets this long by default is unverified. A provider whose secret is too short is fixed by listing an asymmetric algorithm or rotating to a longer secret.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| The published `test/oidc` identity provider's client secret is shorter than HS256 needs | Handled, tested (review fix): the kit's secret is at least 64 bytes, so `NewRegistry` accepts it for every HMAC algorithm | A consumer's HS256 test builds |
| `http://LOCALHOST` is judged differently by the redirect allowlists and by CORS/CSRF | Handled, tested (review fix): every caller lower-cases the host before `origin.IsLoopback` | One answer per host on one chain |
| `*.localhost` (passkeys) and the provider's own loopback check differ from `origin.IsLoopback` | Accepted, documented (review): those checks predate this change and serve other rules; `IsLoopback` covers the chain's cleartext refusals and allowlists only | `http://app.localhost` passes for passkeys but needs `WithCleartextOrigins` for CSRF trust |
| An IPv4-mapped loopback origin (`http://[::ffff:127.0.0.1]`) | Accepted, documented (review): it builds, but browsers send the compressed form (`[::ffff:7f00:1]`) and the allowlist compares strings, so it never matches | Configure `http://127.0.0.1` instead |
| Credentialed CORS with a cleartext origin or pattern | Handled, tested (1.1) | `ErrConfig` naming the origin and the option |
| CSRF trust of a cleartext origin, listed or inherited | Handled, tested (1.2) | `ErrConfig` naming the origin and both options |
| `WithCleartextOrigins()` given before or after `EnableCORS` | Handled, tested (1.1) | The same result either way: the checks run after all options |
| `WithCleartextOrigins()` with neither CORS nor CSRF enabled | Handled, tested (1.1) | `ErrConfig` naming the option |
| An `http` pattern, credentialed or inherited into CSRF (`http://*.example.com`, `http://*.dev.localhost`) | Handled, tested (1.1, 1.2) | Refused: a pattern is never loopback |
| `http://dev.localhost` | Handled, tested (1.1) | Refused: one loopback definition across the chain (D1) |
| `localhost.` with a trailing dot | Handled, tested (1.1) | Refused: not the literal `localhost`. W3C would allow it; documented |
| `127.1`, `2130706433` | Handled, tested (1.1) | Refused: not IP literals Go parses as loopback; browsers never send these forms |
| `[0:0:0:0:0:0:0:1]` | Accepted | Builds, but never matches, because browsers send `[::1]` |
| A loopback origin left in a production allowlist | Accepted: loopback is exempt for development | Any local process serving that port can act for the user; the godoc warns |
| Look-alike loopback (`localhost.example.com`, `127.0.0.1.example.com`) | Handled, tested (1.1) | Refused, because it is not loopback |
| `http://LOCALHOST:3000` (case) | Handled, tested (1.1) | Accepted: the check runs after normalisation |
| `http://0.0.0.0` | Handled, tested (1.1) | Refused: not loopback |
| `http://[::ffff:127.0.0.1]` | Handled, tested (1.1) | Not refused: an IPv4-mapped loopback address is loopback (`IsLoopback`), as in the existing allowlists. It never matches a browser's Origin, though (see the review row above) |
| An IdP whose generated secret is shorter than HS384 or HS512 need | Handled, tested (2.1) | Refused; the error names the required length. List HS256 or an asymmetric algorithm, or rotate the secret |
| `localhost` resolving elsewhere through a hostile resolver | Accepted: the browser decides what `localhost` is; the server only compares the `Origin` text | No server-side DNS |
| Short HMAC secret | Handled, tested (2.1) | `ErrConfig` naming the provider and the required byte length |
| Secret in a multi-byte encoding | Handled, tested (2.1) | The length is counted in bytes, which is the key length |
| A consumer upgrading with such a configuration | Accepted, documented (BREAKING, 0.x) | The configuration error at startup names the fix |
| Back-channel logout to a private address (F12) | Accepted, documented (3.1) | Delivered. The godoc points to a dialer that refuses it |

## Risks / Trade-offs

- **[Intranet deployments on plain HTTP break at upgrade]** → The error names `WithCleartextOrigins`. A one-line opt-in keeps them running.

## Migration Plan

Release under **Security** and *Changed*. The changelog names both errors and their fixes.

## References

### Researched (accessed 2026-12-02)

- **D1, which origins count as trustworthy.** [W3C Secure Contexts §3.1–3.2](https://www.w3.org/TR/secure-contexts/): `http://localhost`, `*.localhost` and loopback addresses are "potentially trustworthy"; other `http` origins are not.
- **D1, CORS with credentials.** [OWASP HTML5 Security Cheat Sheet, CORS](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing) advises a narrow allowlist of trusted origins, and discarding requests that arrive over plain HTTP for HTTPS origins.
- **D2, the HMAC key is the secret's bytes.** [OpenID Connect Core 1.0 §10.1](https://openid.net/specs/openid-connect-core-1_0.html#Signing): the HMAC key is the octets of the UTF-8 representation of `client_secret`.
- **D2, the HMAC key length.** [RFC 7518 §3.2](https://www.rfc-editor.org/rfc/rfc7518#section-3.2): the key must be at least as long as the hash output.

### Primary documentation

- **D1, current origin validation and inheritance.** Reasoned from scrty's own settled specs (`cors`, `csrf-protection`, `oidc-login`).
- **F12, the stated outbound line.** The `outbound` package godoc: confinement is by URL, never by resolved address.
