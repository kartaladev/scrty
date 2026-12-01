# Proposal

## Why

A security audit of v0.7.0 reported two configurations that scrty accepts silently, though each weakens a guarantee the consumer is likely to assume. Both were **REPRODUCED** in a disposable v0.7.0 export.

- **F2: plain-HTTP origins are trusted with credentials.** `EnableCORS` with `AllowedOrigins: ["http://app.example.com"]` and `AllowCredentials: true` builds without error (`TestCORS_RefusesCleartextCredentialedOrigin`). The same origin is then inherited as a CSRF-trusted origin, so a cross-site `POST` with `Origin: http://app.example.com` passes the Fetch Metadata check.
  - Anyone on the network path to that page can inject script into it, and the script then speaks for the user to the API, cookies included.
  - The godoc allows `http` origins but never says that trusting one with credentials, or for CSRF, extends trust to the network.
- **F7: HMAC ID-token algorithms accept a short key.** A provider listing `HS256`, `HS384` or `HS512` with a 5-byte client secret builds without error (`TestRegistry_RefusesShortHMACSecret`). RFC 7518 §3.2 requires a key at least as long as the hash output. The project rule is that wiring mistakes fail at construction.

How the claims were reproduced:
- **Command:** both were reproduced in a scratch module pointing at `main`, with `GOWORK=off go test -run 'TestCORS_RefusesCleartextCredentialedOrigin|TestRegistry_RefusesShortHMACSecret' ./...`.
- **Failing output:** "credentialed cleartext origin built without error" and "HS256 with a 5-byte secret built without error".

A third finding, F12 (back-channel logout URIs may point at private addresses), is a stated design line: outbound confinement is by URL, and the dialer belongs to the consumer. It needs only a sentence where a consumer will read it, so the documentation task is carried here.

## What Changes

- **Credentialed CORS refuses a cleartext origin.** Construction fails when `AllowCredentials` is set and an allowed origin or origin pattern uses `http` with a host that is not loopback. Loopback means `localhost` or a loopback IP literal (`127.0.0.0/8`, `[::1]`, and IPv4-mapped forms of those). This is the definition the magic-link and OIDC allowlists already use (`internal/origin`), so local development keeps working and one chain has one notion of loopback.
- **CSRF trust refuses a cleartext origin.** Construction fails when a trusted origin or origin pattern, whether listed with `WithCSRFTrustedOrigins` or inherited from CORS, uses `http` with a non-loopback host. The error names the origin and both ways out:
  - the opt-in below;
  - `WithoutCORSOriginsTrustedForCSRF`, which stops CORS origins being inherited.
- **One opt-in for both:** `httpsec.WithCleartextOrigins()`, a chain `Option`. It accepts such origins in both places, for a deployment that genuinely serves its frontend over plain HTTP inside a trusted network. Its godoc states what it gives up. Given on a chain with neither CORS nor CSRF protection enabled, it is a configuration error.
- **OIDC providers refuse a short HMAC key.** Construction fails when a provider accepts a symmetric algorithm and its client secret is shorter than that algorithm's hash output: 32 bytes for `HS256`, 48 for `HS384`, 64 for `HS512`. There is no opt-out, because the RFC makes this a MUST.
- **Documentation (F12).** The `BackChannelLogoutURI` godoc says that private and loopback targets are accepted. It points to the outbound package's statement that confinement is by URL, and to a consumer-supplied transport whose dialer refuses them.
- **BREAKING (0.x):** a configuration that built before may now fail construction with a message naming the origin or provider and the fix. It fails at construction, never at runtime.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cors`: new requirement, credentialed CORS refuses non-loopback cleartext origins unless opted in.
- `csrf-protection`: new requirement, CSRF trust refuses non-loopback cleartext origins and patterns unless opted in. The "Origins allowed by CORS are trusted for CSRF by default" requirement is modified to say listed origins are validated as CORS origins are, plus the cleartext refusal.
- `oidc-login`: new requirement, a symmetric algorithm needs a client secret at least as long as its hash output.

## Impact

- **Code:**
  - `httpsec/cors.go`, `httpsec/csrf.go`, `httpsec/options.go` (a post-option check beside `wireCSRF`), and `internal/origin`, whose loopback helper is exported for reuse;
  - `httpsec/options.go` for `WithCleartextOrigins`;
  - `authenticate/oidc/registry.go` (provider validation);
  - godoc in `oidcprovider` (`Client.BackChannelLogoutURI`).
- **Tests:**
  - the existing `cors_test.go` rows that use `http://localhost:8080` stay valid (loopback);
  - these tests configure `http://example.com` with credentials and must move to `https`: `httpsec/signals_lifecycle_test.go:415`, `httpsec/ginsec/retry_only_test.go:116`, `httpsec/fibersec/retry_only_test.go:102`;
  - these tests use HS256 with secrets shorter than 32 bytes and must lengthen them: `authenticate/oidc/registry_test.go:164`, `verify_test.go:540`, `remote_test.go:1002`, and the shared secret in `helpers_test.go:134`.
- **Consumers:** a configuration error at upgrade for the two cases. Recorded under **Security** and *Changed* in `CHANGELOG.md`.
- **Dependencies:** none. Independent of the other changes.
