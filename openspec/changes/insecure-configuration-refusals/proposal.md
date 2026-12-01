# Proposal

## Why

A security audit of v0.7.0 reported two configurations that scrty accepts silently, though each weakens a guarantee the consumer is likely to assume. Both were **REPRODUCED** in a disposable v0.7.0 export.

- **F2: plain-HTTP origins are trusted with credentials.** `EnableCORS` with `AllowedOrigins: ["http://app.example.com"]` and `AllowCredentials: true` builds without error (`TestCORS_RefusesCleartextCredentialedOrigin`). The same origin is then inherited as a CSRF-trusted origin, so a cross-site `POST` with `Origin: http://app.example.com` passes the Fetch Metadata check.
  - Anyone on the network path to that page can inject script into it, and the script then speaks for the user to the API, cookies included.
  - The godoc allows `http` origins but never says that trusting one with credentials, or for CSRF, extends trust to the network.
- **F7: HMAC ID-token algorithms accept a short key.** A provider listing `HS256`, `HS384` or `HS512` with a 5-byte client secret builds without error (`TestRegistry_RefusesShortHMACSecret`). RFC 7518 §3.2 requires a key at least as long as the hash output. The project rule is that wiring mistakes fail at construction.

A third finding, F12 (back-channel logout URIs may point at private addresses), is a stated design line: outbound confinement is by URL, and the dialer belongs to the consumer. It needs only a sentence where a consumer will read it, so the documentation task is carried here.

## What Changes

- **Credentialed CORS refuses a cleartext origin.** Construction fails when `AllowCredentials` is set and an allowed origin or origin pattern uses `http` with a host that is not loopback. Loopback means `localhost`, `*.localhost`, `127.0.0.0/8` and `[::1]`, so local development keeps working.
- **CSRF trust refuses a cleartext origin.** Construction fails when a trusted origin, whether listed with `WithCSRFTrustedOrigins` or inherited from CORS, uses `http` with a non-loopback host. The error names the origin and both ways out:
  - the opt-in below;
  - `WithoutCORSOriginsTrustedForCSRF`, which stops CORS origins being inherited.
- **One opt-in for both:** `httpsec.WithCleartextOrigins()`, a chain `Option`. It accepts such origins in both places, for a deployment that genuinely serves its frontend over plain HTTP inside a trusted network. Its godoc states what it gives up.
- **OIDC providers refuse a short HMAC key.** Construction fails when a provider accepts a symmetric algorithm and its client secret is shorter than that algorithm's hash output: 32 bytes for `HS256`, 48 for `HS384`, 64 for `HS512`. There is no opt-out, because the RFC makes this a MUST.
- **Documentation (F12).** The `BackChannelLogoutURI` godoc says that private and loopback targets are accepted. It points to the outbound package's statement that confinement is by URL, and to a consumer-supplied transport whose dialer refuses them.
- **BREAKING (0.x):** a configuration that built before may now fail construction with a message naming the origin or provider and the fix. It fails at construction, never at runtime.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cors`: new requirement, credentialed CORS refuses non-loopback cleartext origins unless opted in.
- `csrf-protection`: new requirement, CSRF trust refuses non-loopback cleartext origins unless opted in.
- `oidc-login`: new requirement, a symmetric algorithm needs a client secret at least as long as its hash output.

## Impact

- **Code:**
  - `httpsec/cors.go`, `httpsec/csrf.go` and a shared loopback helper beside the origin normaliser;
  - `httpsec/options.go` for `WithCleartextOrigins`;
  - `authenticate/oidc/registry.go` (provider validation);
  - godoc in `oidcprovider` (`Client.BackChannelLogoutURI`).
- **Tests:** the existing `cors_test.go` rows that use `http://localhost:8080` stay valid (loopback).
- **Consumers:** a configuration error at upgrade for the two cases. Recorded under **Security** and *Changed* in `CHANGELOG.md`.
- **Dependencies:** none. Independent of the other changes.
