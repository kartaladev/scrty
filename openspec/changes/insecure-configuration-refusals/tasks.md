# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason.
4. Implement.
5. Re-run.

Table tests follow `table-test`.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./httpsec/... ./authenticate/... ./oidcprovider/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 . ./httpsecconformance/... ./crossbackend/...)`
- `go vet ./httpsec/... ./authenticate/oidc/...` and `gofmt -l`

## 1. Cleartext origins (D1)

- [ ] 1.1 Add `TestCORS_RefusesCleartextCredentialedOrigin`, a table:
  - `http://app.example.com` with credentials → `ErrConfig` naming the origin;
  - the pattern `http://*.example.com` with credentials → refused;
  - `http://localhost:3000`, `http://LOCALHOST:3000`, `http://127.0.0.1:5173`, `http://[::1]:8080` and `http://dev.localhost` → accepted;
  - `http://localhost.example.com`, `http://127.0.0.1.example.com`, `http://0.0.0.0` and `http://[::ffff:127.0.0.1]` → refused;
  - without credentials (CSRF off) → accepted;
  - with `WithCleartextOrigins()` → accepted, and a credentialed request is allowed.

  Red: today every row builds. Verified by `go test -run TestCORS_RefusesCleartextCredentialedOrigin -count=1 ./httpsec/`.
- [ ] 1.2 Add `TestCSRF_RefusesCleartextTrustedOrigin`, a table:
  - inherited `http://app.example.com` → `ErrConfig` naming the origin, `WithCleartextOrigins` and `WithoutCORSOriginsTrustedForCSRF`;
  - listed `http://intranet.example` → refused;
  - inheritance off → builds, and a cross-site `POST` from it is refused;
  - loopback listed → builds and passes Fetch Metadata;
  - opt-in → builds and is trusted.

  Red: today every row builds. Verified by `go test -run TestCSRF_RefusesCleartextTrustedOrigin -count=1 ./httpsec/`.
- [ ] 1.3 Check the existing suites for configurations that now fail, and switch them to loopback or `https` origins without weakening what they test. Verified by the root scoped command and the nested and test-module commands.

## 2. HMAC key length (D2)

- [ ] 2.1 Add `TestRegistry_RefusesShortHMACSecret`, a table:
  - `HS256` with 5 bytes → `ErrConfig` naming the provider, without the secret in the message;
  - `HS256` with 31 bytes → refused;
  - `HS256` with 32 bytes → accepted;
  - `HS384` with 47 → refused, with 48 → accepted;
  - `HS512` with 63 → refused, with 64 → accepted;
  - `HS256` + `HS512` with 48 → refused;
  - `RS256` only, with 5 → accepted;
  - a 32-byte secret of 16 two-byte runes → accepted (byte count).

  Red: today the short rows build. Verified by `go test -run TestRegistry_RefusesShortHMACSecret -count=1 ./authenticate/oidc/`.

## 3. Documentation

- [ ] 3.1 Update:
  - the `WithCleartextOrigins` godoc, stating what it gives up;
  - the `CORSPolicy.AllowedOrigins` and `WithCSRFTrustedOrigins` godoc, naming the refusal and loopback;
  - the `Provider.SigningAlgs` godoc, naming the key lengths;
  - the `oidcprovider` `Client.BackChannelLogoutURI` godoc (F12): private and loopback targets are accepted, confinement is by URL, and refusing them is the consumer-supplied dialer's job;
  - `CHANGELOG.md`: **Security** and *Changed*, with both errors and their fixes.

  Verified by review against D1–D2.

## 4. Integration

- [ ] 4.1 Run the scoped verification and read its output.
- [ ] 4.2 Final gate: run `make check` and `make spec-check`, and read their output after the last code edit.

## Workflow follow-up

- Run a whole-branch review (Opus) against the three delta specs, then archive.
