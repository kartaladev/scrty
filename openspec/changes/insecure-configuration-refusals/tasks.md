# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason.
4. Implement.
5. Re-run.

Table tests follow `table-test`.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./httpsec/... ./authenticate/... ./oidcprovider/... ./internal/... ./policy/... ./store/sqlstore/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet ./httpsec/... ./authenticate/oidc/...` and `gofmt -l`

## 1. Cleartext origins (D1)

- [ ] 1.1 Add `TestCORS_RefusesCleartextCredentialedOrigin`, a table:
  - `http://app.example.com` with credentials → `ErrConfig` naming the origin;
  - the pattern `http://*.example.com` with credentials → refused;
  - `http://localhost:3000`, `http://LOCALHOST:3000`, `http://127.0.0.1:5173`, `http://[::1]:8080` and `http://[::ffff:127.0.0.1]` → accepted;
  - `http://dev.localhost`, `http://localhost.`, `http://localhost.example.com`, `http://127.0.0.1.example.com`, `http://0.0.0.0`, `http://127.1` and `http://2130706433` → refused;
  - the patterns `http://*.example.com` and `http://*.dev.localhost` with credentials → refused; `http://*.localhost:8080` → the existing two-label error, unchanged;
  - without credentials (CSRF off) → accepted;
  - with `WithCleartextOrigins()` given after `EnableCORS`, and in a second row before it → accepted, and a credentialed request is allowed;
  - `WithCleartextOrigins()` with neither CORS nor CSRF → `ErrConfig` naming the option.

  Red: today every row builds. Verified by `go test -run TestCORS_RefusesCleartextCredentialedOrigin -count=1 ./httpsec/`.
- [ ] 1.2 Add `TestCSRF_RefusesCleartextTrustedOrigin`, a table:
  - inherited `http://app.example.com` → `ErrConfig` naming the origin, `WithCleartextOrigins` and `WithoutCORSOriginsTrustedForCSRF`;
  - an inherited uncredentialed pattern `http://*.example.com` → refused;
  - listed `http://intranet.example` → refused, naming `WithCleartextOrigins` only;
  - CORS opted in with `WithCleartextOrigins()` and an inherited `http` origin → no CSRF error;
  - inheritance off → builds, and a cross-site `POST` from it is refused;
  - loopback listed → builds and passes Fetch Metadata;
  - opt-in → builds and is trusted.

  Red: today every row builds. Verified by `go test -run TestCSRF_RefusesCleartextTrustedOrigin -count=1 ./httpsec/`.
- [ ] 1.3 Move the existing tests that configure `http://example.com` with credentials to `https` origins without weakening what they test: `httpsec/signals_lifecycle_test.go:415`, `httpsec/ginsec/retry_only_test.go:116`, `httpsec/fibersec/retry_only_test.go:102`. Then check the remaining suites for others. Verified by the root scoped command and the nested and test-module commands.

## 2. HMAC key length (D2)

- [x] 2.1 Add `TestRegistry_RefusesShortHMACSecret`, a table:
  - `HS256` with 5 bytes → `ErrConfig` naming the provider, without the secret in the message;
  - `HS256` with 31 bytes → refused;
  - `HS256` with 32 bytes → accepted;
  - `HS384` with 47 → refused, with 48 → accepted;
  - `HS512` with 63 → refused, with 64 → accepted;
  - `HS256` + `HS512` with 48 → refused;
  - `RS256` only, with 5 → accepted;
  - a 32-byte secret of 16 two-byte runes → accepted (byte count);
  - a 32-byte secret with surrounding spaces counted as given → accepted; 30 bytes plus 2 spaces = 32 → accepted, with no trimming.

  Red: today the short rows build. Verified by `go test -run TestRegistry_RefusesShortHMACSecret -count=1 ./authenticate/oidc/`.

- [x] 2.2 Lengthen the HS256 secrets of the existing tests to at least 32 bytes without changing what they test: `authenticate/oidc/registry_test.go:164`, `verify_test.go:540`, `remote_test.go:1002`, and the shared secret in `helpers_test.go:134`. Verified by `go test -race -count=1 ./authenticate/oidc/...`.

## 3. Documentation

- [ ] 3.1 Update:
  - the `WithCleartextOrigins` godoc, stating what it gives up;
  - the `CORSPolicy.AllowedOrigins` and `WithCSRFTrustedOrigins` godoc, naming the refusal and loopback;
  - the `Provider.SigningAlgs` godoc, naming the key lengths;
  - the `oidcprovider` `Client.BackChannelLogoutURI` godoc (F12), `oidcprovider/client.go:168-170`: private and loopback targets are accepted and confinement is by URL. To refuse them, supply a client whose transport's dialer does it, through `WithLogoutOutbound(outbound.WithHTTPClient(...))`, or replace delivery with `WithLogoutDelivery`;
  - `CHANGELOG.md`: **Security** and *Changed*, with both errors and their fixes.

  Verified by review against D1–D2.

## 4. Integration

- [ ] 4.1 Run the scoped verification and read its output.
- [ ] 4.2 Final gate: run `make check` and `make spec-check`, and read their output after the last code edit.

## Workflow follow-up

- Run a whole-branch review (Opus) against the three delta specs, then archive.
