# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`.

**Scoped verification** (`test-scope.md`). `outbound` is imported widely, so find its dependents with the `go list` recipe and include all of them:

- root: `go test -race -count=1 ./outbound/... ./oidcprovider/... ./authenticate/... ./httpsec/... ./internal/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd authenticate/passkey/webauthn && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet ./outbound/... ./oidcprovider/...`; `gofmt -l .`

## 1. Built-in policy (D1)

- [ ] 1.1 Add `TestPublicDestinationsOnly_Table`, a table over every IANA entry listed in D1, with one inside and one boundary address each, plus:
  - multicast;
  - `::ffff:10.0.0.5`;
  - `64:ff9b::a00:5`;
  - `64:ff9b:1::a00:5`;
  - a Teredo and a 6to4 address;
  - public `8.8.8.8` and `2606:4700::1111`, which are allowed.

  Red against a stub that allows everything. Verified by the focused run.
- [ ] 1.2 Add `TestClient_DialPolicyRefusesAtConnect`, against an `httptest` TLS server on 127.0.0.1 with the built-in policy:
  - `https://127.0.0.1:port/` is refused with `ErrDestinationRefused`;
  - the server saw no connection;
  - the error text lacks `127.0.0.1`.

  Red: the request succeeds today. Verified by the focused run.
- [ ] 1.3 Add `TestClient_DialPolicyJudgesEachResolvedAddress`. A custom resolver on the dialer returns a public address first and then 127.0.0.1, and the private candidate is refused. Without it, a name rebinding to 127.0.0.1 is refused at connect. Verified by the focused run.
- [ ] 1.4 Implement `DialPolicy`, `WithDialPolicy`, `PublicDestinationsOnly`, `ErrDestinationRefused` and the transport install. Verified by the `outbound` scope.

## 2. Unguardable transports (D2)

- [ ] 2.1 Add `TestNew_DialPolicyRefusesUnguardableTransport`, a table:
  - a transport with `Proxy` set → `ErrConfig` naming the proxy;
  - a custom `RoundTripper` → `ErrConfig`;
  - `DialContext` or `DialTLSContext` set → `ErrConfig`;
  - `WithDialPolicy(nil)` → `ErrConfig`;
  - no client while `HTTPS_PROXY` is set (`t.Setenv`) → builds and connects directly.

  Red against the 1.4 implementation before the checks exist. Verified by the focused run.
- [ ] 2.2 Implement the checks in `config.resolve`. Verified by the scope.

## 3. Provider wiring (D3)

- [ ] 3.1 Add `TestLogoutDelivery_RefusesPrivateDestinationByDefault`: a client whose logout URI is an `httptest` TLS server on 127.0.0.1 → delivery fails, no request arrives, and the failure is reported. With `WithPrivateClientDestinations()` → delivered. Red: delivered today. Verified by the focused run.
- [ ] 3.2 Add `TestProvider_ConsumerOutboundNeedsDialPolicy`, a table:
  - `WithOutbound(outbound.New())` → `ErrConfig`;
  - with a policy → builds;
  - with `WithPrivateClientDestinations()` → builds;
  - `WithLogoutOutbound(outbound.WithHTTPClient(clientWithProxy))` → `ErrConfig`.

  Verified by the focused run.
- [ ] 3.3 Add `TestClientKeys_RefusesPrivateDestinationByDefault`: a private-key JWT client whose key-set URI is on 127.0.0.1 → authentication fails as for an unreachable key set. Opted out → succeeds. Verified by the focused run.
- [ ] 3.4 Implement D3, including `HasDialPolicy`. Update existing tests that deliver or fetch over loopback to opt out. Verified by the full scope.

## 4. Documentation (D4)

- [ ] 4.1 Update the `outbound` package godoc, the `Client.BackChannelLogoutURI` and `Client.JWKSURI` godoc, the `WithOutbound`, `WithLogoutOutbound` and `WithPrivateClientDestinations` godoc, and the CHANGELOG (**Security**, **Breaking**). Verified by review against D4.

## 5. Gate

- [ ] 5.1 Run the scoped verification above, and read its output in the main session.
