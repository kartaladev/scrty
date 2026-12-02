# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`.

**Scoped verification** (`test-scope.md`). `outbound` is imported widely; these are its transitive dependents, found with the `go list` recipe:

- root: `go test -race -count=1 ./outbound/... ./oidcprovider/... ./authenticate/... ./admin/... ./httpsec/... ./store/sqlstore/... ./internal/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd authenticate/passkey/webauthn && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet` over the same packages; `gofmt -l .`

## 1. Built-in policy and install (D1)

- [x] 1.1 Add `TestPublicDestinationsOnly`, a table over every IANA entry listed in D1, with one inside and one boundary address each, plus:
  - multicast; `::ffff:10.0.0.5`; `64:ff9b::a00:5` (refused as 10.0.0.5); `64:ff9b::808:808` (allowed as 8.8.8.8); `64:ff9b:1::808:808` (refused whole);
  - a Teredo and a 6to4 address;
  - `fe80::1%eth0` and `2606:4700::1111%eth0` (zoned, refused); `5f00::1`, `4000::1` and `1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff` (outside `2000::/3`, refused by the global-unicast rule); `3ffe::1` is inside `2000::/3` and in no special-purpose entry, so it is allowed;
  - `8.8.8.8` and `2606:4700::1111`, allowed.

  Red against a stub that allows everything. Verified by the focused run.
- [x] 1.2 Add `TestClient_DialPolicy`, a table against an `httptest` TLS server on 127.0.0.1, its client transport built from `srv.Certificate()`, and a `ConnState` counter:
  - the built-in policy, `https://localhost:<port>/` → `ErrDestinationRefused` and `ErrRefused`, zero connections, the error text without `127.0.0.1`;
  - a consumer policy allowing loopback → completes, over HTTP/2 when the server enables it and the consumer's transport would have negotiated it;
  - a consumer policy that panics → `ErrDestinationRefused`, zero connections;
  - a cancelled context → the context's error; and a request cancelled while the policy runs → the context's error, no connection, not `ErrDestinationRefused`, and the policy returns once the transport cancels the orphaned dial (`CloseIdleConnections`);
  - a consumer transport with its own `TLSClientConfig` and no `ForceAttemptHTTP2` → still HTTP/1 under a policy;
  - 16 concurrent requests under `-race` with a counting consumer policy → every connection judged (connections equal judgements; HTTP/2 racing can open more than one per request).

  Red: the request completes today. Verified by the focused run.
- [x] 1.3 Add `TestClient_DialPolicyJudgesEachResolvedAddress`. Through an internal resolver seam on the dialer, `localhost` resolves to `127.0.0.1` then `127.0.0.2`, with the server on `127.0.0.2` and a consumer policy allowing only `127.0.0.2`. The policy sees both, `127.0.0.1` gets no connection, and the request completes. Where `127.0.0.2` is not on loopback (macOS), the pair is `::1` (refused) then `127.0.0.1` (allowed); the test fails rather than skips when neither pair is available. A second row covers a same-origin redirect whose name now resolves to a refused address: it is refused at its own connect (a cross-origin redirect is already refused by the origin check before any connect). Red: a policy that is never called. Verified by the focused run.
- [x] 1.4 Implement `DialPolicy`, `WithDialPolicy`, `PublicDestinationsOnly`, `ErrDestinationRefused`, `HasDialPolicy`, the install in `New`, the panic recovery, and the fresh refusal error in `exchange`. Verified by the `outbound` scope with `-race`.

## 2. Unguardable transports (D2)

- [x] 2.1 Add `TestNew_DialPolicyRefusesUnguardableTransport`, a table:
  - a transport with `Proxy` set → `ErrConfig` naming the proxy;
  - a custom `RoundTripper` → `ErrConfig`;
  - `Dial`, `DialContext`, `DialTLS` or `DialTLSContext` set, and `srv.Client()` → `ErrConfig`;
  - `WithDialPolicy(nil)` → `ErrConfig`;
  - a consumer client with a nil `Transport` → builds;
  - no client while `HTTPS_PROXY` is set (`t.Setenv`) → builds, and an internal test asserts the installed transport's `Proxy` is nil.

  Red against the 1.4 implementation before the checks exist. Verified by the focused run.
- [x] 2.2 Implement the checks in `New`. Verified by the scope.

## 3. Provider wiring (D3)

- [ ] 3.1 Add `TestLogoutDelivery_RefusesPrivateDestinationByDefault`, a table: a client whose logout URI is an `httptest` TLS server reached as `localhost` → delivery fails, no connection arrives, the failure is reported; with `WithPrivateClientDestinations()` and a `srv.Certificate()` transport → delivered; with `HTTPS_PROXY` set → the built delivery transport's `Proxy` is nil. Red: delivered today. Verified by the focused run.
- [ ] 3.2 Add `TestProvider_ConsumerOutboundNeedsDialPolicy`, a table:
  - `WithOutbound(outbound.New())` → `ErrConfig`;
  - with a policy → builds;
  - with `WithPrivateClientDestinations()` → builds;
  - `WithLogoutOutbound(outbound.WithHTTPClient(clientWithProxy))` and with `srv.Client()` → `ErrConfig: WithLogoutOutbound: …`.

  Verified by the focused run.
- [ ] 3.3 Add `TestClientKeys_RefusesPrivateDestinationByDefault`: a private-key JWT client whose key-set URI is on loopback → authentication fails as for an unreachable key set. Opted out → succeeds. Verified by the focused run.
- [ ] 3.4 Implement D3. Move every existing test that passes `srv.Client()` or delivers or fetches over loopback (`oidcprovider/backchannel_test.go`, `backchannel_pool_test.go`, `clientkeys_test.go`, `provider_test.go`, `endsession_porterr_test.go`, `oidcprovider_logroute_test.go`, `authorize_test.go`, and any `httpsec` or `test/` test gopls finds building a provider) to the opt-out or a `srv.Certificate()` transport with a loopback policy. Add `WithPrivateClientDestinations()` to `test/cmd/conformanceop/op.go`. Verified by the full scope.

## 4. Documentation (D4)

- [ ] 4.1 Update the `outbound` package godoc, the `Client.BackChannelLogoutURI` and `Client.JWKSURI` godoc, the `WithOutbound`, `WithLogoutOutbound` and `WithPrivateClientDestinations` godoc, and the CHANGELOG (`### Security`, `### BREAKING` with D4's three entries). Verified by review against D4.

## 5. Gate

- [ ] 5.1 Run the scoped verification above after the last code change, and read its output in the main session.
- [ ] 5.2 Run the whole-branch review against every requirement in this change's specs, then the full gate: `make check`, `make conformance` and `make spec-check`. Read the output in the main session.
