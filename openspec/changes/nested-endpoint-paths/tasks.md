# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. The spec's "test operation" is a test-only built-in, declared through an internal test hook in `httpsec`, and never compiled into production builds. Each task states how completion is verified.

**Prerequisite.** None: N1 and N2 are decided (2026-12-06).

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./httpsec/...`
- nested modules:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- root dependents of `httpsec` (found with `go list`): `go test -race -count=1 ./authenticate/oidc/... ./authenticate/passkey/... ./oidcprovider/... ./policy/... ./store/sqlstore/...`
- test module (needs Docker): `(cd test && go test -race -count=1 . ./cmd/conformanceop/... ./httpsecconformance/... ./oidc/... ./timing/...)`
- `go vet` and `gofmt -l` over the touched packages.

## 1. The kind and its declaration

- [x] 1.1 Add `MatchTemplate`, its `String()`, `withTemplate`, and the `checkDeclared` rules (D1). The rules are: at least one parameter, unique names, no mixed segment, no trailing slash.
  - Red: `TestCheckDeclaredTemplate` (table) has one row per rule, plus a valid template.
  - Red: `TestEndpointEnums_String` (`endpoints_internal_test.go:229`) gains the new row.
  - Verified by `go test -run 'TestCheckDeclaredTemplate|TestEndpointEnums_String' ./httpsec/`.
- [x] 1.2 Add the internal test hook that declares a test-only built-in. It records the values it is called with.
  - Red: a test that enables it and expects it in `Chain.Endpoints()` with `MatchTemplate`.
  - Verified by `go test -run TestEndpointsListTemplate ./httpsec/`.

## 2. The matcher

- [x] 2.1 Add `templateMatch` in `path_template.go` (D2). It splits the escaped path, compares literals byte for byte, decodes each parameter on its own, refuses an empty value, and refuses a value that decodes to `/` with `ErrMalformedRequest`.
  - Red: `TestTemplateMatch` (table) covers:
    - equal;
    - deeper;
    - shallower;
    - literal mismatch;
    - `%2F` in a value;
    - `%2F` reaching a literal (no escaped match: the backstop's job, 2.4);
    - `%20` decoded;
    - an undecodable value;
    - an empty value;
    - two parameters.
  - Verified by `go test -run TestTemplateMatch ./httpsec/`.
- [x] 2.2 Add a benchmark, `BenchmarkTemplateMatch`, for a miss on the first literal and for a full match, and `TestTemplateMatchesAllocatesNothing` (`testing.AllocsPerRun` is 0 for `templateMatches`).
  - Verified by `go test -run TestTemplateMatchesAllocatesNothing ./httpsec/` and `go test -run '^$' -bench TemplateMatch ./httpsec/`. Times are recorded in the task's report, not gated.
- [x] 2.3 Dispatch the test-only built-in through `templateMatch`, under the base path. Cover the spec's first requirement scenarios and the 400 for an encoded slash inside a value.
  - Verified by `go test -run TestTemplateEndpointDispatch ./httpsec/`.
- [x] 2.4 Add the decoded-shape backstop (D2) at the chain's entry beside `refuseDotSegments`: only when the escaped path holds a `%`, refuse with `ErrMalformedRequest` a decoded path that matches a template's shape its escaped path does not match.
  - Red: `TestTemplateDecodedShapeBackstop` (table): `x%2Farchive` (400, consumer handler not called); `42/%61rchive` (400); `GET` with no credentials on a POST-only, authenticated template (400, not 405 or 401); a `%20` value that matches (served); an encoded path under a segment endpoint (unchanged, N2); a path with no `%` (backstop not run); zero allocations for the no-`%` case.
  - Verified by `go test -run TestTemplateDecodedShapeBackstop ./httpsec/`.

## 3. Collisions

- [x] 3.1 Replace the claim with a segment list, the same-shape test for pairs involving a template, and the segment-wise `claimsMeet` (D3). Keep `onePath` for pairs with no template. Update `placement` and `consequence`.
  - Red: `TestCollisionsTemplate` (table) contains D3's examples and each spec scenario.
  - Every existing case in `TestChainPathCollisions` must stay green unchanged, the MFA listing at the verify prefix (`collisions_test.go:388-398`) included.
  - Verified by `go test -run 'TestCollisionsTemplate|TestChainPathCollisions' ./httpsec/`.
- [x] 3.2 Add `TestClaimsMeetEveryKindPair`. It is a table over every pair of {exact, segment, subtree, template}, with meeting and non-meeting paths for each pair.
  - Verified by `go test -run TestClaimsMeetEveryKindPair ./httpsec/`.

## 4. Confinement and stale checks

- [x] 4.1 Add template endpoints to `newAcceptedRequests` and `match` (D4).
  - Red: new rows in `TestSessionBearerAcceptedRequests` and `TestSessionBearerConfinement` for the spec's confinement scenarios.
  - `TestSessionBearerAcceptedRequests_MatchAllocatesNothing` gains a template endpoint and must stay at zero allocations. Confinement uses `templateMatches`, which collects no values (D2).
  - Verified by `go test -run 'TestSessionBearerAcceptedRequests|TestSessionBearerConfinement' ./httpsec/`.
- [x] 4.2 Handle `MatchTemplate` in `coversNormalised` (D4), so that a template endpoint moved by the base path is checked.
  - Red: rows in `TestCheckStaleRoutes` (`base_path_routes_internal_test.go`) for the cool-down.
  - Verified by `go test -run 'TestCheckStaleRoutes|TestBasePathRouteCheck' ./httpsec/`.
- [x] 4.3 Handle `MatchTemplate` in `overlaps` (D4).
  - Red: rows in `TestCheckStaleRoutes` for the CSRF exemptions: wildcard over a parameter, literal mismatch, deeper, shallower.
  - Verified by `go test -run 'TestCheckStaleRoutes' ./httpsec/`.

## 5. Adapters

- [x] 5.1 Send the spec's encoded-slash and `%20` requests, plus one nested path, through each adapter: `ginsec` (beside `pathdiff_test.go`), `fibersec` (beside `pathdiff_test.go`) and net/http in `httpsec`. Assert that `EscapedPath()` hands the chain the escaped path unchanged on every adapter (the spec's "Every framework hands over the escaped path"). This settles, for gin and fiber, the earlier unverified question. The end-to-end outcome on all three adapters is covered by `admin-endpoints` 8.1.
  - Verified by `(cd httpsec/ginsec && go test -race -count=1 -run TestTemplatePaths ./...)`, `(cd httpsec/fibersec && go test -race -count=1 -run TestTemplatePaths ./...)` and `go test -run TestTemplatePaths ./httpsec/`.

## 6. Documentation

- [ ] 6.1 Update the godoc:
  - `MatchTemplate`: what a parameter matches, the escaped-path rule, and that a `/` inside a value is refused;
  - `PathMatch`: kinds can be added, so a switch needs a default;
  - `Chain.Endpoints()`: template paths are listed with `{name}`;
  - the `Endpoint.Match` and `Endpoint.Path` field godoc (`endpoints.go:27-31`), which today say `Match` applies to the part before the first `{…}`: for a template it applies to the whole path.
  - Verified by `go vet ./httpsec/...` and a read of `go doc ./httpsec PathMatch`.

## 7. Integration

- [ ] 7.1 Run the scoped verification above in full, then the final gate, `make check` and `make spec-check`. The main session reads the output.
  - Verified by both passing after the last code edit.

## Workflow follow-up

- Whole-branch review against every requirement in `specs/` before archive.
- Archive before `admin-endpoints` is applied.
