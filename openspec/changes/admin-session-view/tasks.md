# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Each task states how completion is verified.

**Prerequisites.**
- `admin-endpoints` is archived.
- Every decision in design.md is settled (2026-12-06).

**Scoped verification** (`test-scope.md`):

- root (dependents of `httpsec` and `event`, found with `go list`): `go test -race -count=1 ./admin/... ./authenticate/... ./event/... ./httpsec/... ./internal/... ./oidcprovider/... ./policy/... ./recovery/... ./session/... ./store/sqlstore/... ./token/signingkey/...`
- nested modules: `(cd httpsec/ginsec && go test -race -count=1 ./...)`, `(cd httpsec/fibersec && go test -race -count=1 ./...)` and `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- test module (needs Docker): `(cd test && go test -race -count=1 . ./admin/... ./httpsecconformance/... ./oidc/... ./timing/...)`
- `go vet` and `gofmt -l` over the touched packages.

## 1. The route

- [x] 1.1 Add `WithAdminSessionView` (nil is `ErrConfig`). Declare the template endpoint `scrty.admin.sessions.list` with `OtherMethodsRefused`, behind the `admin-endpoints` super-role check and list budget.
  - Red: `TestAdminSessionViewDeclared` (listed in `Chain.Endpoints()`; a nil value refused; not opted in, the request passes through to the consumer's handler) and `TestAdminSessionViewMethods` (DELETE gives 405).
  - Verified by `go test -run 'TestAdminSessionView(Declared|Methods)' ./httpsec/`.
- [x] 1.2 Add the response (D2). Share the sign-in document builder with the self-service view, with a flag that leaves `current` out. Metadata fields present and empty when not collected. `no-store`. 503 for `ErrListUnavailable`. Add `WithAdminSessionListResponder` (nil is `ErrConfig`).
  - Red: `TestAdminSessionViewResponse` (table): two sign-ins; metadata not collected (empty fields); list unavailable; store error; consumer responder (receives the user id and list); consumer responder fails (500).
  - The existing self-service tests must stay green unchanged.
  - Verified by `go test -run 'TestAdminSessionViewResponse|TestSessionManagement' ./httpsec/`.
- [x] 1.3 Charge the list budget, then call `CheckTarget` before listing (D3): non-super caller (403 at the HTTP check), demoted since the HTTP check (403), unknown (404), self (403), budget spent (429), budget undecidable (503). Each 403 emits `AdminAccessDenied` with its rule.
  - Red: `TestAdminSessionViewTarget` (table), asserting status and the event per row.
  - Verified by `go test -run TestAdminSessionViewTarget ./httpsec/`.

## 2. The event

- [x] 2.1 Add `event.SessionsListedByAdmin` and emit it on success (D4), with `Actor` and `Target`. It carries no handle, IP or user agent.
  - Red: `TestAdminSessionViewEvent`.
  - Verified by `go test -run TestAdminSessionViewEvent ./httpsec/ ./event/`.

## 3. Adapters and documentation

- [x] 3.1 Add the route to the three-adapter route table from `admin-endpoints`.
  - Verified by `(cd test && go test -race -count=1 -run TestAdminEndpointsAdapters .)`.
- [x] 3.2 Update the godoc for the option: its default, the fields shown and the accepted ASVS 7.4.5 gap.
  - Add an `Example`.
  - Verified by `go test -run Example ./httpsec/` and `go vet ./httpsec/...`.

## 4. Integration

- [ ] 4.1 Run the scoped verification in full, then `make check` and `make spec-check`. The main session reads the output.
  - Verified by both passing after the last code edit.

## Workflow follow-up

- Whole-branch review against every requirement in `specs/` before archive.
