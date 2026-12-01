# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Doubles for `Users`, `SessionEnder`, `GrantRevoker` and `notify.Sender` come from `use-mockgen`. One-time tokens use the in-memory store in unit tests. PostgreSQL comes from `use-testcontainers` in the `test` module. Each task states how completion is verified.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./authenticate/passwordreset/... ./httpsec/... ./authenticate/oidc/... ./authenticate/passkey/... ./oidcprovider/... ./policy/... ./store/sqlstore/...`
- nested: `(cd httpsec/ginsec && go test -race -count=1 ./...)`, `(cd httpsec/fibersec && go test -race -count=1 ./...)` and `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- test module, needs Docker: `(cd test && go test -race -count=1 . ./httpsecconformance/... ./sqlstore/...)`
- `go vet` and `gofmt -l` over `authenticate/passwordreset` and `httpsec`

## 1. Core construction

- [ ] 1.1 Create `authenticate/passwordreset` with the following, and generate the mocks:
  - `Deps`, the `Users`, `SessionEnder` and `GrantRevoker` ports (with `//go:generate` lines);
  - `ErrInvalidReset` and `ErrInvitationNotAllowed`;
  - `New` returning a stub.

  Red: `TestNew` (table) expects `ErrConfig` for each case below; the stub accepts all.
  - each missing dependency;
  - a tokens manager with the wrong purpose;
  - the same manager given for both purposes;
  - a non-absolute, non-https or fragment-bearing `ConfirmURL`, and a loopback `http` URL accepted;
  - a blocking sender without `WithSynchronousDelivery`;
  - a missing `Sessions` without `WithoutSignInRevocation`.

  Verified by `go test -run TestNew ./authenticate/passwordreset/`.

## 2. Requesting a reset

- [ ] 2.1 `Request`: look up by verified email, require an active user, `IssueWithin` (limit 3), render, force the recipient, send. Every failure returns silently, logged without the address. Verified by `TestRequest` (table):
  - active user: one message whose link is `ConfirmURL#token=<escaped token>`;
  - unknown, unverified, inactive, deleted: no message;
  - loader, token store and sender failure: no panic, logged without the address;
  - fourth request in the window: no token;
  - a renderer returning another `To`: sent to the verified email.
- [ ] 2.2 Concurrent requests respect the limit. Verified by `TestRequest_ConcurrentIssuanceBounded`: ten goroutines, at most three tokens issued (in-memory store), run under `-race`.

## 3. Confirming

- [ ] 3.1 `Confirm` in the D3 order:
  - route by purpose;
  - resolve the user;
  - run the invitation check;
  - run `Policy.Check`;
  - consume through `Redeem`;
  - run `Policy.Change` with the conditional `Update`.

  Verified by `TestConfirm` (table):
  - valid reset: password written conditional on the old hash;
  - expired, spent, unknown, malformed, magic-link-purpose: `ErrInvalidReset`, identical errors;
  - policy refusal: `ErrPasswordRejected` with the rule, and the token then redeems with a good password;
  - user deactivated after issue: `ErrInvalidReset`, token unspent;
  - `ErrNotUpdated` from `Update`: error returned, token spent;
  - write failure: error, token spent.
- [ ] 3.2 Racing confirmations. Verified by `TestConfirm_RaceOneWinner`: two goroutines with different passwords give exactly one success, and the stored hash matches the winner's (in-memory tokens, fake `Users` with a compare-and-swap hash).
- [ ] 3.3 Ending sign-ins and the notice (D5, D6). Verified by `TestConfirm_EndsSignInsAndNotifies` (table):
  - sessions and grants ended once, detached from a cancelled caller context and bounded;
  - `WithoutSignInRevocation`: neither is called;
  - session or grant failure: still success, logged;
  - notice sent to the verified email; a notice failure is still success;
  - the default notice renderer contains no link.

## 4. Invitations

- [ ] 4.1 `Invite` (D8). Verified by `TestInvite` (table):
  - user with no password: one invitation, with a link using the invitation purpose;
  - has password, inactive, no verified email: `ErrInvitationNotAllowed` naming the reason, nothing issued;
  - unknown: `ErrUserNotFound`;
  - send failure under synchronous delivery: returned; under a non-blocking sender: logged.
- [ ] 4.2 Accepting an invitation and the second-invitation rule. Verified by `TestConfirm_Invitation`:
  - confirm sets the first password;
  - a second invitation of the same user is then `ErrInvalidReset`;
  - a reset token confirmed for an invited user also sets the password and closes the invitations.

## 5. Expiry

- [ ] 5.1 `ExpiryTasks()` returns one task per purpose. Verified by `TestExpiryTasks`: expired tokens are removed, and the issuance count inside the window is unchanged (in-memory store, fake clock).

## 6. Chain endpoints (`httpsec`)

- [ ] 6.1 `EnablePasswordReset` with the path options; the endpoints declared `RequiresNothing` at the resolved paths; the collision check; once per chain (D10). Verified by `TestEnablePasswordReset_Construction` (table):
  - default paths and base path in `Chain.Endpoints()`;
  - collision with form login fails with `ErrConfig`;
  - enabling twice fails with `ErrConfig`.
- [ ] 6.2 The request endpoint (D4). Verified by `TestPasswordReset_RequestEndpoint` (table):
  - known and unknown address: identical 202, empty body, `Cache-Control: no-store`;
  - form and JSON bodies;
  - malformed body: 202;
  - body above 64 KiB: 413;
  - `GET`: passed on;
  - a throttled source: 202 and `Users` not called (limiter mock).
- [ ] 6.3 The confirm endpoint (D7, D9). Verified by `TestPasswordReset_ConfirmEndpoint` (table):
  - success: 204, no session cookie or credential, `Referrer-Policy: no-referrer`;
  - invalid token: 400 and charged to the source;
  - token only in the query: 400, token unspent;
  - policy refusal: 422 with the rule, not charged;
  - throttled source: 400 before any check;
  - the chain's provider wired as the grant revoker when `EnableOIDCProvider` is present.
- [ ] 6.4 Map `ErrInvalidReset` to 400 in `httpsec/errors.go`, and add the `invalid-reset` problem type to `httpsec/prblmsec`. Verified by the error-mapping table test and by `(cd httpsec/prblmsec && go test -run TestTypes ./...)`.

## 7. Adapters and end to end

- [ ] 7.1 Add parity tests in `httpsec/ginsec` and `httpsec/fibersec` (request and confirm through each adapter). Verified by the nested modules' scoped runs.
- [ ] 7.2 Add `TestPasswordResetEndToEnd` in the `test` module, with the sqlstore identity store, the PostgreSQL one-time store, a real `*session.Sessions` and a capturing non-blocking sender, covering:
  - request, read the link, confirm;
  - the old password refused and the new one accepted by form login;
  - the other device's session gone;
  - a second confirm refused;
  - the invitation path for a user created without a password.

  Verified by `(cd test && go test -race -count=1 -run PasswordReset .)`.
- [ ] 7.3 Add scenarios to `test/httpsecconformance` for the uniform request, refusal uniformity and the base path. Verified by `(cd test && go test -race -count=1 ./httpsecconformance/...)`.

## 8. Documentation

- [ ] 8.1 Package godoc for `authenticate/passwordreset` covering:
  - the flow;
  - the timing residue;
  - the same-policy advice;
  - why there is no auto sign-in;
  - lockout not being cleared.

  Godoc for every option naming its default, and `ExampleNew` and `ExampleResets_Invite`. Verified by `go test -run Example ./authenticate/passwordreset/` and `go vet`.
- [ ] 8.2 Godoc for `EnablePasswordReset` and its options. Add *Added* entries under `## [Unreleased]` in `CHANGELOG.md`, and a password-reset section in `README.md` with the confirm-page contract (read `#token=`, POST `token` and `password`). Verified by review against D1–D10.

## 9. Integration

- [ ] 9.1 Run the scoped verification above and read its output. Verified by every command exiting zero.
- [ ] 9.2 Final gate before the whole-branch review: `make check` and `make spec-check`. Verified by both exiting zero, with output read after the last code edit.

## Workflow follow-up

- Run the whole-branch review against every requirement in both delta specs.
- Archive the change after review.
