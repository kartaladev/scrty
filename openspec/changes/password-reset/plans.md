# Password Reset Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** password reset and invitations, delivered as:
- a core manager, `authenticate/passwordreset`;
- two chain endpoints, `httpsec.EnablePasswordReset`: request at `/password-reset` and redeem at `/password-reset/redeem`.

**Architecture:**
- **The core** builds two purpose-bound token managers over a consumer-given `onetime.Store`. Its redemption order is: check, resolve, refuse, consume, write. Afterwards it ends sessions and, as decided, grants.
- **The chain layer** owns parsing, guards, the challenge and status mapping. Using the returned `Result`, it clears lockout, emits the event and raises the signal.

**Tech Stack:** Go 1.27, `token/onetime`, `notify`, `authenticate/password`, typed mockgen mocks, the `table-test` form, and testcontainers in `test`.

**Spec:**
- `openspec/changes/password-reset/specs/password-reset/spec.md`
- `openspec/changes/password-reset/specs/http-security-chain/spec.md`
- `openspec/changes/password-reset/design.md`: D1–D8 and the Failure modes table.

## Global Constraints

- **Purposes and lifetimes:**
  - `password-reset`: 30 min, 3 per subject per hour;
  - `password-invitation`: 72 h, no issuance limit.
- **Guards:**
  - request flow `password-reset-request`, 10 per hour per source;
  - redeem flow `password-reset-redeem`, 10 per 15 min, which counts `ErrInvalidReset` and, by default, `ErrPasswordRejected`;
  - dependency failures are never charged.
- **The link** is `LinkOrigin + PagePath + "#token=" + token`, with page path default `/password-reset/confirm`. It is never built from the request.
- **Statuses:**
  - request: 202 empty with `no-store`;
  - redeem:
    - 204 on success;
    - 400 `invalid-request` for `ErrInvalidReset`;
    - 422 for `ErrPasswordRejected`;
    - 409 for `identity.ErrNotUpdated`;
    - 500 for a dependency failure;
    - 413 for a body above 64 KiB.
  - Redeem responses carry `Referrer-Policy: no-referrer`.
- **Grant cause:** `password_reset`. A provider chain refuses an undecided manager.
- **Order:** `OrderPasswordReset = 360`. Both endpoints are `RequiresNothing`, and password reset is enabled at most once per chain.
- **Logs** never carry an address, a token, a password, or a user ID on a refusal path.
- **Test-first:** the red step fails on an assertion. Never copy or cite `.claude/.legacy`.
- **Git is the main session's job.** Dispatches do not commit.

## Review Focus

1. **Different letter case or spaces in the address.** Expected: passed to the store as given, and 202 either way. Covered by a row in 2.1.
2. **A NUL password under the default argon2id encoder vs bcrypt.** Expected: accepted under argon2id; under bcrypt an encoder error after the consume (accepted failure). Covered by rows in 3.1.
3. **The same field in both a form body and a JSON body.** Expected: the Content-Type decides. Covered by a row in 6.3.
4. **A reset for an invited user who has not accepted.** Expected: it sets the password and closes the invitations. Covered by 4.2.
5. **An empty password.** Expected: 422, and the token is kept. Covered by a row in 3.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1, 2.1, 2.2, 5.1 | `authenticate/passwordreset/{doc,passwordreset,options,ports,request,expiry}.go`, their tests and mocks | Opus | security-critical refusal logic written for the first time |
| B (after A) | 3.1, 3.2, 3.3, 4.1, 4.2 | `authenticate/passwordreset/{redeem,invite,notify}.go` and their tests | Opus | check-then-consume and race guarantees |
| C (after B) | 6.1–6.4 | `httpsec/password_reset.go`, `httpsec/password_reset_options.go`, `httpsec/password_reset_test.go`, `httpsec/chain.go` (order constant), `httpsec/errors.go`, `httpsec/errors_test.go`, the `httpsec/oidc_provider.go` godoc | Opus | refusal mapping, guards, lockout clearing, endpoint declaration |
| D (after C) | 7.1–7.3 | adapter parity tests, `test/password_reset_test.go`, `test/httpsecconformance/password_reset_scenarios.go` and its registration | Sonnet | integration tests over a decided API |
| E (after D) | 8.1, 8.2 | godoc, examples, `CHANGELOG.md`, `README.md` | Sonnet | documentation |

The main session verifies and commits after each dispatch. Reviewers: Opus for A–C, Sonnet for D and E.

---

### Task 1.1: Construction

**Interfaces:**
- Produces:
  - `type Users interface{ identity.UserLoader; identity.EmailLoader; Update(ctx context.Context, username string, opts ...identity.UserOption) (*identity.Details, error) }`
  - `type SessionEnder interface{ DeleteByUser(ctx context.Context, user identity.UserID) error }`
  - `type GrantRevoker interface{ RevokeUserGrants(ctx context.Context, user identity.UserID, cause string) error }`
  - `type Check func(ctx context.Context, user *identity.Details) error`
  - `type Result struct{ User identity.UserID; Username string }`
  - `type Deps struct{ Users Users; Policy *password.Policy; Tokens onetime.Store; Sender notify.Sender; LinkOrigin string; Sessions SessionEnder }`
  - `func New(deps Deps, opts ...Option) (*Resets, error)`
  - `func (r *Resets) GrantsDecided() bool`
  - `var ErrInvalidReset`, `var ErrInvitationNotAllowed`
  - `const PurposeReset = "password-reset"`, `const PurposeInvitation = "password-invitation"`
  - the options of design D2

- [ ] **Step 1:** Write `TestNew` with the rows in tasks.md 1.1.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Implement. Build the managers with `onetime.New(PurposeReset, onetime.WithStore(deps.Tokens), onetime.WithTokenTTL(resetLifetime), …)`. Generate the mocks.
- [ ] **Step 4:** Run it. Expected: PASS.

### Tasks 2.1–2.2: `Request`

- [ ] **Step 1:** Write `TestRequest` and `TestRequest_ConcurrentIssuanceBounded`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement the order: `LoadByEmail`, then active, then the consumer checks, then `IssueWithin(subject, limit)`, then render, force `To`, and send.
- [ ] **Step 4:** Run them with `-race`. Expected: PASS.

### Task 5.1: Expiry

**Interfaces:**
- Produces: `func ExpiryTasks(r *Resets) []expiry.Task`, with the names `password-reset-tokens` and `password-invitation-tokens`.

- [ ] **Step 1:** Write `TestExpiryTasks`.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Implement with `ExpiryTaskNamed`.
- [ ] **Step 4:** Run it. Expected: PASS.

### Tasks 3.1–3.3: `Redeem`

**Interfaces:**
- Produces: `func (r *Resets) Redeem(ctx context.Context, token, newPassword string) (Result, error)`.

- [ ] **Step 1:** Write `TestRedeem`, `TestRedeem_RaceOneWinner` and `TestRedeem_EndsSignInsAndNotifies` with the rows in tasks.md.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement the D3 order.
  - **The checks passed to `Redeem`:** load, active, issued-after-change/verification, invitation-without-password, the consumer checks, and `Policy.Check`.
  - **Mapping:** only `identity.ErrUserNotFound`, inactive, older-than and has-password become `ErrInvalidReset`; consumer check refusals map the same way; other errors are returned as they are.
  - **After the consume:** run `Policy.Change` with the conditional `Update`, then the ID comparison, then the detached revocations, then the notice.
- [ ] **Step 4:** Run them with `-race`. Expected: PASS.

### Tasks 4.1–4.2: Invitations

- [ ] **Step 1:** Write `TestInvite` and `TestRedeem_Invitation`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement `Invite(ctx, user)`. Refusals are `fmt.Errorf("%w: user has a password", ErrInvitationNotAllowed)`, and likewise for "inactive", "no verified email" and a check refusal.
- [ ] **Step 4:** Run them. Expected: PASS.

### Tasks 6.1–6.4: Chain endpoints

**Interfaces:**
- Produces:
  - `func EnablePasswordReset(resets *passwordreset.Resets, opts ...PasswordResetOption) Option`
  - `WithPasswordResetRequestPath(string)`, `WithPasswordResetRedeemPath(string)`
  - `WithPasswordResetRequestLimiter(ratelimit.Limiter)`, `WithPasswordResetRedeemLimiter(ratelimit.Limiter)`
  - `WithPasswordResetCountRefusals(bool)`, `WithPasswordResetBodyLimit(int64)`
  - `const DefaultPasswordResetRequestPath = "/password-reset"`, `DefaultPasswordResetRedeemPath = "/password-reset/redeem"`
  - `const OrderPasswordReset = 360`
  - `ChallengeFlowPasswordResetRequest`
- Consumes:
  - `declare(...)` and the collision check;
  - `resolveSourceGuard`, `countsAgainstSource` and `recordSourceFailure`;
  - the password-change endpoint's lockout-clearing helper over the chain's attempt stores, and `ex.credentialChanged`;
  - `Resets.GrantsDecided()`.

- [ ] **Step 1:** Write the three tests and the error-mapping rows from tasks.md 6.1–6.4.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
  - Construction refuses an undecided manager when `EnableOIDCProvider` is present.
  - Request: bound the body, consult the guard, run the challenge, then call `resets.Request` on a context with cancellation stripped, and answer 202.
  - Redeem: consult the guard, parse, then call `resets.Redeem`.
    - On success: clear lockout, emit the event and the signal, and answer 204 with the headers.
    - On failure: map the error, and record it per `countsAgainstSource` with policy refusals counted unless opted out.
- [ ] **Step 4:** Run the root scoped command. Expected: PASS.

### Tasks 7.1–7.3: Adapters, end to end, conformance

- [ ] **Step 1:** Write the parity tests, `TestPasswordResetEndToEnd` and the scenarios.
- [ ] **Step 2:** Run the nested and test-module scoped commands. Expected: PASS. Fix integration gaps in C's files only through a fresh dispatch C.

### Tasks 8.1–8.2: Docs

- [ ] **Step 1:** Write the examples. Run `go test -run Example ./authenticate/passwordreset/`. Expected: PASS.
- [ ] **Step 2:** Write the godoc, the changelog and the README per tasks.md.

### Task 9: Gate

- [ ] The main session runs every scoped command, then `make check` and `make spec-check`. Expected: exit 0. Then the whole-branch review (Opus) against both delta specs.
