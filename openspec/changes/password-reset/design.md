# Design

## Context

See proposal.md for the motivation. The building blocks:

- **`token/onetime`:**
  - `New(purpose, opts...)` makes one manager per purpose, and a token of another purpose is refused (`tokens.go:454`);
  - `WithTokenTTL` sets the lifetime (default 15 minutes);
  - secrets are hashed;
  - `Check` has no side effects;
  - `Redeem(ctx, presented, binding, checks...)` runs checks that receive the stored token (subject, issued-at), returns their errors unchanged, then consumes atomically;
  - `IssueWithin` bounds issuance atomically;
  - `ExpiryTaskNamed` sweeps without freeing quota inside the window.
- **`authenticate/magiclink`, the precedent:**
  - a uniform request;
  - a non-blocking sender required unless `WithSynchronousDelivery`;
  - the recipient forced to the looked-up address;
  - a link built from an origin and a page path (`/sign-in/magic-link/confirm`), with the API endpoint at `/sign-in/magic-link/redeem`;
  - `Check` refusal hooks;
  - redemption ordered check, resolve, checks, consume.
- **The chain's precedents:**
  - refused redemptions count against the source by default, with an opt-out (`countsAgainstSource`, `httpsec/redemption.go:356`; `WithMagicLinkCountRefusals`);
  - dependency failures are never charged.
- **The password-change endpoint** (`httpsec/password_change.go`), on success:
  - clears the caller's lockout failures in the chain's password-login attempt stores (`:33-45`);
  - emits `AuthnPasswordChange`;
  - raises the `credential_changed` signal (`:384-392`).
- **The settled lockout rule.** A hold lifts only by a password change through the chain or the policy's reset (`security-policy`). A reset that did not clear it would leave the user locked out.
- **`authenticate/password.Policy`:**
  - `Check` runs only the rules;
  - `Change` runs the rules again, then encodes (bcrypt refuses NUL), retires into the history (it can fail with `ErrHistoryUnavailable`), and writes.
- **`identity.UserProvisioner.Update(username, WithUserPasswordChange(hash, at), WithUserPasswordIf(old))`** writes only while the stored hash is `old`, and otherwise returns `ErrNotUpdated`.
- **Grants:**
  - `oidcprovider.Provider.RevokeUserGrants(ctx, user, cause string)` revokes every grant, offline included;
  - the existing causes are snake_case;
  - a manager built before the chain (passkey) must have *decided* about grants, and the chain refuses an undecided one when it runs the provider (`httpsec/passkey.go:470-481`).

## Goals / Non-Goals

**Goals:**

- A reset and an invitation that leak no account existence, cannot be replayed or outlive the events that should end them, and never put the token where servers log it.
- Every refusal before the consume leaves the token usable, and at most one racing redemption wins.
- The same defaults as scrty's other one-time credentials, and the same aftermath as a password change through the chain.

**Non-Goals:**

- **Signing the user in after a reset.** OWASP advises against it.
- **A must-change-password flag.** Invitations remove the need for administrators to know passwords. A flag is a separate capability.
- **Rendering pages.** The page is the consumer's.
- **Channels other than email.**

## Decisions

### D1. A core manager and a thin chain layer

**Choice.**
- **The core package** `authenticate/passwordreset` has `New(deps Deps, opts ...Option) (*Resets, error)` and these methods:
  - `Request(ctx, address)`;
  - `Redeem(ctx, token, password) (Result, error)`, where `Result{User identity.UserID; Username string}`;
  - `Invite(ctx, user identity.UserID) error`.

  The function `ExpiryTasks(r *Resets) []expiry.Task` follows `magiclink.ExpiryTask`.
- **The chain layer** is `httpsec.EnablePasswordReset(resets, opts...)`. It owns:
  - parsing and the body bound;
  - the source guards and the optional automation challenge;
  - the status mapping and headers;
  - clearing lockout, events and the signal, using `Result`.

```
     consumer page (#token=...)                        administrator code
              |                                                 |
   POST /password-reset          POST /password-reset/redeem    | Invite(user)
              |                            |                    |
   +----------v----------------------------v---------+          |
   | httpsec EnablePasswordReset                     |          |
   |  body bound, guards, challenge, 202/204/4xx     |          |
   |  on success: clear lockout, event, signal       |          |
   +----------+----------------------------+---------+          |
              |                            |                    |
   +----------v----------------------------v--------------------v---+
   | passwordreset.Resets                                           |
   |  Users: LoadByEmail / LoadByUserID / Update(...If old hash)    |
   |  Policy   Sender   Checks (consumer)                           |
   |  tokens built inside New over Deps.Tokens (onetime.Store):     |
   |    password-reset (30 min, 3/h)   password-invitation (72 h)   |
   |  after write: Sessions.DeleteByUser, Grants.RevokeUserGrants   |
   +----------------------------------------------------------------+
```

### D2. Dependencies, and the options that remain

**Choice.**

```go
type Deps struct {
    Users      Users           // identity.UserLoader + identity.EmailLoader + Update
    Policy     *password.Policy
    Tokens     onetime.Store   // both managers are built over it inside New
    Sender     notify.Sender
    LinkOrigin string          // absolute https (http on loopback), no path, no fragment
    Sessions   SessionEnder    // DeleteByUser
}
```

**Core options**, each naming the one thing it governs:

| Option | Default |
|---|---|
| `WithResetLifetime` | 30 min |
| `WithInvitationLifetime` | 72 h |
| `WithIssuanceLimit` | 3 per hour |
| `WithPagePath` | `/password-reset/confirm` |
| `WithChecks(...Check)` | none |
| `WithSynchronousDelivery()` | off |
| `WithoutSessionRevocation()` | off |
| `WithGrantRevoker(GrantRevoker)` or `WithoutGrantRevocation()` | undecided (D6) |
| `WithResetRenderer`, `WithInvitationRenderer`, `WithChangedNoticeRenderer` | neutral defaults |
| `WithLogger` | – |

**Construction checks:**
- every `Deps` field is required, with `Sessions` optional only under `WithoutSessionRevocation`;
- `LinkOrigin` is validated as the magic-link base URL is;
- the sender must be `notify.NonBlocking` unless synchronous delivery is chosen;
- any mistake fails with `ErrConfig`.

`type Check func(ctx context.Context, user *identity.Details) error` is the generic refusal hook (D7).

**Why build the token managers inside `New`.** The lifetimes and purposes are this flow's guarantees. Taking pre-built managers left them to the consumer's configuration, and the 15-minute default would silently have applied to invitations.

### D3. Redemption order and error classes

**Choice.**

1. Read the token. Route it by trying the reset manager's `Check`, then the invitation manager's. `Check` is side-effect free, so a miss on both costs nothing and is `ErrInvalidReset`.
2. `Redeem` with these checks, in order:
   1. load by subject (`LoadByUserID`), where unknown or inactive is `ErrInvalidReset`;
   2. `details.PasswordChangedAt` after the token's issue time, or `details.EmailVerifiedAt` zero or after it, is `ErrInvalidReset`;
   3. invitation purpose with a non-empty stored hash is `ErrInvalidReset`;
   4. the consumer's `Checks`, where a refusal is `ErrInvalidReset`;
   5. `Policy.Check`, where a refusal is returned as `ErrPasswordRejected`.

   Only the outcomes named above become `ErrInvalidReset`. A dependency failure (store, history, breach lookup) passes through unchanged, and the token is not spent.
3. The consume is inside `Redeem`. A lost race is `ErrInvalidReset`.
4. Run `Policy.Change(details, password, write)`, where `write` calls `Users.Update(details.Username, WithUserPasswordChange(hash, at), WithUserPasswordIf(details.Password))`.
   - The returned `Details.ID` must equal the subject. A mismatch is logged as an alert and returned as an error.
   - Errors from here on (encoding, `ErrHistoryUnavailable`, `ErrLookupUnavailable`, `identity.ErrNotUpdated`, a write failure) are returned as they are, and the token is spent.
5. End sign-ins (D5), notify (D8), and return `Result`.

```
  token --> Check(reset|invite) --> LoadByUserID --> active --> issued after last
     |x          |x                     |x             |x         change/verification?
     +-----------+---------- ErrInvalidReset (400, token kept, charged) ---------+
  --> invitation: no password? --> consumer Checks --> Policy.Check --x--> 422 (kept, charged*)
  --> consume (atomic) --x--> ErrInvalidReset (lost race)
  --> Policy.Change --> Update(IF old hash) --x--> 409 / 5xx (token spent)
  --> end sessions, revoke grants (logged)  --> notify (logged)
  --> Result ==> chain: clear lockout, event, signal, 204
                                   (* unless WithPasswordResetCountRefusals(false))
  dependency failure at any check: passed through, 5xx, token kept, NOT charged
```

**Accepted, documented:** failures inside `Policy.Change` happen after the consume, because the encoder and the history exist only there. Their token is spent.

### D4. Requests are uniform and bounded twice

**Choice.** `Request` returns nothing. It is a no-op on:
- a lookup miss;
- an inactive user;
- a consumer check refusal;
- the issuance limit;
- a store or send failure.

The chain layer adds:
- a per-source request guard: flow `password-reset-request`, 10 per hour, `WithPasswordResetRequestLimiter`;
- the automation challenge `ChallengeFlowPasswordResetRequest`, honoured when the consumer configures a challenge, as for magic links and recovery start.

The answer is always 202, empty, with `Cache-Control: no-store`. The body is form or JSON `email`, bounded at 64 KiB.

### D5. After a successful redeem

**Choice.**
- **Core:**
  - `Sessions.DeleteByUser(user)`, unless `WithoutSessionRevocation`;
  - `Grants.RevokeUserGrants(user, "password_reset")`, when a grant revoker is set;
  - both detached and bounded, as admin revocations are;
  - failures logged without identifiers.
- **Chain, using `Result`:**
  - clears lockout failures under the account and the username in every password-login attempt store, exactly as the password-change endpoint does;
  - emits `AuthnPasswordChange` with an attribute `via=password_reset` or `via=invitation`;
  - emits `event.CauseGrantsNotRevoked` / sessions-not-ended events on a revocation failure;
  - raises `credential_changed` with kind `password`.
- The answer is 204 with no session.

### D6. Grants: the manager decides, the chain enforces

**Choice.**
- The core needs either `WithGrantRevoker(r)` or `WithoutGrantRevocation()` to have decided about grants.
- `EnablePasswordReset` on a chain that runs `EnableOIDCProvider` refuses an undecided manager with `ErrConfig`, following passkey's rule. On a chain without the provider, undecided is fine.
- The chain never mutates the manager, which may be shared by several chains.
- The godoc list of grant-revoking flows in `httpsec/oidc_provider.go` gains password reset.

### D7. Who may get a password: one generic check

**Choice.**
- `WithChecks(...Check)` runs at request (refusal looks like an unknown address), invite (refusal is `ErrInvitationNotAllowed`) and redeem (refusal is `ErrInvalidReset`, token kept).
- **Default:** every active user with a verified email.
- This is how a consumer keeps SSO-only or passkey-only accounts passwordless.

### D8. Messages, the link, paths, errors, order

**Choice.**
- **Renderers.** Three, each replaceable. The library overwrites `To` with the verified email. The default notice says what to do if the change was not the user's, and carries no link. The residual risk that it reaches a mailbox an attacker controls is accepted and documented.
- **The link** is `LinkOrigin + PagePath + "#token=" + token`.
- **The chain layer:**
  - reads `token` and `password` only from the POST body;
  - sets `Referrer-Policy: no-referrer` and `Cache-Control: no-store` on redeem responses;
  - registers at `OrderPasswordReset` = 360, after magic links (350);
  - declares both endpoints `RequiresNothing`;
  - allows one `EnablePasswordReset` per chain;
  - has the path options `WithPasswordResetRequestPath` (`/password-reset`) and `WithPasswordResetRedeemPath` (`/password-reset/redeem`).
- **Redeem guard:** flow `password-reset-redeem`, 10 per 15 minutes, `WithPasswordResetRedeemLimiter`, `WithPasswordResetCountRefusals(bool)`, default true.
- **Status mapping:**
  - `ErrInvalidReset` → 400, the existing `invalid-request` problem type;
  - `ErrPasswordRejected` → 422;
  - `identity.ErrNotUpdated` → 409;
  - dependency failures → 500.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| A dependency stalls during a reset request (user store, token store, sender) | Handled, tested (review fix): `Request` runs on a detached, bounded context | The request still answers 202; the stalled work ends at the bound and is logged |
| A password the encoder refuses (NUL under bcrypt) | Handled, tested (review fix): refused before the consume as a policy refusal | 422 with the token kept |
| An encoder with no stated input limit refuses an over-long password at `Change` | Accepted: the limit is unknowable before encoding | The refusal with the token spent; the user requests a new link |
| Clock skew between the replica that issued a token and the one that changed the password | Accepted, documented (review, 2026-12-02): `token/onetime` returns no data set at issue, and encoding a password-state fingerprint into the subject would make the issuance limit count per password state. The issue-time comparison is the guard; the package godoc asks for synchronised clocks. A data-carrying token would close it and belongs to a change of its own | A token issued within the skew of a later password change may still redeem |
| The token store is unreachable at redeem | Accepted, documented: the one-time manager answers every store failure as an invalid token, so the outage cannot be told apart | 400, charged; the user retries after the outage within the throttle |
| A redemption fails after the consume (encoder, history, write, user changed) | Handled, tested (review fix): the core wraps the failure in `SpentError` (which unwraps to the cause, so status mapping is unchanged), and the chain reports it as `AuthnPasswordChangeFail` | 500 or 422 with the token spent; the event makes it visible |
| A user with no username is found for a request | Handled, tested (review fix): treated as a loader contract violation, nothing issued | 202 (uniform); logged |
| A request body that cannot be read for a reason other than size | Handled, tested (review fix): answered 202, keeping the endpoint uniform | 202 |
| An IPv6 loopback origin with a port | Handled, tested (review fix; reproduced) | A well-formed link |
| Unknown, unverified, inactive, refused-by-check address; store or send failure; over limit; throttled source | Handled, tested | 202; no mail; no address logged |
| Blocking sender without opt-in | Handled, tested | Construction `ErrConfig` |
| Token invalid, expired, spent, wrong purpose, in the query, older than the last change or verification | Handled, tested | 400; uniform; charged |
| Throttled redeem source | Handled, tested | 400 before any check |
| Policy refusal | Handled, tested | 422; token kept; charged unless opted out |
| User inactive or deleted after the request | Handled, tested | 400; token kept |
| Dependency failure before the consume (user store, history, breach lookup) | Handled, tested | 5xx; token kept; not charged |
| A consumer check returns an error | Handled, tested (decided at implementation, 2026-12-02): `Check func(ctx, user) error` cannot say "I could not decide", so any error is a refusal, failing closed | `ErrInvalidReset` (400, charged); token kept. A check that must not refuse on its own outage returns nil and logs |
| A rule refuses at `Policy.Change`, after the consume, that passed at `Check` (a breach list updated in between) | Accepted: the window is the gap between two calls in one request | The policy refusal with the token already spent; the user requests a new link |
| A token issued at the same instant as `PasswordChangedAt` or `EmailVerifiedAt` | Handled, tested (decided at implementation): equality is refused, the safe side of D3's "after" | `ErrInvalidReset` |
| Racing redemptions | Handled, tested | One 204, one 400 |
| Encoder, history or lookup failure inside `Policy.Change` | Accepted, documented | Error; token spent |
| Password changed between load and write (`ErrNotUpdated`) | Handled, tested | 409; token spent |
| Username reassigned between load and write | Accepted, documented, alert | Error, and an alert log on ID mismatch. An invitation could write to the new holder of the username if it has no password; this needs a rename and a new passwordless user within milliseconds |
| Session, grant or notice failure after the write | Handled, tested | 204; event and log |
| Lockout clear fails | Handled, tested | 204; logged, as for password change |
| Undecided grant revocation on a provider chain | Handled, tested | Chain construction `ErrConfig` |
| Invitation for a user with a password, inactive, no verified email, or refused by a check | Handled, tested | `ErrInvitationNotAllowed` with the reason |
| Renderer returns another recipient | Handled, tested | Sent to the verified email |
| Notice reaches an attacker-controlled mailbox | Accepted, documented | Residual |
| Response time on real accounts | Accepted, documented | The lookup and token-write residue, as for magic links |

## Risks / Trade-offs

- **[Two policies drift: the reset's and the application's]** → the policy is an explicit dependency, and its godoc says to pass the same one.
- **[Charging policy refusals can throttle a clumsy user]** → 10 per 15 minutes per source, with an opt-out. This follows the project rule for refused redemptions of a valid credential.

## Migration Plan

1. Release in the next minor as *Added*. Off by default, and no schema change is needed.
2. To adopt:
   - call `passwordreset.New` with the identity store, the policy, the one-time store, a `QueuedSender`, the page origin and the session manager;
   - decide about grants;
   - add `httpsec.EnablePasswordReset`;
   - register `passwordreset.ExpiryTasks`;
   - build the page that reads `#token=`.
3. Rollback: remove the endpoint. Issued tokens expire unused.

## References

### Researched (accessed 2026-12-02)

- **D3–D8: the reset flow as a whole.** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html):
  - a consistent message and response time;
  - random, single-use, expiring tokens, invalidated after use;
  - HTTPS links not built from the Host header, and `Referrer-Policy: no-referrer`;
  - invalidating sessions;
  - no automatic login;
  - rate limiting.
- **D4: generic responses.** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html): generic responses and equal timing against enumeration.
- **D5: ending sessions after a password change.** [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): renewal or invalidation after password changes.
- **Non-goals: why a must-change flag is not needed.** [NIST SP 800-63B (rev. 4)](https://pages.nist.gov/800-63-4/sp800-63b.html): no periodic password changes, but a forced change on evidence of compromise. The recovery section was not read in full.

### Primary documentation

- **D2–D8: the precedents this flow follows.** Reasoned from scrty's own settled specs:
  - `magic-link`;
  - `one-time-tokens`;
  - `account-recovery` (sessions and grants after recovery, notices);
  - `password-policy`;
  - `security-policy` (a hold lifts only by a password change or reset);
  - `http-security-chain` (the password-change endpoint clears lockout, emits the event and the signal).

  The established design had no password reset.

## Implementation decisions (2026-12-02)

Made while implementing tasks 1.1–3.3, within the decisions above:

- **`Result`** also carries `Invitation`, `SessionsNotEnded` and `GrantsNotRevoked`, which the chain needs for the `via` attribute and the not-ended and not-revoked events (D5, task 6.3).
- **`WithClock`** (default: the system clock) feeds the two token managers, so a consumer or a test can control token lifetimes. The change time still comes from the password policy's own clock.
- **Contradictory options fail construction:** `WithGrantRevoker` together with `WithoutGrantRevocation` is `ErrConfig` (`library-design.md`, rule 6). A page path containing `#` is refused.
- **Bounds after the consume:** the password change runs detached, bounded at 10 s; the notice is sent detached, bounded at 30 s, the built-in SMTP sender's own bound.
- **Renderers** receive the link and expiry (`LinkRenderer`) or the change time (`NoticeRenderer`), never user details, so no message can carry more than the library decided to put in it.
- **Events, with the existing vocabulary.** `event.Event` has no attribute map and no "sessions not ended" name, so the chain reports D5's outcomes without new event names:
  - success is `AuthnPasswordChange` (success) naming the user, with `Cause` `password_reset` or `invitation` carrying the "via";
  - a grant revocation failure is `GrantRevokeFailed` naming the user, as the recovery flow reports it;
  - a session revocation failure is `SignInEnded` with a failure outcome, naming the user, with the same `Cause`.
- **The request endpoint is in the default automation-challenge selection** (`ChallengeFlowPasswordResetRequest`), as magic-link and recovery start are (D4). Request order: source guard (a throttled or unattributable source gets 202 with no lookup), body bound (413), challenge, count, then `Request` detached from the client's cancellation. The redeem endpoint sets `Referrer-Policy: no-referrer` and `Cache-Control: no-store` before anything else; `ErrInvalidReset` is always charged, a policy refusal unless `WithPasswordResetCountRefusals(false)`, nothing else.
- **Review fixes (2026-12-02).** `WithRequestTimeout` (default 10 s, refusing zero or less) bounds `Request` inside the core, so every caller is bounded. `RuleContainsNUL` refuses a NUL in the new password before the consume for every encoder: the password package cannot report what its encoder refuses, and no form submits a NUL. `SpentError{User, Invitation, Err}` marks a failure after the consume.

