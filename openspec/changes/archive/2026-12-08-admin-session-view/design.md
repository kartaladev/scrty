# Design

## Context

See proposal.md for the motivation. Current state on main (`dbbf3d5a`):

- **Listing sign-ins.** `session.Sessions.ListSignIns(ctx, user, current *Session) ([]SignIn, error)` (`session/signins.go:94`). `SignIn` has these fields:
  - `Handle id.ID`;
  - `CreatedAt` and `LastUsedAt`;
  - `FirstFactor factor.Kind`;
  - `Pending MFAState`;
  - `ClientIP` and `UserAgent`, filled only under `WithSessionMetadata`, with the user agent capped at 512 bytes;
  - `Current bool`.

  Failures are `ErrListUnavailable` and store errors.
- **The self-service view.** `EnableSessionManagement` serves `GET /sessions` as `{"sessions":[…]}`, sorted by `last_used_at` descending, with `no-store` on every response (`httpsec/session_management.go:325`, `:339`, `:448-460`).
- **Events.** There is no session-listing event. The sink is `event.Sink`, which returns nothing.
- **After `admin-endpoints`:** the admin gate (super administrators only, decided 2026-12-06), check order, `CheckTarget` (`super-actor`, existence, `self`), operation ids and status rows.

## Goals / Non-Goals

**Goals:**

- A super administrator can see another user's sign-ins, with the same fields the user sees about themselves, minus `current`.
- Every listing is recorded.

**Non-Goals:**

- **Ending another user's sign-ins** (decided 2026-12-03, view only).
- **Listing sign-ins across users**, for example "all sessions from this IP".

## Decisions

### D1. Opt-in on the admin surface

**Choice.**
- `WithAdminSessionView(sessions *session.Sessions) AdminOption`. A nil value is `ErrConfig`.
- It serves `GET <admin>/users/{id}/sessions` (`MatchTemplate`), operation id `scrty.admin.sessions.list`.
- It requires a super administrator, as every admin route does (`admin-endpoints` D5).
- No recency check: it writes nothing.
- It charges the per-administrator list budget (`admin-endpoints` D9), as the user and role lists do: a spent budget answers 429 with `Retry-After`, an undecidable one 503. One administrator cannot walk every user's sign-ins unbounded.

**Default:** off.

**Override:** `WithAdminOperation("scrty.admin.sessions.list", req)` adds a requirement, which can only narrow (`admin-endpoints` D5).

**Wiring refusals (decided 2026-12-08, `library-design.md` rule 6).** Each is `ErrConfig` at construction:
- `WithAdminSessionListResponder` without `WithAdminSessionView`: a responder for a route that is not served;
- `WithAdminOperation("scrty.admin.sessions.list", …)` without the view: a requirement on a route that is not served. The order of the two options does not matter.

**Other methods.** `HEAD`, `POST`, `PUT` and `DELETE` answer 405 with `Allow: GET`, as every admin `GET` route under `OtherMethodsRefused` already does; nothing is listed and no event is emitted.

### D2. The response

**Choice.**
- The body is `{"sessions":[{"handle","created_at","last_used_at","first_factor","pending","client_ip","user_agent"}]}`, sorted by `last_used_at` descending.
  - The two metadata fields are present and empty when the session manager does not collect them, exactly as the self-service view writes them (`session_management.go:448-457`, no `omitempty`).
  - `current` is never included.
- The writer is shared with the self-service view: the document builder takes a flag that leaves `current` out, so the two cannot drift in any other field.
- **Override:** `WithAdminSessionListResponder(fn func(ex *Exchange, user identity.UserID, list []session.SignIn) error)` replaces the answer, as `WithSignInListResponder` does for self-service. A nil function is `ErrConfig`. The godoc says a replacement owns keeping session identifiers out.
- `Cache-Control: no-store`.
- Times are written in UTC, as on every other admin route; the self-service view keeps writing them as the store returns them (decided 2026-12-08, branch review).
- `ErrListUnavailable` answers 503. Other failures (in practice a caller that hung up, since `ListSignIns` reports every store failure as `ErrListUnavailable`) answer 500.
  - The self-service view keeps answering `ErrListUnavailable` with 500, as its spec says. The 503 is the admin view's alone: the handler wraps the error in an unexported admin outage marker that forces 503 before the status table is read (in the existing forced-dependency scan), so the answer is 503 whatever the store's error wraps — an `admin.ErrNotFound` or `admin.ErrEscalation` from a shared store never becomes 404 or 403. `errors.Is(err, session.ErrListUnavailable)` still holds for a consumer's error handler, and the store's text is never carried.

**Why no `current`:** it means "the session making this request", which is meaningless when an admin lists another user's sign-ins.

### D3. Who may be viewed

**Choice.** After the `admin-endpoints` order up to its step 9 (the list budget included), `Users.CheckTarget(ctx, id)` runs before the listing, in its own order (super actor, existence, self), giving:
- 404 for an unknown user;
- 403 for a caller demoted since the HTTP check (`super-actor`);
- 403 for the admin's own id (`self`, S1).

`CheckTarget` always judges the target on this route: `EnableAdminEndpoints` already refuses construction unless the user service's store reports its write guards on.

**Adapter coverage (decided 2026-12-08).** The three-adapter script pins the success, list-budget 429, non-super 403 and target-store 500 answers. The 405 on other methods and the forced 503 of a session-store outage are pinned in `httpsec` only: the method gate and the status mapping run in the core chain, below any adapter.

**Accepted:** the check and the listing are not atomic (`admin-write-guards` D7). An administrator demoted in between lists once more.

### D4. The event

**Choice.** Every successful listing emits `SessionsListedByAdmin`, in `Actor` and `Target` (the user id). `event.Event` has no count field and none is added. It never carries a listed sign-in's handle, client address or user agent, nor a count. Its `User`, `ClientIP`, `Factor` and `Session` (a digest) describe the administrator's own request, as on `AdminAccessDenied`. A refused listing emits `AdminAccessDenied` through the `admin-endpoints` path.

**When (decided 2026-12-08).** The event is emitted once `ListSignIns` returns the list, before the answer is written, so it records the disclosure to the library's or the consumer's writer: a consumer responder that fails after writing part of the list still leaves the record. A refusal, a store outage, or a listing that failed because the caller hung up emits no `SessionsListedByAdmin`. A caller that hangs up after `ListSignIns` returned still leaves the record: the list was obtained. The event goes through the chain's event path, so a panicking sink is recovered and logged and the answer is unaffected. Delivery is synchronous, as for every chain event, so a slow sink delays the answer (accepted: the consumer owns the sink).

**Override:** the consumer's `event.Sink` decides what is kept; the library adds no option to suppress the event, because the record is the route's accountability guarantee.

## Decided

Decided 2026-12-06, each as recommended:
- **S1:** an administrator does not view their own sign-ins through this route (`self`); they use `/sessions`.

Decided while folding the audit (2026-12-06), open to the user's override:
- The view charges the list budget (D1).
- Metadata fields are present and empty when not collected, matching self-service (D2).
- A responder override exists, as for self-service (D2).
- **Choice 9 (part):** every listing emits `SessionsListedByAdmin` (D4).
- **Super-only** (`admin-endpoints` D5): no `scrty/admin.sessions:read` privilege; that belongs to `admin-delegation`.

Decided earlier:
- **View only (2026-12-03).**
- **Decision 5:** the opt-in and the fields shown.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Caller not super, or demoted since the HTTP check | Handled, tested | 403 |
| Unknown user | Handled, tested | 404 |
| Admin views their own sign-ins | Handled, tested (S1) | 403 |
| Session store cannot list, whatever the store's error wraps | Handled, tested | 503; logged, sampled, by error type only |
| Caller hangs up during the listing | Handled, tested | 500 |
| Store error chain longer than the error-walk budget | Handled, tested (branch review, 2026-12-08) | 503 and the outage record: the outage marker is read at the root of the chain, before any walk |
| A consumer error handler wraps the outage past the error-walk budget before calling `StatusForError` | Accepted: the library's own path classifies the unwrapped outage; a wrap that deep is the consumer's | 500 |
| Target check accepts a non-canonical spelling of an id the session store compares exactly | Accepted: the built-in stores accept only the canonical id; the godoc states the contract for consumer stores | An empty list for that spelling |
| Equal `last_used_at` | Accepted (existing self-service ordering, shared builder) | Ties in no fixed order |
| List budget spent | Handled, tested (`admin-endpoints` D9) | 429 with `Retry-After` |
| List budget cannot decide | Handled, tested | 503 |
| Consumer responder fails | Handled, tested | 500; logged |
| Response cached by an intermediary | Handled, tested | `no-store` on every answer |
| Metadata not collected | Handled, tested | IP and user-agent fields present and empty |
| View given a different `*session.Sessions` from the one the chain and `admin.Users` use | Accepted: the library cannot tell two managers over the same store from two over different stores; the godoc says to pass the chain's own | The listing comes from that manager's store |
| A user with very many live sign-ins | Accepted: the size is bounded by the session manager's own limits, as in the self-service view; the list budget bounds how often | One large answer |
| Stolen sign-in must be ended now | Accepted gap against ASVS 7.4.5 (decided view only) | The admin deactivates, which ends all sessions, then reactivates |
| Event sink panics | Handled (existing recovery) | 200; logged |
| Event sink is slow | Accepted (synchronous delivery, as for every chain event) | The answer is delayed by the sink |
| Administrator demoted between check and list | Accepted (D3) | Listed once |

## Risks / Trade-offs

- **[Personal data exposure]** → The route is opt-in and limited to super administrators, refuses the administrator's own account, records every listing, and shows IPs only when the consumer already chose to collect them.

## Migration Plan

1. Release after `admin-endpoints`. Adopt it with `WithAdminSessionView(sessions)`.
2. Rollback: remove the option.

## References

### Researched (accessed 2026-12-02)

- **Accepted gap; session end on disable:** [OWASP ASVS 5.0 V7](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x16-V7-Session-Management.md), 7.4.5 (L2) and 7.4.2 (L1).
- **D2: never log or expose raw session ids.** [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).
- **D2: what products show administrators.**
  - [Auth0 get session](https://auth0.com/docs/api/management/v2/sessions/get-session): IP, timestamps, client or device;
  - [Keycloak REST API](https://www.keycloak.org/docs-api/latest/rest-api/openapi.json): per-user sessions.

### Primary documentation

- **D1, D3:** reasoned from scrty's own settled specs (`sessions`, `http-security-chain` session management) and `admin-write-guards`. The established design had no admin session view.
