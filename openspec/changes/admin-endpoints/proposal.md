# Proposal

## Why

scrty ships the `admin` services, but no HTTP surface for them. The `security-administration` spec, the README and the `admin` package doc all say scrty serves no administration endpoint. As a result, every consumer writes the same security-critical routes and guards again:
- authentication and the check of who may administer;
- conditional writes;
- field allowlists;
- status mapping.

A mistake in any of these is an account takeover.

The chain already serves endpoints in a framework-neutral way to net/http, gin and fiber v3. Admin routes on the chain therefore reach every scrty consumer, with one implementation reviewed under scrty's rules. Two prerequisites, `admin-write-guards` and `nested-endpoint-paths`, make this safe and expressible.

## What Changes

- **New opt-in `httpsec.EnableAdminEndpoints(deps AdminDeps, opts ...AdminOption)`.** It serves user, role and assignment administration under `<base path>/admin`. Nothing is served without it. **BREAKING for the spec only:** "never as endpoints" becomes "never without `EnableAdminEndpoints`".
- **The routes.**
  - Users: list, create, read, update (PATCH), deactivate, reactivate, delete.
  - Roles: list, create, read, update (PATCH), delete (a forced delete with `?force=true`).
  - Assignments: list, assign, unassign, mark primary.

  Each has a stable operation id and appears in `Chain.Endpoints()`.
- **Authentication by the chain the routes run on.**
  - The cookie chain needs CSRF protection, framing-forbidding security headers and recent sign-in on writes.
  - The token chain needs the chain's own provider tokens that are key-bound, carry the `scrty:admin` scope and have a recent `auth_time` on writes. Tokens from other issuers are always refused.
  - Session-bearer references and signed session bearers are refused unless the consumer opts in; on a chain that confines references, all are refused.
  - API keys and Basic are always refused.
  - The routes sit inside every gate, so a session owing a second factor or a password change never reaches them. Every response is `no-store`.
- **Only a super administrator is served** (decided 2026-12-06). Installations are run by one governance team, so every route requires an active super role, checked here and again by the guarded store. A consumer can add a requirement to an operation, which only narrows. Non-super administrators are deferred to `admin-delegation`.
- **Request rules.**
  - Explicit field allowlists, where `email_verified_at` is never accepted (422 for anything else); malformed bodies 400, other media types 415.
  - `ETag` on reads and writes; `If-Match` required on versioned writes, compared strongly (428, 412).
  - A body limit (413).
  - A per-admin budget on listing (429).
  - One fixed check order.
- **Status table rows and problem types for every admin error.** This includes 412, 428, `ErrLastHolder` (409), `ErrEscalation` (403) and a list-budget 429 recognised before the general 401 throttle.
- **Construction refuses unsafe wiring.** Examples:
  - no CSRF or security headers on a cookie chain;
  - an unguarded store;
  - a `Users` without session revocation, and without grant revocation beside the provider;
  - an unbound provider token source;
  - a CSRF exemption over admin paths;
  - an added requirement for an unknown operation;
  - contradictory options.
- **Audit events.** `AdminAccessDenied` on every refusal of who may administer (with a new `event.Event.Operation` field), and an opt-in that fails a write when the `AuditSink` fails or times out, delivered inside the write's transaction.
- **`admin.Users.Deactivate` re-runs revocation for an already inactive user** (decision E). A retry after a failed revocation then does what the 500 promises.
- **Documented isolation pattern.** A second chain on an internal listener, with its own cookie name and TLS. No listener API is added (decided 2026-12-03).
- **Not in this change:**
  - the password-reset trigger and the session view (their own changes);
  - groups, organizations, grants and import routes;
  - machine callers.

## Capabilities

### New Capabilities

- `admin-endpoints`: the opt-in HTTP administration surface. It covers:
  - routes, authentication and the super-administrator requirement;
  - check order, field allowlists and conditional writes;
  - construction refusals;
  - events.

### Modified Capabilities

- `security-administration`:
  - "Administration is offered as services, never as endpoints" becomes opt-in endpoints;
  - deactivation of an inactive user re-runs the configured revocation (decision E);
  - an audit failure undoes the change when the consumer requires audit.
- `http-error-propagation`: status rows for administration errors, 412 and 428 included.
- `problem-details-rendering`: problem types for those rows.

## Impact

- **Code:**
  - `httpsec`: `admin_endpoints*.go`, options, status rows and construction checks;
  - `httpsec/prblmsec`: problem types;
  - `admin`: the deactivate re-run, and `WithAuditRequired` with its in-transaction audit port;
  - the three identity stores: that port;
  - `event`: the `AdminAccessDenied` name and the `Operation` field;
  - the README, and the `admin` and `httpsec` package docs.
- **Dependencies:** `httpsec` imports `admin`, with no import cycle (checked).
- **Prerequisites:** both must be archived first.
  - `admin-write-guards`: `GuardReport`, `CheckTarget`, `ErrEscalation` and the super-only store guard;
  - `nested-endpoint-paths`: `MatchTemplate`.
- **Followed by:** `admin-password-reset-trigger` and `admin-session-view`, which add opt-in routes to this surface.
- **Later:** `enumeration-timing-equalization` lands after this change and a release (decided 2026-12-03).
- **Decisions:** all settled (2026-12-06); design.md records them.
- **Later:** `admin-delegation` adds non-super administrators.

## References

See design.md.
