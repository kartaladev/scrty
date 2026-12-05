# Proposal

## Why

Support staff investigating a compromised account need to see where the user is signed in. scrty already lets a user list and end their own sign-ins at `/sessions`, and `session.Sessions.ListSignIns` can list any user's. But no route lets an administrator see another user's sign-ins without writing their own handler, along with the access and audit rules that handler needs.

Ending another user's sessions stays out (decided 2026-12-03). It happens only through deactivation or deletion, which end every session of the user.

## What Changes

- **New opt-in `httpsec.WithAdminSessionView(sessions *session.Sessions)` on `EnableAdminEndpoints`.**
  - It serves `GET <admin>/users/{id}/sessions` and lists the user's sign-ins, charged to the administrator's list budget.
  - It answers `Cache-Control: no-store`, and nothing else.
- **What it shows.**
  - It shows the family `handle`, `created_at`, `last_used_at`, `first_factor` and `pending`.
  - It shows `client_ip` and `user_agent` only when the session manager collects them (`WithSessionMetadata`).
  - It never shows `current` or a session id.
- **Rules.**
  - It requires a super administrator (`admin-endpoints`, decided 2026-12-06).
  - It passes the read-only target check: 404 for an unknown user, 403 for a caller demoted since the HTTP check.
  - The `self` rule applies too: an admin views their own sign-ins at `/sessions`.
- **Audit.** It emits `SessionsListedByAdmin` (actor, target user id) on every listing, because the list shows personal data.
- **Never served.** No route ends another user's session.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `admin-endpoints` (added by `admin-endpoints`): the opt-in session view.

## Impact

- **Code:**
  - `httpsec`: the option, the route and the event wiring;
  - `event`: the `SessionsListedByAdmin` name;
  - no change in `session`, since `ListSignIns(ctx, user, nil)` already exists.
- **Prerequisite:** `admin-endpoints` is archived. This change is independent of `admin-password-reset-trigger`, and both can be applied in either order.
- **Accepted gap:** ASVS 5.0 7.4.5 asks that administrators can end one user's sessions. Under view-only, an admin who must stop a stolen sign-in deactivates the user and reactivates them afterwards. This is recorded in design.md.
- **Decisions:** all settled (2026-12-06); design.md records them.

## References

See design.md.
