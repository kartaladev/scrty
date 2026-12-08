# Proposal

## Why

Support staff need a way to get a locked-out user back in. scrty already has two flows, but neither fits an administrator:
- `passwordreset.Request` takes an address and is silent by design;
- `passwordreset.Invite` refuses users who already have a password.

The common alternative is worse. An admin who sets a password knows a live secret, and ASVS 5.0 6.4.6 says admins may start a reset but must not "change or choose the user's password".

A trigger also opens a takeover path unless it is paired with protections. An admin who can edit a user could change the user's email, then send the reset link to the new address. Only super administrators administer (`admin-write-guards`, decided 2026-12-06), but a stolen super session could still take over one account quietly this way. Choice 2 (decided 2026-12-03, 24 h) adds a cool-down and a notice to the old address, so the owner hears of the change and has time to react.

## What Changes

- **`passwordreset.Resets.Trigger(ctx, user)`, a by-id trigger that reports its outcome.**
  - It queues a reset link to a user who has a password, or an invitation to one who has none.
  - It refuses, with a reason, when the user is unknown, inactive, changed their email within the cool-down, has no verified email, or fails a consumer check.
  - It queues through the existing non-blocking sender; if the message cannot be queued, the token is revoked and the failure reported.
  - Triggered resets use their own token purpose, so they never spend the user's self-service quota.
  - The silent public `Request` is unchanged.
- **Its own limits, kept separate from self-service.** It charges, never refunds:
  - a per-actor budget, 30 per hour by default, charged first;
  - a per-target budget, 3 per hour by default.

  An admin trigger never spends the user's self-service budget, and a flood of the public form never blocks it.
- **An email-change cool-down.**
  - The user store records when an email last changed, in a new `email_changed_at` column in all three stores. A change of letter case only is not recorded.
  - The trigger refuses for 24 hours after a change by default.
  - The consumer can set a positive duration, or turn the cool-down off explicitly; turning it off is documented as giving up the protection.
- **The old address is told about an email change.** `admin.WithEmailChangeNotice(notifier)` sends a notice to the previous address when an admin changes a user's email through the user service. Import and identity-port changes start the cool-down but send no notice.
- **The route.**
  - Opt-in `httpsec.WithAdminPasswordReset(resets)` on `EnableAdminEndpoints` serves `POST <admin>/users/{id}/password-reset`.
  - It needs a super administrator and a recent sign-in. It passes the read-only target check (`admin-write-guards`): 403 for a non-super caller or the caller's own account, 404 for an unknown user.
  - It answers 202 `{"queued":…}` and never returns the link.
  - Its refusals are 409, 404, 403, 429 and 503.
  - It emits an event naming the actor and the user.
- **Construction refuses the route** unless the user service sends email-change notices. Without the notice, the cool-down protects no one.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `password-reset`: an administrator-triggered reset by user id, with outcomes, limits, cool-down and queued delivery; a third token purpose, modifying the token-purpose and sweep requirements.
- `admin-endpoints` (added by `admin-endpoints`): the opt-in reset route.
- `security-administration`: the email-change notice to the previous address.
- `identity-model`: user details carry when the email last changed.
- `default-identity-store`: the stores record and return that time.
- `schema-migrations`: the identity set's migration adding it.

## Impact

- **Code:**
  - `authenticate/passwordreset`: `Trigger`, options and outcomes;
  - `identity`: a `Details` field;
  - `admin`: the notice option and port;
  - the three stores and a migration in `store/migrate/identity`;
  - `httpsec`: the route, the option, a status row and a problem type.
- **Schema:** one nullable column, added by a migration. It is not backfilled: earlier changes are unknown, so no cool-down applies to them. This is documented.
- **Prerequisite:** `admin-endpoints` is archived.
- **Later:** when the deferred `enumeration-timing-equalization` moves `Request` to background issuance with per-user coalescing, `Trigger` stays in the foreground and outside the coalescing.
- **Decisions:** all settled (2026-12-06); design.md records them.

## References

See design.md.
