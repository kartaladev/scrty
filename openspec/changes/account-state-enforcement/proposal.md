# Proposal

## Why

`admin.WithSessionRevocation` says a consumer can make the user services end a user's sessions, but it acts only on a **rename**. Deactivating, deleting, or an administrator setting a user's password ends nothing (`admin/users.go`: `setActive`, `Delete` and `SetPassword` never call the revoker). The consequences:

- **A deactivated user's sessions survive in the store.** Each request on them is refused while the user is inactive (`httpsec/resolve.go:90`). But reactivating the user brings every old session back to life.
- **Provider grants outlive the account change.** The OpenID Provider ends a sign-in's tokens when the session manager reports the end of that sign-in. No end is reported, so access and refresh tokens issued to the sign-in keep working after deactivation or deletion.
- **A password an administrator resets does not sign out whoever held the old one.** OWASP's session guidance lists a password change as a trigger to renew or invalidate sessions.

These claims are UNREPRODUCED, read from the code. The first task of each group proves them with a failing test.

**Checked and dropped from this change.** The consumer's analysis also said the OIDC broker refuses inactive users only on the existing-link path. The code shows otherwise:
- every path refuses an inactive user, through `broker.go:242`, `broker_provision.go:53-57` and `broker_hook.go:738-740`;
- tests pin each path: `broker_test.go:131`, `broker_provision_test.go:455`, `broker_hook_accept_test.go:227` and `broker_hook_provision_test.go:307,347`.

There is nothing to fix there.

## What Changes

- **Changed (behaviour of an existing option):** with `WithSessionRevocation` configured, `Users` also ends every session of the user after:
  - a committed **deactivation**;
  - a committed **deletion**;
  - a committed **password set made by an actor other than the user**.

  The rename rule is unchanged. A self-service password set (actor = target user) revokes nothing, because the caller's own sign-in must survive. Ending the user's other sign-ins there belongs to the self-service flow.
- Every revocation runs **after the commit**, detached from the caller's cancellation and under the same bound as a rename's. A failure returns the committed result together with `ErrSessionsNotRevoked`, as a rename's does.
- **Unchanged:**
  - the default (no revoker, nothing revoked);
  - reactivation, import and other updates, which revoke nothing;
  - the `SessionRevoker` port.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `security-administration`:
  - the opted-in session revocation now covers deactivation, deletion and an administrator's password set;
  - the outlives-the-caller rule and the sessions-not-revoked reason are widened to every revoking call.

## Impact

- **Code:**
  - `admin/users.go`: `setActive`, `Delete` and `SetPassword` gain the post-commit revocation, through the existing detached, bounded helper.
  - `admin/users_options.go`: godoc of `WithSessionRevocation`.
  - `admin/errors.go`: godoc of `ErrSessionsNotRevoked`.
- **Tests:**
  - `admin/rename_test.go`'s revocation tests are joined by deactivate, delete and set-password cases with the generated `MockSessionRevoker`;
  - `test/sqlstore/rename_sessions_test.go` gains an end-to-end case with a real `*session.Sessions`.
- **Consumers:** those already using `WithSessionRevocation` will see more sign-outs, which is the intended fix. `Delete` and `SetPassword` can now return `ErrSessionsNotRevoked` after a committed change, so callers must treat that error as "committed, retry the revocation". The change is recorded under *Changed* in `CHANGELOG.md`.
- **Dependencies:** none. Independent of the other changes.
