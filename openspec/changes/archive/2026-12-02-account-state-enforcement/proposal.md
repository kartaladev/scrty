# Proposal

## Why

`admin.WithSessionRevocation` lets a consumer make the user services end a user's sessions, but it acts only on a **rename**. Deactivating, deleting, or an administrator setting a user's password ends nothing (`admin/users.go`: `setActive`, `Delete` and `SetPassword` never call the revoker).

- **A deactivated user's sessions survive in the store.** Each request is refused while the user is inactive (`ownActiveUser`, `httpsec/resolve.go:90`), but reactivation brings every old session back.
- **Provider grants outlive the account change.** Ending a sign-in ends that sign-in's grants. Grants with `offline_access`, however, survive any sign-in end unless the client sets `EndGrantsWithSignIn` (`oidcprovider/endsignin.go`). So a deactivated or deleted user, or whoever held a password an administrator just reset, keeps working refresh tokens.
- **A reset password does not sign anyone out.** OWASP lists a password change as a trigger to renew or invalidate sessions.

These claims are UNREPRODUCED, read from the code. The first task proves them with a failing test.

**Checked and dropped from this change.** The consumer's analysis also said the OIDC broker refuses inactive users only on the existing-link path.
- The code shows every path refuses them: `broker.go:242`, `broker_provision.go:53-57` and `broker_hook.go:738-740`.
- Tests pin each path: `broker_test.go:131`, `broker_provision_test.go:455`, `broker_hook_accept_test.go:227`, and `broker_hook_provision_test.go:307` and `:347`.

There is nothing to fix there.

## What Changes

- **Changed (behaviour of an existing option).** With `WithSessionRevocation` configured, `Users` also ends every session of the user after any of these, once committed:
  - a **deactivation**;
  - a **deletion**;
  - a **password set whose actor is not the user**.

  A self-service password set (the caller's principal is the target user) revokes nothing, so the caller's own sign-in survives. The rename rule is unchanged.
- **New, optional:** `WithGrantRevocation(revoker admin.GrantRevoker)`.
  - It revokes every provider grant of the user, offline ones included, after the same three changes, not after a rename.
  - `admin.GrantRevoker` has one method, `RevokeUserGrants(ctx, user, cause string) error`, which `*oidcprovider.Provider` satisfies as it is.
  - It is independent of session revocation.
- **How revocations run.** After the commit and the change's event, detached from the caller's cancellation and under the existing 10-second bound.
- **When one fails.** The committed result is returned with `ErrSessionsNotRevoked` wrapping the cause. Its text and godoc widen from "the renamed user's sessions" to "the user's sign-ins were not ended", covering both revocations.
- **Unchanged:**
  - the default: nothing is revoked;
  - reactivation, import and other updates;
  - the `SessionRevoker` port.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `security-administration`:
  - opted-in session revocation now covers deactivation, deletion and an administrator's password set;
  - optional grant revocation is new;
  - the outlives-the-caller rule and the sessions-not-revoked reason now cover every revoking call.

## Impact

- **Code:**
  - `admin/users.go`: one post-commit helper, used by `Update`, `setActive`, `Delete` and `SetPassword`.
  - `admin/users_options.go`: `WithGrantRevocation`, and the godoc of `WithSessionRevocation`.
  - `admin/ports.go`: `GrantRevoker`, with a `//go:generate` mock line.
  - `admin/errors.go`: the `ErrSessionsNotRevoked` text and godoc.
- **Tests:**
  - `admin/users_revocation_test.go` (new), with the generated mocks and `testing/synctest`;
  - `test/sqlstore/account_state_sessions_test.go` (new), with a real `*session.Sessions` and a real provider.
- **Consumers:**
  - Those using `WithSessionRevocation` will see more sign-outs, which is the intended fix.
  - `Delete` and `SetPassword` can now return `ErrSessionsNotRevoked` after a committed change.
  - The error's text changes.
  - All three are recorded under *Changed* in `CHANGELOG.md`. Grant revocation is *Added*.
- **Dependencies:** none. Independent of the other changes.
