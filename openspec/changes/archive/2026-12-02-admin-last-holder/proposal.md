# Proposal

## Why

Administration can lock everyone out. Any of these removes the last person able to manage access:
- taking a privilege such as "manage roles" away from the only role that grants it;
- removing that role from its last user, or making another role their primary;
- deactivating or deleting that user.

After that, only direct database access repairs it.

An application can check before calling the service, but two administrators acting at once can both pass that check. Two concurrent changes each remove a *different* holder, so no single row conflict stops them. Only the store, inside the write's transaction and behind one serialisation point per protected privilege, can make the guarantee. That is why this belongs in scrty and not in every application.

## What Changes

- **New, opt-in last-holder protection, configured once on the identity store:**
  - `WithProtectedPrivileges(...admin.ProtectedPrivilege)` on the sqlstore, pgxstore and gormstore identity stores;
  - a protected privilege names a group, a resource and a privilege.
- **Who counts as a holder:**
  - an active, live user whose first primary assignment is in force at the store's clock time, and whose role either grants the privilege with scope all or is a super role;
  - names are compared with the default authorizer's ASCII fold.
  - This mirrors the default authorizer with stored roles. A consumer comparer, a consumer role loader and claim-based role sync are documented exceptions.
- **What is refused:** any store write that would take a protected privilege's holder count from at least one to zero fails with the new `admin.ErrLastHolder` and changes nothing. This covers:
  - grant replacement;
  - a role's super flag being cleared;
  - forced role deletion;
  - removing an assignment;
  - adding a new primary assignment or marking another one primary;
  - deactivation and deletion;
  - import;
  - the identity store's role rebuild.
- **Concurrency.** Every such write first takes a transaction-scoped lock per protected privilege, so concurrent reductions are judged one after another.
- **Unchanged:**
  - the default, which protects nothing;
  - an installation with no holder yet: writes are not blocked while the count is already zero;
  - expiry of an assignment's end date over time, which is not prevented and is documented.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `security-administration`:
  - new requirements for last-holder protection, who counts as a holder, the writes it judges, its behaviour under concurrency, and its own error reason.
- `default-identity-store`:
  - new requirements that the shipped stores enforce the configured protection;
  - a new requirement that the administration conformance suite tests it.

## Impact

- **Code:**
  - `admin/errors.go`: `ErrLastHolder`.
  - `admin/records.go`: `ProtectedPrivilege`.
  - `internal/pgschema`: the holder-count statement, the advisory lock keys, and the lock order.
  - The three identity stores: the option and the check in each reducing write.
- **Tests:** `test/admin` gains a last-holder suite with sequential and race cases, enabled through a fixture hook.
- **Consumers:** additive and opt-in. A consumer with their own identity store does not get the protection unless they implement it; the suite lets them prove it.
- **Dependencies:** after `admin-groups-organizations`. Both change the `pgschema` lock order and the admin store files; doing this one second avoids conflicting edits.
