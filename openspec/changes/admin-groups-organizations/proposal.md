# Proposal

## Why

A signed-in principal carries an organization and the organization's group (`identity.Principal.Organization`, `Organization.Group`). The default identity store loads them from `scrty_organizations` and `scrty_groups`. Yet **nothing in scrty writes those tables**:
- the stores only read them;
- `admin.Users` can only point a user at an organization that already exists.

A consumer using the default store must therefore write scrty's own tables with their own SQL. That bypasses the version checks, events, audit and reference checks that every other administrative write goes through. scrty owns these tables, so it should own their writes.

## What Changes

- **New services:** `admin.Groups` and `admin.Organizations`, shaped like `admin.Users` and `admin.Roles`:
  - create, read, list, update and delete;
  - updates and deletes conditional on the version the caller read;
  - an empty change is invalid input, and re-sent values still raise the version;
  - an actor on every write, one event per committed change, and the optional audit port.
- **Identifiers are opaque** to the services, and the store decides which it can represent.
  - A caller may give one on create, to migrate data with known identifiers.
  - Otherwise the service's identifier generator makes one.
  - The existing `WithIDGenerator` and `WithPageSize` options are accepted by the new constructors too, so no new option is added.
- **Integrity, through the administration ports:**
  - an organization names only an existing group, or none;
  - a group that an organization names, or an organization that a live user names, cannot be deleted (`ErrStillAssigned`);
  - deletes are serialised with administrative referencing writes by row locks;
  - writes through the identity ports keep their documented behaviour: a reference to a missing record loads as none.
- **Listing:**
  - groups and organizations are listed with a bounded literal search and cursor pages;
  - organizations can be filtered by group;
  - user listing and counting gain organization and group filters, and the user conformance suite covers them.
- **New ports** `admin.GroupStore` and `admin.OrganizationStore`, implemented by the sqlstore, pgxstore and gormstore identity stores. They are offered to the conformance suite through an optional fixture interface.
- **A new identity migration** after the baseline adds version columns and two indexes. Released migrations stay untouched.

## Capabilities

### New Capabilities

None. Group and organization administration extends the existing administration capability.

### Modified Capabilities

- `security-administration`:
  - new group and organization requirements;
  - the user listing and counting requirements gain the two filters.
- `default-identity-store`:
  - the store implements the new ports;
  - the conformance suite covers the filters and, optionally, groups and organizations;
  - administrative deletes are serialised;
  - the identity set is renamed to "a baseline followed by later migrations" and gains its first later migration.

## Impact

- **Code:**
  - `admin`: services, records, ports, options and validation.
  - `event`: six event names.
  - `internal/pgschema`: statements, the user list and count fragments, and the lock-order comment.
  - The three identity stores.
  - `store/migrate/identity`: one new migration.
- **Godoc to update:**
  - `ErrStillAssigned`;
  - `ErrIsolationTooStrong` in each store and in `store/errors.go`;
  - the "one baseline" wording in `migrate.go` and the identity stores.
- **Tests:**
  - `test/admin`: a user-filter case in `RunUserSuite`, plus new group and organization suites;
  - `test/internal/adminfix` and the three harnesses;
  - the per-store isolation tests;
  - `test/schema_inventory_test.go`;
  - `httpsec/events_emitted_test.go`, which lists every event name.
- **Consumers:**
  - Additive for users of the default store.
  - A consumer who implements `UserStore` must honour the two new filter fields, otherwise lists are over-inclusive and the user suite fails. This is recorded under *Changed*.
  - A database at the v0.7.0 baseline upgrades by applying the new migration.
- **Dependencies:** none new. `admin-last-holder` builds on this change.
