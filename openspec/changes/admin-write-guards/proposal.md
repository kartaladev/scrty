# Proposal

## Why

The `admin` services check that a call is well formed, never who may make it. Only one rule is enforced where it holds under concurrency: last-holder protection, inside the store's transaction (`admin-last-holder`). Who may administer at all is left to each consumer, written outside the write's lock, where it can be forgotten on one path.

scrty's first administration surface (`admin-endpoints`) serves installations run by one governance team, where organizations separate data logically but are not tenants (decided 2026-12-06). For them the simplest safe rule is that **only a super-role holder administers**. A finer model, where administrators hold some privileges and act only on weaker users, is deferred to `admin-delegation`.

The endpoints check the rule at the HTTP layer. The store must check it again inside the write's transaction, so that no path through the `admin` services lets a non-super principal administer, and a write racing the demotion of the actor's role is judged after it.

Super-only also creates a lock-out the existing protection does not cover: removing the last super-role holder leaves nobody who can administer. The guards close it.

## What Changes

- **New, opt-in write guards on the identity store.**
  - Configured with `WithWriteGuards()` on the sqlstore, pgxstore and gormstore identity stores.
  - When on, every administrative write made under a signed-in principal is judged inside its own transaction, beside the existing last-holder check, against these rules:
    - **super actor**: the actor's active role is a super role, as stored at the time of the write;
    - **self**: no administrative write to one's own record or assignments;
    - **last super**: no change may leave the installation with no active super-role holder, when it had one.
  - Not judged: reads, the purge of ended username reservations, and the identity port's sign-in and self-service writes (only last super applies to them).
  - A write with neither a principal nor a system actor is refused, even when it reaches the store directly.
- **Who the actor is.**
  - The principal in the call's context is the actor.
  - Their active role's super flag is read from the store inside the transaction, matching the role name exactly, with a row lock.
  - A system actor (`admin.WithSystemActor`) is not judged.
- **A read-only target check** for actions that write nothing to the identity store. The reset trigger and the session view use it.
- **A new error reason**, `admin.ErrEscalation`, which names the rule that refused and never a user. The last-super refusal is the existing last-holder reason. `admin.IsSystemActor` lets a store tell a system actor apart.
- **A refused administrator's password set hashes nothing**: the service checks the target before the password policy runs.
- **Accessors** so a construction check can see the configuration:
  - the store's guard report (guards on, protected privileges);
  - whether `admin.Users` revokes sessions and provider grants.

Unchanged:
- the default, which judges nothing;
- the services' public calls;
- last-holder protection of consumer-named privileges.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `security-administration`:
  - new requirements for the write guards, each rule, the read-only target check and the accessors;
  - the error-reasons requirement gains the escalation reason;
  - the actor requirement: under the guards the services do decide whether the actor may make the change.
- `default-identity-store`:
  - the shipped stores enforce the guards under concurrency;
  - the administration conformance suite tests them.

## Impact

- **Code:**
  - `admin`: errors, the guard report, accessors and the target check port.
  - `internal/pgschema`: the actor's super-flag statement and the super-holder statement.
  - The three identity stores: the option and the judged-write extension.
- **Tests:** a write-guard suite in `test/admin` with sequential and race cases, toy-store mutations that prove it can fail, and per-store wrappers.
- **Consumers:** additive and opt-in. A consumer with their own identity store gets no guards unless they implement the port; the suite lets them prove it.
- **Order:**
  - It runs in parallel with `nested-endpoint-paths`, and lands before `admin-endpoints`.
  - `enumeration-timing-equalization` is deferred until after `admin-endpoints` and a release (decided 2026-12-03).
- **Later:** `admin-delegation` adds an opt-in for non-super administrators, with the escalation rules it needs.

## References

See design.md.
