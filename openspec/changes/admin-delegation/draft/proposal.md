# Proposal

## Why

The `admin` services check that a call is well formed, never who may make it. Only one rule is enforced where it holds under concurrency: last-holder protection, inside the store's transaction (`admin-last-holder`). Every other rule an administration API needs is left to the consumer, written outside the write's lock:
- an administrator may act only on users weaker than themselves;
- an administrator may grant only what they hold;
- an organization administrator stays inside their organization.

Two administrators acting at once can pass a check made outside the lock. A rule written per application can also be forgotten on one path.

The planned admin endpoints (`admin-endpoints`) cannot be safe without these rules. They must therefore exist first, in the store, for every consumer of the `admin` services, whether or not they use the endpoints.

## What Changes

- **New, opt-in write guards on the identity store.**
  - Configured with `WithWriteGuards()` on the sqlstore, pgxstore and gormstore identity stores.
  - When on, every administrative write made under a signed-in principal is judged inside its own transaction, beside the existing last-holder check, against these rules:
    - **target**: the user acted on holds nothing the actor lacks;
    - **super role**: only a super-role holder grants, sets or acts on a super role;
    - **grants**: an actor grants only privileges they hold, at the same or a wider scope;
    - **validity**: a granted assignment ends no later than the actor's own;
    - **tenant**: an `own`-scoped actor assigns only `own`-scoped roles, and role writes need `all` scope;
    - **self**: no administrative write to one's own record or assignments;
    - **organization scope**: an `own`-scoped actor reads and writes only users of their organization, checked before and after the write. Creates are forced into that organization, and moving a user needs `admin.users:move` at `all` scope.
- **Who the actor is, and what they hold.**
  - The principal in the call's context is the actor.
  - The actor holds what the role the request is authorized under grants, `ActiveRole`, read from the store inside the transaction.
  - A system actor (`admin.WithSystemActor`) is not judged.
- **A read-only target check** for actions that write nothing to the identity store. The later reset trigger and session view use it.
- **Reads under `own` scope are filtered to the actor's organization.** This covers list, count, get and role user counts. A user outside the scope reads as not found, from the same single statement as an unknown id.
- **A new error reason**, `admin.ErrEscalation`, which names the rule that refused and never a user.
- **Accessors** so a construction check can see the configuration:
  - the store's guard report (guards on, protected privileges);
  - whether `admin.Users` revokes sessions and provider grants.
- **Resource and privilege names** for the `scrty` administration resources, as constants. The guard reads them and the endpoints declare them.

Unchanged:
- the default, which judges nothing;
- the services' public calls;
- last-holder protection.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `security-administration`:
  - new requirements for the write guards, each rule, the read scope, the read-only target check and the accessors;
  - the error-reasons requirement gains the escalation reason.
- `default-identity-store`:
  - the shipped stores enforce the guards under concurrency;
  - the administration conformance suite tests them.

## Impact

- **Code:**
  - `admin`: errors, resource constants, the guard report, accessors and the target check port.
  - `internal/pgschema`: the privilege-set, scope and holder statements.
  - The three identity stores: the option, the judged-write extension, and scoped reads.
- **Tests:** a write-guard suite in `test/admin` with sequential and race cases, toy-store mutations that prove it can fail, and per-store wrappers.
- **Consumers:** additive and opt-in. A consumer with their own identity store gets no guards unless they implement the port; the suite lets them prove it.
- **Order:**
  - It runs in parallel with `nested-endpoint-paths`, and lands before `admin-endpoints`.
  - `enumeration-timing-equalization` is deferred until after `admin-endpoints` and a release (decided 2026-12-03). It will rebase onto the scoped loader added here.
- **Open decisions:** design.md lists the choices awaiting confirmation. The artifacts follow the recommended option.
