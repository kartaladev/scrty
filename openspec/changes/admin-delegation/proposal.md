# Proposal

## Why

`admin-write-guards` and `admin-endpoints` ship super-only administration (decided 2026-12-06): installations are run by one governance team, so only a super-role holder administers. That is safe and simple, but every administrator then holds full power. An installation that wants least privilege, such as a help desk that only resends reset links, or organization administrators who stay inside their organization, has no way to get it.

This change adds that as an **opt-in**. The default stays super-only.

## What Changes

The starting point is the escalation-rule design written before super-only was chosen, kept under `draft/` (`draft/design.md`, `draft/specs/`, `draft/tasks.md`, `draft/plans.md`). It must be revised against the super-only base before this change is proposed in full. In outline:

- **An opt-in for non-super administrators** on the identity store and the endpoints. With it, an actor whose active role grants `scrty/admin.*` privileges administers within them, and the write guards add:
  - **target**: the user acted on holds nothing the actor lacks (choice 1's subset rule);
  - **super role**: only a super-role holder grants, sets or acts on a super role;
  - **grants**: an actor grants only privileges they hold, at the same or a wider scope;
  - **validity**: a granted assignment ends no later than the actor's own;
  - **tenant**: an `own`-scoped actor assigns only `own`-scoped roles, and role writes need `all` scope;
  - **organization scope**: before and after the write, forced organization on create, `move` at `all` scope (choice 3);
  - **privilege**: the store re-checks the administration privilege each call maps to.
- **What the actor holds** is the role the request is authorized under (choice 5 with decision A). **What a target holds** is open (W2); the draft proposes every in-force assignment.
- **Scoped reads** in one statement, so an out-of-scope user and an unknown one are the same miss, in answer and in timing. Timing is this change's own obligation: it adds the scoped load, so it either equalizes the two misses itself or names that as a requirement on `enumeration-timing-equalization` before it is applied.
- **Administration resource constants** (`scrty`, `admin.users`, `admin.roles`, `admin.assignments`, `admin.sessions`) and per-operation privileges on the endpoints, replaceable by the consumer.
- **The reset trigger and the session view** gain the target rule and organization scope through `CheckTarget`.

## Decisions carried forward

Confirmed 2026-12-06 for this model, before it was deferred:
- **Choice 3:** all four organization-scope rules.
- **Choice 5 + decision A:** the actor holds their active role; role writes need `all` scope.

Still open: W2 (what a target holds), the tenancy hook, consumer-added rules, and an empty list rather than 403 for an `own`-scoped actor with no organization.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `security-administration`: non-super administrators under an opt-in (the one requirement written so far). Written as ADDED for now; once `admin-write-guards` is archived, it becomes a MODIFIED delta of "Only an actor whose active role is a super role administers under the guards".
- `default-identity-store`, `admin-endpoints`: to be settled when the change is proposed in full.

## Impact

- **Prerequisites:** `admin-write-guards`, `admin-endpoints`, `admin-password-reset-trigger` and `admin-session-view` are archived.
- **Timing:** see scoped reads above; the obligation stays with this change.
- **Not ready to apply.** It has one requirement and no design or tasks of its own yet. Continue it with `/opsx:continue admin-delegation` after its prerequisites land.
