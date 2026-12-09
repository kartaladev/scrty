# Proposal

## Why

Administration is super-only today (decided 2026-12-06): under the write guards and on the endpoints, only an actor whose active role is a super role administers. That is safe and simple, but every administrator then holds full power. An installation that wants least privilege has no way to get it, for example a help desk that only sends reset links, or organization administrators who stay inside their organizations.

This change adds delegated administration as an **opt-in** on top of the write guards. The default stays super-only.

## What Changes

- **Delegation, opt-in on the identity store, requiring the write guards.** With it on, an actor whose active role is not super administers within the `scrty` administration privileges that role grants. A super actor is unchanged: it holds everything, at `all` scope. Without the guards, the option is a configuration error.
- **Rules added under delegation**, judged inside the write's transaction beside the settled `super-actor`, `self` and last-super rules:
  - **privilege**: the actor holds the administration privilege the call maps to, at either scope (whether it is needed at `all` is judged by **tenant** and **move**);
  - **target**: the user acted on holds nothing the actor lacks, counting every assignment of the target that has not ended, started or not, primary or not, active user or not (W2, decided 2026-12-08). A delegated actor never acts on another administrator (anyone holding a `scrty/admin.*` privilege) or on a super-role holder (decided 2026-12-08);
  - **super-role**: only a super actor writes to a super role in any way (setting or clearing its flag, its fields, its grants, deleting it) or assigns one;
  - **grants**: an actor assigns, marks primary or writes grants only within what they hold, at the same or a wider scope, and never assigns a role that grants a `scrty/admin.*` privilege (only super actors appoint administrators). A grant replacement or a forced role deletion is also refused when the role has a holder who holds more than the actor, or when the role grants a `scrty/admin.*` privilege before or after it, so that peer administrators cannot be demoted through their role;
  - **validity**: an assignment ends no later than the actor's own, and a temporary administrator does not hand over (password, email or username, reactivation, reset) an account whose roles outlive theirs (decided 2026-12-09);
  - **tenant**: role writes need `all` scope, and an `own`-scoped actor assigns no role that grants anything at `all` scope;
  - **organization scope**: an `own`-scoped actor reads and writes only users of their organizations, checked before and after the write. Creates are placed in one of those organizations, and moving a user needs the move privilege at `all` scope;
  - **no-organization**: an `own`-scoped actor with no organization is refused (decided 2026-12-08).
- **What the actor holds** is the granted rows of their active role, read inside the transaction under the role-row lock the guards already take, and only while they are active and not deleted and their own assignment of that role is still in force. Its end date bounds what they may grant (choice 5 with decision A). Other roles they hold do not count.
- **Organizations as a set, through a consumer hook** (decided 2026-12-08). By default an `own`-scoped actor's organizations are their one stored organization, re-read on every call. A consumer can replace that with a hook that returns a set, for an administrator over several organizations or a group of them. A hook's set is decided once per service call, before the transaction, and is bounded in size. A hook failure is held and raised only for an own-scoped actor on a call that uses the set, as an outage that matches no administration reason. A cancelled call stays a cancellation.
- **Scoped reads.**
  - Under delegation, a principal's reads of users, assignments and roles need the matching read privilege. An `own`-scoped actor's lists and counts are confined to their organizations, and role user counts follow the actor's user read scope.
  - A single user outside them is loaded by the same single statement as an unknown identifier, so the two are the same miss in answer and in statements.
  - Equal timing for that statement is already listed by `enumeration-timing-equalization` as a requirement it takes from this change.
- **Delegated use is recorded** (NIST AC-6(9), decided 2026-12-09): with delegation on, change events and audit records carry the actor's active role and scope, and a refused service call emits a change-refused event, in-process as well as over HTTP. A guarded store without delegation keeps today's events.
- **Groups, organizations and imports stay super-only.** Their writes are judged by `super-actor` even under delegation. Delegating them is out of scope.
- **Administration resource names** as constants:
  - the group `scrty`;
  - the resources `admin.users`, `admin.roles`, `admin.assignments` and `admin.sessions`;
  - the privileges, including a reset-password privilege of its own, so a help desk can send reset links without editing users.

  The store and the endpoints use the same names, and a consumer can only narrow on top of them (`WithAdminOperation`). The library publishes catalogue entries for them, for the consumer to add to the catalogue their grant service checks. The names are not replaceable: an endpoint privilege the store does not re-check would be a widening that silently fails.
- **Endpoints under delegation**, through an opt-in of their own:
  - each operation requires its administration privilege instead of a super role (user deletion needs write and delete, because the route deactivates first);
  - the gate asks the store whether the caller may make the call, so the two layers answer alike;
  - the session view and the reset trigger gain the target rule and organization scope through a call-specific target check;
  - the refusal event's fixed set of rules grows by the new names;
  - enabling it over services that do not report delegation fails construction.
- **The target check** applies the delegated rules under delegation: user write, no-organization, scope, `self` and target. Requiring user write keeps it at least as strict as a consumer may have relied on. A variant judges a named call's privilege instead. It still answers as the settled check does for a super actor, a system actor and no actor.

Unchanged: the defaults (guards off, super-only when on), system actors (not judged except by last-super), `self`, last-super protection, the services' public calls, and the HTTP check order apart from the super-role step.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `security-administration`:
  - the super-actor requirement admits delegated actors under the opt-in;
  - the reads carve-out, the target check and the guard report change accordingly;
  - new requirements for each delegated rule, the actor's holdings, organization scope and its hook, the resource names, and the recording of delegated changes and refusals.
- `security-events`: an administration event carries the actor's role and scope under delegation, and a refused administration change is reported as `scrty_admin_change_refused`.
- `default-identity-store`:
  - the shipped stores accept delegation only with the guards;
  - they enforce the rules under concurrency and load a scoped user in one statement;
  - the guard conformance suite covers delegation.
- `admin-endpoints`:
  - the super-only requirement becomes per-operation privileges under the opt-in;
  - the check order, the store-backstop wording, the refusal event, the session view and the reset trigger follow;
  - construction refuses endpoint delegation over a store without it.

## Impact

- **Code:**
  - `admin`: the new rule constants, resource and privilege names, the `Call` table, the organizations hook and its error, the delegation port, and the delegated checks and pre-reads;
  - `internal/delegation` (new): the rules as pure functions;
  - `event`: `ActorRole` and `ActorScope` fields and the `AdminChangeRefused` event name (additive);
  - `internal/pgschema`: the privilege-set, holder and scoped-load statements;
  - the three identity stores: the option, the rules on the guarded path, and scoped reads;
  - `httpsec`: the endpoint opt-in, the gate, and the refusal causes;
  - `prblmsec`: the escalation rule member admits the new rules (no new problem type).
- **Tests:** a delegation conformance entry point of its own (sequential and race), toy-store mutations that prove each case can fail, statement-level tests, store wrappers, and endpoint tests per operation.
- **Consumers:** additive and opt-in. A guarded store without delegation behaves as today. A consumer identity store gets delegation only by implementing it, and the suite lets them prove it.
- **Prerequisites:** `admin-write-guards`, `admin-endpoints`, `admin-password-reset-trigger` and `admin-session-view` are archived (2026-12-07 and 2026-12-08).
- **Order:** `enumeration-timing-equalization` equalizes the scoped load if this change lands first, as its proposal already states.
- **Planning so far:** this proposal, its specs and `design.md` supersede the escalation design written before super-only was chosen, which has been removed.

## Decisions carried forward

- **Choice 3** (2026-12-06): all four organization-scope rules (before and after the write, forced organization on create, `move` at `all` scope). `self` itself is settled by `admin-write-guards`.
- **Choice 5 + decision A** (2026-12-06): the actor holds their active role, and role writes need `all` scope.
- **2026-12-08:**
  - **W2**: a target holds every in-force assignment;
  - **tenancy**: organizations come as a set, through a consumer hook;
  - **consumer-added rules**: deferred, and stay an open question;
  - **an `own`-scoped actor with no organization**: refused with `no-organization`, not an empty list;
  - **administrators are super-managed**: a delegated actor never acts on another administrator (audit, 2026-12-08);
  - **a target holds every assignment that has not ended**, started or not, which refines W2 (audit, 2026-12-08);
  - **temporary administrators do not hand over longer-lived accounts** (audit, 2026-12-09);
  - **delegated changes and refusals are recorded** with their basis (audit, 2026-12-09).

## References

### Researched (accessed 2026-12-08)

- **W2, the target rule (protect users who hold any privileged role):** [Microsoft Entra, privileged roles and permissions](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/privileged-roles-permissions). Its password-reset matrix lets lesser administrators reset only users without an administrator role. Whether an eligible but not activated role is protected too could not be verified from the search results.
- **The grants rule (grant no more than you hold):** [Kubernetes, RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices). RBAC stops a user creating roles with more rights than they hold, except through the `escalate` and `bind` verbs.
- **Tenancy as a set (scoped administrators over several units):** [Microsoft Entra, administrative units](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/administrative-units). A user can belong to several units, and unit-scoped roles reach only non-administrator users inside the unit.

### Researched (accessed 2026-12-02, carried from the draft)

- **Function-level and object-level checks:**
  - [OWASP API Security Top 10 2023, API5 Broken Function Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization);
  - [OWASP API Security Top 10 2023, API1 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization).
- **Out of scope answers as not found:** [RFC 9110, 15.5.4-15.5.5](https://www.rfc-editor.org/rfc/rfc9110.html).
- **Cross-tenant controls and deny by default (`no-organization`):** [OWASP ASVS 5.0, V8 Authorization](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x17-V8-Authorization.md).
- **How products bind an administrator to a tenant:**
  - [Okta management API, roles guide](https://developer.okta.com/docs/api/openapi/okta-management/guides/roles/);
  - [Zitadel API introduction](https://zitadel.com/docs/apis/introduction).

### Primary documentation

- **What an actor and a target hold:** reasoned from scrty's own settled specs: `authorization` (active role, scope, super role), `http-security-chain` (switchable roles), and `security-administration` (the super-actor rule and its row lock).
