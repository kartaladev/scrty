// Package admin offers the administration of users, roles, grants, role
// assignments, groups and organizations as services an application calls.
// scrty serves no administration endpoint without httpsec.EnableAdminEndpoints:
// until the application enables it, the application decides which of its
// routes reach a service. EnableAdminEndpoints serves Users, Roles and
// Assignments as REST routes, and only to super administrators; see "Over
// HTTP" below.
//
// # Services
//
//   - Users lists, reads, creates, updates, deactivates, reactivates and
//     deletes users, and sets their passwords through the password policy.
//   - Importer writes users from another system by identifier, idempotently,
//     with the password hash as given.
//   - Roles lists, reads, creates, updates and deletes roles. A role's name is
//     its immutable key; a "rename" changes its display name.
//   - Grants reads a role's grants and replaces them per resource, checking
//     every grant against the application's authorize.Catalogue.
//   - Assignments lists a user's role grants, adds and removes one, and marks
//     one primary.
//   - Groups and Organizations list, read, create, update and delete groups
//     and organizations. A user belongs to an organization, and an
//     organization to a group; a deletion is refused while the record is
//     still referenced.
//
// Each is built from its store port and works with nothing else, except
// Grants, which also requires the catalogue and fails construction without
// one, and Importer, which requires the recogniser of the hashes it accepts.
// Every default is replaced by an option; each option's godoc names the
// default it replaces. A wiring mistake fails the constructor with an error
// matching ErrConfig.
//
// # Services do not authorize
//
// A service never decides whether the caller may make the change. The
// application already guards its routes with scrty's requirements, and the
// rules for who may administer whom are the application's own. Every service
// documents this, and none of them reads a role or a privilege of the caller.
// Only an identity store with the opt-in write guards judges the actor, in the
// store and not in the service, as described under "Write guards" below.
//
// # Every write names its actor
//
// A write takes its actor from the context: the authenticated principal
// (identity.WithPrincipal), or a named system actor the caller attaches with
// WithSystemActor for a job that has no principal. A write with neither fails
// with ErrNoActor before the store is called. ActorFrom reads the actor.
//
// # Write guards
//
// An identity store can judge every administrative write as a backstop
// behind the application's own checks. The guards are off by default: a store
// built without them behaves as it always did. Turn them on for every identity
// store that administration writes through (the shipped stores take a
// WithWriteGuards option on NewIdentityStore). Users.Guards reports whether
// the store behind a service has them on.
//
// With the guards on, a judged write is refused with an error matching
// ErrEscalation, naming the rule (EscalationError.Rule), and nothing is
// written. Map it to 403 Forbidden. Three rules apply:
//
//   - Only a super role administers (RuleSuperActor). The actor is the
//     principal in the context; its active role must be a super role. The
//     role is matched by its exact name, with no case folding or trimming, and
//     its stored super flag is read at the time of the write, not taken from
//     the principal, so a flag cleared while a request is in flight is
//     honoured. The rule exists because scrty's administration assumes one
//     governance team: every administrator holds full power.
//   - Nobody administers their own record (RuleSelf). An update,
//     deactivation, deletion, password set, assignment change or import whose
//     target is the actor is refused; a person's own email, password and roles
//     go through the self-service flows. The self rule is checked after the
//     super rule, and before the write's own existence and version checks.
//   - The last super-role holder cannot be removed. A change that would leave
//     no active holder (clearing the flag of a role, deleting a role in use,
//     removing or re-marking an assignment, adding a primary assignment,
//     deactivating or deleting a user, an import)
//     is refused with an error matching ErrLastHolder, built by
//     LastSuperHolderError, and rolled back. This rule applies to every call,
//     a system actor's included.
//
// A system actor (WithSystemActor) is trusted in-process automation and is not
// judged by the super and self rules. A context with neither a principal nor a
// system actor fails with ErrNoActor. That is also how to recover when the
// guards are on and no super-role holder exists: no principal can administer,
// so create or restore a super administrator under WithSystemActor.
//
// What the guards do not judge:
//
//   - Reads.
//   - PurgeUsernameReservations, which only deletes reservations that
//     have already ended.
//   - Writes through the identity port (sign-in provisioning, credential,
//     MFA, lockout and self-service updates). They run under the user's own
//     principal and judging them would break sign-in. Only the last-super rule
//     applies to them, when an update names roles.
//
// The guards judge only writes made through a guarded store instance. An
// application that also uses Users for its own non-administrative writes, such
// as a profile page that updates the signed-in user, builds those services
// over a second, unguarded identity store. Only the guarded instance's writes
// are judged. There is no switch to loosen one rule: the only way to loosen
// the guards is to leave them off.
//
// Users.CheckTarget asks the store whether the actor may act on a user without
// writing, so a handler can refuse before doing other work. It applies the
// super rule, then checks that the user exists (ErrNotFound for an unknown or
// deleted user), then the self rule; under a system actor it checks existence
// only, with no actor it returns ErrNoActor, and with the guards off it returns
// nil. It is not atomic
// with the action that follows: a demotion in between lets that one action run,
// and the next call is refused.
//
// Some service calls read their target before writing: a rename, and every
// call made with an audit sink, which records the before state. Under the
// guards each of them first asks the store's TargetChecker: CheckTarget for a
// user, CheckActor (the super rule alone) for a role, its grants, a group or
// an organization. A refusal comes back before the read, so an actor who is
// not super learns only that, never whether the target exists or what its
// version is, and a super actor editing themselves is refused by the self rule
// whatever the version named. Every service constructor therefore refuses,
// with ErrConfig, a store that reports its guards on without TargetChecker.
//
// The guards have stated limits:
//
//   - Only primary assignments count as holders. A user whose super role is a
//     non-primary assignment can administer after switching to it but is not
//     counted, so the last-super rule may refuse where an administrator would
//     remain, never the reverse.
//   - An assignment end date that passes is not refused: keep one holder on an
//     assignment with no end date.
//   - A wrapper type that embeds a guarded store and overrides writes inherits
//     its report. It must report what it really does, or its overridden writes
//     go unjudged while the report says on (GuardReporter).
//   - The holder count mirrors the default authorizer with stored roles. A
//     consumer's own authorizer, role loader or claim-synchronised roles may
//     judge differently.
//   - A sign-in whose role synchronisation would demote the last super-role
//     holder is refused with ErrLastHolder, so that sign-in fails.
//
// A later release may add delegated, non-super administration; until then
// every administrator is a super-role holder.
//
// # Over HTTP
//
// httpsec.EnableAdminEndpoints serves the users, roles and role assignments
// of Users, Roles and Assignments as routes under /admin (the endpoints'
// godoc lists them), off until it is called. It needs the guards above on the
// stores behind all three services and refuses construction without them.
//
// Only super administrators are served: a caller whose active role is not a
// super role is refused with 403 and ErrEscalation (RuleSuperActor), and no
// option widens that. Installations are run by one governance team, and a
// non-super caller would be refused by the store's guard in any case, so
// serving one at the HTTP layer would only be a configuration that silently
// does not work. A later change, admin-delegation, will add other
// administrators with per-operation privileges; an application can narrow who
// is served now (httpsec.WithAdminOperation), never widen it.
//
// An application that wants the audit of every administrative write to be a
// condition of the write sets WithAuditRequired (and, if the 5 second default
// does not suit, WithAuditTimeout) on the three services and
// httpsec.WithAdminAuditRequired on the endpoints.
//
// # Email change notice
//
// WithEmailChangeNotice makes Users.Update tell the previous address of an
// account that its email was changed, through a notifier the application
// gives; passwordreset.Resets.EmailChangeNotifier is a ready one, and the
// cool-down on an administrator-triggered reset (httpsec.WithAdminPasswordReset)
// protects an account only while its owner hears of the change. Only
// Users.Update notifies: an email changed through the Importer, which stamps
// the change time but sends no notice, or through the identity port, for
// example by an OIDC sync, tells nobody. The notice is fail-open: a notifier
// that fails, times out or panics is logged, naming the user and never an
// address, and the update still succeeds. The default is no notice.
//
// # Usernames and reservations
//
// A username is unique ignoring letter case, over every user, deleted users
// included, so "Alice" is refused beside "alice" with an error matching
// ErrAlreadyExists that names the username. A live reservation (see
// WithUsernameReservation) likewise holds every case variant of the name, and
// the user who released it may take back a variant of its own. The stored
// username keeps the case it was typed with, and sign-in still matches it
// exactly. This is part of the UserStore contract, so a consumer store must
// fold too and can prove it with the conformance suite. The default stores
// fold with PostgreSQL's lower(), which follows the database's ctype: under C
// or POSIX only ASCII letters fold, and ß/SS and fullwidth letters never do.
// There is no option to turn the uniqueness off, since a weaker one would be
// the duplicate accounts it prevents; a consumer who wants case-insensitive
// sign-in lower-cases usernames before writing and before loading.
//
// A new or changed username is also checked against a UsernamePolicy, after
// the fixed checks (not blank, no edge white space, valid UTF-8, no control
// characters, length). The default, DefaultUsernamePolicy, refuses a Unicode
// format character such as U+200B anywhere and text not in NFC; replace it
// with WithUsernamePolicy, for example to allow U+200D where a script needs
// it or to refuse lookalikes. The policy runs on Create, and on Update when a
// username differs from the stored one (which costs one read); it does not run
// on Import, nor on just-in-time provisioning through the identity port, where
// the username is what the caller passes (the OIDC broker passes the provider's
// email claim); check it with DefaultUsernamePolicy in an admission rule or a
// wrapping provisioner if the policy should apply there.
//
// # Events and audit
//
// Each committed change is reported to the event sink given with
// WithEventSink, under the OWASP Logging Vocabulary name where it has one
// (event.UserCreated, event.UserUpdated, event.UserArchived,
// event.UserDeleted, event.AuthnPasswordChange,
// event.PrivilegePermissionsChanged, event.AuthzChange, event.AuthzAdmin) and
// under the scrty_ prefix otherwise (event.UserReactivated,
// event.UserImported). The event names the actor, the target and the changed
// fields, never a value. A refused or failed call, and a call that wrote
// nothing, reports nothing. An update naming only the current username is
// still a write: it is reported, with no changed field. A committed change
// whose follow-up session or grant revocation fails is the exception: it still
// emits its event and returns ErrSessionsNotRevoked, and a failed grant
// revocation is also reported as event.GrantRevokeFailed. The default is no
// sink; on a request whose chain reports security events, the services report
// through the chain.
//
// WithAudit adds an audit sink that receives each committed change with the
// records before and after it (Change), which have no password hash field.
// When one is configured, a service reads the record before writing, one extra
// read, and Grants and Assignments read it after writing too, since their
// stores return only the new version. A record read at a version other than the
// one the caller named is ErrStaleUpdate and nothing is written, so a before
// record is only ever the version the write replaced. A failing or panicking
// audit sink is logged with the action and the target only, and the call still
// succeeds.
//
// Events and audit records are delivered after the store call returns, so a
// crash between the commit and the delivery loses them. A consumer that needs
// them transactionally puts an outbox behind the audit sink.
//
// WithAuditRequired changes that for Users, Roles and Assignments: over a
// store implementing AuditInTx, each write and its audit delivery run in one
// transaction, the delivery bounded by WithAuditTimeout (DefaultAuditTimeout
// by default), and a sink that fails, panics or times out rolls the write
// back with ErrAuditFailed and no event. The event of a committed write
// follows the commit.
//
// # Paging
//
// Users.List pages by cursor: each full page carries Next, which continues the
// list after the last user seen, so a walk of the whole list is consistent
// while users come and go. A page picker jumps to page n instead with
// UserFilter.Offset, up to DefaultMaxListOffset (WithMaxListOffset), and shows
// the total from Users.Count. Offset zero is the first page and carries Next; a
// page from a non-zero offset does not. Offset pages and counts are separate
// reads and can skip or repeat a user, or disagree with each other, when users
// are created or deleted in between. Both are part of UserStore: ListUsers
// takes the offset (UserQuery.Offset) and CountUsers counts.
//
// # Errors
//
// Every failure an application can act on matches exactly one of ErrNotFound,
// ErrAlreadyExists, ErrStillAssigned, ErrStaleUpdate, ErrUnknownPrivilege,
// ErrInvalidInput, ErrNoActor, ErrConfig, ErrSessionsNotRevoked and
// ErrLastHolder. ErrLastHolder reports a change refused because it would leave
// a protected privilege (ProtectedPrivilege), or with the write guards on the
// super role, with no holder; nothing is written. ErrEscalation, returned only
// by a guarded store, reports a write that exceeds what the actor may do.
// ErrSessionsNotRevoked reports a committed rename, deactivation, deletion,
// administrator password set, or import that changed a password hash or
// deactivated, whose opted-in session or grant revocation failed;
// the error also wraps the revoker's cause, so the change is stored and only the
// sign-out is in doubt. A storage failure matches none of them. Error text never
// contains a username, an email, an attribute value or a password hash.
//
// # Stores
//
// The services work over ports (UserStore, ImportStore, RoleStore, GrantStore,
// AssignmentStore, GroupStore and OrganizationStore). scrty's identity stores implement them; a consumer may
// supply its own. The rules a service enforces before reaching the store
// (input bounds, catalogue, actor, events, audit) stay with the service, so a
// consumer store inherits them. The rules only a store can enforce, versions,
// serialisation and uniqueness, belong to the store.
package admin
