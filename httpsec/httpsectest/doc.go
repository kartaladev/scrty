// Package httpsectest signs declared test users in to an application's own
// httpsec.Chain, so a test of a protected route or service runs the real
// authorization, guards and refusal mapping as a chosen user, without a
// credential. It serves net/http, gin and fiber alike, because all three run
// the same chain.
//
// The package is test-only. [NewRealm] panics, naming that reason, in a binary
// that go test did not build. A testing.TB is not the guard, because a struct
// embedding one satisfies the interface; testing.Testing is. A realm also
// closes when the test that built it ends, so one that leaks into another test
// refuses every request. No production code may import this package. The
// repository's layout guard enforces that for scrty itself, and the rule is the
// consumer's to keep.
//
// The realm tests authorization and routing, not sign-in. A first factor
// (bearer, cookie, API key, passkey) keeps its own tests with real credentials.
// The realm replaces only the first factor: the chain's authorization stage,
// guards, refusal mapping and response headers run as they do for a caller a
// real first factor authenticated.
//
// # Vocabulary
//
// A [Realm] holds declarations, which are values passed to [NewRealm]:
//
//   - [User] declares a user, selected by its key.
//   - [Role] declares a role that users share.
//   - [Grants] grants privileges on a resource, to a role or to one user's
//     implicit role.
//   - [Roles] and [ActiveRole] choose the roles a user holds and the active
//     one.
//   - [ID], [DisplayName], [Username], [Organization], [SuperRole], [Service]
//     and [Scopes] set the rest of a user's identity.
//   - [DefaultUser] names the user an unmarked request runs as, and
//     [WithSessions], [WithClock] and [WithHeader] set realm-level behaviour.
//
// A user that declares no role and no grant holds a role that grants nothing,
// so every privilege check refuses it with 403. A user with inline grants holds
// an implicit role of its own, named by the realm and never colliding with a
// declared role: a [Role] whose name starts with "httpsectest:" is refused at
// construction. Every default, such as the key serving as identifier, username
// and display name, is replaced by the matching option.
//
// The realm is also the identity.RoleLoader the consumer's authorizer loads
// privileges through ([Realm.LoadPrivileges]). A role it does not know
// answers identity.ErrPrivilegesNotFound. A test that wires its own role source
// into the authorizer instead keeps the realm as the caller only; its role
// names must then match that source's.
//
// A request carries no selection by default, and runs as the realm's default
// user, or anonymous when the realm has none. A realm with exactly one user
// makes that user the default, which is the one-user-per-chain mode. A realm
// with several users has no default unless [DefaultUser] names one. A test
// selects per request with [Realm.As] and [Realm.Anonymous], or, for a client
// that builds its own requests, with [Realm.SelectionHeader] and
// [Realm.AnonymousHeader]. The selection is one header, DefaultHeader unless
// [WithHeader] renames it, carrying an unguessable per-realm token, never the
// user's key. The chain removes it before the route runs. [Realm.Context]
// builds a context carrying a user for tests that do not go through HTTP.
//
// # Wiring
//
// Append [Realm.Option] to the application's own chain options and build the
// authorizer over the realm:
//
//	realm := httpsectest.NewRealm(t, httpsectest.User("reader",
//	    httpsectest.Grants("master", "vessels", "read")))
//	az, _ := authorize.NewPrivilegeAuthorizer(realm)
//	chain, _ := httpsec.New(realm.Option(), httpsec.EnableAuthorization(az))
//
// The option registers one interceptor at httpsec.After(httpsec.OrderBearerToken),
// just inside the bearer slot and before the first session gate. It publishes
// the user through the chain's own session path, with no session by default, so
// logout and the audit events see the caller.
//
// Order matters in one place. [Realm.Option] must come before
// httpsec.EnableRecoveryCooldown when the chain has one: the cool-down guard
// shares the slot and judges only a request that already carries a session when
// it runs, so a realm given after it publishes behind it and the cool-down never
// judges a realm user. The realm cannot see the chain's registrations, so it
// cannot detect this; a test that needs the cool-down gives the realm first. Every
// other option's order is irrelevant.
//
// Time has four readers. The realm's clock ([WithClock]) governs only the
// authentication time the realm publishes, through [Realm.Context] and on every
// request, with a session or without. The session manager's clock decides the
// times of a session the realm creates, so a [SignedInAgo] distance is measured
// on it, and recency reads the session's time. The chain's clock drives its
// interceptors and gates, and the guards' clock (httpsec.WithGuardClock) judges
// recency. A test that controls time gives all four the same fake clock. The
// realm and the chain must also share one session manager: pass the manager the
// chain is wired with to [WithSessions].
//
// The realm judges only the requests that reach its slot. An endpoint the chain
// answers at an earlier slot (sign-in, OIDC, passkey login, the
// account-recovery endpoints, the key set) authenticates by its own credentials
// and ignores the mark: the mark is neither checked nor removed there, and a
// closed realm does not refuse the request.
//
// # Mistakes and what a test sees
//
//   - An undeclared key given to As, Context or a selection header: the calling
//     test fails at once, naming the key.
//   - A construction mistake (duplicate user or role key, an active role the user
//     does not hold, an undeclared default user or role, a reserved role name, a
//     session option without WithSessions): the building test fails, naming every
//     cause, and NewRealm returns nil. A nil realm signs nobody in, grants
//     nothing, and its Option is refused by httpsec.New with httpsec.ErrConfig.
//   - A forgotten selection in a realm of several users: the request runs as the
//     default user, or anonymous. The test's status assertion fails, so the
//     mistake shows.
//   - A reserved name given to WithHeader (a credential such as Authorization
//     or Cookie, a name the transport owns such as Host, or a forwarded name,
//     Forwarded or any X-Forwarded-*): construction fails, naming the header
//     and saying it is reserved, never a token.
//   - A single-valued option given twice (WithClock, WithHeader, WithSessions,
//     DefaultUser, or a user option such as ID or SignedInAgo), both
//     PendingSecondFactor and PendingPasswordChange on one user, a negative
//     SignedInAgo, or a nil clock or session manager: construction fails.
//   - A realm used through Context, As, Anonymous, SelectionHeader or
//     AnonymousHeader after its test ended: the calling test fails, while over
//     HTTP the request gets 500.
//   - A selection the realm did not issue (another realm's, forged or malformed):
//     500, matching ErrUnknownSelection and httpsec.ErrConfig.
//   - A selection on a request that already carries a caller, whether a real
//     first factor on the chain, the consumer's own middleware or a context from
//     Realm.Context: 500, matching ErrIdentityConflict. With no selection, any
//     caller already on the request stays as it is, and wins over the default
//     user.
//   - An exchange whose authentication result a consumer interceptor set before
//     the realm's slot: it counts as a caller, so a selection is refused with
//     ErrIdentityConflict, and with no selection the result is left in place.
//   - A request that reaches a closed realm, one whose test has ended: 500,
//     matching ErrRealmClosed.
//   - A request that cannot have a header removed, because the consumer's adapter
//     lacks the optional removal hook: 500, matching ErrSelectionNotRemovable.
//   - A mark sent to an endpoint answered below the realm's slot: the endpoint
//     answers by its own credentials and ignores it.
//   - The realm given after EnableRecoveryCooldown: a realm user with a session
//     is not judged by the cool-down, and a route it marks is served. Give the
//     realm first.
//   - A failing MFA method lookup behind the second-factor gate: the gate looks
//     the realm user up by identifier through the consumer's own enrolment
//     lookups, and a failing or missing lookup answers 500 behind the gate's
//     fixed text, not the challenge.
//   - A different session manager from the chain's given to WithSessions: not
//     refused. The gates judge the published session in memory, so the request
//     is served or challenged as usual, and the mistake stays silent until a
//     later store read (an MFA verification, a re-authentication, a logout)
//     acts on the wrong store. Give the realm the chain's own manager.
//   - Use in production: NewRealm panics, naming that it is test-only.
//
// # Migrating from a per-chain mock-user option
//
// An application that signed one fixed test user in with an option on each chain
// maps to the realm as follows:
//
//   - The per-chain option becomes a one-user realm,
//     NewRealm(t, User("u", ...)), plus [Realm.Option] on the chain.
//   - The user's privileges keep their shape, a group, a resource and privilege
//     names, written with [Grants]. The authorizer reads them through the realm
//     as a role source, so the application's real authorizer judges the request.
//   - Identifier and super-role options map to [ID] and [SuperRole].
//   - Email has no counterpart: identity.Principal carries none, so the realm has
//     nothing to set.
//   - The context helper for repository and use-case tests becomes
//     realm.Context(t, ctx, "u").
//   - A router built per test case can stay, with one realm per case, or become
//     one router for the table with a user key per case through [Realm.As].
package httpsectest
