# Design

## Context

See proposal.md for why. The facts below shape how it is done.

- **One chain, three frameworks.** `ginsec.Middleware` and `fibersec.Middleware` run the same
  `*httpsec.Chain` that net/http mounts directly, and the `framework-adapters` spec requires the
  same outcome for the same request on all three. Anything that signs a caller in *inside the
  chain* therefore works on all three with one implementation, and is covered by the adapters'
  existing parity guarantees.
- **The extension point exists.** `httpsec.RegisterInterceptor(i, at)` adds a consumer
  interceptor. One that authenticates publishes its result with `httpsec.WithCaller`, or with
  `Exchange.PublishSession` when it authenticates on a session. `httpsec.After(OrderBearerToken)`
  is the slot just inside the bearer slot and before the next named slot, which puts it after
  every first factor (Basic 400, resource server 425, API key 450, mTLS 475, bearer 500) and
  before the first session gate (`OrderAccountRecovery`, `OrderMFAEnrolment`,
  `OrderMFAChallenge`, 598 to 600).
- **Privileges are not on the principal.** `authorize.PrivilegeAuthorizer` loads them through an
  `identity.RoleLoader`, keyed by the principal's active role. A test user "with READ on
  vessels" therefore needs both a caller and a role source that knows what its role grants.
- **The first factors do not look for an existing caller.** The bearer interceptor verifies any
  `Authorization` header it finds, whatever is already on the context.
- **The session gates read only the session** (`requestSession`). A caller with no session passes
  them, as an API-key or Basic caller does. The recency guard, by default, refuses a caller with
  no session.
- **`PublishSession` takes a stored session.** It must be the session as the store returned it.
  The touch step writes it back through the chain's session manager, and second-factor
  verification compares it with the stored copy. A hand-built session that no store holds fails.
  `session.CreateOption` is a plain `func(*session.Session)`, applied before the single store
  write.
- **CSRF protection ignores requests without browser signals.** `EnableCSRFProtection` passes a
  request with neither `Sec-Fetch-Site` nor `Origin`, which is what `httptest` builds. Its token
  check applies only to callers a `CookieAuthenticator` authenticated.
- **fiber's test harness drops Go context values.** `fiber.App.Test` (v3.7.0) serialises the
  `*http.Request` with `httputil.DumpRequest` and serves the bytes. Only the method, URL, headers
  and body arrive.
- **Placement constraints.** Shared helpers in the `test` module may not be imported by other
  scrty modules, and importing that module would add its container drivers to a consumer's graph.
  No production file may declare an exported type named `Mock...`. No production build may import
  testify, mock, testcontainers or clockwork.
- **Go's guards.** `testing.Testing()` reports true only in a binary built by `go test`.
  `testing.TB` has an unexported method, but a struct that embeds a `testing.TB` value satisfies
  it, so any package can implement it (a scratch test confirmed this on 2026-11-30). Requiring one
  is therefore a strong hint, not a guard. A fake's `Fatalf` also does not stop the goroutine as
  `FailNow` does.
- **The slot after bearer is shared.** `EnableRecoveryCooldown` registers its guard at
  `After(OrderBearerToken)`. Two interceptors in one slot run in the order their options were
  given, and no integer lies between `OrderBearerToken` (500) and its `After` (501).
- **Endpoints before the slot answer for themselves.** Sign-in, OIDC, passkey login, the
  account-recovery endpoints and the key set sit at slots below 500 and answer their own
  requests, so such a request never reaches an interceptor at 501.
- **A session's authentication time comes from its manager.** `Sessions.Create` sets
  `AuthenticatedAt` to the creation time read from the manager's clock, before the create options
  run, so an option may move it back. The recency guard reads `AuthenticatedAt` and compares it
  with the guards' clock (`WithGuardClock`).
- **`RecoveredAt` drives nothing on the chain.** The recovery gate reads `MFA ==
  MFARecoveryPending`, which `Sessions.MarkRecoveryPending` sets in a write of its own that also
  lowers the deadlines. The recovery cool-down reads the recovery record store, not the session.
- **The second-factor gate looks up methods.** Its challenge lists the user's usable methods,
  read through the chain's MFA enrolment lookups for the session's user. A failing lookup
  replaces the challenge with a 500 behind fixed text.

## Goals / Non-Goals

**Goals:**

- One package that serves net/http, gin and fiber, with no per-framework code.
- The consumer's real chain, authorization stage, guards and refusal mapping run unchanged. Only
  the first factor is replaced.
- Table-driven tests can choose a user per case without rebuilding the router.
- A realm that reached a production binary signs nobody in.

**Non-Goals:**

- Testing a first factor itself (bearer, cookie, API key, passkey). Those tests use real
  credentials. A test token issuer is a possible later addition and is not part of this change.
- Completing a multi-step flow (sign in, then pass MFA, then continue) with realm users. Realm
  sessions are fresh per request and exist to reach a gate, not to complete it.
- Framework-specific helpers (`ginsectest`, `fibersectest`).
- Generating fixtures for the default identity store. The realm is in memory and touches no
  store except the session manager the consumer hands it.

## Decisions

D11 fixes the DSL's vocabulary. Other identifiers below are settled when the API is written
test-first.

### D11. The DSL: declarations are values, selection is one line

**Choice (decided with the user).** The package declares identities and selects them. It does
not build requests or assert responses.

- **Declarations are values passed to `NewRealm`.** `User(key, opts...)` and `Role(name, opts...)`
  are the two entries. `Grants(group, resource, privileges...)`, `Roles(names...)` and
  `ActiveRole(name)` are their options, alongside the field options of D2 and the session options
  of D7. The realm-level `DefaultUser(key)`, `WithSessions(...)`, `WithClock(...)` and
  `WithHeader(name)` sit beside the entries. Because every entry is a
  value, a table-test case can hold its own user (`user: httpsectest.User("u", ...)`).
- **Selection is one line that fits any client.**
  - `realm.As(t, key, req)` and `realm.Anonymous(t, req)` return a request carrying the selection.
  - `realm.SelectionHeader(t, key)` returns a header name and value. Go passes a two-value result
    straight into a two-argument call, so `req.Header.Set(realm.SelectionHeader(t, "reader"))` and
    `e.GET(...).WithHeader(realm.SelectionHeader(t, "reader"))` read as one phrase.
- **Wiring is one value**: `realm.Option()` for the chain, and the realm itself as the
  `identity.RoleLoader` for the authorizer.
- **Context**: `realm.Context(t, ctx, key)`.

```go
realm := httpsectest.NewRealm(t,
    httpsectest.Role("auditor", httpsectest.Grants("master", "vessels", "read", "export")),
    httpsectest.User("reader", httpsectest.Grants("master", "vessels", "read")),
    httpsectest.User("audit", httpsectest.Roles("auditor")),
    httpsectest.User("nobody"),
)
az, _ := authorize.NewPrivilegeAuthorizer(realm)
chain, _ := httpsec.New(realm.Option(), httpsec.EnableAuthorization(az))

req = realm.As(t, "reader", req)
```

**Alternatives considered.**
- *A fluent builder* (`Realm(t).User("x").Grants(...).Build()`): rejected. It is less idiomatic Go.
  Which entry a chained call attaches to has to be learned. Builder state cannot be placed in a
  table case as a value.
- *A scenario DSL that also sends the request and asserts* (in the style of `httpexpect` or
  `apitest`): rejected for this change.
  - scrty would own a generic HTTP test library.
  - It would need a serving variant per framework, because a fiber app is served through
    `App.Test`, not `ServeHTTP`.
  - It would compete with the assertion style and tools a consumer already uses.
  The one-line selection plugs into those tools instead.

### D1. Package `httpsec/httpsectest` in the core module

**Choice.** A new package in the core module. It imports `httpsec`, `identity`, `authenticate`,
`authorize`, `session` and the standard library's `testing`. It declares no `Mock...` type. Its
types are `Realm`, `User`, `Role` and options.

**Default.** Nothing changes for a consumer who does not import it.

**Override.** No override is needed: it is opt-in by import.

**Alternatives considered.**
- *The `test` module*: rejected, because importing it adds testcontainers and database drivers to
  a consumer's module graph, and the layout spec reserves it for scrty's own shared helpers.
- *Separate modules under `ginsec`/`fibersec`*: rejected, because three copies would drift and
  the shared chain makes them unnecessary.

**Name (decided with the user, 2026-11-30).** `httpsectest`, after the standard library's
`<pkg>test` convention for test helpers (`net/http/httptest`, `testing/fstest`,
`testing/iotest`). At a call site the name says which package it tests.
- *`testkit`* (`httpsec/testkit`): rejected. The identifier names no package, and a consumer
  with a `testkit` package of their own would need an import alias.

### D2. A realm declares users and roles, and is the role source

**Choice.** `NewRealm(t testing.TB, opts...)` builds a realm of named users and roles.

- **Explicit roles.** `Role("editor", Grants(group, resource, names...)...)` declares a role
  that users can share.
- **Inline privileges.** `User("reader", Privileges(...))` gives that user an implicit role of
  its own, named so that it cannot collide with a declared role.
- **User data.** A user carries an ID, a name, a username, roles with one active role, an
  optional super-role flag, an organization, a kind (user or service) and scopes.

The realm implements `identity.RoleLoader`. A role it does not know returns
`identity.ErrPrivilegesNotFound`, as that port's contract says.

**Defaults.**
- ID and username are the user's key, and the name is the key.
- The active role is the user's first role.
- There is no organization and the kind is user.
- A user declared with no privileges and no role has an implicit role that grants nothing, so
  every privilege check refuses it with 403.

**Override.** Every field has an option. A consumer with their own `RoleLoader`, such as a real
store in an integration test, wires that loader into the authorizer instead. The realm then only
supplies the caller, and its role names must match the loader's.

**Departure from the established design.** The established design attached privileges directly
to the mock user. scrty's authorization loads privileges through the active role (settled in the
`authorization` spec), so the realm supplies them as a role source. The consumer's real authorizer
then judges the request, rather than a test path that bypasses role loading.

**Alternative considered.** *An authorizer the realm builds*: rejected. It would replace the
consumer's authorizer and its options, and the test would no longer exercise the consumer's
wiring.

### D3. One chain option, slot `After(OrderBearerToken)`

**Choice.** `realm.Option()` returns an `httpsec.Option` that registers the realm interceptor at
`After(OrderBearerToken)`. The slot is fixed. The realm publishes with `Exchange.PublishSession`,
with a nil session for a sessionless user (D7), so `Exchange.Authentication` is set as the
built-in first factors set it, and logout and the audit events see the caller.

**Default.** That slot.

**Override.** None. An earlier slot would run before real first factors and could not detect a
conflict with them (D5). A later slot is past the gates, and `PublishSession` would refuse there.

**The one order that matters: before `EnableRecoveryCooldown`.** The cool-down guard shares the
slot, and judges only a request that carries a session when it runs. Given after the cool-down's
option, the realm publishes behind it, so a realm user with a session (D7) is never judged by the
cool-down and reaches a route the cool-down marks. The realm cannot see the chain's
registrations, so it cannot detect this. The rule is stated in the godoc of `Option` and of the
package, and a test pins both orders: before, the cool-down refuses; after, the route is served.
Every other option's order is irrelevant, because no other built-in uses the slot.

**Alternatives considered.**
- *Register at `OrderBearerToken`*: rejected. It moves the same problem onto the bearer option
  (given after it, the realm would run before bearer and could not detect a conflict), and it
  makes the realm's position depend on an option every bearer chain gives.
- *A dedicated chain slot between bearer and the cool-down*: rejected for this change. It would
  renumber a built-in, which the proposal excludes. It is the fix if the order rule proves to be
  a trap in practice.

### D4. Selecting the caller: default user, mark, or anonymous

**Choice.** One rule covers both modes:

- **A request with no realm mark** runs as the realm's default user, or as anonymous when the
  realm has none.
- **A realm with exactly one user** makes that user the default. This is the one-user-per-chain
  mode.
- **A realm with several users** has no default unless `DefaultUser("key")` names one. This is
  the per-request mode.
- **`realm.As(t, "key", req)`** marks a request to run as that user.
- **`realm.Anonymous(t, req)`** marks it to run anonymous, even when the realm has a default.
  This lets one-user tests still assert 401.

`As` and `Anonymous` take the calling test's `testing.TB`. That way a call from a subtest fails
the subtest, and `FailNow` is never called from another test's goroutine.

The same selection is also available as a header name and value
(`realm.SelectionHeader(t, "key")`, and its anonymous counterpart). This serves tests that do not
build an `*http.Request` themselves: a real HTTP client against an `httptest.Server`, or the
conformance suite's request descriptions.

**Override.** `DefaultUser` and the per-request marks.

**Alternatives considered.**
- *Refuse an unmarked request when the realm has several users*: rejected. Every 401 test would
  need a mark, and real first factors could not run beside the realm in the same test.
- *No default at all*: rejected, because it reduces the one-user mode to marking every request.

### D5. The mark is a header with an unguessable per-realm value

**Choice.** A mark travels in a named header, exported as a constant. That is the only carrier
fiber preserves.

- **The value.** It is a token from `crypto/rand` that the realm issues per user, plus one for
  anonymous. It is never the user's key.
- **The interceptor** reads the header and removes it from the request, so the handler and its
  logs never see it.
- **A mark the realm did not issue** is refused, whether it comes from another realm or is
  malformed.
- **A mark on a request that already carries a caller** when the realm runs is refused. Two
  identities on one request is a test bug, and choosing one would hide it. A caller is present
  when the request's context carries a principal or the exchange already holds an authentication
  result, the same rule D6 applies. So the caller may come from a real first factor on the
  chain, or from outside it: the consumer's own middleware, or a request built on a context from
  `realm.Context`. Every such source is refused alike, and the error says the request already
  carried a caller rather than naming a first factor.
- **Scope.** The realm judges only the requests that reach it. A request answered by an endpoint
  at a slot below 500 (sign-in, OIDC, passkey login, the account-recovery endpoints, the key set)
  never does: its mark is neither checked nor removed, and a closed realm does not refuse it.
  Those endpoints authenticate by their own credentials and ignore the mark. The godoc states
  this.

**Default.** The header name constant.

**Override.** `WithHeader(name)`, for an application whose own routing or proxy layer reserves
the default name.

**Limit on the override.** `WithHeader` refuses some names at construction:
- **Credentials the chain reads:** `Authorization`, `Proxy-Authorization` and `Cookie`. Under such
  a name, a real credential would be read as a selection and refused, which breaks D6. A marked
  request would also lose its real cookies when the header is removed.
- **Names the transport owns:** `Host`, `Connection`, `Content-Length`, `Transfer-Encoding`, `Te`,
  `Trailer`, `Upgrade` and `Keep-Alive`. A real client rewrites or drops them, so the mark would
  never arrive.
- **Forwarded names the trusted-proxy stage consumes:** `Forwarded`, and any name starting with
  `X-Forwarded-`. Both are compared case-insensitively, as the stage compares them. Behind
  `EnableTrustedProxies` the stage hides and removes these, so a marked request would silently
  run unmarked. The stage also consumes a client-certificate header when the consumer configures
  one. Its name cannot be known at construction, so it is the consumer's to avoid.

A header the consumer configured for credentials, such as an API-key header, or as forwarded, such
as a custom client-certificate header, is the consumer's to avoid. Real requests carrying one fail
with 500 and `ErrUnknownSelection`, so the mistake is loud.

**Token lookup.** The interceptor finds a token by scanning every token the realm issued, without
stopping early, rather than through a map. At a handful of users the scan costs nothing, and it
keeps the lookup's timing independent of the value. A drawn token that equals one already issued
fails construction.

**Refusal outcome.** An error that wraps `httpsec.ErrConfig`, answered 500 like every wiring
error. It is a distinct, exported sentinel for each cause (unknown mark, identity conflict,
closed realm) so a test can assert which one happened. The chain's sampled log names neither the
mark nor a user.

### D6. Real first factors coexist with the realm

**Choice.** With no mark, a caller a real first factor has already published is left as it is:
the real credential wins over the default user. The realm acts only when nobody has been
authenticated yet. A single test can therefore send a real bearer token on one request and rely
on the realm on the next.

"Authenticated" means that the request's context carries a principal, or that the exchange already
holds an authentication result. Every built-in first factor sets both. An interceptor that sets
only the result is still treated as having authenticated the request. The realm leaves it in
place, and the guards refuse it as they refuse any half-published caller. It is never silently
replaced by the default user. The same rule decides an identity conflict (D5).

**Default.** That precedence.

**Override.** None. The precedence is fixed so a real credential is never silently replaced.

### D7. Sessions are opt-in, through the consumer's session manager

**Choice.** By default a realm user is published with `PublishSession(auth, nil)`, with no
session. The session gates pass it, as they pass an API-key caller. The recency guard refuses it,
because it has no authentication time to judge.

A user can declare a session instead, with these options:

- `SignedInAgo(d)`: a complete session, signed in `d` before the request (`d` zero or more). This
  is the recency option, and the plain-session option.
- `PendingSecondFactor()`: a session owing a second factor.
- `PendingPasswordChange()`: a session owing a password change.

`SignedInAgo` combines with either pending state, which then carries that authentication time.
The two pending states are exclusive. A user with a pending state and no `SignedInAgo` is signed
in at the request's time. Any of these needs `WithSessions(*session.Sessions)` on the realm, and
that must be the session manager the chain is wired with.

- **Per request**, the realm creates a fresh session through `Sessions.Create`. One
  `session.CreateOption` func sets the pending state and moves `AuthenticatedAt` back by `d`,
  before the single store write. The realm loads the session back with `Sessions.Load`, then
  publishes it with `PublishSession`.
- **Recency** is tested by declaring users signed in at different distances, for example
  `SignedInAgo(time.Minute)` and `SignedInAgo(time.Hour)` against a 15-minute window. The
  distance is fixed per user, so each request judges the same age, however many requests ran.
  Advancing a clock between requests would not work: every request makes a fresh session.

**Default.** No session.

**Override.** The per-user session options.

**Wiring check.** These fail at `NewRealm`:
- a session option without `WithSessions`;
- any session option given twice;
- both pending states on one user;
- a negative `SignedInAgo`.

**Not offered: a recovered session.** A recovery-pending session needs `MarkRecoveryPending`'s
own write, which lowers the deadlines and sets the confinement marker. Setting `RecoveredAt`
alone would change nothing on the chain, and a hand-set recovery-pending state without the
deadline change would be a session no real recovery produces. Recovery is tested through the
real recovery flow (non-goal: multi-step flows).

**Departure from the earlier draft of this design.** It offered `RecoveredSession()` and tested
recency by advancing a shared clock. Both are dropped, for the reasons above.

### D8. A context helper for non-HTTP tests

**Choice.** `realm.Context(t, ctx, "key")` returns a context derived from `ctx`. It carries the
user's principal and an `authenticate.Authentication`, published with `httpsec.WithCaller` so
the two can never disagree. It replaces the established design's context helper for repository
and use-case tests.

**Default.** The authentication time is the realm clock's now. The realm clock defaults to
`clock.System()`.

**Override.** `WithClock(clock.Clock)` on the realm.

**What the realm clock governs.** The realm clock governs only the `Authentication.Time` the realm
publishes, on every request and through `Context`. That includes a request carrying a realm session:
when the chain resumes a stored session it also publishes its own "now", not the session's
authentication time. Three other clocks decide what a test sees:
- the session manager's clock (`session.WithClock`) sets a realm session's times;
- the chain's clock (`httpsec.WithClock`) drives its interceptors and gates;
- the guards' clock (`WithGuardClock`) judges recency.

A test that controls time passes one fake clock to all four. The godoc of `WithClock` and of the
package states this, and that `SignedInAgo` is measured on the session manager's clock.

### D9. Guards against production

- **`NewRealm` takes a `testing.TB`.** This ties a realm to a test's lifetime (`Cleanup`) and makes
  a production call awkward. It is not a guard: a struct embedding a `testing.TB` satisfies it.
- **It refuses when `testing.Testing()` is false.** A realm built in a production binary panics at
  construction. This is the guard, and the same rule as any wiring mistake: fail before traffic.
- **It returns after every `Fatalf`.** `NewRealm` and every selection method return at once after
  reporting a failure, so a `testing.TB` whose `Fatalf` does not stop the goroutine still gets no
  realm or selection. A `NewRealm` that failed returns nil, and a nil realm's `Option` produces an
  option that `httpsec.New` refuses with `ErrConfig`.
- **The realm closes when the test that built it ends** (`t.Cleanup`). After that, every request
  it sees is refused with the closed-realm error, so a realm that leaks into another test or
  outlives its test fails loudly.
- **No scrty production file imports `httpsectest`.** The layout guard enforces this in every
  module except the shared `test` module. That module is exempt because no other module requires
  it, so its files never reach a consumer's build, and its conformance suite imports the package
  (D10). Consumers' own code is outside scrty's reach; the package godoc states the rule.

**Departure from the established design.** The established design guarded only by requiring
`*testing.T`. scrty adds the `testing.Testing()` refusal, the closing on cleanup, and the
per-realm mark, because per-request selection puts a header-reading interceptor on the chain.
That interceptor must sign nobody in if it ever ships.

### D12. Usage is taught by runnable examples beside the code they exercise

**Choice.** Every everyday use has a runnable `Example`, so the documentation cannot drift from
the API. Each example lives where its imports are allowed:

| Use | Example | Where |
|---|---|---|
| Declaring users, roles and grants | `ExampleNewRealm` | `httpsectest` |
| One user per chain; 401 through `Anonymous` | `Example_oneUserPerChain` | `httpsectest` |
| Shared roles, active-role switching, super role, service caller | `Example_roles` | `httpsectest` |
| Table test, one router, user per case | `Example_perRequestTable` | `httpsectest` |
| Any client: `SelectionHeader` with `httptest.Server`, `AnonymousHeader` | `Example_anyClient` | `httpsectest` |
| Real bearer token beside the realm, and the conflict refusal | `Example_realCredential` | `httpsectest` |
| Session gates: second factor and password change pending | `Example_sessionGates` | `httpsectest` |
| Recency with users signed in at different distances (`SignedInAgo`) | `Example_recency` | `httpsectest` |
| Repository and use-case test through `Context` | `ExampleRealm_Context` | `httpsectest` |
| Gin: wiring and the per-request table | `Example_realm` | `ginsec`, test file |
| Fiber: wiring and the per-request table through `App.Test` | `Example_realm` | `fibersec`, test file |

The core module may not import gin or fiber, so their examples live in those modules' test files,
which already require the root module.

**How an example gets a test.** A Go `Example` function receives no `*testing.T`, and the realm
requires one. Each row is therefore a **whole-file example**: a file holding exactly one
`Example_x` function plus a package-level helper `func x(t *testing.T)` with the realistic test
code, and no `Test` function. godoc renders the whole file, so a reader sees a real test.

A runner in a separate file, `TestExample_x(t *testing.T) { x(t) }`, executes the helper, so every
example is run and not merely compiled. The examples carry no `// Output:` block. Their
assertions are the helper's own `assert`/`require` calls.

The package godoc carries three sections the examples cannot:
- **Wiring**: append `realm.Option()` to the application's own chain options, before
  `EnableRecoveryCooldown` when the chain has one, and build the authorizer over the realm. Share
  one session manager, and one fake clock across the four clocks of D8 when time matters.
- **Mistakes and what a test sees**: undeclared key, construction failures, a forgotten
  selection, an unknown selection, a request that already carried a caller, a closed realm, a
  mark sent to an endpoint the realm never sees, the realm given after the cool-down, a failing
  MFA method lookup, and production use.
- **Migrating from a per-chain mock-user option** (Migration Plan), in scrty's terms only.

**Default.** Not applicable: documentation.

**Override.** Not applicable: documentation.

### D10. Parity across adapters is tested, not assumed

The realm's scenarios join the shared conformance suite (`test/httpsecconformance`), which the
`test` module already runs through net/http, gin and fiber. The `framework-adapters` spec requires
that suite for every chain behaviour, so the realm is held to the same parity bar as the built-ins
rather than to a separate set in each adapter module. The scenarios are:
- default user;
- marked user;
- anonymous mark;
- unknown mark;
- identity conflict;
- closed realm;
- a 403 from a privilege guard;
- a session gate refusal.

The `test` module already requires the core module, so it imports `httpsectest` without a new
dependency. The concurrent-selection scenario runs in `httpsectest`'s own tests under `-race`,
because the conformance suite sends one request per scenario.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| `NewRealm` called outside a test binary | Handled, tested | Panic at construction naming the reason |
| Realm used after its test ended | Handled, tested | Over HTTP: 500, closed-realm sentinel wrapping `ErrConfig`. Through `Context`: the calling test fails, and the context is returned without a caller |
| The realm's authentication-ID generator fails | Accepted: unreachable | The generator reads `crypto/rand`, which since Go 1.24 crashes the process rather than return an error. The error checks stay, and a failure would surface as a wrapped error (500) |
| Mark not issued by this realm (another realm's, forged, malformed) | Handled, tested | 500, unknown-mark sentinel |
| Mark on a request that already carries a caller when the realm runs (a real first factor, the consumer's middleware, or a `realm.Context` context) | Handled, tested | 500, identity-conflict sentinel |
| Mark on a request answered by an endpoint below slot 500 | Accepted: the realm never runs | The endpoint answers by its own credentials. The mark is not checked or removed, and a closed realm does not refuse. The godoc states the scope |
| `As`/`Context` names an undeclared user, or `As`/`Anonymous` is given a nil request | Handled, tested | The calling test fails immediately with the name (or "nil request"); the request or context is returned unchanged |
| `WithHeader` names a credential header, a transport-owned header or a forwarded header the trusted-proxy stage consumes | Handled, tested | `NewRealm` fails the test naming the header as reserved |
| Two issued selection tokens are equal | Handled, tested | `NewRealm` fails the test (a token collision); reachable only through the test seam on the random source |
| Reading selection tokens from `crypto/rand` fails | Accepted: unreachable | Since Go 1.24 the read crashes the process rather than return an error. The error check stays and would fail construction |
| A selection header stored under a non-canonical key on a hand-built request | Accepted: a server always canonicalises names | The request is not read as marked and runs as default or anonymous. When the request can remove headers, the header is still removed, so the route never reads it |
| A `testing.TB` whose `Fatalf` does not stop the goroutine | Handled, tested | `NewRealm` returns nil after the failure, and a nil realm's option is refused by `httpsec.New` with `ErrConfig`; a selection returns the request unchanged |
| Two users or two roles with one key; a user's active role not among its roles | Handled, tested | `NewRealm` fails the test naming the duplicate |
| Session option declared without `WithSessions`; a session option twice; both pending states; a negative `SignedInAgo` | Handled, tested | `NewRealm` fails the test naming the cause |
| `WithSessions` given a different manager from the chain's | Accepted: the realm cannot see the chain's manager | Not refused. The gates judge the published session in memory, so the request is served or challenged as usual, and the chain's failed write-back is logged at debug only. The mistake shows later, when a store read (second-factor verification, re-authentication, logout) acts on the wrong store. The godoc states the rule |
| The session store's `Load` returns a session other than the one just created | Handled, tested | The request is refused as a port failure (500), and the error names neither session nor user |
| `Create` or `Load` returns a nil session with no error | Accepted: unreachable through `*session.Sessions` | `Load` maps a missing session to its not-found error, and `Create` returns the session it wrote. The guard stays and would refuse the request |
| Each request of a session user leaves a stored session | Accepted: sessions exist only to reach a gate (non-goal: multi-step flows) | One live session per request until the manager's absolute timeout. A route or store that counts a user's sessions sees one per request. The godoc says so |
| `realm.Context` for a user that declares a session state | Accepted: httpsec offers no public way to put a session on a context | The context carries the caller and the realm clock's time, but no session. The godoc says so |
| Session store fails on `Create`/`Load` | Handled, tested | The store's error, propagated as the chain propagates any port error (500) |
| `realm.Option()` given after `EnableRecoveryCooldown` | Accepted: the realm cannot see the chain's registrations | A realm user with a session is not judged by the cool-down, and a marked route is served. The godoc states the order, and a test pins both orders |
| Second-factor gate cannot look up the realm user's MFA methods (the consumer's enrolment lookup fails or is not wired) | Accepted: the lookup is the consumer's port | 500 behind the gate's fixed text, not the challenge. The godoc says the gate looks the realm user up by its identifier |
| Clocks disagree (realm, session manager, chain, guards) | Accepted | Times follow whichever clock produced them, so `SignedInAgo` and recency are judged across clocks. The godoc says to share one fake clock |
| Role loader asked for a role the realm does not know | Handled, tested | `ErrPrivilegesNotFound`, so the authorizer refuses with 403 |
| Forgotten `As` in a multi-user realm | Accepted by design (D4) | The request runs as default or anonymous. The test's status assertion fails, so the mistake shows |
| Two user keys declared with the same `ID` | Accepted: one identity under two declarations is a legitimate test of role switching (same user, different active role) | Both keys sign in as that identifier, and anything keyed by the identifier (sessions, audit, recovery records) sees one user. Keys stay unique, and duplicate keys fail at construction |
| `NewRealm` given a typed-nil `testing.TB` | Accepted: the call still panics at construction, through the nil dereference rather than the test-only message | A panic before any realm exists |
| Mark header left on the request for the handler | Handled, tested | Removed before the handler, on all three adapters, with or without trusted proxies |
| An interceptor removes headers with a case-sensitive predicate behind trusted proxies | Accepted: the predicate is the caller's; the contract on `DelHeaders` says names are compared case-insensitively | The adapter may keep a header the wrapper hides from interceptors. The realm's own predicate compares case-insensitively |
| Removing a header on fiber reorders repeated lines of another header (fasthttp deletes by swapping with the last entry) | Accepted: the order cannot be kept through fasthttp's public API, and user agents send one `Cookie` line (RFC 6265) | Every value is left as received. Removing the realm's header or a forwarded header no longer parses, merges or unquotes `Cookie`. Repeated lines of another header may come out in a different order. The `DelHeaders` godoc says so |
| Interceptors read and remove headers on the trusted-proxy wrapper concurrently | Accepted: the wrapper is per request, and the chain calls interceptors one after another | Not supported, as for the adapters' own requests. The godoc says so |
| Request cannot remove headers (a consumer adapter without the optional `DelHeaders`) | Handled, tested | 500, selection-not-removable sentinel wrapping `ErrConfig`; the realm refuses rather than let the route read the mark |
| Parallel subtests share one realm | Handled, tested under `-race` | The declarations and marks are read-only after construction, and the closed flag is atomic. Per-request state lives on the request |
| Realm reaches a consumer's production code through their own import | Accepted, outside scrty's reach beyond D9 | Construction panics, because `testing.Testing()` is false |

## Risks / Trade-offs

- [The gin and fiber examples import `httpsectest` from the root module] → They compile in the
  workspace now. Outside it, `ginsec` and `fibersec` must require a root release that contains
  `httpsectest`, so the root module is tagged first, as `release-policy` already orders nested
  modules after the root.
- [A header-reading identity source exists in an importable package] → It cannot be built outside
  a test binary, its marks are unguessable and per realm, it closes when its test ends, and scrty
  never imports it from production code.
- [Tests pass with the realm while the real first factor is misconfigured] → This is a non-goal,
  stated in the godoc: the realm tests authorization and routes, not sign-in. First factors keep
  their own tests.
- [Per-request sessions differ from a long-lived production session] → They exist to reach a
  gate, not to complete it (non-goal). Multi-step flows are tested with real sign-ins.
- [Implicit per-user roles hide a role-name mistake] → Explicit `Role(...)` is available. An
  active role that is not among the user's roles fails at construction.

## Migration Plan

Additive. No existing API, schema or behaviour changes, so there is nothing to roll back beyond
removing the package. For applications moving from a per-chain mock-user option of the
established design:

- **The per-chain option** becomes a one-user realm, `NewRealm(t, User("u", opts...))`, plus
  `realm.Option()` on the chain.
- **Privileges** keep their shape (group, resource, privilege names), expressed with `Grants`.
- **Identifier and super-role options** map to `ID` and `SuperRole`.
- **Email has no counterpart.** `identity.Principal` carries no email, so the realm has nothing to
  set.
- **The context helper** for repository tests becomes `realm.Context(t, ctx, "u")`.
- **Per-case routers** can stay as they are (one realm per case), or move to one router per table
  with a user key per case.

The package godoc carries this mapping in scrty's own terms, without naming any predecessor API
(D12).

## Open Questions

- **The header name constant's spelling.** Deferrable: it is a named constant, overridable by
  option, and no other decision depends on it.

## References

### Researched (accessed 2026-11-30)

**D4 (both modes, anonymous override)**
- [Spring Security: Testing Method Security](https://docs.spring.io/spring-security/reference/servlet/test/method.html)
  documents `@WithMockUser` (one user for a whole test, default username `user`, authority
  `ROLE_USER`) and `@WithAnonymousUser`, which overrides a class-level mock user. This is the
  precedent for a default user plus an anonymous override.
- [Spring Security: Testing Authentication with MockMvc](https://docs.spring.io/spring-security/reference/servlet/test/mockmvc/authentication.html)
  documents per-request selection with `.with(user(...))`, `anonymous()` and a default request
  user. This is the precedent for offering per-chain and per-request selection side by side.

**D11 (DSL scope: no request or assertion layer)**
- [gavv/httpexpect](https://github.com/gavv/httpexpect): a maintained fluent HTTP testing library
  (2,724 stars, last push 2025-11-20; figures read 2026-11-30 from the GitHub API, and they drift).
  It is a tool consumers may already use, which the header-pair selection plugs into.
- [steinfletcher/apitest](https://github.com/steinfletcher/apitest): a maintained behavioural API
  testing library (850 stars, last push 2026-10-27; same date and caveat). It is another existing
  request and assertion DSL that scrty need not duplicate.

**D5 (mark carried in a header)**
- [gofiber/fiber v3.7.0, `App.Test`](https://pkg.go.dev/github.com/gofiber/fiber/v3@v3.7.0#App.Test).
  Its source, read from the module cache at the version scrty requires, serialises the request
  with `httputil.DumpRequest`, so Go context values do not reach the handler.

**D9 (production guards)**
- [Go `testing.Testing`](https://pkg.go.dev/testing#Testing) reports true only in a binary built
  by `go test`.

### Primary documentation

- [Go `testing.TB`](https://pkg.go.dev/testing#TB): carries an unexported method, but a struct
  that embeds a `testing.TB` value satisfies it, so requiring one is a hint and not a guard (D9).

### Project

Placement (D1), slot (D3), sessions (D7) and parity (D10) are reasoned from scrty's own settled
specs (`framework-adapters`, `http-security-chain`, `authorization`, `sessions`,
`csrf-protection`, `module-layout`), the package documentation of `httpsec`, `session` and
`authorize`, and the established design.

The revisions after the 2026-11-30 audit are reasoned from scrty's own code, read on that date:
- **D3's cool-down order**: `EnableRecoveryCooldown` registers at `After(OrderBearerToken)`, and
  slot-mates run in option order (`RegisterInterceptor`'s godoc).
- **D7's `SignedInAgo` and the dropped recovered state**: `Sessions.Create` sets `AuthenticatedAt`
  before its options run, and an existing session test pins that an option may move it back. The
  recency guard reads `AuthenticatedAt`. No chain code reads `RecoveredAt`.
- **D5's scope**: the endpoint slots below `OrderBearerToken`.
- **D9's `testing.TB` correction**: a scratch test, in which a struct embedding `testing.TB`
  satisfied the interface.
