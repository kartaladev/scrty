# Tasks

Every task is test-first. For each one:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Each task states how completion is verified.

**Scoped verification** follows `test-scope.md`. Nothing in the core module imports `httpsectest`,
so its dependents are the package itself and the `test` module's conformance runs (group 7). Each
group's scoped run is:

- `go test -race -count=1 ./httpsec/httpsectest/...`
- `go vet ./httpsec/httpsectest/...`
- `gofmt -l httpsec/httpsectest`

The full suite runs once, in group 8.

Every `Example` named below is a whole-file example (D12), executed by its `TestExample_*` runner.
`go test -run Example` matches both the example and its runner.

## 1. Realm declarations and role source (`httpsec/httpsectest`)

- [x] 1.1 `NewRealm(t, ...)` requires a `testing.TB` and panics when `testing.Testing()` is false,
  stating that the realm is test-only. Verify with two tests:
  - a test through an unexported seam for the predicate;
  - a test that `go build`s a tiny non-test program importing the package into `t.TempDir()`,
    runs it, and asserts a non-zero exit with the message. The program lives in a module of its own
    with a `replace` to the repository root. It is built with `GOWORK=off` and `GOFLAGS=-mod=mod`,
    using the module cache the test run already populated. When `go` is not on `PATH`, the test
    skips with a message saying why, and it never reaches the network (`GOPROXY=off`).
  (spec: "A realm can only be built inside a test binary")
- [x] 1.2 `User(key)` defaults: key as identifier, username and display name; first role active; no
  organization; user kind; no scopes; an implicit role granting nothing. Verify with a table test
  (`table-test` skill) reading the declared principal. (spec: "A realm user has documented
  defaults…", scenario "Defaults")
- [x] 1.3 Field options for identifier, display name, username, organization, active role,
  super-role flag, service kind and scopes. Verify with table cases for each, and the scenario
  "Overrides".
- [x] 1.4 `Role(name, Grants(...))`, `User(key, Grants(...))` with an implicit per-user role that
  cannot collide with a declared role's name, and `Roles(names...)`. The realm implements
  `identity.RoleLoader`; an unknown role returns `identity.ErrPrivilegesNotFound`. Verify with a
  table test of `LoadPrivileges` covering:
  - a shared role;
  - an implicit role;
  - a declared role named like an implicit one;
  - an unknown role.
  (spec: "The realm supplies the privileges its roles grant")
- [x] 1.5 Construction mistakes fail the building test, naming the cause:
  - duplicate user key;
  - duplicate role name;
  - active role not held;
  - `DefaultUser` naming an undeclared user.
  Verify each with a case run in a child test process, asserting it fails with the expected
  message. A child process is used because a real `FailNow` stops the goroutine, and that is what
  a consumer's test sees. A fake `testing.TB` (a struct embedding one) could be written, but its
  `Fatalf` does not stop the goroutine. (spec: "Realm configuration mistakes fail at
  construction")
- [x] 1.6 A realm whose building failed signs nobody in, even when the failure report did not stop
  the test (D9). `NewRealm` returns nil after every `Fatalf`, and a nil realm's `Option()` is
  refused by `httpsec.New` with an error wrapping `httpsec.ErrConfig`. Verify with a fake
  `testing.TB` that embeds the test's own and records `Fatalf` without stopping: `NewRealm` with a
  duplicate key returns nil, and `httpsec.New(nilRealm.Option())` fails with `ErrConfig`. (spec:
  "A realm whose building failed signs nobody in")
- [x] 1.7 `WithClock(clock.Clock)` sets the realm clock, `clock.System()` by default. It governs
  only the `Authentication.Time` the realm publishes (D8). Verify with a table test: a fixed test
  clock's time is the published time, and with no `WithClock` the time falls between readings of
  the system clock taken before and after. (spec: "A realm user can be published on a plain
  context", scenario "Consumer's clock sets the authentication time")
- [x] 1.8 Write the package godoc:
  - the test-only rule;
  - the D11 vocabulary;
  - the clock and session-manager rules of D8: the realm, session manager, chain and guards each
    read a clock, and a test that controls time gives all four one fake clock, and the realm and
    chain share one session manager;
  - `realm.Option()` comes before `EnableRecoveryCooldown` (D3);
  - the realm judges only requests that reach it: endpoints before its slot ignore the mark (D5);
  - that the realm tests authorization, not sign-in;
  - the three sections D12 names: wiring, mistakes and what a test sees, and migrating from a
    per-chain mock-user option, in scrty's terms only.
  Add `ExampleNewRealm`. Verify with `go doc ./httpsec/httpsectest` showing every section, and
  `go test -run Example ./httpsec/httpsectest`.
## 2. Chain option and the one-user mode

- [x] 2.1 `realm.Option()` registers the realm interceptor at `After(OrderBearerToken)` and
  publishes the default user with `Exchange.PublishSession(auth, nil)`, so `Exchange.Authentication`
  is set as the built-in first factors set it (D3, D7). Verify with net/http tests against a chain
  using `authorize.NewPrivilegeAuthorizer(realm)` and a privilege guard:
  - the privileged user reaches the route as the caller;
  - a user without the privilege gets 403;
  - with logout enabled, a sessionless realm user's logout is not refused with
    `ErrAuthenticationRequired`, which shows `Exchange.Authentication` was set.
  (spec: "A realm user is signed in to the consumer's own chain", both scenarios)
- [x] 2.2 Selection rule without a mark:
  - a one-user realm signs its user in;
  - several users with no default leave the request anonymous (401 on a route requiring a
    caller);
  - `DefaultUser` picks one.
  Verify with a table test of the three scenarios of "A realm with one user signs that user in by
  default".
- [x] 2.3 A caller already published by a real first factor is left unchanged when no mark is
  present. Verify with a chain enabling bearer tokens and a one-user realm: a valid token for
  another user reaches the route as the token's user. (spec: "A real credential takes precedence
  over the default user")
- [x] 2.4 The realm closes on `t.Cleanup`. After that, every request reaching it is refused with an
  exported closed-realm sentinel wrapping `httpsec.ErrConfig`, answered 500. Verify with a test
  whose subtest builds the realm and a parent that sends a request after the subtest ends,
  asserting 500, `errors.Is` on the sentinel, and that the route did not run. (spec: "A realm closes
  when its test ends")
- [x] 2.5 Add an `Example` of the one-user mode (the migration shape from a per-chain mock user).
  It asserts 200 for a plain request and 401 for the same request through `realm.Anonymous`; the
  `Anonymous` half lands with 3.1. Verify with `go test -run Example ./httpsec/httpsectest`.

- [x] 2.6 Add `Example_roles`. It declares shared roles; a user holding two roles with the
  non-granting one active, who gets 403; a super-role user; and a service caller with scopes. It
  asserts each status (D12: no `// Output:` block). Verify with `go test -run Example_roles ./httpsec/httpsectest`.
## 3. Per-request selection

- [x] 3.1 `realm.As(t, key, req)`, `realm.Anonymous(t, req)`,
  `realm.SelectionHeader(t, key)` and `realm.AnonymousHeader(t)`. Each mark is a per-realm
  `crypto/rand` value issued per user and one for anonymous, never the key. Verify with tests for
  "Two requests, two users, one chain" and "Anonymous overrides the default user", and a test that
  `req.Header.Set(realm.SelectionHeader(t, k))` selects the same user as `As`.
- [x] 3.2 A mark the realm did not issue is refused with an exported unknown-selection sentinel
  wrapping `httpsec.ErrConfig` (500). Verify with a table test:
  - another realm's mark for the same key;
  - the header set to a declared key;
  - an empty value;
  - a malformed value.
  Each asserts 500, the sentinel, and that the route did not run. (spec: "A selection the realm did
  not issue is refused")
- [x] 3.3 A mark on a request that already carries a caller when the realm runs is refused with an
  exported identity-conflict sentinel wrapping `httpsec.ErrConfig` (500). The error text says the
  request already carried a caller, without naming a first factor (D5). Verify with a table test:
  - a bearer-token chain, and a request carrying a valid token plus a user mark;
  - the same, plus an anonymous mark;
  - a request built on a context from `realm.Context` that also carries a user mark;
  - a request behind a consumer interceptor that set only `Exchange.Authentication`, plus a user
    mark (the shared caller-present rule of D6).
  (spec: "A selection on a request a real credential authenticated is refused")
- [x] 3.4 A mark sent to a chain endpoint before the realm's slot is ignored, not refused (D5
  scope). Verify with a chain enabling form login and a closed realm. A sign-in request carrying a
  forged mark is answered by the sign-in endpoint by its own credentials, not with a realm
  sentinel. (spec: "A selection the realm did not issue is refused", the scope sentence)
- [x] 3.5 Forward the optional `DelHeaders` method through the trusted-proxy request wrapper
  (`resolvedRequest` in `httpsec/client.go`). With `EnableTrustedProxies`, an interceptor can
  then still remove a header from the request the framework hands on, and the wrapper's own
  `Header`/`HeaderValues` stop returning a header that was removed. Verify with a net/http test
  on a chain enabling trusted proxies, where a consumer interceptor removes a header and the route
  cannot read it. It fails before the change, because the wrapper hides `DelHeaders`. Also run the
  existing `httpsec`, `ginsec` and `fibersec` proxy tests.
- [x] 3.6 Remove the mark header before the route runs. `WithHeader(name)` replaces the default
  header name, which is an exported constant. When the request cannot remove headers (a consumer
  adapter without `DelHeaders`), the realm refuses a marked request with the unknown-selection
  sentinel's sibling, `ErrSelectionNotRemovable` (wrapping `httpsec.ErrConfig`, 500), rather than
  let the route read the mark. Verify with:
  - a route asserting the header is absent, with and without trusted proxies;
  - a renamed-header realm that selects through the custom header and ignores the default;
  - a request wrapper lacking `DelHeaders` that gets the 500.
  (specs: "The selection is removed before the route", "The selection header name is replaceable")
- [x] 3.7 Selecting an undeclared key with `As`, `SelectionHeader` or `Context` fails the calling
  test, not its parent, naming the key. Verify with a child test process whose subtest makes the
  bad selection, asserting the subtest fails with the key in its output. (spec: "Selecting an
  undeclared user fails the calling test")
- [x] 3.8 Concurrent selections. Verify with a `-race` test sending many concurrent requests with
  different marks to one chain, each route invocation asserting the caller its request selected.
  (scenario "Concurrent selections do not leak")
- [x] 3.9 Refusal logging. Verify with a test capturing the chain's logger on each realm refusal
  (unknown selection, conflict, closed realm), asserting that neither the mark value nor a user key
  appears.
- [x] 3.10 Add an `Example` of a table test selecting a user per case on one router. Verify with
  `go test -run Example ./httpsec/httpsectest`.

- [x] 3.11 Add `Example_anyClient`. A real `httptest.Server` with an `http.Client` carries
  `req.Header.Set(realm.SelectionHeader(t, key))` and `realm.AnonymousHeader(t)`, and the example
  asserts the statuses (D12: no `// Output:` block). Verify with `go test -run Example_anyClient ./httpsec/httpsectest`.
- [x] 3.12 Add `Example_realCredential`. A valid bearer token wins over the default user, and a
  token sent together with `As` is refused with `ErrIdentityConflict`. Verify with
  `go test -run Example_realCredential ./httpsec/httpsectest`.
## 4. Opt-in session states

- [x] 4.1 Add `WithSessions(*session.Sessions)` and the user options `SignedInAgo(d)`,
  `PendingSecondFactor()` and `PendingPasswordChange()` (D7). Construction fails the test when:
  - a session option is declared without a session manager;
  - both pending states are declared on one user;
  - any session option is given twice;
  - `SignedInAgo` is given a negative duration.
  Verify with child-process cases as in 1.5. (spec: "Realm configuration mistakes fail at
  construction", scenario "Session state without a session manager")
- [x] 4.2 Per request, create the session through `Sessions.Create` with one `session.CreateOption`.
  It sets the pending state and moves `AuthenticatedAt` back by the `SignedInAgo` duration. The
  realm then `Load`s the session and publishes it with `Exchange.PublishSession`. Verify with:
  - a second-factor gate refusing with its challenge;
  - a password-change gate refusing with its challenge;
  - a sessionless user passing both gates;
  - a `SignedInAgo(0)` user passing both gates with a session on the request;
  - a stored session whose `AuthenticatedAt` is the manager clock's now less the declared duration.
  Each runs on a `session.MemoryStore`. (specs: "A realm user has no session by default", "A realm
  user can opt into a session state")
- [x] 4.3 Recency through `SignedInAgo`. Verify with a table test on one chain whose session
  manager, chain and guards share one fixed test clock, with a 15-minute recency window:
  - `SignedInAgo(time.Minute)` reaches the route;
  - `SignedInAgo(time.Hour)` is refused with `*httpsec.ReauthenticationRequiredError` and the
    route does not run;
  - a sessionless user is refused the same way.
  Repeat the one-minute user's request after advancing the clock past the window, and assert it is
  still served. That pins that each request makes a fresh session at the declared distance.
  (spec: "A realm user can be declared signed in a given time ago", both scenarios)
- [x] 4.4 Recovery cool-down order (D3). Verify with a table test using
  `recovery.NewMemoryRecordStore`, a recovery completion recorded for the realm user just now, and
  `EnableRecoveryCooldown` on the route, for a `SignedInAgo(0)` user:
  - `realm.Option()` given before the cool-down's option: 403 matching `recovery.ErrCooldown`;
  - given after it: the route is served.
  The second case pins the documented limit. Document the order on `Option`. (spec: "The recovery
  cool-down judges a realm session when the realm is given first")
- [x] 4.5 Propagate a session store failure. Verify with a mockgen `session.Store` (`use-mockgen`
  skill) failing on create and on load: the request is refused as the chain refuses a failing port,
  and the route does not run. (scenario "Session store failure")
- [x] 4.6 Add `Example_recency`. Two users are declared with `SignedInAgo(time.Minute)` and
  `SignedInAgo(time.Hour)`. The session manager, chain and guards share one clock. The first user
  is served and the second is refused by the recency guard. Document the D8 clock rule on
  `WithClock` and `SignedInAgo`, and the shared-manager rule on `WithSessions`. Verify with
  `go test -run Example_recency ./httpsec/httpsectest` and `go doc`.

- [x] 4.7 Add `Example_sessionGates`. With `WithSessions`, users with a pending second factor and a
  pending password change each get their gate's challenge, and a plain user is served. Verify
  with `go test -run Example_sessionGates ./httpsec/httpsectest`.
## 5. Context helper

- [x] 5.1 `realm.Context(t, ctx, key)` publishes the user and an `authenticate.Authentication`
  through `httpsec.WithCaller`. It derives from `ctx`, keeping its values and cancellation, and
  takes the authentication time from the realm clock. Verify with a table test asserting
  `identity.PrincipalFromContext` and `authenticate.AuthenticationFromContext` agree, a parent
  value survives, and parent cancellation propagates. (spec: "A realm user can be published on a
  plain context")
- [x] 5.2 Add an `Example` of a repository-style test reading the acting user from the context.
  Verify with `go test -run Example ./httpsec/httpsectest`.

## 6. Production-import guard

- [x] 6.1 Extend `layout_guard_test.go` so that no non-test file in any scrty module other than
  the `test` module imports `httpsec/httpsectest`, naming the file on failure. The `test` module is
  exempt: no other module requires it, and its conformance suite imports the package (7.1). Pin
  both with a table test over a temporary tree: a violating file is named, and a non-test file
  under `test/` passes. Verify the red step with a temporary non-test
  file importing the package, observing the failure naming it, then remove the file and observe
  green. Run `go test -run 'Layout' -count=1 .`. (spec: "No scrty production code imports the test
  support")

## 7. Adapter parity (conformance suite, `test` module)

- [x] 7.1 Add realm scenarios to `test/httpsecconformance`:
  - default user;
  - selected user;
  - anonymous selection;
  - unknown selection;
  - identity conflict;
  - closed realm;
  - privilege refusal (403);
  - second-factor gate refusal.
  Selections are carried through `SelectionHeader` in the scenario's request description. Verify
  by running them through net/http, gin and fiber with
  `cd test && go test -race -count=1 -run 'Conformance|Realm' .`, and by checking the fiber run
  selects the named user. (spec: "Every adapter produces the same realm outcome", both scenarios)
- [x] 7.2 Run route-side header removal on gin and fiber. Verify with conformance scenarios whose
  route asserts the mark header is absent on all three adapters. (scenario "Route sees no
  selection")

- [x] 7.3 Add `Example_realm` in `httpsec/ginsec` (test file). It wires `ginsec.Middleware`, the
  realm and `ginsec.NewGuards`, and runs a three-user per-request table on one engine. Verify with
  `cd httpsec/ginsec && go test -run Example_realm -count=1 .`.
- [x] 7.4 Add `Example_realm` in `httpsec/fibersec` (test file). It wires `fibersec.Middleware`,
  `fibersec.ErrorHandler`, the realm and `fibersec.NewGuards`, and runs the same table through
  `App.Test`. Verify with `cd httpsec/fibersec && go test -run Example_realm -count=1 .`.
## 8. Final gate

- [x] 8.1 Run the full suite once after the last code edit: `make check` and `make spec-check`.
  Verify by reading the output in the main session: every gate is green, and the full output is
  read after the last edit.
- [x] 8.2 Run one whole-branch review against every requirement of the `http-test-support` spec
  and decisions D1 to D11. Verify that the review is clean or that every finding is resolved, then
  rerun 8.1 if any code changed.

## Workflow follow-up

- Archive the change after the review requirements are satisfied, and verify the archived spec.
