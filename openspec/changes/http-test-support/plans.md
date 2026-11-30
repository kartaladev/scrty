# HTTP Test Support Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use
> checkbox (`- [ ]`) syntax for tracking. Tick boxes in `tasks.md` only from the main session.

**Goal:** Ship `httpsec/httpsectest`, a test-only realm that declares users and roles and signs
them in to a consumer's own `httpsec.Chain`, either one per chain or chosen per request. It
behaves identically on net/http, gin and fiber.

**Architecture:**
- **The interceptor.** One interceptor, registered at `httpsec.After(httpsec.OrderBearerToken)`,
  publishes a realm user through `Exchange.PublishSession`. It uses a nil session by default, and
  a session created through the consumer's `*session.Sessions` when the user declares one
  (`SignedInAgo`, `PendingSecondFactor`, `PendingPasswordChange`).
- **Selection.** Per-request selection is an unguessable per-realm token in one header. The
  interceptor removes that header before the route runs.
- **Roles.** The realm is the `identity.RoleLoader` the consumer's real
  `authorize.PrivilegeAuthorizer` loads through.
- **Parity.** All three adapters run the same chain, so parity comes from the shared conformance
  suite, not from per-framework code.

**Tech Stack:** Go 1.27, standard library (`testing`, `crypto/rand`, `net/http`), scrty `httpsec`,
`identity`, `authenticate`, `authorize`, `session`, `recovery` (tests only), `pkg/clock`,
`pkg/id`; mockgen (`--typed`) for `session.Store` and `identity.RoleLoader` in tests.

**Spec:** `openspec/changes/http-test-support/specs/http-test-support/spec.md`, with `design.md`
(decisions D1–D12, failure modes) and `tasks.md` in the same directory. Every task below names
the `tasks.md` items it implements; nothing here goes beyond them.

## Global Constraints

- **Module and dependencies.** The package lives at `github.com/kartaladev/scrty/httpsec/httpsectest`
  in the **core module**. Its non-test files import no testify, `go.uber.org/mock`,
  testcontainers or clockwork, and nothing outside the core module.
- **Naming.** No exported type whose name begins with `Mock`.
- **Test style.** Table tests follow the `table-test` skill: an `assert` closure, a `ctx`
  modifier, and `t.Context()`. Mocks follow `use-mockgen`, kept in `_test.go` files.
- **Errors.** Every refusal sentinel wraps `httpsec.ErrConfig`, so the chain answers 500. No log
  line or error text contains a selection token or a user key.
- **Fail closed after a failure report** (D9). `NewRealm`, `As`, `Anonymous`, `SelectionHeader`,
  `AnonymousHeader` and `Context` return immediately after every `t.Fatalf`. `NewRealm` returns
  nil. The selection methods return the request, context or header pair unchanged and empty.
- **Test-first** (`golang-tdd.md`). Each red step is a focused `go test -run '<Name>' -count=1`
  whose failure output shows the missing behaviour, not a compile error. A dispatch reports the
  red output it saw.
- **No git commands that discard work** (`checkout --`, `restore`, `reset --hard`, `stash`,
  `clean`). Agents do not commit. The main session commits after each lane's verification and
  review.
- **No citing or copying** the established design's code, names or paths
  (`legacy-reference.md`).
- **Defensive coding** (`defensive-coding.md`) binds every dispatch. Each failure mode in
  `design.md` ends handled-and-tested, or accepted as the design states.

## Review Focus

Inputs the spec implies but no tasks.md item names on its own. Each is pinned by a test in the
task that owns it:

1. **The header sent more than once** (two values). A reasonable expectation is that it's refused
   as an unknown selection, never resolved to the first value. Owner: Task A3a.
2. **`As` reusing the caller's request.** `As` must not mutate the request it is given (a reused
   request in a table must not keep an earlier case's mark). It returns a clone. Owner: Task A3a.
3. **A realm whose only entries are roles** (zero users). A reasonable expectation is a valid realm
   with no default, every unmarked request anonymous, and no panic. Owner: Task A1.
4. **Header-name case.** A selection sent as `scrty-test-identity` (lower case) still selects on
   net/http, gin and fiber. Owner: Task D. Coverage reaches as far as the frameworks'
   canonicalisation: net/http, gin and fiber (fasthttp) canonicalise a name before the chain reads
   it, so the conformance row proves the selection survives that step. A hand-built
   non-canonical key does not select, which is accepted in `design.md`. The realm's own tests pin
   that the route never reads such a key.
5. **Closing races a request.** A request in flight while the test's cleanup runs either completes
   as the user or is refused as closed, never a data race. Owner: Task A2 (`-race`).

---

## File Structure

All paths are under `httpsec/httpsectest/` unless shown otherwise.

| File | Responsibility | Lane |
|---|---|---|
| `doc.go` | package godoc: D12's sections, the D8 clock rule, the D3 cool-down order, the D5 scope | A1 |
| `guard.go` | `inTestBinary` seam over `testing.Testing` | A1 |
| `realm.go` | `Realm`, `NewRealm`, `Entry`, realm-level entries, validation, user lookup, the unexported `clock` field | A1 (A2 and A4 extend) |
| `user.go` | `User`, `Role`, `Grants`, `Roles`, `ActiveRole` and the field options | A1 (A4 adds session options) |
| `roles.go` | `(*Realm).LoadPrivileges` | A1 |
| `clock.go` | `WithClock` | A5 |
| `errors.go` | `ErrRealmClosed`, `ErrUnknownSelection`, `ErrIdentityConflict`, `ErrSelectionNotRemovable` | A2 (A3a adds) |
| `interceptor.go` | `(*Realm).Option`, the interceptor | A2 (A3a and A4 extend) |
| `selection.go` | `DefaultHeader`, `WithHeader`, `As`, `Anonymous`, `SelectionHeader`, `AnonymousHeader`, token issuance | A3a |
| `sessions.go` | `WithSessions`, `SignedInAgo`, `PendingSecondFactor`, `PendingPasswordChange`, session creation | A4 |
| `context.go` | `(*Realm).Context` | A5 |
| `helpers_test.go` | `runChild`, `recordingTB`, `serve`, a privilege-guarded test router | A1 (others add) |
| `*_test.go`, `example_*_test.go` | per lane | owning lane |
| `httpsec/client.go`, `httpsec/client_delheaders_test.go` | `resolvedRequest.DelHeaders` | C |
| `layout_guard_test.go` (repository root) | production-import ban | B |
| `test/httpsecconformance/realm_scenarios.go`, plus the three runners in `test/` | parity | D |
| `httpsec/ginsec/example_realm_test.go`, `httpsec/fibersec/example_realm_test.go` | framework examples | E |

## Lanes, dispatch order and models

```
wave 1:  A1 (1.1-1.6 part, 1.8, Sonnet)   C (3.5, Sonnet)
wave 2:  A2 (1.6 part, 2.1-2.6, Opus)   A5 (1.7, 5.1-5.2, Sonnet)   B (6.1, Sonnet)   [after A1]
wave 3:  A3a (3.1-3.4, 3.6, Opus)                                                 [after A2, A5 and C]
wave 4:  A3b (3.7-3.12, Sonnet)  A4 (4.1-4.7, Opus)  E (7.3-7.4, Sonnet)          [after A3a]
wave 5:  D (7.1-7.2, Sonnet)                                                      [after A3b, A4, C]
final:   8.1 main session; 8.2 whole-branch review (Opus)
```

A3a waits for A5 because task 3.3's third case builds its request on `realm.Context`.

**Model choice:**
- **Opus** for A2, A3a and A4: refusal and precedence logic written for the first time, header
  trust, gate and slot ordering, where a mistake can pass the tests and still be wrong. Their
  reviewers are Opus.
- **Sonnet** for the others: the plan fixes their signatures and tests. Their reviewers are
  Sonnet. Lane E's examples could be written by Haiku from the D12 table, but Haiku never writes
  code under `subagent-delegation.md`, so E is Sonnet.

**File ownership:**
- A3b owns only test and example files. A production fix it finds is reported, not made, so it
  can run beside A4.
- A5 owns `clock.go`, `context.go` and their tests. It reads `realm.go` through A1's `lookup` and
  sets A1's unexported `clock` field from `WithClock`.

**Scoped verification:**
- **Lanes A and B**, run at the repository root:
  ```sh
  go test -race -count=1 ./httpsec/httpsectest/...
  go vet ./httpsec/httpsectest/...
  test -z "$(gofmt -l httpsec/httpsectest)"
  ```
  Lane B adds `go test -count=1 -run 'Layout' .`.
- **Lane C** changes `httpsec`, so it runs every dependent:
  ```sh
  go test -race -count=1 ./httpsec/...
  go vet ./httpsec/
  test -z "$(gofmt -l httpsec)"
  (cd httpsec/ginsec && go test -race -count=1 ./...)
  (cd httpsec/fibersec && go test -race -count=1 ./...)
  (cd httpsec/prblmsec && go test -race -count=1 ./...)
  (cd test && go test -race -count=1 ./...)
  ```
- **Lane E** (example files only):
  ```sh
  (cd httpsec/ginsec && go test -race -count=1 -run 'Example_realm' . && go vet .)
  (cd httpsec/fibersec && go test -race -count=1 -run 'Example_realm' . && go vet .)
  ```
- **Lane D**:
  ```sh
  (cd test && go test -race -count=1 ./httpsecconformance/... && go test -race -count=1 -run 'Conformance' .)
  ```

---

### Task A1: Realm declarations and role source (tasks 1.1–1.5, 1.6 construction part, 1.8)

**Files:**
- Create: `doc.go`, `guard.go`, `realm.go`, `user.go`, `roles.go`
- Create tests: `realm_test.go`, `roles_test.go`, `guard_internal_test.go`, `helpers_test.go`,
  `example_declare_test.go`, `examples_run_test.go`

**Interfaces (produces):**

```go
func NewRealm(t testing.TB, entries ...Entry) *Realm // nil after any reported failure
type Entry interface{ applyRealm(*realmConfig) error }
type UserOption interface{ applyUser(*userConfig) error }
type RoleOption interface{ applyRole(*roleConfig) error }

func User(key string, opts ...UserOption) Entry
func Role(name string, opts ...RoleOption) Entry
func DefaultUser(key string) Entry

// Grants satisfies both UserOption and RoleOption.
func Grants(group, resource string, privileges ...string) GrantOption
func Roles(names ...string) UserOption
func ActiveRole(name string) UserOption
func ID(id identity.UserID) UserOption
func DisplayName(name string) UserOption
func Username(name string) UserOption
func Organization(org *identity.Organization) UserOption
func SuperRole() UserOption
func Service() UserOption
func Scopes(scopes ...string) UserOption

func (r *Realm) LoadPrivileges(ctx context.Context, role string) ([]*identity.ResourcePrivileges, error)

// unexported, consumed by A2, A3a, A4, A5:
// realmConfig and Realm carry `clock clock.Clock`, defaulting to clock.System(); A5's WithClock sets it.
func (r *Realm) lookup(t testing.TB, key string) *declaredUser // t.Helper(); t.Fatalf naming the key when undeclared, then returns nil
func (d *declaredUser) principal() *identity.Principal          // a fresh copy each call; never shares slices
var inTestBinary = testing.Testing                             // guard.go seam

// helpers_test.go:
func runChild(t *testing.T, testName string) (output string, failed bool)
// Re-execs os.Args[0] with -test.run=^testName$ and HTTPSECTEST_CHILD=1.
// A child test calls `if os.Getenv("HTTPSECTEST_CHILD") == "" { t.Skip() }`.
type recordingTB struct{ testing.TB; failures []string }
// Embeds the running test; Helper is a no-op; Fatalf/Errorf append the message and do not stop.
```

**Pinned values:**
- The implicit role of user `k` is named `"httpsectest:user:" + k`. A `Role` whose name starts
  with `"httpsectest:"` is a construction failure, which guarantees no collision.
- The privilege order inside `Grants` is kept as given.

- [ ] **Step 1 (1.1):** Write `TestNewRealm_RefusesOutsideTestBinary` (internal; sets
  `inTestBinary = func() bool { return false }` and restores it with `t.Cleanup`). It asserts a
  panic whose message contains `"test-only"`. Write `TestNewRealm_PanicsInBuiltBinary`:
  - It writes a program into `t.TempDir()`, in a module of its own: a `go.mod` whose `replace`
    points the root module at the repository path, and a `main.go` calling
    `httpsectest.NewRealm(nil, httpsectest.User("u"))`.
  - It builds with `GOWORK=off GOFLAGS=-mod=mod GOPROXY=off`, so only the module cache the test
    run already filled is used, and the network is never reached.
  - It skips with a message saying why when `go` is not on `PATH` (`exec.LookPath`).
  - It executes the binary and asserts a non-zero exit and `"test-only"` on stderr.
- [ ] **Step 2:** Run `go test -run 'TestNewRealm_' -count=1 ./httpsec/httpsectest/`. Expected:
  FAIL. The panic is missing, or the binary exits 0.
- [ ] **Step 3:** Implement the guard. Panic when `t == nil` or `!inTestBinary()`.
- [ ] **Step 4 (1.2, 1.3):** Write `TestUser_Fields`, a table test whose `assert` closure reads
  `realm.lookup(t, key).principal()`.
  - Case "defaults": `User("u")` gives `ID=="u"`, `Username=="u"`, `Name=="u"`,
    `Organization==nil`, `Kind==identity.KindUser`, `len(Scopes)==0`, and an active role named
    `"httpsectest:user:u"`.
  - Then one case per field option, including `Roles("a","b")` with `ActiveRole("b")`, which
    gives `ActiveRole.Name=="b"`, and `SuperRole()`, which gives `ActiveRole.SuperRole`.
  - Add the Review Focus case "roles only": `NewRealm(t, Role("r"))` builds without failing.
- [ ] **Step 5 (1.4):** Write `TestRealm_LoadPrivileges`, a table test.
  - A shared role returns its `Grants` as `[]*identity.ResourcePrivileges{{Group, Resource,
    Privileges: [{Name}]...}}`.
  - An implicit role returns the user's inline `Grants`.
  - A declared role named like an implicit one (`"httpsectest:user:u"`) fails construction with
    `"reserved"` (asserted in step 6).
  - An unknown role returns an error satisfying `errors.Is(err, identity.ErrPrivilegesNotFound)`.
  - A user with no grants: `LoadPrivileges` of its implicit role returns `ErrPrivilegesNotFound`,
    so every check refuses it.
  - Mutating a returned slice does not change the next result.
- [ ] **Step 6 (1.5):** Write `TestNewRealm_ConstructionFailures`. Each child test is run through
  `runChild`, because a real `FailNow` stops the goroutine, and that is what a consumer's test
  sees. Assert `failed` and a message substring:
  - duplicate user key: `"duplicate user"` plus the key;
  - duplicate role: `"duplicate role"`;
  - `ActiveRole` not held: `"active role"`;
  - `DefaultUser` undeclared: `"default user"`;
  - a role named `"httpsectest:x"`: `"reserved"`;
  - `Roles` naming an undeclared role: `"undeclared role"`.
- [ ] **Step 7 (1.6, construction part):** Write `TestNewRealm_ReturnsNilAfterFailure`. With
  `tb := &recordingTB{TB: t}`, `NewRealm(tb, User("u"), User("u"))` returns nil, and
  `tb.failures` holds one message containing `"duplicate user"`. A second case: `lookup(tb,
  "ghost")` on a valid realm returns nil and records `"ghost"`.
- [ ] **Step 8:** Run the red steps for steps 4–7. Expected: FAIL on the assertions.
- [ ] **Step 9:** Implement `realm.go`, `user.go` and `roles.go`. Option errors are collected and
  reported through one `t.Fatalf` at the end of `NewRealm`, listing every mistake, followed by
  `return nil`. The declarations are immutable after `NewRealm` returns.
- [ ] **Step 10 (1.8):** Write `doc.go` with:
  - the test-only rule, and that a `testing.TB` is not the guard, `testing.Testing()` is (D9);
  - the D11 vocabulary;
  - the D8 clock rule: the realm, session manager, chain and guards each read a clock, so a test
    that controls time gives all four one fake clock; and the realm and chain share one session
    manager;
  - `realm.Option()` comes before `EnableRecoveryCooldown` (D3);
  - the realm judges only requests that reach it, so endpoints before its slot ignore the mark
    (D5);
  - the realm tests authorization, not sign-in;
  - D12's three sections:
    - **Wiring**;
    - **Mistakes and what a test sees**, with every row D12 lists, including a failing MFA method
      lookup giving 500 and the realm given after the cool-down;
    - **Migrating from a per-chain mock-user option**, in scrty's terms only, with no predecessor
      API names (`legacy-reference.md`).

  Then write the whole-file example `example_declare_test.go` (D12): `ExampleNewRealm` plus a
  helper `declare(t)` that builds the D11 realm and asserts `LoadPrivileges("auditor")`. Create
  `examples_run_test.go` with `TestExample_declare`. Verify `go doc ./httpsec/httpsectest` shows
  every section.
- [ ] **Step 11:** Run lane A's scoped verification. Expected: all PASS, vet clean, gofmt empty.

### Task C: Header removal through the trusted-proxy wrapper (task 3.5)

**Files:**
- Modify: `httpsec/client.go` (`resolvedRequest`)
- Create: `httpsec/client_delheaders_test.go`

**Interfaces (produces):** `(*resolvedRequest).DelHeaders(match func(name string) bool)`
- It forwards to the wrapped request when that request implements `headerRemover`.
- It also records the removed names, so the wrapper's `Header` and `HeaderValues` return nothing
  for them.
- When the wrapped request cannot remove headers, it does nothing. An interceptor that needs the
  guarantee checks for `headerRemover` on `ex.Request` itself (A3a does).

- [ ] **Step 1:** Write `TestTrustedProxies_InterceptorCanRemoveHeader`. The chain uses
  `EnableTrustedProxies` with a loopback peer trusted, plus a consumer interceptor at
  `OrderBearerToken` that type-asserts `ex.Request` to `interface{ DelHeaders(func(string) bool) }`
  and removes `"X-Probe"`. The route records `r.Header.Get("X-Probe")`. Assert that the assertion
  succeeded and that the route read `""`.
- [ ] **Step 2:** Run `go test -run 'TestTrustedProxies_InterceptorCanRemoveHeader' -count=1 ./httpsec/`.
  Expected: FAIL, because the type assertion fails (the wrapper hides `DelHeaders`).
- [ ] **Step 3:** Implement `DelHeaders` on `resolvedRequest` as described above.
- [ ] **Step 4:** Add a case: after removal, an inner interceptor's `ex.Request.Header("X-Probe")`
  returns `""`.
- [ ] **Step 5:** Run lane C's scoped verification. Expected: all PASS.

### Task A2: Chain option and the one-user mode (tasks 1.6 chain part, 2.1–2.6)

**Interfaces:**
- **Consumes:** A1.
- **Produces:**

```go
func (r *Realm) Option() httpsec.Option
// r != nil: RegisterInterceptor(interceptor, httpsec.After(httpsec.OrderBearerToken))
// r == nil: RegisterInterceptor(nil, httpsec.After(httpsec.OrderBearerToken)), which httpsec.New refuses with ErrConfig
var ErrRealmClosed = fmt.Errorf("httpsectest: realm used after its test ended: %w", httpsec.ErrConfig)
// unexported, extended by A3a and A4:
func (r *Realm) publish(ex *httpsec.Exchange, u *declaredUser) error
// builds &authenticate.Authentication{ID: id generator (id.NewV7Generator()), Principal: u.principal(), Time: r.clock.Now()}
// and calls ex.PublishSession(auth, nil), which sets Exchange.Authentication as the built-ins do
```

**Interceptor order (A2 part):**
1. Closed: return `ErrRealmClosed`.
2. A caller already on `ex.Context()` (`identity.PrincipalFromContext`): `next`.
3. A default user: `publish`, then `next`.
4. Otherwise: `next`, leaving the request anonymous.

Closing is an `atomic.Bool` set in `t.Cleanup`.

- [ ] **Step 1 (1.6, chain part):** Write `TestRealm_NilRealmOptionRefused`: `var r *Realm`;
  `httpsec.New(r.Option())` returns an error satisfying `errors.Is(err, httpsec.ErrConfig)`.
- [ ] **Step 2 (2.1):** Add to `helpers_test.go`
  `newGuardedRouter(t, realm, opts ...httpsec.Option) (http.Handler, *routeProbe)`. It builds
  `authorize.NewPrivilegeAuthorizer(realm)`, the chain with `realm.Option()` and
  `httpsec.EnableAuthorization(az)`, and one route guarded by READ on `master/vessels` through
  `httpsec.NewGuards`. `routeProbe` records whether the route ran and the principal it saw. Write
  `TestRealm_SignsInDefaultUser`, a table test:
  - privileged: 200, `probe.principal.ID=="reader"`;
  - unprivileged: 403, and the route did not run;
  - consumer's own role source: the authorizer is built over a typed mockgen
    `identity.RoleLoader` (`use-mockgen`), not the realm. The mock expects `LoadPrivileges` for the
    user's active role name and grants READ, giving 200. This proves the realm supplied only the
    caller (spec: "Consumer uses their own role source");
  - logout: a chain that also enables logout, and a sessionless one-user realm. A `POST` to the
    logout path is not refused with `httpsec.ErrAuthenticationRequired`, which shows
    `Exchange.Authentication` was set.
- [ ] **Step 3 (2.2):** Write `TestRealm_SelectionWithoutMark`, a table test:
  - one user: signed in;
  - two users, no default: 401;
  - `DefaultUser("b")`: signed in as `b`.
- [ ] **Step 4 (2.3):** Write `TestRealm_RealCredentialWins`. The chain enables bearer tokens with
  a real verifier, built as the existing `httpsec` bearer tests build one, but only through the
  package's exported API. A valid token for `"alice"` plus a one-user realm `"u"` gives a route
  principal `"alice"`.
- [ ] **Step 5 (2.4):** Write `TestRealm_ClosedAfterTest`. A subtest builds the realm and router
  and stores them. After `t.Run` returns, the parent sends a request and asserts:
  - 500;
  - the chain's surfaced error matches `errors.Is(err, httpsectest.ErrRealmClosed)`, read through
    an error-capturing `httpsec` option the existing tests use;
  - the route did not run.
  Add the Review Focus case: 50 goroutines serve requests while the subtest's cleanup runs, under
  `-race`, and every response is 200 or 500.
- [ ] **Step 6:** Run red for steps 1–5: `go test -run 'TestRealm_' -count=1 ./httpsec/httpsectest/`.
  Expected: FAIL on the status and error assertions.
- [ ] **Step 7:** Implement `Option`, the interceptor, `publish` and `ErrRealmClosed`. Document on
  `Option` that it comes before `EnableRecoveryCooldown` (D3).
- [ ] **Step 8 (2.5):** Write the whole-file example `example_one_user_test.go` (D12):
  - `func Example_oneUserPerChain() {}`;
  - a helper `func oneUserPerChain(t *testing.T)` asserting 200 for a plain request and 401 for
    `realm.Anonymous(t, req)`;
  - no `Test` function in that file.
  In `examples_run_test.go`, add `TestExample_oneUserPerChain(t *testing.T) { oneUserPerChain(t) }`.
  Every later example follows this pattern: one file per example, with its runner in
  `examples_run_test.go`.
- [ ] **Step 9 (2.6):** Write `Example_roles` in the form chosen in step 8. It covers shared roles,
  a two-role user whose active role does not grant `export` (403), a super-role user, and a
  service caller with scopes, printing each status.
- [ ] **Step 10:** Run lane A's scoped verification. Expected: all PASS.

### Task A5: Realm clock and context helper (tasks 1.7, 5.1–5.2), parallel with A2

**Interfaces:**
- **Consumes:** A1's `lookup`, `principal` and the `clock` field.
- **Produces:**
  - `func WithClock(c clock.Clock) Entry` in `clock.go`. Its default is `clock.System()`, and a nil
    clock fails construction with `"nil clock"`. Its godoc states the D8 rule: it governs only the
    published `Authentication.Time`, the other three clocks are set on the session manager, chain
    and guards, and a test controlling time gives all four one fake clock.
  - `func (r *Realm) Context(t testing.TB, ctx context.Context, key string) context.Context`,
    which returns `httpsec.WithCaller(ctx, auth)`, with `auth` built as A2's `publish` builds it.
    Duplicate those few lines in `context.go`, since `publish` is in a file A5 does not own. A3b's
    review may fold the two together.

- [ ] **Step 1 (1.7, 5.1):** Write `TestRealm_Context`, a table test with a `ctx` modifier. Its
  cases check:
  - `identity.PrincipalFromContext` gives the user's ID;
  - `authenticate.AuthenticationFromContext(...).Principal.ID` is the same;
  - a parent value under a test key is still readable;
  - cancelling the parent closes the derived context's `Done()`;
  - with `WithClock(fixed)`, `Time` equals the fixed clock's time;
  - with no `WithClock`, `Time` lies between `time.Now()` readings taken before and after;
  - `WithClock(nil)` through A1's `recordingTB`: `NewRealm` returns nil and records `"nil clock"`.
- [ ] **Step 2:** Run red, implement `clock.go` and `context.go`, then run green.
- [ ] **Step 3 (5.2):** Write `ExampleRealm_Context`, a repository-style function reading the
  actor ID, in D12's whole-file form with its runner.
- [ ] **Step 4:** Run lane A's scoped verification.

### Task B: Production-import guard (task 6.1), parallel with A2

**Files:** Modify `layout_guard_test.go` at the repository root.

- [ ] **Step 1:** Add `httpsectestPath = "github.com/kartaladev/scrty/httpsec/httpsectest"`. Add a
  test, `TestLayout_NoProductionImportOfTestSupport`, that walks every module in the workspace's
  `release-modules.txt` plus the root, except the `test` module (exempt: nothing requires it, and
  Task D's conformance scenarios import the package). It parses non-`_test.go` Go files outside
  `testdata` (imports only) and fails, naming each file that imports the path. A table test over a
  `t.TempDir()` tree pins a violating file being named and a non-test file under `test/` passing.
- [ ] **Step 2 (red):** Create a temporary `httpsec/zz_guard_probe.go` that imports the package
  with a blank import, run `go test -run 'TestLayout_NoProductionImportOfTestSupport' -count=1 .`,
  and expect FAIL naming `httpsec/zz_guard_probe.go`. Delete the probe file by editing it away;
  do not use a git command.
- [ ] **Step 3:** Run green, then `go test -count=1 -run 'Layout' .`.

### Task A3a: Per-request selection core (tasks 3.1–3.4, 3.6)

**Interfaces:**
- **Consumes:** A1, A2, A5's `Context`, and C's `DelHeaders` on the trusted-proxy wrapper.
- **Produces:**

```go
const DefaultHeader = "Scrty-Test-Identity"
func WithHeader(name string) Entry                 // canonicalised with textproto.CanonicalMIMEHeaderKey; empty fails construction
func (r *Realm) As(t testing.TB, key string, req *http.Request) *http.Request   // returns req.Clone(req.Context()) with the header set
func (r *Realm) Anonymous(t testing.TB, req *http.Request) *http.Request
func (r *Realm) SelectionHeader(t testing.TB, key string) (name, value string)
func (r *Realm) AnonymousHeader(t testing.TB) (name, value string)
var ErrUnknownSelection, ErrIdentityConflict, ErrSelectionNotRemovable // each "httpsectest: <text>: %w" over httpsec.ErrConfig
// ErrIdentityConflict's text: "httpsectest: the request already carried a caller" — it names no first factor (D5).
```

**Tokens:** `NewRealm` issues them, one per user and one for anonymous: 16 bytes from
`crypto/rand`, base64url without padding. They are held read-only after construction and found by
a scan of every issued token that never stops early (design D5, "Token lookup"). A collision fails
construction.

**Interceptor order (final, replacing A2's):**
1. Closed: `ErrRealmClosed`.
2. `vals := ex.Request.HeaderValues(r.header)`.
3. With `len(vals) == 0`, run A2's rules 2–4.
4. With `len(vals) != 1`, or an unknown token: `ErrUnknownSelection`.
5. A caller already on the context: `ErrIdentityConflict`.
6. `ex.Request` without `DelHeaders`: `ErrSelectionNotRemovable`. Otherwise remove `r.header`.
7. Anonymous: `next`. User: `publish`, then `next`.

- [ ] **Step 1 (3.1):** Write `TestRealm_PerRequestSelection`, a table test on one router built
  once. Its cases cover:
  - `As(reader)`: 200;
  - `As(nobody)`: 403;
  - `Anonymous` on a one-user realm: 401;
  - `req.Header.Set(realm.SelectionHeader(t,"reader"))`: 200;
  - the Review Focus case: the request given to `As` has no header afterwards.
  Also complete `Example_oneUserPerChain` (task 2.5): add the 401 assertion for the same request
  through `realm.Anonymous`.
- [ ] **Step 2 (3.2):** Write `TestRealm_UnknownSelection`, a table test. Its cases:
  - another realm's token for the same key;
  - the header set to `"reader"`;
  - `""`;
  - `"%%%"`;
  - the Review Focus case: two values, one of them valid.
  Each asserts 500, `errors.Is(err, ErrUnknownSelection)`, and that the route did not run.
- [ ] **Step 3 (3.3):** Write `TestRealm_IdentityConflict`, a table test using the bearer chain
  from A2 step 4. Its cases:
  - a valid token plus `As`;
  - a valid token plus `Anonymous`;
  - no token, a request built with `http.NewRequestWithContext(realm.Context(t, ctx, "reader"),
    ...)`, plus `As(t, "nobody", req)`;
  - a consumer interceptor that sets only `Exchange.Authentication`, plus `As(t, "reader", req)`.
  The check uses A2's `callerPresent(ex)`, the one caller-present rule (D6).
  Each gives 500 and `ErrIdentityConflict`, the route does not run, and the error text contains
  neither a key nor `"bearer"`.
- [ ] **Step 4 (3.4):** Write `TestRealm_IgnoredBeforeItsSlot`. The chain enables form login,
  wired through the exported API as the existing `httpsec` form-login tests wire it. A subtest
  builds the realm, so the realm is closed when the parent sends a sign-in `POST` with valid
  credentials and the header set to `"forged"`. Assert:
  - the sign-in endpoint answered it (its success status);
  - the surfaced error is neither `ErrRealmClosed` nor `ErrUnknownSelection`.
- [ ] **Step 5 (3.6):** Write `TestRealm_RemovesSelectionHeader`, a table test. Its cases:
  - plain chain: the route reads `""`;
  - `EnableTrustedProxies` chain: the route reads `""`;
  - `WithHeader("X-Who")`: selection works through `X-Who`, and a request carrying only
    `DefaultHeader` is treated as unmarked;
  - a consumer adapter whose `httpsec.Request` lacks `DelHeaders`, run through `Chain.Assemble` and
    `NewExchange` (an interceptor may not replace `Exchange.Request` once the exchange has started):
    500 and `ErrSelectionNotRemovable`.
- [ ] **Step 6:** Run red for steps 1–5. Expected: FAIL on the assertions. Step 4 may pass on A2's
  code. If it does, invert it in a scratch edit (make the interceptor run at `OrderFormLogin`),
  watch it fail, then edit it back.
- [ ] **Step 7:** Implement `selection.go`, the final interceptor order, and the sentinels.
- [ ] **Step 8:** Run lane A's scoped verification.

### Task A3b: Selection hardening and examples (tasks 3.7–3.12), test files only

- [ ] **Step 1 (3.7):** Write `TestRealm_UndeclaredSelectionFailsCallingTest`. A child test (via
  `runChild`) runs a subtest calling `realm.As(sub, "ghost", req)`. Assert:
  - the child failed;
  - its output names `ghost` under the subtest's name;
  - the parent's own assertion line after `t.Run` still ran (it logs a marker).
  Repeat for `SelectionHeader` and `Context`.
- [ ] **Step 2 (3.8):** Write `TestRealm_ConcurrentSelections`. 200 goroutines over 3 users on one
  router, each asserting that the probe's principal equals its selection. Run under `-race`.
- [ ] **Step 3 (3.9):** Write `TestRealm_RefusalLogsNameNoSecret`. The chain uses
  `httpsec.WithLogger` over a buffer handler with sampling disabled, as existing refusal-log tests
  configure it. For each of the closed, unknown and conflict refusals, assert that the buffer
  contains neither the token nor any user key.
- [ ] **Step 4 (3.10):** Write `Example_perRequestTable`: one router, a three-case table naming
  users, asserting each status.
- [ ] **Step 5 (3.11):** Write `Example_anyClient`. It uses `httptest.NewServer(router)` and an
  `http.Client`, setting `req.Header.Set(realm.SelectionHeader(t, "reader"))` on one request and
  `realm.AnonymousHeader(t)` on another. It asserts `200` and `401`.
- [ ] **Step 6 (3.12):** Write `Example_realCredential`, reusing A2 step 4's bearer wiring.
  It asserts the token's user ID for a token-only request, then 500 and `ErrIdentityConflict`
  for token plus `As`.
- [ ] **Step 7:** Run each test red where the behaviour could be missing. Steps 1–3 should pass on
  A3a's code. If a test passes on the first run, invert the behaviour in a scratch edit to see it
  fail, revert by editing, and report this per `golang-tdd.md`. A failing test that reveals a
  production defect is reported with its output, not fixed.
- [ ] **Step 8:** Run lane A's scoped verification.

### Task A4: Opt-in sessions (tasks 4.1–4.7), parallel with A3b and E

**Interfaces:**
- **Consumes:** A1, A2's `publish`, and A3a's interceptor.
- **Produces:**

```go
func WithSessions(s *session.Sessions) Entry // nil fails construction
func SignedInAgo(d time.Duration) UserOption  // d >= 0
func PendingSecondFactor() UserOption
func PendingPasswordChange() UserOption
```

**Behaviour:**
- A user with any session option has a session. `publish` calls
  `r.sessions.Create(ctx, u.id, sessionOption)`, then `r.sessions.Load(ctx, s.ID)`, then
  `ex.PublishSession(auth, loaded)`.
- `sessionOption` is one `session.CreateOption`. It runs after `Create` has set `AuthenticatedAt`
  to the manager clock's now, and it:
  - subtracts the `SignedInAgo` duration (zero when none is declared) from `AuthenticatedAt`;
  - for `PendingSecondFactor`, sets `MFA = session.MFAPending`;
  - for `PendingPasswordChange`, sets `PasswordChangePending = true`.
- A store error is returned wrapped with `%w`.

- [ ] **Step 1 (4.1):** Write `TestNewRealm_SessionOptionFailures`, child-process cases:
  - a session option without `WithSessions`, or with `WithSessions(nil)`: `"session manager"`;
  - both pending states on one user: `"contradict"`;
  - any session option twice (one case each for `SignedInAgo`, `PendingSecondFactor` and
    `PendingPasswordChange`): `"twice"`;
  - `SignedInAgo(-time.Second)`: `"negative"`.
- [ ] **Step 2 (4.2):** Write `TestRealm_SessionStates`, a table test. The chain enables the
  second-factor and password-change gates over a `session.MemoryStore`-backed `session.New`, and
  the realm gets the same manager. Its cases:
  - pending second factor: the response is the second-factor challenge (assert the challenge kind
    through the error-capturing option);
  - pending password change: the password-change challenge;
  - no session option: 200;
  - `SignedInAgo(0)`: 200, and the route reads a session from the request;
  - `SignedInAgo(10*time.Minute)` on a fixed manager clock: the stored session's
    `AuthenticatedAt` equals the clock's now less ten minutes, read back with `Sessions.Load`.
- [ ] **Step 3 (4.3):** Write `TestRealm_RecencyBySignedInAgo`, a table test. The session manager,
  chain (`httpsec.WithClock`) and guards (`WithGuardClock`) share one fixed test clock, and the
  guards use `WithRecentAuthenticationWindow(15*time.Minute)` and `RequireRecentAuthentication`.
  - `SignedInAgo(time.Minute)`: 200;
  - `SignedInAgo(time.Hour)`: `errors.As(err, new(*httpsec.ReauthenticationRequiredError))`, and the
    route did not run;
  - sessionless: the same refusal.
  In the one-minute case, advance the clock by an hour and send again: still 200.
- [ ] **Step 4 (4.4):** Write `TestRealm_RecoveryCooldownOrder`, a table test. A
  `recovery.NewMemoryRecordStore()` holds a record for the user, `Insert`ed and then `Complete`d
  at the clock's now. `EnableRecoveryCooldown(store, time.Hour, httpsec.Route{Method: "GET", Path:
  "/sensitive"})` guards the route, and the user is `SignedInAgo(0)`.
  - `realm.Option()` before the cool-down's option: 403, `errors.Is(err, recovery.ErrCooldown)`;
  - after it: 200, pinning the documented limit.
- [ ] **Step 5 (4.5):** Generate a typed mock of `session.Store` in this package's `_test.go`
  files (`use-mockgen`). Write `TestRealm_SessionStoreFailure`, with create failing and load
  failing. Each asserts the chain's port-failure status, `errors.Is` on the injected error, and
  that the route did not run.
- [ ] **Step 6:** Run red for steps 1–5, implement `sessions.go`, then run green.
- [ ] **Step 7 (4.6):** Write `Example_recency`. Users `fresh` (`SignedInAgo(time.Minute)`) and
  `stale` (`SignedInAgo(time.Hour)`). The session manager, chain and guards share one clock. It
  asserts 200 and the reauthentication refusal. Document the D8 rule on `SignedInAgo` (measured
  on the session manager's clock), and the shared-manager rule on `WithSessions`. Verify with
  `go doc`.
- [ ] **Step 8 (4.7):** Write `Example_sessionGates`, using step 2's wiring. It asserts the
  second-factor challenge, the password-change challenge, then `200`.
- [ ] **Step 9:** Run lane A's scoped verification.

### Task E: Gin and fiber examples (tasks 7.3–7.4), parallel with A3b and A4

**Files:**
- Create: `httpsec/ginsec/example_realm_test.go` and `httpsec/fibersec/example_realm_test.go`
  (package `ginsec_test` and `fibersec_test`)
- Do not touch production files in either module.

**Interfaces consumed:** the public `httpsectest` API from A1, A2 and A3a.

- [ ] **Step 1 (7.3):** Write the gin `Example_realm`, in the example form A2 step 8 chose.
  `gin.New()` gets `ginsec.Middleware(chain)`, and a route is guarded with
  `guards.ResourcePrivileges("master","vessels").RequireOne("read")`. Users `reader`, `nobody`
  and anonymous assert `200`, `403`, `401`. The runner `TestExample_realm` sits in the same module.
- [ ] **Step 2 (7.4):** Write the fiber `Example_realm` the same way, with
  `fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})`, `fibersec.Middleware(chain)`,
  and requests through `app.Test(realm.As(t, key, req))`. It asserts the same statuses as gin's.
- [ ] **Step 3:** Run lane E's command. Expected: both runners PASS.

### Task D: Adapter parity (tasks 7.1–7.2)

**Files:**
- Create: `test/httpsecconformance/realm_scenarios.go`
- Modify: the scenario registry in `test/httpsecconformance/scenarios.go` so that `realmScenarios()`
  is included where the other `*Scenarios()` are collected

**Interfaces:**
- **Consumes:** the public `httpsectest` API.
- **Produces:** `func realmScenarios() []Scenario`. It is unexported, because `Scenarios()`
  already collects it and a shared slice would share state across adapters.

- [ ] **Step 1 (7.1):** Write the eight scenarios as `Scenario{Name, Build, Request, Assert}`.
  - `Build` constructs the realm with its `t` and returns the `ChainSpec` options.
  - `Request` sets headers from `SelectionHeader` and `AnonymousHeader`.
  - The scenarios are: default user 200; selected user 200 with the route seeing that user;
    anonymous 401; unknown selection 500; identity conflict 500; closed realm 500; privilege 403;
    second-factor gate challenge.
- [ ] **Step 2 (7.2):** Add a scenario whose route reports whether the selection header is
  present, asserting absent. Add the Review Focus case: the header name sent lower-case still
  selects.
- [ ] **Step 3:** Run lane D's command. Expected: every realm scenario PASSES on net/http, gin and
  fiber. If a scenario fails on only one adapter, the dispatch stops and reports the adapter and
  output.

### Final gate (tasks 8.1–8.2), main session

- [ ] **8.1:** `make check && make spec-check`. The main session reads the whole output after the
  last code edit.
- [ ] **8.2:** A fresh Opus reviewer checks the branch diff against every requirement in
  `specs/http-test-support/spec.md` and D1–D12. It enumerates failure modes before judging, and
  labels claims `REPRODUCED` or `UNREPRODUCED` (`defect-claims.md`). Findings go to a fresh
  dispatch of the owning lane, then 8.1 runs again.

---

## Every dispatch prompt carries

- **Binding rules:** `golang-tdd.md`, `library-design.md`, `defect-claims.md`,
  `defensive-coding.md`, and `legacy-reference.md`'s no-copy rule.
- **Skills to read:** `table-test`, `use-mockgen` (A2, A4), and `cc-skills-golang:golang-how-to`.
- **Context:** its task's Interfaces block, the files it owns and the ones other lanes hold, and
  the failure modes from `design.md`'s table that its tasks cover.
- **The test-first order in full**, and the lane's scoped verification commands.
- **What to report:** the files changed, the tests added, the red output seen at each red step,
  the final suite output, and anything unfinished.
- **Prohibitions:** no git commands, no edits under `openspec/`.
