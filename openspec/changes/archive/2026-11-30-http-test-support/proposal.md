# Proposal

## Why

An application that protects its routes with scrty has no supported way to test them as a given
user. To check that a role reaches an endpoint, or that a missing privilege is refused with 403,
it must either wire a real first factor and mint real credentials in every test, or bypass the
chain, and then authorization is never tested. Applications built on the established design
relied on a mock-user facility for exactly this, on every endpoint test, and cannot move to scrty
without an equivalent. The equivalent must work the same on net/http, gin and fiber.

## What Changes

- A new consumer-facing test-support package, `httpsec/httpsectest`, in the core module. It adds
  no framework dependency, and it serves gin and fiber through the chain those adapters already
  run.
- A **realm** that declares test users: each user has an identifier, a name, roles (one of them
  active), an organization, scopes, and the resource privileges its roles grant. The realm is also
  an `identity.RoleLoader`, so the consumer's real `authorize.PrivilegeAuthorizer` judges the
  realm's users without a store.
- One chain option that signs a realm user in, so that the chain's authorization stage, the
  per-route guards and every refusal path run as they do in production. Two ways to use it, from
  the same realm:
  - **one user per chain**: a realm with a default user signs that user in on every request;
  - **user per request**: the test marks a request with the user it should run as, or as
    anonymous. The mark travels in a request header, because fiber's test harness carries headers
    but not Go context values.
- A request with no mark runs as the realm's default user, or as anonymous when the realm has no
  default. A mark naming an unknown user, or a mark on a request that a real first factor has
  already authenticated, is refused.
- By default a realm user has no session, so the session gates pass it as they pass an API-key
  caller. A user may opt into a synthetic session state to test the second-factor,
  password-change and recency paths.
- A context helper that publishes a realm user on a plain `context.Context`, for repository and
  use-case tests that read the caller without an HTTP request.
- Guards against reaching production: the realm can only be built inside a test binary, its
  request mark is an unguessable per-realm value, and no scrty production package imports the
  test-support package.

## Capabilities

### New Capabilities

- `http-test-support`: declaring test users and signing them in to an `httpsec` chain, per chain
  or per request, identically on net/http, gin and fiber; publishing them on a context for
  non-HTTP tests; and the guards that keep this out of production.

### Modified Capabilities

None. The chain, its interceptor slots and the framework adapters already offer everything the
realm needs (`RegisterInterceptor`, `WithCaller`, the shared chain). Their requirements do not
change.

## Impact

- **New package** `github.com/kartaladev/scrty/httpsec/httpsectest` in the core module. It imports
  `httpsec`, `identity`, `authenticate`, `session`, `pkg/clock`, `pkg/id` and the standard library's
  `testing`. It does not import testify, mock, testcontainers or clockwork, so the
  production-import check is unaffected.
- **Not in the `test` module.** That module is for helpers shared across scrty's own modules, and
  importing it would add its container drivers to a consumer's module graph.
- **Layout check**: extended so that no non-test file in any scrty module imports `httpsectest`.
  The shared `test` module is exempt, because no other module requires it, and its conformance
  suite imports the package.
- **Parity tests** for the realm on net/http, gin and fiber. These live where the existing adapter
  parity tests live.
- **Documentation**: package godoc and runnable examples for both modes and the context helper.
- No change to stores, migrations or public behaviour of the chain.
