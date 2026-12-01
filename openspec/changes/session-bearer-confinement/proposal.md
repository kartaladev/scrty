# Proposal

## Why

With `EnableSessionBearer`, a session reference authenticates as `Authorization: Bearer` on **every** path. Nothing in the session-reference interceptor reads the path. A resource server also passes on any opaque value it does not recognise, inside its prefix too, so the reference reaches the session-reference interceptor wherever it is sent.

A chain that hands a session reference to page scripts therefore turns it into an unbound, application-wide bearer. A typical case is the provider's login page, which needs the reference only to resume a parked authorization request. A script that steals it can call every API route until the sign-in ends, even when the API is meant to accept only sender-constrained access tokens.

A credential should be usable only where it is needed. RFC 6750 §5 and RFC 9700 §2.3 both recommend restricting a bearer credential to its intended recipient.

The exposure is UNREPRODUCED. It is read from `httpsec/session_bearer.go` (`Intercept` reads no path) and from `httpsec/resource_server.go:521-567` together with `resource_server_route.go:149-171`, where an opaque value is not recognised and passes on. The first task of this change reproduces it with a failing test. If that test passes, the premise is wrong and the change is dropped.

## What Changes

- **BREAKING: a session reference authenticates only on the chain's own endpoints by default.** These are the endpoints `Chain.Endpoints()` lists, at their resolved paths, under the base path when one is set. On any other request, a presented session reference is refused as an authentication failure, before any store lookup and without charging the source guard.
- **One override:** `WithSessionBearerRequests(matcher httpsec.RequestMatcher)`, a `SessionBearerOption`. It names the further requests on which a session reference authenticates. Built-in endpoints are always included.
  - `WithSessionBearerRequests(httpsec.AnyRequest)` restores the previous behaviour.
  - A nil matcher fails construction with `ErrConfig`.
- **Unchanged:**
  - the session cookie mode (`EnableSessionCookie`);
  - signed bearer tokens;
  - issuing endpoints, which still return the reference;
  - how a reference is judged on a request where it is accepted.
- **Depends on `request-matchers`.** That change delivers `httpsec.RequestMatcher` and its built-ins. It is on `main` as a plan with no code yet, and this change starts only after its code has merged to `main`. This change adds no matcher of its own.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `http-security-chain`: the requirement "Session-reference bearers authenticate against a live session and a live user" gains the default confinement. New requirements cover the consumer override and the refusal outside the confined requests.

## Impact

- **Code:**
  - `httpsec/session_bearer.go`: the confinement check, the new option, and godoc.
  - Built from `Chain.Endpoints()` (`httpsec/endpoints.go`) once the chain's options have run, so the default follows `WithBasePath`.
- **Tests:**
  - `httpsec/session_bearer_test.go`.
  - The `ginsec` and `fibersec` integration tests (`TestSessionReferenceBearer`).
  - `test/httpsec_gin_test.go` and `test/httpsec_fiber_test.go`, plus the conformance scenarios that use the mode on consumer routes (`test/httpsecconformance/subject_scenarios.go`, `resource_server_scenarios.go` and `basepath_scenarios.go`). They gain the override, or a check that the default refuses.
- **Consumers:** anyone who sends a session reference to their own routes, which includes a consumer who calls `Chain.SwitchActiveRole` from their own handler. Such a consumer adds `WithSessionBearerRequests`. The break is recorded in `CHANGELOG.md`.
- **Dependencies:** none new. Ordering dependency on `request-matchers`.
