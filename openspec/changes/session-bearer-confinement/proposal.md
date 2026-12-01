# Proposal

## Why

With `EnableSessionBearer`, a session reference authenticates as `Authorization: Bearer` on **every** path:
- nothing in the session-reference interceptor reads the path;
- a resource server passes on any opaque value it does not recognise, inside its prefix too.

The existing test `TestSessionBearer/a_live_reference_authenticates` pins this. It authenticates a live reference on the consumer route `GET /orders`. So the behaviour is REPRODUCED.

That is right for the mode's documented use: native clients and APIs, which `httpsec/doc.go` steers to the token chain. It is wrong for one deployment, where the reference is handed to page scripts only to finish a step. The typical case is an OpenID Provider login page that resumes a parked authorization request. There a script that steals the reference can call every API route until the sign-in ends, even when the API is meant to accept only sender-constrained access tokens.

RFC 6750 §5 and RFC 9700 §2.3 recommend restricting a bearer credential to its intended recipient. Such a deployment needs a way to say "this reference is only for the chain's own endpoints". Today it has none.

## What Changes

- **New option (opt-in):** `WithSessionBearerRequests(matcher httpsec.RequestMatcher)`. When given, a session reference authenticates only on these requests:
  - a request the chain itself answers, matched by its listed path **and** method (`Chain.Endpoints()`, resolved under the base path, with `HEAD` accepted for a `GET` endpoint);
  - a request the consumer's matcher matches.

  The matcher works as follows:
  - `httpsec.AnyRequest().Not()` confines the reference to the chain's own endpoints;
  - `httpsec.RequestWithPathPrefix("/api/v1")` also admits that API;
  - a nil matcher fails construction with `ErrConfig`.
- **With the option given,** a reference presented elsewhere is refused before any store lookup:
  - with the new `ErrSessionReferenceNotAccepted`, which wraps `ErrAuthenticationRequired` (401);
  - not charged to the source guard;
  - logged through the chain's refusal sampler.
- **Default unchanged.** Without the option, a session reference authenticates on every path, as today, so this change breaks nothing.
- **Unchanged:** the session cookie mode, signed bearer tokens, and the credential-issuing endpoints.
- **Depends on `request-matchers`,** which supplies `RequestMatcher`, `AnyRequest()` and `Not()`. This change adds no matcher of its own.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `http-security-chain`:
  - new requirements for opt-in confinement, its refusal and the requests it accepts;
  - the throttling requirement "Unknown session references are throttled per source" no longer records a confinement refusal.

## Impact

- **Code:**
  - `httpsec/session_bearer.go`: the option, the accepted-request predicate built during the chain's wiring, and the check.
  - `httpsec/errors.go`: the sentinel and its status entry.
  - `httpsec/doc.go`: when to confine.
- **Tests:**
  - new tests only, since existing tests keep the default;
  - `httpsec/errors_test.go` gains the sentinel in its registered table;
  - the `ginsec` and `fibersec` integration tests gain a confined case.
- **Consumers:** none affected until they opt in. A login-page deployment adds one option. The change is recorded as *Added* in `CHANGELOG.md`.
- **Dependencies:** none new. It must come after `request-matchers` in the order changes land.
