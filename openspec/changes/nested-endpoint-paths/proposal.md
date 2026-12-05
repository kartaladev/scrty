# Proposal

## Why

The chain's built-in endpoints can place a parameter only as the last segment of a path, as in `/sessions/{handle}` or `/sso/login/{provider}`. The planned admin endpoints need parameters in the middle, followed by more literal segments: `/admin/users/{id}/deactivate` and `/admin/users/{id}/roles/{grantID}/primary`.

The model cannot express that today. Its readers would also judge such a path wrongly:
- the collision check cuts a path at its first parameter, so `/admin/users/{id}` and `/admin/users/{id}/deactivate` would look like one path and fail construction;
- confinement and the two stale-route checks would match too much or too little;
- `checkDeclared` refuses any kind other than exact, segment and subtree.

## What Changes

- **A new match kind, `MatchTemplate`.** A path of literal segments and `{name}` parameters, where each parameter matches exactly one non-empty segment.
- **Every reader of an endpoint's match learns the new kind.** There are five:
  - the collision check;
  - session-reference confinement;
  - the recovery cool-down stale-route check;
  - the CSRF stale-exemption check;
  - `checkDeclared`.

  Each one is tested with the new kind.
- **Collisions are judged segment by segment.** Two operations collide when some request path, after the base path, matches both and their methods meet. The existing exemptions for declared sharing still apply.
- **Built-ins read parameter values through one internal helper.** It matches the escaped path segment by segment and decodes each value on its own. A value whose decoded form contains `/` is refused as a malformed request, so an encoded slash can never shift a parameter into a literal segment.
- **`Chain.Endpoints()` lists template endpoints** with their parameters written `{name}`, as segment endpoints are listed today.
- **Unchanged:**
  - every existing endpoint and its match kind;
  - the path vocabulary;
  - `WithBasePath`;
  - the refusal of dot and empty segments before the chain runs.

No built-in uses the new kind in this change. `admin-endpoints` is its first user. Here it is exercised by test-only endpoints.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `http-security-chain`:
  - new requirements for parameters inside a path, for collisions and confinement judged over them, and for an encoded slash inside a parameter;
  - endpoint listing covers the new kind.

## Impact

- **Code** in `httpsec`:
  - `endpoints.go`: the kind, `String`, `checkDeclared`, and a template builder;
  - `collisions.go`: claims, `collide`, `claimsMeet`, `placement`;
  - `session_bearer_confine.go`;
  - `base_path_routes.go`;
  - a new `path_template.go` for matching and extracting values.
- **Adapters:** no code change. A test per adapter (net/http, gin, fiber v3) covers nested matching and an encoded slash inside a parameter, which is unverified for gin and fiber today.
- **Consumers:** a consumer that switches over `PathMatch` values from `Chain.Endpoints()` meets a new value. This is additive. The godoc says that the set of kinds can grow.
- **Order:** it runs in parallel with `admin-write-guards`, and must archive before `admin-endpoints`.
