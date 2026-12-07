# Design

## Context

See proposal.md for the motivation. Current state on main (`dbbf3d5a`):

- **The model.**
  - `Endpoint` (`httpsec/endpoints.go:20`) has these fields: `Methods`, `Path`, `Match PathMatch`, `OtherMethods`, `SharesPath`, `OperationID`, `PlacedBy`, `Requires`, and the unexported `feature`.
  - `PathMatch` (`:70`) is `MatchExact`, `MatchSegment` or `MatchSubtree`.
  - A segment endpoint's path is built by `withSegment(prefix, name)`, which gives `prefix/{name}`.
  - Option-supplied paths pass `checkEndpointPath` (`paths.go:15`), which allows only `a-zA-Z0-9-._~/`. A `{` can therefore come only from the library.
- **No parameter extraction.**
  - Each segment built-in calls `oneSegmentBelow(ex.Request.Path(), prefix)` (`collisions.go:161`) on the decoded path, for example `session_management.go:301` and `mfa_verify.go:437`.
  - No generic accessor exists, and values never reach a consumer handler.
- **The five readers of `Match`:**

  | Reader | Where | How it treats a path |
  |---|---|---|
  | `checkDeclared` | `endpoints.go:441` | refuses a kind outside exact to subtree (`:463`) and `{` in an exact path (`:459`) |
  | `checkCollisions` via `claimOf`, `collide`, `claimsMeet`, `onePath`, `placement` | `collisions.go:29-215` | `claimOf` cuts `Path` at the **first** `/{`. A later segment is never judged, and two prefix claims with equal bases collide (`onePath`) whatever their methods. |
  | `newAcceptedRequests` (confinement) | `session_bearer_confine.go:70-120` | exact paths go into a map; segment and subtree go into `prefixed` |
  | `coversNormalised` (recovery cool-down stale routes) | `base_path_routes.go:154` | switches on kind and compares lower-cased |
  | `overlaps` (CSRF stale exemptions) | `base_path_routes.go:201` | compares segment counts per kind against a `*`-pattern |

  Applied to `/admin/users/{id}` (segment) and `/admin/users/{id}/deactivate`, `claimOf` gives both the base `/admin/users`. `onePath` then reports a collision, so construction fails.
- **Request paths.**
  - The entry reads `EscapedPath()` (`chain.go:312`). `refuseDotSegments` (`path_canonical.go:34`) refuses dot segments, empty segments and undecodable paths, in both escaped and decoded form, before any interceptor.
  - An encoded slash on its own is allowed. `/admin/users/x%2Fdeactivate` decodes to `/admin/users/x/deactivate`.
  - Built-ins match on the decoded `Path()`.
- **Adapters** (net/http `Middleware`, `ginsec.Middleware`, `fibersec.Middleware`) pass every request to `Chain.Assemble`. Built-ins dispatch inside the fold, so the adapters register no route of their own. Fiber's `Path()` decodes `PathOriginal` (`fibersec/exchange.go:190`).
- **Existing tests:**
  - adapter routing: `ginsec/pathdiff_test.go`, `ginsec/empty_segment_test.go`, `fibersec/pathdiff_test.go`, `fibersec/route_folding_test.go`;
  - collisions: `collisions_test.go`;
  - confinement: `session_bearer_confine_test.go`.

## Goals / Non-Goals

**Goals:**

- A built-in can answer a path with parameters anywhere in it. Every check that reasons about endpoint paths reasons about it exactly: no false collision and no missed one.
- One definition of a template match, used by dispatch, collisions, confinement and both stale checks, so that what is listed, what is checked and what answers cannot drift. This is the rule `oneSegmentBelow` already follows for segments.
- An encoded slash can never make a request match a different operation from the one its escaped path names.

**Non-Goals:**

- **Consumer routing.** Templates are for built-in endpoints only. A consumer cannot declare one, and values are never handed to consumer handlers.
- **Wildcards, optional segments or regular expressions.** A parameter is one non-empty segment.
- **Migrating existing segment endpoints to templates.** They keep `MatchSegment`. A segment endpoint is a one-parameter template, and the matcher treats it as one (D2), but its listed kind does not change.

## Decisions

### D1. The kind: `MatchTemplate`

**Choice.**
- `MatchTemplate` is appended after `MatchSubtree`. Its `String()` is `"MatchTemplate"`.
- A template path is literal segments and `{name}` segments, built by `withTemplate(prefix, rest ...string)`. The prefix is a checked, option-supplied path. `rest` holds library constants such as `"{id}"` and `"deactivate"`.
- `checkDeclared` accepts the kind only when:
  - the path has at least one parameter;
  - each parameter name is unique within the path and matches `[a-zA-Z][a-zA-Z0-9]*`;
  - no segment mixes literal text with a parameter;
  - the path does not end in `/`;
  - no segment is empty (`/a//{id}`), since a request with an empty segment is refused before the chain runs and such a template could never answer.

**Default and override:** there is nothing to configure. The kind is the library's declaration of its own operations. Consumers see it only in `Chain.Endpoints()`.

**Alternatives considered:**
- **Extending `MatchSegment` to allow later segments.** Rejected: it changes what an existing listed kind means to consumers that read `Endpoints()`.
- **Exposing a router (ServeMux patterns).** Rejected: the chain answers built-ins inside its fold, on every adapter, and must not depend on a router's matching rules (fiber's differ from net/http's).

### D2. One matcher, segment by segment, on the escaped path

**Choice.** An internal `templateMatch(tmpl, escapedPath) (values []string, ok bool, err error)` works in five steps:

1. Walk both paths segment by segment, in place. The segment counts must be equal.
2. Each literal segment must equal the request's escaped segment byte for byte.
3. Each parameter segment is percent-decoded on its own and must be non-empty.
4. A decoded value that contains `/` returns `ErrMalformedRequest`. The chain maps that to 400.
5. Values are returned in path order.

**Decoded-shape backstop** (decided 2026-12-06). Escaped matching alone leaves a gap: `POST /things/x%2Farchive` has two escaped segments under `/things` and so matches no three-segment template, yet its decoded path `/things/x/archive` has the template's shape. A consumer handler or another component matching decoded paths would then see what looks like the built-in's operation, and `POST /things/42/%61rchive` does the same through an encoded letter. So, at the chain's entry, beside `refuseDotSegments` and before any interceptor:
- only when the escaped path differs from the decoded path (it holds a `%`), the decoded path is compared with every template endpoint's shape;
- if it matches a template whose escaped comparison does not match the request, the request is refused with `ErrMalformedRequest` (400).
- the decoded path is compared **by shape only**, with no second decode: decoding it again would let `POST /things/%25%2Farchive` (decoded once to `/things/%/archive`) fail the comparison on a stray `%` and reach the consumer;
- a request whose **escaped** path has a template's shape and one of whose parameters decodes to a value containing `/` is refused there too, whatever its method. A template that passes other methods through would otherwise hand `GET /things/a%2Fb/archive` to the consumer's handler, and the requirement refuses such a value without regard to method (N1).
- both forms are compared with one trailing slash dropped, so `POST /things/x%2Farchive/` is refused like `POST /things/x%2Farchive`: a router that ignores a trailing slash would read it as the template's shape. A plain `/things/42/archive/` holds no `%` and passes through as it does today.
- when the request declares `RouteFolding` with `Case`, as fiber does under its default `CaseSensitive: false`, the backstop compares the template's literals ASCII case-insensitively, so `/THINGS/x%2Farchive` is refused like `/things/x%2Farchive`. Its router would route the decoded path as the template's shape, and the backstop judges the request the way its router routes, as the request matchers already do (`RouteFolding`). Dispatch itself stays byte-exact: a built-in answers only its own spelling. Decided 2026-12-07 after the commit security review; reproduced by `TestTemplateDecodedShapeBackstopRouteFolding`, whose folded lookalike rows answered 200 before the change.

Because it runs at the entry, the 400 comes before the method check (405) and before authentication (401): an encoded request aimed at a template is malformed whatever else is wrong with it. Requests with no `%` pay nothing.

A second form, `templateMatches(tmpl, escapedPath) bool`, runs the same comparison and collects no values. It decodes only to test for `/`, without allocating. Confinement and the collision checks use it, because confinement's matching is pinned at zero allocations (`TestSessionBearerAcceptedRequests_MatchAllocatesNothing`). Both forms share one segment walker, so they cannot disagree.

The same walker backs dispatch, confinement and the stale checks. The collision check compares two declarations rather than a declaration and a request, so it compares claims segment by segment with the same rule, a parameter meeting exactly one non-empty segment (D3). The case-folded cool-down comparison lower-cases both operands first, as `oneSegmentBelow` callers do today.

**Why the escaped path.**
- Matching the decoded path lets `POST /admin/users/x%2Fdeactivate` reach the deactivate operation for user `x`, while every proxy, gateway or log that keys on the escaped path sees a request to `/admin/users/{something}`.
- Splitting first and decoding each segment keeps the operation fixed by the request's own segment structure.
- Refusing a value that decodes to `/` keeps a parameter from carrying one either.

**Departure inside scrty, recorded.** Segment endpoints match the decoded path through `oneSegmentBelow`. A `%2F` there yields a deeper decoded path, which matches nothing and passes through, so no literal follows the segment to be reached. They are left as they are, and the backstop does not consider them. Templates differ because a literal follows the parameter. N2, decided 2026-12-06.

**Accepted:**
- A parameter value is limited to one escaped segment, and `%2F` inside an id is refused.
- scrty ids (UUIDv7) and role names (endpoint-path characters) never contain `/`. A consumer's `identity.UserID` might, in principle. The godoc says such ids cannot be addressed by template endpoints.

### D3. Collisions over templates

**Choice.**
- The claim becomes a segment list. Each element is a literal, or "any one non-empty segment", or a trailing "and everything beneath" for a subtree.
- `claimsMeet(a, b)` holds when some request path matches both. They are compared position by position:
  - two literals must be equal;
  - a parameter meets any non-empty literal or parameter;
  - a subtree tail meets any remainder, the empty one included.
- When at least one of the two operations is a template, `onePath` is replaced by a **same-shape** test: the same segment count, the same literals at the same positions and parameters at the same positions, whatever their names. When neither is a template, `onePath` keeps today's semantics, trimmed bases compared whatever the kinds, so pinned verdicts such as the MFA listing at the verify prefix (`collisions_test.go:388-398`, "told apart only by method") are unchanged.
  - Same-shape operations collide unless they are declared sharers (`SharesPath`) whose methods differ. This keeps today's rule that one path carries operations told apart by method only within one feature that declares it.
  - Different-shape operations collide when their claims meet and their methods meet.
  - A template whose claim meets the claim of **another feature's prefix kind** (segment or subtree) collides whatever the methods, as a segment endpoint does under `onePath` today. A segment endpoint is a one-parameter template, so turning one into the other must not weaken the rule that only one declaring feature may split a path by method. Decided 2026-12-06 after the dispatch review; reasoned from scrty's own settled `http-security-chain` spec.
- The existing exact/segment and segment/subtree cases become special cases of the segment-list comparison. A table test in the change pins every existing collision test unchanged.
- `placement` writes a template's path as declared, `"/admin/users/{id}/deactivate"`.

**Examples, judged under `/admin`:**

| A | B | Methods | Result |
|---|---|---|---|
| `users/{id}` GET | `users/{id}/deactivate` POST | — | no collision (different counts) |
| `users/{id}` GET, PATCH, DELETE (declared sharers) | — | differ | no collision |
| `users/{id}/roles` GET | `users/{id}/roles/{grantID}` DELETE | — | no collision |
| `users/{id}/roles/{grantID}/primary` POST | `users/{id}/roles/{x}/primary` POST (another feature) | meet | **collision** (same shape) |
| `users/{id}/deactivate` POST | `users/me/deactivate` POST (another feature) | meet | **collision** (claims meet) |
| `users/{id}` GET | subtree `users` (another feature) | meet | **collision** (under the subtree) |

### D4. Confinement and the stale checks

**Choice.**
- **Confinement.** `newAcceptedRequests` keeps template endpoints in a third list. `match` calls `templateMatches` on the escaped request path, as dispatch does. A refused value does not count as accepted: the request is refused as outside the accepted requests. Exact, segment and subtree entries keep comparing the form they compare today.
- **Recovery cool-down.** `coversNormalised` handles `MatchTemplate` by shape only (the walker with decoding off) on lower-cased operands. The cool-down marks decoded request paths, so a marked route is already decoded: decoding it again would miss `/things/100%/archive`, which the endpoint answered as `/things/100%25/archive`.
- **CSRF exemptions.** `overlaps` handles `MatchTemplate`. The counts must be equal. A `*` agrees with a non-empty literal or a parameter, and a parameter agrees with any non-empty segment of the pattern.

Each reader gets a table row per relationship: equal, deeper, shallower, wildcard over a parameter, and literal mismatch.

### D5. Values reach built-ins only

**Choice.**
- A built-in on a template reads its values from `templateMatch`, called with its declared path.
- No exported accessor and no context value is added.
- Values are passed to the built-in as decoded strings. Validating them (`identity.UserID`, role name, grant id) is the built-in's job.

**Why:** library-design rule 5. The chain does not interpret what it does not own. A public parameter API would also invite consumers to route through the chain, which is a non-goal.

## Decided

Decided 2026-12-06, each as recommended:
- **N1:** an encoded slash inside a template parameter is refused with 400 (D2). Matching is on escaped segments, and a value that decodes to `/` is refused. Passing it through to the consumer's handler was rejected: a scanner probing `%2F` would meet the consumer's route instead of a refusal. Matching the decoded path was rejected: it lets `x%2Fdeactivate` reach deactivate.
- **N2:** existing segment endpoints keep the decoded rule, because no literal follows their segment. Moving them would make `%2F` in a session handle or provider name start answering 400, a visible change after a tag.
- **Decoded-shape backstop** after the audit (D2): an encoded request whose decoded path has a template's shape that its escaped path does not match is refused with 400 at the entry, before method and authentication.

Decided while folding the audit (2026-12-06), open to the user's override:
- The backstop also refuses encoded unreserved characters in a template literal (`%61rchive`).
- `onePath` semantics are kept for pairs with no template (D3).

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| `/admin/users/{id}` and `/admin/users/{id}/deactivate` judged as one path | Handled, tested (D3) | Chain builds |
| Two features declare the same template shape and a method in common | Handled, tested | `ErrConfig` naming both settings and paths |
| A template under another feature's subtree, or crossing an exact path | Handled, tested | `ErrConfig` |
| A declared template with a duplicate parameter name, a mixed segment, or a trailing slash | Handled, tested | Internal declaration error at construction (`checkDeclared`) |
| `POST /admin/users/x%2Fdeactivate` | Handled, tested (D2 backstop); each adapter tested to hand over the escaped path | 400, before 405 and 401 |
| `POST /admin/users/42/%61ctivate` (encoded literal) | Handled, tested (D2 backstop) | 400 |
| `GET /admin/users/a%2Fb/deactivate` on a template that passes other methods through | Handled, tested (D2 backstop: a value decoding to `/` is refused whatever the method) | 400, consumer handler not called |
| `POST /admin/users/x%2Fdeactivate/` (lookalike with a trailing slash) | Handled, tested (D2 backstop drops one trailing slash from both forms) | 400 |
| `POST /ADMIN/users/x%2Fdeactivate` on an adapter whose router folds case (fiber's default) | Handled, tested (D2 backstop honours `RouteFold.Case`) | 400 |
| A consumer wraps the Request in its own type and hides `FoldsRoutes` | Accepted, documented (the `RouteFolding` godoc): the matchers and the backstop then compare case exactly, as for every request that declares no folding | `/THINGS/x%2Farchive` reaches the consumer behind a case-folding router |
| net/http's `URL.EscapedPath()` ignores a `URL.RawPath` it judges invalid (a raw `"` or raw UTF-8 byte in the path) and re-encodes the decoded path, turning `x"%2Farchive` into `x%22/archive` | Handled, tested: the net/http adapter (and gin through it) hands over the request-target's path as sent, from `RequestURI`, then `URL.RawPath` when it decodes to `URL.Path`. ServeMux routes on `URL.EscapedPath()` and would see two segments; the chain refuses with 400 before any routing, and every other reader of the escaped path fails closed on the difference | 400, as on fiber |
| A handler in front of the chain strips a prefix from `r.URL` (`http.StripPrefix`) on such a request | Handled, tested: the adapter recovers the suffix of the path as sent that decodes to the rewritten `URL.Path` | 400, as without the rewrite |
| A handler in front of the chain rewrites `r.URL` other than by stripping a prefix | Accepted, documented on the net/http middleware: the adapter reads the rewritten `URL.RawPath` when it decodes to `URL.Path`, else falls back to `URL.EscapedPath()`, so a rewrite that drops `RawPath` loses the encoding of a raw-byte path | The rewritten URL's re-encoded path |
| DPoP `htu` and CSRF exemptions read a path holding a raw `"` or raw non-ASCII byte | Accepted, fail closed: they now see the path as sent, as on fiber; RFC 3986 does not allow those characters unencoded | A proof or exemption written with the encoded form does not match such a request |
| A request encodes an unreserved character inside a template literal or the base path (`/%7Eadmin/...`) | Accepted (decided with the backstop: encoded literal letters are refused); RFC 3986 6.2.2.2 treats the forms as equal, but no client needs to encode unreserved characters | 400 |
| Two templates of different shapes whose claims meet, with disjoint methods (`/things/{id}/{op}` GET, `/things/{id}/archive` POST), and `GET /things/42/%61rchive` | Accepted, fail closed: the backstop refuses a request whose decoded path has one template's shape that its escaped path does not match, even when it matches another; no built-in declares such a pair | 400 |
| A pinned non-template collision verdict changes | Handled, tested: `onePath` kept for non-template pairs; every existing case stays green | Unchanged verdicts |
| Parameter that percent-decodes to an empty string, or does not decode | Handled: the empty or undecodable segment is already refused by `refuseDotSegments` before the chain runs; `templateMatch` refuses an empty value as a backstop | 400 |
| Parameter that percent-decodes to `.` or `..` (`/things/%2E%2E/archive`) | Handled, tested: refused at the entry by `refuseDotSegments`, and `templateMatch` refuses such a value itself with `ErrMalformedRequest`, so a built-in reading it as an identifier never depends on the entry check alone | 400 |
| Gin or fiber present the escaped path differently from net/http | Handled, tested: the per-adapter test sends the same encoded request through each adapter and asserts the same operation or refusal | Same answer on every adapter |
| Confinement accepts a deeper or shallower path than the template | Handled, tested (D4) | 401, refused as outside the accepted requests |
| A stale-route or CSRF-exemption check misses a moved template endpoint | Handled, tested (D4) | `ErrConfig` naming the stale route |
| A consumer switching over `PathMatch` meets an unknown value | Accepted, documented: the godoc says kinds can be added | Their default branch runs |
| A consumer id containing `/` | Accepted, documented (D2) | Cannot be addressed by a template endpoint; 400 |
| A consumer route of the same shape as a template, whose parameter carries `%2F` (a file path, say) | Accepted: the backstop cannot tell such a route from a probe of the built-in, and refusing is the safe default (N1) | 400 for every method on that shape; a consumer needing such values places its route at a different shape or moves the built-in with `WithBasePath` |
| Matching cost on every request | Handled, tested: the walker compares in place without splitting into a slice; `templateMatches`, and the backstop on a path with no `%`, allocate nothing (asserted with `testing.AllocsPerRun`); on a path holding `%` the backstop allocates at most the decoded copy; `templateMatch` allocates at most its values slice and decoded values; the benchmark records time, not gated | Negligible; requests with no `%` skip the backstop |

## Risks / Trade-offs

- **[Rewriting the claim model can change today's collision results]** → Every existing case in `collisions_test.go` stays green unchanged, and a new table enumerates each pair of kinds.
- **[Fiber's path handling]** → `fibersec/route_folding_test.go` already pins folding. The new adapter test pins an encoded slash and nested matching, which are unverified today.

## Migration Plan

1. Release with the next minor. The change is additive, and no built-in uses the kind until `admin-endpoints`.
2. Rollback: revert. No stored state is involved.

## References

### Primary documentation

- **D2 (escaped and decoded forms disagree):** [RFC 3986, 2.2 and 3.3](https://www.rfc-editor.org/rfc/rfc3986.html). A percent-encoded reserved character such as `%2F` is data within a segment, not a delimiter, so a segment that contains it is one segment. Cited as the standard, not re-checked for this change.

- **D3, D4:** reasoned from scrty's own settled specs, `http-security-chain` (one shape per path, collisions, confinement, stale routes) and `http-request-matching` (decoded matching, segment wildcards). The established design served no nested built-in endpoints.
