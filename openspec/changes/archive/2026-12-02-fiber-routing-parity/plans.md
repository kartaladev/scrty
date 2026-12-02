# Fiber Routing Parity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** on fiber, built-in path matchers select exactly the requests fiber routes to the path they name. That means ASCII case folding and trailing-slash folding, read from fiber's `Config`.

**Architecture:**

- An optional `httpsec.RouteFolding` interface on `Request`, forwarded by the chain's `resolvedRequest`.
- The path matchers type-assert it on each call and fold-compare without allocating.
- fibersec's request answers it from `c.App().Config()` on each request.

**Tech Stack:** Go 1.27, fiber v3.7.0, testify, `table-test`.

**Spec:** `fiber-routing-parity/specs/{http-request-matching,framework-adapters}/spec.md` and `design.md` D1–D4.

## Global Constraints

- `Request.Path()` and `EscapedPath()` are unchanged on every adapter.
- **The case fold is ASCII only:** `A`–`Z` to `a`–`z`, every other byte unchanged. Never `strings.ToLower`. Compare with `internal/ascii.EqualFold` and a prefix variant; never lower-case the request path into a new string.
- **The trailing-slash fold** removes every trailing `/`. A path of only slashes becomes `/`.
- Matcher arguments are folded once, at construction. A request without `RouteFolding` is compared exactly.
- `resolvedRequest` forwards `FoldsRoutes`; no other `httpsec` type embeds `Request`.
- fibersec reads the config per request, caches nothing, and adds no option to turn the fold off.
- The permit-direction limit (D4) is documented, not engineered.

## Review Focus

1. **A fiber deployment behind a trusted proxy or with the HTTPS deployment option.** Expected: rules still fold. Covered by 1.6 and the 3.1 row.
2. **One middleware handler on two apps with different settings.** Expected: each request follows its own app. Covered by the 2.1 row.
3. **A mounted sub-app with its own `CaseSensitive: true`.** Expected: routed and matched under the parent's settings. Covered by the 2.1 and 3.1 rows.
4. **A header profile on fiber.** Expected: it selects case variants too. Covered by the 3.1 row.
5. **A matcher composed with `Not` under folding.** Expected: `Not(RequestWithPathPrefix("/admin"))` does not match `/ADMIN`. Covered by the 1.2 row.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.6 | `httpsec/request_matcher.go`, `httpsec/exchange.go` (the interface), `httpsec/client.go` (`resolvedRequest`), `internal/ascii` (a prefix fold-compare, if needed), `httpsec/request_matcher_test.go`, its benchmark file, a new chain test file | Opus | security-critical matching logic written for the first time, used by an interface other lanes compile against |
| B (after A) | 2.1–2.2 | `httpsec/fibersec/exchange.go`, a new `httpsec/fibersec/route_folding_test.go` | Sonnet | it implements the interface A defines with a decided, per-request read |
| C (after B) | 3.1 | `test/httpsecconformance/` (new scenario file, its registration, the `ChainSpec` field), `test/httpsec_fiber_test.go` | Sonnet | a conformance case in an existing suite, plus harness plumbing |
| D (after C) | 4.1–4.2 | `httpsec/fibersec/doc.go`, the matcher godoc, every text D3 lists (`httpsec/authorization.go`, `recovery_cooldown.go`, `exchange.go` godoc, `doc.go`, `session_bearer_confine.go`, `headers.go`, `fibersec/pathdiff_test.go` comment), `README.md`, `CHANGELOG.md` | Sonnet | documentation |

The dispatches are sequential: B compiles against A's interface, C needs B, and D documents what landed.

**Review after each dispatch:** a fresh reviewer that did not write the code checks the diff against this change's specs and design. A gets an Opus reviewer; B, C and D get Sonnet reviewers. Findings go back to a fresh dispatch of the same lane. Before 5.2, one whole-branch review on Opus.

### Tasks 1.1–1.6: Matchers and the chain wrapper

**Interfaces:**

- Produces: `type RouteFolding interface { FoldsRoutes() RouteFold }` and `type RouteFold struct{ Case, TrailingSlash, DecodedPath bool }` in `httpsec`, and `func (r *resolvedRequest) FoldsRoutes() RouteFold`. (`DecodedPath` was added after the whole-branch review; see design D1.)

**Steps:**

- [ ] **Step 1:** Add the interface with its godoc (1.1). Write the 1.2 and 1.3 tables with a test request type that implements `RouteFolding`. Run `go test -run 'TestPathMatchers_Follow' -count=1 ./httpsec/`. Expected: FAIL on the case and slash rows. For the rows that pass on `main`, force the inversion named in `tasks.md`, see them fail, and revert.
- [ ] **Step 2:** Implement the folds in the three matchers with fold-compares. Run again. Expected: PASS.
- [ ] **Step 3:** Write 1.4 and see it fail with folding forced on, then revert. Add the 1.5 benchmark and record its `benchstat` output, including allocations.
- [ ] **Step 4:** Write 1.6. Run `go test -run TestChain_KeepsRouteFoldingAcrossClientResolution -count=1 ./httpsec/`. Expected: FAIL, the request passes. Add the forwarding method. Expected: PASS.
- [ ] **Step 5:** Run the root scope. Expected: PASS. Commit: `feat(httpsec): path matchers follow a declared route fold`.

### Tasks 2.1–2.2: fibersec

**Interfaces:**

- Consumes: `httpsec.RouteFolding`.

**Steps:**

- [ ] **Step 1:** Write the 2.1 table. Run `go test -run TestRequest_FoldsRoutesFollowsServingApp -count=1 ./...` in `httpsec/fibersec`. Expected: FAIL on the type assertion.
- [ ] **Step 2:** Implement the per-request read. Run the fibersec scope with `-race`. Expected: PASS. Commit.

### Task 3.1: Conformance

- [ ] **Step 1:** Add the `ChainSpec` field and its use in the fiber harness. Add `DenyRuleCoversRoutedVariants` with the rows from `tasks.md`. To see it fail, temporarily stub fibersec's `FoldsRoutes` to return false. Expected: FAIL, because the handler ran. Revert.
- [ ] **Step 2:** Run the test-module scope. Expected: PASS. Commit.

### Tasks 4.1–4.2: Documentation

- [ ] **Step 1:** Write the docs listed in D3 and D4, then check them with `go doc ./httpsec/fibersec` and `go doc ./httpsec RequestWithPath`. Commit.
- [ ] **Step 2 (5.1, 5.2):** The main session runs the scoped verification, the whole-branch review and the full gate.
