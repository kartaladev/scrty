# Enumeration Timing Measurement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** an opt-in harness that measures the known-account versus unknown-account response-time gap in five flows against real PostgreSQL, under the attacker's real constraints, so the owner can choose a fix with numbers.

**Architecture:**

- One package, `test/timing`: an ungated statistics helper with its tests, and a gated PostgreSQL measurement.
- The measurement wires the production stores and limiters, checks each call's path, and runs with and without added store latency.

**Tech Stack:** Go 1.27, the existing `test` PostgreSQL helpers (`use-testcontainers`), `math/rand/v2` for the bootstrap.

**Spec:** `enumeration-timing-measurement/design.md` D1–D4, and `specs/oidc-login/spec.md` (the delta for D3 and D4).

## Global Constraints

- **Gate:** every PostgreSQL test calls `t.Skip` unless `SCRTY_TIMING=1`, before starting a container. `TestClassify` is ungated.
- **Samples:** at least 2,000 pairs per flow, after 200 warm-up calls, `runtime.GC()` before each flow, randomised order within a pair, a settle gap between calls.
- **Subjects:** one known user per known call; a fresh unknown identifier per unknown call; a 100 000-user table.
- **Limits:** raised only in the harness wiring (`WithIssuanceLimit`, `WithIssuedCodeLimit`, `WithUserLimiter`, the lockout threshold); the recovery limiter is PostgreSQL-backed.
- **Statistics:** p10 difference primary, p5 reported; a 1,000-resample paired block bootstrap 95% CI; observable means CI low > 0; spread is context only; the random-halves self-comparison runs five shuffles and voids the run only when a majority come out observable (superseded by Tasks 4.1 and 4.5).
- **Budget:** report noise SD, samples needed `≈ (sd / gap)²` (superseded by Task 4.3: `n · (h / gap)²`), and the samples the default limits allow per candidate and per source.
- **Latency (b):** a delaying `DialContext` in the harness's connection setup, 1 ms ± 0.2 ms.
- **No production code changes. No `-race` for the measurement; run it with `-timeout 60m`.**
- **Loop failure handling:** a refused call, an erroring call, a short class and a cancelled context each fail the run naming the flow, tested ungated on stub flows.

## Review Focus

1. **A flow that errors for one class.** Expected: the run fails and names the flow. Covered by 1.1.
2. **Garbage collection pauses skewing one class.** Expected: `runtime.GC()` before each flow and paired randomised order. Covered by 1.1.
3. **A call that fails mid-run, leaving a class short of 2,000 samples.** Expected: the run fails naming the flow and class; the statistics never see a short class. Covered by 1.1's stub-flow tests.
4. **A 0 µs synthetic gap.** Expected: not observable. Covered by 1.2.
5. **Latency injection unavailable or ineffective.** Expected: environment (b) fails with the reason. Covered by 1.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.2 | `test/timing/classify.go`, `test/timing/classify_test.go` | Sonnet | a statistics helper against a stated method, tested on synthetic data |
| B (after A) | 1.1, 1.3 | `test/timing/enumeration_timing_test.go` and its fixtures | Opus | a measurement where a wiring mistake (a crossed limit, a wrong branch) passes and still gives wrong numbers |
| Main session | 2.1–2.2, 3.1–3.2 | `enumeration-timing-measurement/design.md` | none | running measurements and judging them belongs to the main session (`test-scope.md`), as does recording the decision |

**Review after each dispatch:** A gets a Sonnet reviewer, B an Opus reviewer that checks each flow's wiring against D1.

### Task 1.2: Statistics

**Interfaces:**

- Produces, in `test/timing`:
  - `func classify(pairs []Pair) (Result, error)`, where `Pair` holds `Known, Unknown time.Duration` and `Result` holds `P10Diff, P5Diff, CILow, CIHigh, Spread, NoiseSD, KnownP10, UnknownP10, KnownMedian, UnknownMedian time.Duration`, `SamplesNeeded int` and `Observable bool`. `SamplesNeeded` is `ceil((NoiseSD / P10Diff)²)`, at least 1, and `math.MaxInt` when `P10Diff <= 0`.
  - `func selfCheck(known []time.Duration, seeds []uint64) (voided bool, results []Result, err error)`: one `selfCompare` per seed, voided on a strict majority observable.
  - `func driftByBlock(pairs []Pair, blocks int) ([]Pair, error)`: per-block p10 of each class, in sample order.

**Steps:**

- [ ] **Step 1:** Write `TestClassify` against `classify` returning a zero `Result`. Run `go test -run TestClassify -count=1 ./timing/` in `test`. Expected: FAIL, "expected observable".
- [ ] **Step 2:** Implement `classify`. Expected: PASS. Then make it always return observable, see the 0 µs row fail, and revert.
- [ ] **Step 3:** Add rows, each seen failing first: hand-built pairs whose `SamplesNeeded` equals `ceil((sd / gap)²)` exactly; constant data with a positive gap gives `SamplesNeeded == 1`; known faster gives `math.MaxInt`; the 2 µs / 50 µs seeded row asserts only not observable. Add `selfCheck` with a table over its majority vote (0/5 and 2/5 not voided, 3/5 and 5/5 voided, empty seeds refused), and `driftByBlock` with a ramp row and error rows. Expected: PASS. Commit.

### Tasks 1.1, 1.3: Measurement

- [ ] **Step 1:** Write `TestEnumerationTiming` with the fixtures, the path checks and the cross-check. Check that a run without the variable reports SKIP and starts no container, and a run with it prints five rows per environment plus the cross-check. Commit: `test: add opt-in enumeration timing harness`.

### Tasks 2.1–3.2

- [ ] **Step 1:** The main session runs environments (a) and (b), records the table in `design.md` **Measurements**, and puts the decision to the owner. Then the whole-branch review and the full gate.

## Tasks 4–6 (after the PR review and the owner's decision to fix the OIDC gaps here)

**Added global constraints:**
- The A/A pass replaces the five-shuffle self-check; its CI must include zero, checked two-sided.
- `SamplesNeeded = max(1, ceil(n · (h / gap)²))`, where `h = (CIHigh − CILow) / 2`, and `math.MaxInt` when `gap <= 0`.
- The OIDC callback reads `code`, `state`, `error` and `iss` only from the strict parse of `RawQuery()`. A malformed query is refused as `oidc.ErrInvalidState` with the log reason `malformed-query`, before the provider-independent checks.
- The mistyped-flag WARN carries the reason `issuer-flag-mistyped` and the provider, never the value; at most one per provider per metadata load.

**Added review focus:**
6. **A `+` or `%20` in a legitimate `state` or `code`.** Expected: decoded exactly as `url.ParseQuery` decodes it, so no legitimate callback changes. Covered by 5.2's parser table.
7. **An encoded key such as `i%73s`.** Expected: decoded to `iss` and counted as `iss`, including for repetition. Covered by 5.2's parser table.
8. **Callbacks racing on one cached document with a mistyped flag.** Expected: exactly one WARN. Covered by 5.4, run under `-race`.

### Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| T | 4.1–4.3 | `test/timing/*` | Opus | the measurement's validity checks, where a mistake passes and still gives wrong numbers |
| O1 | 5.1–5.2 | `httpsec/oidc_login.go`, a new `httpsec/oidc_callback_query.go` with its `_test.go`, `test/httpsecconformance/oidc_scenarios.go` | Opus | security refusal logic, written for the first time, across three adapters |
| O2 | 5.3–5.4 | `authenticate/oidc/remote.go` and the files of its metadata cache, with their tests | Opus | a once-per-load guard read by concurrent callbacks |
| Main session | 4.4, 5.5, 6.1–6.2 | `design.md` Measurements, `CHANGELOG.md` | none | running and judging the measurement, writing the CHANGELOG, the gate |

T, O1 and O2 own disjoint files and share no new API, so they run in parallel. Each gets a reviewer on the same model.

### Task 4.1: A/A pass

**Interfaces:**
- Produces: the `flow` gains the A/A pass, run by `measure` after the A/B pass on fresh known users. A void returns an error naming the flow and environment.
- Removed: `selfCompare`, `selfCheck`, `selfCheckWith`, `majorityObservable` and their tests.

- [ ] **Step 1:** Add a `TestMeasure` row: a stub flow whose two A/A sides differ by a fixed 200 µs must fail with "A/A pass observable". Run `go test -run TestMeasure -count=1 ./timing/` in `test`. Expected: FAIL (no void).
- [ ] **Step 2:** Implement. Add a row with equal sides that must pass. Expected: PASS.

### Task 4.2: Library errors answered uniformly

- [ ] **Step 1:** Ungated tests:
  - an Error-level record seen by the harness's recording logger fails the flow;
  - the login key-count check with a known subject recording one key fails;
  - a key whose store call returned an error is not counted.

  Expected: FAIL with each check disabled.
- [ ] **Step 2:** Implement: one recording `slog.Handler` passed to every wired component's logger option, checked after each call, outside the timed window. Expected: PASS.

### Task 4.3: Samples needed, and the nits

- [ ] **Step 1:** A `TestClassify` row built by hand with a known CI half-width asserts `SamplesNeeded == ceil(n · (h / gap)²)`. Expected: FAIL on the old formula.
- [ ] **Step 2:** Implement it, and fix:
  - Recover's nil `%w`, so that a wrong code that is accepted reads "Recover accepted a wrong code";
  - `doc.go`;
  - the godoc wording, to 97.5% one-sided.

  Expected: PASS.

### Task 4.5: Materiality bar for the A/A void

- [ ] **Step 1:** Add `TestMeasure` rows:
  - an A/B gap of 900 µs with an A/A gap of 18 µs whose CI excludes zero → no error;
  - an A/A gap of 180 µs → `errAAObservable`;
  - an A/B gap of 0 with an A/A gap that excludes zero → `errAAObservable`.

  Expected: the first row FAILs against the current rule.
- [ ] **Step 2:** Void when `aa CI excludes zero && |aa.P10Diff| >= 0.10 · |ab.P10Diff|`. Expected: PASS.

### Task 4.4: Re-run and re-record (main session)

- [ ] **Step 1:** `SCRTY_TIMING=1 go test -count=1 -run TestEnumerationTiming -timeout 60m -v ./timing/` in `test`, in the background, writing to the scratchpad. Replace **Measurements** from its output.

### Task 5.1–5.2: Strict callback query (D3)

**Files:** create `httpsec/oidc_callback_query.go` and `httpsec/oidc_callback_query_test.go`; modify `httpsec/oidc_login.go` (`callback`, `repeatedQuery`, `issuerParam`, `providerError`'s parameter reads); modify `test/httpsecconformance/oidc_scenarios.go`.

**Interfaces:**
- Produces: `func parseCallbackQuery(raw string) (url.Values, error)`, unexported. It splits on `&` only. A pair containing `;` or a raw `#` (added after review), or failing `url.QueryUnescape` on its key or value, is an error. An empty pair (`a&&b`) is skipped, as `url.ParseQuery` skips it. The key comes from the decoded key; the value from the decoded value; a bare key gives an empty value.
- Produces: the constant `callbackReasonMalformedQuery = "malformed-query"`.

- [ ] **Step 1:** Add three conformance scenarios: `oidc callback refuses an issuer behind a semicolon`, `oidc callback refuses an undecodable issuer`, and `oidc callback refuses a repetition hidden by a malformed pair`. Each asserts the invalid-state status, no cookie-clearing header, and a later genuine callback with the same state completing. Run the conformance suite in `test` for net/http, Gin and Fiber. Expected: FAIL on net/http and Gin. Record the output.
- [ ] **Step 2:** `TestParseCallbackQuery`, a table:
  - `code=c&state=s` gives the values;
  - `a=1;b=2` is an error;
  - `iss=%zz` is an error;
  - `%zz=1` is an error;
  - an empty string gives empty values;
  - `state=a+b%20c` gives `a b c`;
  - `i%73s=x` gives the key `iss`;
  - `iss=a&iss=b` gives two values.

  Expected: FAIL against a stub.
- [ ] **Step 3:** Implement the parser and route the callback through it. A parse error is logged at WARN with `callbackReasonMalformedQuery` and returns `oidc.ErrInvalidState`. Expected: steps 1 and 2 PASS on all three adapters, and the existing OIDC scenarios are unchanged.

### Task 5.3–5.4: Mistyped-flag warning (D4)

- [ ] **Step 1:** In `authenticate/oidc`, write a test with a discovery server whose flag is the string `"true"` and two `Auto` callbacks without `iss`, run concurrently. Assert:
  - both get `ErrDiscoveryFailed`;
  - the flow is kept;
  - exactly one WARN record has `provider` and `reason=issuer-flag-mistyped`, and no attribute holds the value;
  - authorization and a callback with a matching `iss` succeed.

  Also add `AbortFlowNext` with `error=access_denied` and no `iss` while discovery is unreachable: `ErrDiscoveryFailed`, flow kept (existing behaviour; prove the test by mutation).

  Expected: FAIL (no record).
- [ ] **Step 2:** Implement the WARN with a once-per-load marker kept beside the cached metadata, so a reload can warn again. Run with `-race`. Expected: PASS.

### Task 5.5: CHANGELOG (main session)

- [ ] **Step 1:** Under `### Security`, add bullets for D3 and D4. Correct the earlier migration snippet so it no longer reads `q.Get` and `q.Has` on a malformed query.

### Task 6: Gate

- [ ] **Step 1:** Run the scoped commands of `tasks.md` 6.1, then the whole-branch review, then `make check` and `make spec-check` in the background. Read every output.
