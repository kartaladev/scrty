# Enumeration Timing Measurement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** an opt-in harness that measures the known-account versus unknown-account response-time gap in four flows against real PostgreSQL, so the owner can choose a fix with numbers.

**Architecture:**

- One gated test package, `test/timing`.
- A small statistics helper: percentiles, a bootstrap confidence interval, and the classification.
- A self-check against an injected sleep.

**Tech Stack:** Go 1.27, the existing `test` PostgreSQL helpers (`use-testcontainers`), the standard library `math/rand/v2` for the bootstrap.

**Spec:** `enumeration-timing-measurement/design.md` D1–D2 (`skip_specs`).

## Global Constraints

- **Gate:** `if os.Getenv("SCRTY_TIMING") != "1" { t.Skip(...) }` in every test of the package.
- **Samples:** at least 2,000 per class per flow, with classes alternating call by call, after 200 warm-up calls.
- **Statistics:**
  - the p5 and p10 differences;
  - a 1,000-resample bootstrap 95% CI;
  - the within-class p25−p5 spread of the resolving class.
- **Classification:**
  - **observable** when the CI lower bound is above the spread;
  - **remotely exploitable** when it is observable and the lower bound is above 100 µs.
- **Rate limits and lockouts** are raised only in the harness's own wiring.
- **No production code changes.**

## Review Focus

1. **A flow that errors for one class** (for example a store error on the insert). Expected: the harness fails the run and names the flow. It must not record a fast error as a timing sample. Add the check to 1.1.
2. **Garbage collection pauses skewing one class.** Expected: alternation spreads them. The harness also runs `runtime.GC()` before each flow. Add it to 1.1.
3. **A class with fewer than 2,000 valid samples.** Expected: the run fails with that statement. Add it to 1.1.
4. **A self-check run with a 0 µs gap.** Expected: "not observable". This is 1.2's second row.
5. **Latency injection unavailable.** Expected: environment (b) is reported as skipped, with the reason. Add it to 1.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.2 | `test/timing/` (new package) | Sonnet | a test harness against a stated method |
| Main session | 2.1–2.2, 3.1 | `enumeration-timing-measurement/design.md` | none | running measurements and judging them belongs to the main session (`test-scope.md`), as does recording the decision |

### Tasks 1.1–1.2

**Interfaces:**

- Produces:
  - `func classify(known, unknown []time.Duration) (Result, error)` in `test/timing`, where `Result` holds `P5Diff, P10Diff, CILow, CIHigh, Spread time.Duration` and `Observable, RemotelyExploitable bool`.

**Steps:**

- [ ] **Step 1:** Write 1.2, the self-check, against `classify` returning a zero `Result`. Run `SCRTY_TIMING=1 go test -run TestEnumerationTiming_DetectsInjectedGap -count=1 ./timing/` in `test`. Expected: FAIL, "expected observable".
- [ ] **Step 2:** Implement `classify`. Expected: PASS for both rows.
- [ ] **Step 3:** Write `TestEnumerationTiming` (1.1) with Review Focus items 1–3 and 5. Check that a run without the variable reports SKIP, and a run with it prints four rows. Commit: `test: add opt-in enumeration timing harness`.

### Tasks 2.1–3.1

- [ ] **Step 1:** The main session runs environments (a) and (b), records the table in `design.md` **Measurements**, and puts the decision to the owner.
