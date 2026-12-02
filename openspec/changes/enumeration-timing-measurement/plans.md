# Enumeration Timing Measurement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** an opt-in harness that measures the known-account versus unknown-account response-time gap in five flows against real PostgreSQL, under the attacker's real constraints, so the owner can choose a fix with numbers.

**Architecture:**

- One package, `test/timing`: an ungated statistics helper with its tests, and a gated PostgreSQL measurement.
- The measurement wires the production stores and limiters, checks each call's path, and runs with and without added store latency.

**Tech Stack:** Go 1.27, the existing `test` PostgreSQL helpers (`use-testcontainers`), `math/rand/v2` for the bootstrap.

**Spec:** `enumeration-timing-measurement/design.md` D1–D2 (`skip_specs`).

## Global Constraints

- **Gate:** every PostgreSQL test calls `t.Skip` unless `SCRTY_TIMING=1`, before starting a container. `TestClassify` is ungated.
- **Samples:** at least 2,000 pairs per flow, after 200 warm-up calls, `runtime.GC()` before each flow, randomised order within a pair, a settle gap between calls.
- **Subjects:** one known user per known call; a fresh unknown identifier per unknown call; a 100 000-user table.
- **Limits:** raised only in the harness wiring (`WithIssuanceLimit`, `WithIssuedCodeLimit`, `WithUserLimiter`, the lockout threshold); the recovery limiter is PostgreSQL-backed.
- **Statistics:** p10 difference primary, p5 reported; a 1,000-resample paired block bootstrap 95% CI; observable means CI low > 0; spread is context only; the random-halves self-comparison must be not observable.
- **Budget:** report noise SD, samples needed `≈ (sd / gap)²`, and the samples the default limits allow per candidate and per source.
- **Latency (b):** a delaying `DialContext` in the harness's connection setup, 1 ms ± 0.2 ms.
- **No production code changes. No `-race` for the measurement.**

## Review Focus

1. **A flow that errors for one class.** Expected: the run fails and names the flow. Covered by 1.1.
2. **Garbage collection pauses skewing one class.** Expected: `runtime.GC()` before each flow and paired randomised order. Covered by 1.1.
3. **A class with fewer than 2,000 valid samples.** Expected: the run fails with that statement. Covered by 1.1.
4. **A 0 µs synthetic gap.** Expected: not observable. Covered by 1.2.
5. **Latency injection unavailable.** Expected: environment (b) reported as skipped, with the reason. Covered by 1.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.2 | `test/timing/classify.go`, `test/timing/classify_test.go` | Sonnet | a statistics helper against a stated method, tested on synthetic data |
| B (after A) | 1.1, 1.3 | `test/timing/enumeration_timing_test.go` and its fixtures | Opus | a measurement where a wiring mistake (a crossed limit, a wrong branch) passes and still gives wrong numbers |
| Main session | 2.1–2.2, 3.1–3.2 | `enumeration-timing-measurement/design.md` | none | running measurements and judging them belongs to the main session (`test-scope.md`), as does recording the decision |

**Review after each dispatch:** A gets a Sonnet reviewer, B an Opus reviewer that checks each flow's wiring against D1.

### Task 1.2: Statistics

**Interfaces:**

- Produces: `func classify(pairs []Pair) (Result, error)` in `test/timing`, where `Pair` holds `Known, Unknown time.Duration` and `Result` holds `P10Diff, P5Diff, CILow, CIHigh, Spread, NoiseSD time.Duration`, `SamplesNeeded int` and `Observable bool`.

**Steps:**

- [ ] **Step 1:** Write `TestClassify` against `classify` returning a zero `Result`. Run `go test -run TestClassify -count=1 ./timing/` in `test`. Expected: FAIL, "expected observable".
- [ ] **Step 2:** Implement `classify`. Expected: PASS. Then make it always return observable, see the 0 µs row fail, and revert. Commit.

### Tasks 1.1, 1.3: Measurement

- [ ] **Step 1:** Write `TestEnumerationTiming` with the fixtures, the path checks and the cross-check. Check that a run without the variable reports SKIP and starts no container, and a run with it prints five rows per environment plus the cross-check. Commit: `test: add opt-in enumeration timing harness`.

### Tasks 2.1–3.2

- [ ] **Step 1:** The main session runs environments (a) and (b), records the table in `design.md` **Measurements**, and puts the decision to the owner. Then the whole-branch review and the full gate.
