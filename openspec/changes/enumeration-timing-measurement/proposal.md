# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (finding F11, Low, already documented) found that three flows answer a request for an unknown account measurably faster than for a known one:

- recovery `Start` and `Recover`;
- password reset `Request`;
- magic-link issue.

For a known account, each runs the contact-address resolution and a bounded token insert, which the unknown account skips. Delivery, the largest part, is already asynchronous, and each godoc states that the rest is "stated rather than closed".

- **Standards.** ASVS 5.0 6.3.8 (Level 3) asks that valid users cannot be deduced from response times, and names forgot-password flows. The OWASP Forgot Password Cheat Sheet asks for "a consistent amount of time".
- **Measurability.** Remote timing attacks resolve differences of 15–100 µs across the Internet and about 100 ns on a LAN (Crosby, Riedi and Wallach, 2009). A store round-trip is milliseconds, so the gap is probably observable. **Unverified** until measured.
- **Why measure first.** The two possible fixes have real costs:
  - dummy store round-trips for unknown accounts, which drift from the real path and load the store;
  - a response-time floor, which holds requests open and leaks on its slow tail.

  Fixing one flow alone would leave the others as the oracle. So this change **measures first**, then puts the fix to the owner with the numbers, as the audit recommends.

## What Changes

- **A timing harness, opt-in, in the test module.**
  - It drives each of the four entry points against real PostgreSQL (testcontainers), with a non-blocking sender.
  - It alternates a resolving and a non-resolving identifier, so drift affects both classes alike.
  - It skips unless `SCRTY_TIMING=1`, so it never runs in CI or `make check`.
- **A recorded result.** The main session runs it locally, once with the container on loopback and once with added latency to the store. Per flow it records:
  - the low-percentile (p5 and p10) difference between classes;
  - a bootstrap confidence interval;
  - the within-class spread.

  The figures go into this change's `design.md` under **Measurements**.
- **A decision.** With the numbers, the owner chooses one of:
  - (A) dummy round-trips;
  - (B) a response-time floor;
  - (C) keep it accepted.

  The fix, if any, is a separate change that applies to all four flows.
- **No library behaviour changes** in this change, so no spec changes (`skip_specs`).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

None. This change adds a measurement harness only.

## Impact

- **Code:** a new opt-in test file in `test/` (for example `test/timing/enumeration_timing_test.go`). No production code.
- **Dependencies:** none new. It uses the existing testcontainers helpers, and Toxiproxy only if the existing helpers offer it. Otherwise the latency run uses `tc netem` inside the container, or is skipped and stated.
