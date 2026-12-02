# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (its finding F11, Low, already documented in the godoc) found that several flows do more work for a known account than for an unknown one:

- recovery `Start`, password reset `Request` and magic-link issue: for a known account, the contact-address resolution and a bounded token insert (a transaction with an advisory lock, a count and an insert), which the unknown account skips. Both classes read the store once to look the username up;
- recovery `Recover` with a wrong code: for a known username, the per-user limiter and the saved-code and issued-code lookups (`recovery/recover.go:56-64`);
- password login with a wrong password: the decoy equalises the hashing, but a known user's failure is also recorded in the per-user failure and lockout stores. No test checks that the rest is uniform.

Delivery, the largest part, is already asynchronous, and each godoc states that the rest is "stated rather than closed".

- **Standards.** ASVS 5.0 6.3.8 (Level 3) asks that valid users cannot be deduced from response times, and names forgot-password flows. The OWASP Forgot Password Cheat Sheet asks for "a consistent amount of time".
- **Measurability.** Remote timing attacks resolve differences of 15–100 µs across the Internet and about 100 ns on a LAN, given enough samples (Crosby, Wallach and Riedi, 2009). What decides exploitability is the number of samples an attacker needs against the number the rate limits let them take. A store round-trip is a large fraction of a millisecond, so the gap is probably observable. **Unverified** until measured.
- **Why measure first.** The two possible fixes have real costs:
  - dummy store round-trips for unknown accounts, which drift from the real path and load the store;
  - a response-time floor, which holds requests open and leaks on its slow tail.

  Fixing one flow alone would leave the others as the oracle. So this change **measures first**, then puts the fix to the owner with the numbers, as the audit recommends.

## What Changes

- **A timing harness, opt-in, in the test module.**
  - It drives each of the five entry points against real PostgreSQL (testcontainers), with the production stores, limiters and a non-blocking sender.
  - It seeds many known users and a realistic table, uses each known user under its limits and a fresh unknown name per call, and checks per call that the intended path ran.
  - It alternates the two classes in a randomised order, with a settle gap, so drift and queued work affect both alike.
  - Its PostgreSQL measurement skips unless `SCRTY_TIMING=1`, so it never runs in CI or `make check`. Its statistics helper is tested on synthetic data in every run.
- **A recorded result.** The main session runs it locally, once with the container on loopback and once with added latency to the store. Per flow it records:
  - the p10 difference between classes, with a paired block-bootstrap 95% confidence interval;
  - the noise, and the estimated number of samples an attacker needs to resolve the gap;
  - the samples the default limits let an attacker take per candidate and per source.

  The figures go into this change's `design.md` under **Measurements**, stated as lower bounds, because the test database runs without durable commits.
- **A decision.** With the numbers, the owner chooses one of:
  - (A) dummy round-trips;
  - (B) a response-time floor;
  - (C) keep it accepted.

  The fix, if any, is a separate change that applies to every flow the measurement shows.
- **Two OIDC callback fixes**, found by a review while this change was open. The owner chose to fix them here, so a known problem is not carried over:
  - **The adapters disagree on a malformed query.** net/http's `URL.Query()` silently drops a pair with an invalid percent-escape or a `;` separator, and Fiber keeps it. So on net/http, `iss=https://evil.example;x` reads as absent and the issuer check can pass where Fiber refuses. The same gap hides a repeated `iss`, and on Fiber a raw `#` hides what follows it (reproduced by task 5.1; see design D3). The callback will read its query through one strict parser in core `httpsec`, and refuse a malformed query as an invalid state on every adapter.
  - **A mistyped `authorization_response_iss_parameter_supported` fails silently.** When the flag is not a boolean, every `Auto` callback without `iss` fails as a discovery outage, and no log names the cause (reproduced by task 5.3; see design D4). The library will log a warning naming the provider and the reason.

  Three wording gaps in the oidc-login spec are corrected alongside: the error-response outage, the repeated-`iss` refusal, and the mistyped flag.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `oidc-login`: a malformed callback query is refused alike on every adapter; a repeated `iss` is an invalid state; a mistyped issuer-response flag is logged; an error response during a metadata outage fails as an outage.

## Impact

- **Code:**
  - a new test package `test/timing`: a statistics helper with its always-run tests, and the opt-in measurement;
  - `httpsec`: the OIDC callback's query parsing;
  - `authenticate/oidc`: the mistyped-flag warning;
  - the conformance suite in `test`;
  - CHANGELOG `### Security`.
- **Behaviour:** a callback with a malformed query, which net/http used to read past, is now refused. No legitimate authorization server sends one.
- **Dependencies:** none new. Latency for environment (b) is added by a delaying dialer in the harness's own connection setup, so it needs no proxy and no container privileges.
