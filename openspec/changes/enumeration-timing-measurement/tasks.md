# Tasks

This change adds a measurement harness and no library behaviour. The red steps are the statistics helper's own: it must detect a synthetic gap, and its classification must fail when inverted.

**Scoped verification** (`test-scope.md`): `(cd test && go test -count=1 ./timing/...)` runs the statistics tests and reports the measurement as skipped. `SCRTY_TIMING=1` runs the measurement, without `-race` and with `-timeout 60m`, since a run takes longer than the default ten minutes. Also `go vet ./...` in `test`, and `gofmt -l .`.

## 1. Harness (D1)

- [x] 1.1 Add `TestEnumerationTiming` in `test/timing`, gated by `SCRTY_TIMING=1` before any container starts. It seeds the known users and the 100 000-user table, wires the five flows with the production stores, the PostgreSQL-backed recovery limiter and raised limits, runs environments (a) and (b), and prints the D1 statistics per flow and environment. It fails the run when:
  - a known call sends no message, an unknown call sends one, or any call is refused;
  - a flow errors for one class;
  - a call fails, so a class would come out short of 2,000 valid samples;
  - the self-comparison comes out observable (superseded by 4.1's A/A pass).

  It fails environment (b) with the reason when the delaying dialer cannot connect or adds no measurable latency, since measuring without it would record environment (a) twice. The measurement loop's failure handling (a refused call, an erroring call, a short class, a cancelled context) has ungated tests on stub flows. Verified by a default run reporting the PostgreSQL measurement as skipped, and an `SCRTY_TIMING=1` run printing five rows per environment.
- [x] 1.2 Add `TestClassify`, ungated, a table over synthetic paired duration slices:
  - a 200 µs gap on low-noise data → observable, with the CI excluding zero;
  - a 0 µs gap → not observable;
  - a 2 µs gap with 50 µs noise → not observable at 2,000 pairs;
  - hand-built pairs with a known gap and spread → a samples-needed estimate equal to `(sd / gap)²`, and at least 1 when the noise is zero (superseded by 4.3: `n · (h / gap)²`);
  - the self-check voids a run only when a majority of its shuffles come out observable (superseded by 4.1 and 4.5).

  Red: write the table against a `classify` returning a zero `Result`, so the first row fails on its assertion; then make `classify` always return observable, and see the second row fail. Verified by the focused run with no environment variable.
- [x] 1.3 Add the endpoint cross-check for password reset to 1.1's run: the `httpsec` endpoint over loopback, both classes, reported beside the library row. Verified by the extra row in an `SCRTY_TIMING=1` run.

## 2. Measurement and decision (D2)

- [x] 2.1 Run the harness locally in environments (a) and (b). The main session reads the output and records, in `design.md` under **Measurements**, the table, the environment, the lower-bound statement and the verdict per flow. Verified by the section being filled.
- [x] 2.2 Put the decision to the owner: (A) dummy work, (B) floor, or (C) keep it accepted, across every flow found observable. Record the answer in `design.md`. Verified by the recorded decision. A fix, if chosen, is proposed as a new change.

## 4. Harness review fixes (D1, after the PR review)

- [x] 4.1 Replace the five-shuffle self-check with the A/A pass. After each flow's A/B pass, it runs at least 2,000 pairs of known against known, each on a fresh known user. It voids the run when its CI excludes zero in either direction. Red: an ungated `measure` test on a stub flow whose A/A sides differ by a fixed amount fails without the check and voids with it. Remove `selfCompare`, `selfCheck`, `selfCheckWith` and `majorityObservable` and their tests.
- [x] 4.2 Fail the run on a library error that is answered uniformly. Install a logger on every wired component that records Error-level records, and fail the flow when one appears. Count a login failure key only when the store accepted it. Add an ungated test for the login key-count check and the Error-record check, on stub inputs. Red: each test fails with the check disabled.
- [x] 4.3 Compute `SamplesNeeded` as `n · (h / gap)²`, where `h` is the bootstrap CI half-width, so the gap and the noise are one statistic at the 97.5% one-sided level. Red: a hand-built row whose CI half-width is known fails on the old `(sd / gap)²` value. Also fix:
  - the `%w` of a nil error in Recover's check;
  - the `doc.go` package summary, which should name all five flows;
  - the godoc and design wording: 97.5% one-sided.
- [x] 4.5 Void a run only when the A/A CI excludes zero **and** the A/A p10 gap is at least 10% of the flow's A/B p10 gap (D1). Red, as rows in `TestMeasure`:
  - an A/A gap that excludes zero but is 2% of a large A/B gap → not void;
  - one at 20% → void;
  - an A/B gap near zero with an A/A gap that excludes zero → void.
- [x] 4.4 Re-run the harness in environments (a) and (b), and re-record **Measurements**. Recompute the extra round trips per environment from the new table, and restate the verdict against the attacker's budget. Verified by the section being replaced from the new run's output, with every A/A pass valid.

## 5. OIDC callback fixes (D3, D4)

- [x] 5.1 Reproduce D3 with failing conformance cases in `test/httpsecconformance`, run on net/http, Gin and Fiber. Each case must refuse its callback as an invalid state and leave the flow completable:
  - `?code=c&state=s&iss=https://evil.example;x`;
  - `?code=c&state=s&iss=%zz`;
  - `?code=c&state=s&iss=https://a.example&iss=%zz`.

  Red: the net/http and Gin runs fail, because the flow completes or the issuer check passes. Record the failing output (`defect-claims.md`). If every adapter already refuses, the claim was wrong: remove D3's departure and report.
- [x] 5.2 Implement D3 in `httpsec`:
  - one strict parser over `Request.RawQuery()`, used by the callback for `code`, `state`, `error`, `iss` and the repetition check;
  - a malformed query refused as `oidc.ErrInvalidState`, logged at WARN with the reason `malformed-query` only;
  - unit tests for the parser: a `;`, a bad escape, an empty query, `+` and `%20`, a repeated key, an encoded key name.

  Verified by 5.1's cases passing on all three adapters, and the existing issuer conformance cases unchanged.
- [x] 5.3 Reproduce D4 with a failing test in `authenticate/oidc`. A provider whose discovery gives `"authorization_response_iss_parameter_supported": "true"` (a string) gets an `Auto` callback without `iss`. The test asserts the outage error, the flow kept, and one WARN record naming the provider and `issuer-flag-mistyped`, without the value. Red: no record is written. Also pin the spec's "Denial during a metadata outage" scenario: an error response without `iss` while discovery is unreachable gives the outage error, and the flow is kept. That is a test of existing behaviour, proved by mutation if it passes at once.
- [x] 5.4 Implement D4: the WARN, at most once per provider per metadata load. A second callback against the same cached document writes no second record. Authorization, and a callback with a matching `iss`, are unaffected.
- [x] 5.5 CHANGELOG `### Security`: the malformed-callback refusal, its effect on net/http, and the corrected migration snippet; the mistyped-flag warning. Verified by `make spec-check` and a read-through.

## 6. Gate

- [ ] 6.1 Run the scoped verification, and read its output in the main session:
  - the timing package (above);
  - in the core module, `go test -count=1 ./httpsec/... ./authenticate/... ./oidcprovider/... ./policy/... ./store/sqlstore/...`;
  - `go test -count=1 ./...` in `httpsec/ginsec`, `httpsec/fibersec` and `httpsec/prblmsec`;
  - `go test -count=1 ./...` in `test`;
  - `go vet` and `gofmt -l` for every touched package.
- [ ] 6.2 Run the whole-branch review against every requirement and decision in this change, then the full gate: `make check` and `make spec-check`. Read the output in the main session.
