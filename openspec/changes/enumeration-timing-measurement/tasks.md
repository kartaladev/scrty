# Tasks

This change adds a measurement harness and no library behaviour. The red steps are the statistics helper's own: it must detect a synthetic gap, and its classification must fail when inverted.

**Scoped verification** (`test-scope.md`): `(cd test && go test -count=1 ./timing/...)` runs the statistics tests and reports the measurement as skipped. `SCRTY_TIMING=1` runs the measurement, without `-race` and with `-timeout 60m`, since a run takes longer than the default ten minutes. Also `go vet ./...` in `test`, and `gofmt -l .`.

## 1. Harness (D1)

- [x] 1.1 Add `TestEnumerationTiming` in `test/timing`, gated by `SCRTY_TIMING=1` before any container starts. It seeds the known users and the 100 000-user table, wires the five flows with the production stores, the PostgreSQL-backed recovery limiter and raised limits, runs environments (a) and (b), and prints the D1 statistics per flow and environment. It fails the run when:
  - a known call sends no message, an unknown call sends one, or any call is refused;
  - a flow errors for one class;
  - a call fails, so a class would come out short of 2,000 valid samples;
  - the self-comparison comes out observable.

  It fails environment (b) with the reason when the delaying dialer cannot connect or adds no measurable latency, since measuring without it would record environment (a) twice. The measurement loop's failure handling (a refused call, an erroring call, a short class, a cancelled context) has ungated tests on stub flows. Verified by a default run reporting the PostgreSQL measurement as skipped, and an `SCRTY_TIMING=1` run printing five rows per environment.
- [x] 1.2 Add `TestClassify`, ungated, a table over synthetic paired duration slices:
  - a 200 µs gap on low-noise data → observable, with the CI excluding zero;
  - a 0 µs gap → not observable;
  - a 2 µs gap with 50 µs noise → not observable at 2,000 pairs;
  - hand-built pairs with a known gap and spread → a samples-needed estimate equal to `(sd / gap)²`, and at least 1 when the noise is zero;
  - the self-check voids a run only when a majority of its shuffles come out observable.

  Red: write the table against a `classify` returning a zero `Result`, so the first row fails on its assertion; then make `classify` always return observable, and see the second row fail. Verified by the focused run with no environment variable.
- [x] 1.3 Add the endpoint cross-check for password reset to 1.1's run: the `httpsec` endpoint over loopback, both classes, reported beside the library row. Verified by the extra row in an `SCRTY_TIMING=1` run.

## 2. Measurement and decision (D2)

- [x] 2.1 Run the harness locally in environments (a) and (b). The main session reads the output and records, in `design.md` under **Measurements**, the table, the environment, the lower-bound statement and the verdict per flow. Verified by the section being filled.
- [x] 2.2 Put the decision to the owner: (A) dummy work, (B) floor, or (C) keep it accepted, across every flow found observable. Record the answer in `design.md`. Verified by the recorded decision. A fix, if chosen, is proposed as a new change.

## 3. Gate

- [ ] 3.1 Run the scoped verification above, and read its output in the main session.
- [ ] 3.2 Run the whole-branch review of the harness, then the full gate: `make check` and `make spec-check`. Read the output in the main session.
