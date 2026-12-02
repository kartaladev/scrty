# Tasks

This change adds a measurement harness and no library behaviour, so the red step is the harness's own self-check: it must detect an artificial gap.

**Scoped verification** (`test-scope.md`): `(cd test && go test -count=1 ./timing/...)` runs skipped by default. `SCRTY_TIMING=1` runs the measurement. Also `go vet ./...` in `test`, and `gofmt -l .`.

## 1. Harness (D1)

- [ ] 1.1 Add `TestEnumerationTiming` in `test/timing`. It skips unless `SCRTY_TIMING=1`. It uses the existing PostgreSQL helper, drives the four flows with alternating classes, and prints the D1 statistics per flow as a table. Verified by:
  - a default run reports it as skipped;
  - an `SCRTY_TIMING=1` run prints four rows.
- [ ] 1.2 Add `TestEnumerationTiming_DetectsInjectedGap`, the harness self-check. A stand-in flow sleeps 200 µs for one class, and the harness classifies it as observable and remotely exploitable. With no sleep, it reports not observable. Red: write the assertion before the classification logic exists, and watch it fail on the assertion. Verified by the focused run with `SCRTY_TIMING=1`.

## 2. Measurement and decision (D2)

- [ ] 2.1 Run the harness locally in environments (a) and (b). The main session reads the output and records the table, environment and verdict per flow in `design.md` under **Measurements**. Verified by the section being filled.
- [ ] 2.2 Put the decision to the owner: (A) dummy work, (B) floor, or (C) keep it accepted, across all four flows. Record the answer in `design.md`. Verified by the recorded decision. A fix, if chosen, is proposed as a new change.

## 3. Gate

- [ ] 3.1 Run the scoped verification above, and read its output in the main session.
