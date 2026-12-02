package timing

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"runtime"
	"strings"
	"testing"
	"text/tabwriter"
	"time"

	"github.com/kartaladev/scrty/store/migrate"
	"github.com/kartaladev/scrty/test"
)

// The sampling plan (design D1).
const (
	// timingEnv opts in to the measurement.
	timingEnv = "SCRTY_TIMING"
	// warmPairs pairs (200 calls, both classes) run first and are not counted.
	warmPairs = 100
	// measuredPairs is the pairs counted per flow, and the fewest valid
	// samples a class may have.
	measuredPairs = 2_000
	// settleGap is slept after every call, outside the timer, so a queued
	// sender's delivery does not land in the next call's window. time.Sleep
	// overshoots on macOS (about 1 ms granularity); the gap is a minimum.
	settleGap = 300 * time.Microsecond
	// harnessProcs is GOMAXPROCS for the measurement.
	harnessProcs = 4
	// driftBlocks is how many blocks the drift is reported over.
	driftBlocks = 10
	// The latency environment (b) adds to every store round trip.
	addedDelay  = time.Millisecond
	addedJitter = 200 * time.Microsecond
	// sampleSeed seeds the order within each pair.
	sampleSeed = 0x7131_e0
)

// plan is how many pairs one flow is measured over. Production uses
// productionPlan; the ungated tests shrink it to run on stub flows.
type plan struct {
	warm, measured int
	settle         time.Duration
	// now reads the clock that times each call; nil means time.Now. The
	// ungated tests supply a clock their stub flows advance, so the timings
	// they classify are exact.
	now func() time.Time
}

// clock returns p.now, or time.Now when it is nil.
func (p plan) clock() func() time.Time {
	if p.now != nil {
		return p.now
	}

	return time.Now
}

// measurement is what measure returns for one flow.
type measurement struct {
	// ab are the A/B pass's pairs: a known call against an unknown one.
	ab []Pair
	// aa are the A/A pass's pairs: side A in Known, side B in Unknown, both
	// known calls on fresh users.
	aa []Pair
	// aaRes is the A/A pass classified as the A/B pass is.
	aaRes Result
}

// aaMaterialFraction is how large an A/A gap must be, as a fraction of the
// A/B gap, to void a run. Eleven A/A checks (one per flow and environment) at
// 95% would void about 43% of clean runs if any CI that excludes zero did
// (design D1); a gap under a tenth of the A/B gap cannot change what the
// A/B pass shows, so only a larger one voids.
const aaMaterialFraction = 0.10

// errAAObservable voids a run: the A/A pass, two classes that cannot differ,
// came out with a CI that excludes zero and a gap of at least
// aaMaterialFraction of the A/B gap.
var errAAObservable = errors.New("A/A pass observable: the run is invalid")

var productionPlan = plan{warm: warmPairs, measured: measuredPairs, settle: settleGap}

// minDuration is the shortest test deadline TestEnumerationTiming accepts: a
// run takes 7-10 minutes of measurement plus container and seeding time, and
// the default go test timeout is ten.
const minDuration = 50 * time.Minute

// budget is what the library's default limits let one attacker take per
// candidate and per source. The numbers are read from the library's
// unexported defaults, named beside each:
//
//   - recovery Start: recovery.defaultIssuedCodeLimit (5) codes per
//     onetime.defaultIssuanceWindow (1 h) on the issuing path; per source
//     httpsec.defaultRecoveryStartLimit (10) per defaultRecoveryStartWindow
//     (1 h). Past the issuance limit Start still resolves the user and runs
//     the bounded insert (which counts and inserts nothing), so samples go on
//     on a slightly different known path.
//   - recovery Recover: recovery.defaultUserLimit (5) failures per
//     defaultUserWindow (15 min), and the saved-code limiter's 5 per 15 min
//     (Codes default); past it a known user is refused after the lookup and
//     the limiter check, still a known path. Per source
//     httpsec.defaultRecoveryFailureLimit (10) per defaultRecoveryFailureWindow
//     (15 min).
//   - password reset: passwordreset.defaultIssuanceLimit (3) per
//     issuanceWindow (1 h); per source httpsec.defaultPasswordResetRequestLimit
//     (10) per defaultPasswordResetRequestWindow (1 h).
//   - magic link: magiclink.defaultIssuanceLimit (5) per
//     onetime.defaultIssuanceWindow (1 h); the request endpoint has no source
//     guard (httpsec/magiclink.go: "The request endpoint has no source
//     limit").
//   - password login: lockout.defaultLockoutThreshold (5) free failures, then
//     waits from defaultLockoutFirstWait (30 s) doubling to
//     defaultLockoutLongestWait (1 h), and defaultLockoutCeiling (100) per
//     defaultLockoutWindow (24 h): 5 + 7 escalating (30 s … 32 min, about
//     1.06 h in total) + 22 at one per hour ≈ 34 per 24 h. Per source
//     httpsec.defaultPasswordLoginLimit (50) per defaultPasswordLoginWindow
//     (15 min). The unknown class is an identifier key and is limited alike.
var budget = []struct{ flow, perCandidate, perSource string }{
	{"recovery start", "5 / h issuing (120 / day); unbounded on the limit-reached path", "10 / h (240 / day)"},
	{"recovery recover (wrong code)", "5 / 15 min (480 / day); then refused after lookup+limiter", "10 refusals / 15 min (960 / day)"},
	{"password reset", "3 / h (72 / day); unbounded on the limit-reached path", "10 / h (240 / day)"},
	{"magic link", "5 / h (120 / day); unbounded on the limit-reached path", "none (no source guard)"},
	{"password login (wrong password)", "≈34 / 24 h (5 free, waits 30 s→1 h, ceiling 100)", "50 / 15 min (4,800 / day)"},
}

// row is one printed result.
type row struct {
	flow, env string
	n         int
	res       Result
	drift     []Pair
	// aa is the flow's A/A pass, classified.
	aa Result
}

// TestEnumerationTiming measures, per flow, whether a known account's
// response time differs from an unknown one's against real PostgreSQL, in
// two environments: (a) the store as the helper serves it, and (b) the same
// with 1 ms ± 0.2 ms added to every store round trip. It is opt-in
// (SCRTY_TIMING=1) and prints its results; its failures are a broken path,
// too few samples, a library error answered uniformly, or an A/A pass that
// comes out observable, never a gap.
func TestEnumerationTiming(t *testing.T) {
	if os.Getenv(timingEnv) != "1" {
		t.Skip("set SCRTY_TIMING=1 to run the enumeration timing measurement")
	}
	if raceEnabled {
		t.Skip("the enumeration timing measurement must not run under -race: it skews every timing")
	}

	if dl, ok := t.Deadline(); ok && time.Until(dl) < minDuration {
		t.Fatalf("the test deadline is %v away; the measurement needs about %v: run it with -timeout 60m",
			time.Until(dl).Round(time.Second), minDuration)
	}

	prev := runtime.GOMAXPROCS(harnessProcs)
	t.Cleanup(func() { runtime.GOMAXPROCS(prev) })

	ctx, cancel := context.WithTimeout(t.Context(), 55*time.Minute)
	t.Cleanup(cancel)

	ss, is := migrate.SecurityState(), migrate.Identity()
	conn := test.RunTestPostgres(t,
		test.WithTestPostgresMigrations(ss.FS(), ss.Dir, ss.VersionTable),
		test.WithTestPostgresMigrations(is.FS(), is.Dir, is.VersionTable),
	)

	pop := seedPopulation(ctx, t, conn.DB)

	var version string
	if err := conn.DB.QueryRowContext(ctx, `SELECT version()`).Scan(&version); err != nil {
		t.Fatalf("read the server version: %v", err)
	}

	t.Logf("host %s/%s, %s, GOMAXPROCS %d (was %d), race off", runtime.GOOS, runtime.GOARCH, runtime.Version(),
		runtime.GOMAXPROCS(0), prev)
	t.Logf("server: %s", version)
	t.Logf("plan: per flow an A/B pass (known against unknown) then an A/A pass (known against known), each "+
		"%d warm-up calls and %d pairs, random order within a pair, settle gap %v (minimum), runtime.GC() before "+
		"each pass; %d users in the table, each known user used once; the A/A pass voids a flow only when its 95%% CI "+
		"excludes zero and |A/A p10 diff| >= %.0f%% of |A/B p10 diff|",
		2*warmPairs, measuredPairs, settleGap, totalUsers, 100*aaMaterialFraction)
	t.Logf("every gap is a LOWER BOUND: the test database runs with fsync=off, synchronous_commit=off and " +
		"full_page_writes=off, so a commit's real cost is absent and a known class that commits is measured faster " +
		"than in production")
	t.Logf("each verdict is a one-sided test at the 97.5%% level (the 95%% CI's lower bound above zero), " +
		"read alone; nothing is aggregated across flows or environments. " +
		"Reference (Crosby et al. 2009): 15-100 µs resolvable over the Internet and ~100 ns on a LAN, " +
		"with tens of thousands of samples")
	if runtime.GOOS == "darwin" {
		t.Logf("macOS: Docker Desktop adds a VM port-forward to every round trip")
	}

	logBudget(t)

	names, src := &unknownNames{}, &sources{}
	rng := rand.New(rand.NewPCG(sampleSeed, 1)) //nolint:gosec // G404: a reproducible sampling order, not a secret

	var rows []row

	t.Run("a", func(t *testing.T) {
		db, err := openDB(t, conn.DSN, nil)
		if err != nil {
			t.Fatalf("open the store handle: %v", err)
		}

		t.Logf("environment (a): store round trip (SELECT 1, min of 20) %v", minRoundTrip(ctx, t, db))

		e := newEnv(ctx, t, "a", db, true)
		rows = append(rows, runEnv(ctx, t, e, pop, names, rng, src, true)...)
	})

	t.Run("b", func(t *testing.T) {
		db, err := openDB(t, conn.DSN, delayingDial(addedDelay, addedJitter, sampleSeed))
		if err != nil {
			t.Fatalf("environment (b): the delaying dialer could not be installed: %v", err)
		}

		rt := minRoundTrip(ctx, t, db) // fails the run when the dialer cannot connect
		if rt < addedDelay-addedJitter {
			t.Fatalf("environment (b): the added latency is not effective: SELECT 1 took %v (min of 20), "+
				"want at least %v", rt, addedDelay-addedJitter)
		}

		t.Logf("environment (b): store round trip (SELECT 1, min of 20) %v, %v ± %v added per request write",
			rt, addedDelay, addedJitter)

		e := newEnv(ctx, t, "b", db, false)
		rows = append(rows, runEnv(ctx, t, e, pop, names, rng, src, false)...)
	})

	logRows(t, rows)
}

// minRoundTrip times SELECT 1 twenty times, after a warm-up, and returns the
// fastest.
func minRoundTrip(ctx context.Context, t *testing.T, db *sql.DB) time.Duration {
	t.Helper()

	best := time.Duration(math.MaxInt64)

	for i := range 25 {
		var one int

		start := time.Now()
		if err := db.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
			t.Fatalf("SELECT 1: %v", err)
		}

		if d := time.Since(start); i >= 5 && d < best {
			best = d
		}
	}

	return best
}

// runEnv measures every flow of e, in order, and returns their rows. A broken
// path, an error or too few samples fails the environment, naming the flow.
func runEnv(
	ctx context.Context, t *testing.T, e *env, pop *population, names *unknownNames,
	rng *rand.Rand, src *sources, withHTTP bool,
) []row {
	t.Helper()

	recoverFlow, err := e.recoveryRecover(ctx)
	if err != nil {
		t.Fatalf("%s: build the recovery recover flow: %v", e.name, err)
	}

	flows := []flow{e.recoveryStart(), recoverFlow, e.passwordReset()}
	if withHTTP {
		flows = append(flows, e.passwordResetHTTP(src))
	}
	flows = append(flows, e.magicLink(), e.passwordLogin(src))

	rows := make([]row, 0, len(flows))

	for _, f := range flows {
		// Every flow's components log to e.errs; measure fails the flow on an
		// Error-level record, including one left by prepare.
		f.errs = e.errs

		// One known user per A/B known call and per A/A side.
		users, err := pop.take(3 * (productionPlan.warm + productionPlan.measured))
		if err != nil {
			t.Fatalf("%s / %s: %v", e.name, f.name, err)
		}

		if f.prepare != nil {
			start := time.Now()
			if err := f.prepare(ctx, users); err != nil {
				t.Fatalf("%s / %s: prepare the known users: %v", e.name, f.name, err)
			}

			t.Logf("%s / %s: prepared %d known users in %v", e.name, f.name, len(users),
				time.Since(start).Round(time.Millisecond))
		}

		start := time.Now()

		m, err := measure(ctx, f, users, names, rng, productionPlan)
		voided := errors.Is(err, errAAObservable)
		if err != nil && !voided {
			t.Fatalf("environment %s: %v", e.name, err)
		}

		// A void is reported and its row still printed, so the table shows
		// what the A/A pass found; the run fails at the end.
		if voided {
			t.Errorf("environment %s: INVALID RUN, rerun it: %v", e.name, err)
		}

		r, err := summarise(f.name, e.name, m)
		if err != nil {
			t.Fatalf("environment %s, flow %q: %v", e.name, f.name, err)
		}

		t.Logf("%s / %s: %d A/B and %d A/A pairs in %v", e.name, f.name, len(m.ab), len(m.aa), time.Since(start).Round(time.Millisecond))

		rows = append(rows, r)
	}

	return rows
}

// measure runs f in two passes and returns both.
//
// The A/B pass is runtime.GC(), p.warm uncounted pairs, then p.measured
// counted ones, each pair a known and an unknown call in random order. The
// A/A pass then runs the same way, timed the same way, but both calls of a
// pair are known calls, each on a fresh known user: side A stands in the
// Known column, side B in the Unknown one. The A/A pass is classified as the
// A/B pass is; its two sides cannot differ, so a CI that excludes zero, in
// either direction, shows that drift, ordering or noise makes a gap where
// none exists. That voids the run only when the A/A gap is also material:
// |A/A p10 diff| >= aaMaterialFraction x |A/B p10 diff|. measure then returns
// both passes and an error wrapping errAAObservable.
//
// Every call is checked, outside the timed window, for Error-level records
// in f.errs (a library error the flow answered uniformly), then path-checked,
// then followed by the settle gap; only the library call is timed. Records
// already present when measure starts, from preparing the users, fail the
// flow too. A call that fails its check ends the run with an error naming
// the flow, the class and the subject; no failed call is recorded. Every pair
// that reaches the end is counted, so a pass cannot finish short of
// p.measured pairs: it either returns exactly that many or an error. users
// must hold 3·(p.warm+p.measured) known users, each used once.
func measure(
	ctx context.Context, f flow, users []knownUser, names *unknownNames, rng *rand.Rand, p plan,
) (measurement, error) {
	if need := 3 * (p.warm + p.measured); len(users) < need {
		return measurement{}, fmt.Errorf("flow %q: %d known users, need %d", f.name, len(users), need)
	}

	// logged reports the Error-level records f's components wrote since the
	// last look, if any. A record from the queued sender's workers may land
	// one call late; the flow is still named.
	logged := func() error {
		if f.errs == nil {
			return nil
		}

		if n, msgs := f.errs.take(); n > 0 {
			return fmt.Errorf("%d Error-level or dependency-failure Warn record(s) from the library, answered uniformly "+
				"(a record may belong to the previous call, e.g. from a queued worker): %q", n, msgs)
		}

		return nil
	}

	if err := logged(); err != nil {
		return measurement{}, fmt.Errorf("flow %q: before the first call: %w", f.name, err)
	}

	now := p.clock()
	next := 0

	one := func(s subject) (time.Duration, error) {
		if s.known {
			s.name = users[next].username
			next++
		} else {
			s.name = names.next()
		}

		start := now()
		err := f.call(ctx, s)
		d := now().Sub(start)

		// The log first: an erroring call's path check may fail too, with a
		// less telling reason.
		if lerr := logged(); lerr != nil {
			return 0, fmt.Errorf("flow %q: %s call for %q: %w", f.name, s.class(), s.name, lerr)
		}

		if cerr := f.check(s, err); cerr != nil {
			return 0, fmt.Errorf("flow %q: %s call for %q: %w", f.name, s.class(), s.name, cerr)
		}

		time.Sleep(p.settle)

		return d, nil
	}

	// pass runs warm+measured pairs of first and second, in random order
	// within each pair, and returns the measured ones as {first, second}.
	pass := func(name string, first, second subject) ([]Pair, error) {
		runtime.GC()

		out := make([]Pair, 0, p.measured)

		for i := range p.warm + p.measured {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("flow %q: %s pass stopped after %d pairs: %w", f.name, name, len(out), err)
			}

			var (
				pair Pair
				err  error
			)

			if rng.IntN(2) == 0 {
				if pair.Known, err = one(first); err == nil {
					pair.Unknown, err = one(second)
				}
			} else {
				if pair.Unknown, err = one(second); err == nil {
					pair.Known, err = one(first)
				}
			}

			if err != nil {
				return nil, err
			}

			if i >= p.warm {
				out = append(out, pair)
			}
		}

		if err := f.finish(); err != nil {
			return nil, fmt.Errorf("flow %q: after the last call of the %s pass: %w", f.name, name, err)
		}

		if err := logged(); err != nil {
			return nil, fmt.Errorf("flow %q: after the last call of the %s pass: %w", f.name, name, err)
		}

		return out, nil
	}

	var (
		m   measurement
		err error
	)

	if m.ab, err = pass("A/B", subject{known: true}, subject{}); err != nil {
		return measurement{}, err
	}

	if m.aa, err = pass("A/A", subject{known: true, side: aaSideA}, subject{known: true, side: aaSideB}); err != nil {
		return measurement{}, err
	}

	if m.aaRes, err = classify(m.aa); err != nil {
		return measurement{}, fmt.Errorf("flow %q: classify the A/A pass: %w", f.name, err)
	}

	abRes, err := classify(m.ab)
	if err != nil {
		return measurement{}, fmt.Errorf("flow %q: classify the A/B pass: %w", f.name, err)
	}

	// Checked two-sided: a side that comes out slower in either direction is
	// a gap the measurement made, not the library. It voids the run only when
	// material (design D1): a CI that excludes zero alone would void most
	// runs across the many A/A checks.
	r := m.aaRes
	bar := time.Duration(aaMaterialFraction * math.Abs(float64(abRes.P10Diff)))

	if (r.CILow > 0 || r.CIHigh < 0) && math.Abs(float64(r.P10Diff)) >= float64(bar) {
		return m, fmt.Errorf("flow %q: %w: A/A p10 diff %v, 95%% CI [%v, %v] excludes zero, and is at least the bar %v "+
			"(%.0f%% of the A/B p10 diff %v)",
			f.name, errAAObservable, r.P10Diff, r.CILow, r.CIHigh, bar, 100*aaMaterialFraction, abRes.P10Diff)
	}

	return m, nil
}

// summarise classifies the A/B pass and computes its drift; the A/A pass was
// classified by measure.
func summarise(flowName, envName string, m measurement) (row, error) {
	res, err := classify(m.ab)
	if err != nil {
		return row{}, fmt.Errorf("classify: %w", err)
	}

	drift, err := driftByBlock(m.ab, driftBlocks)
	if err != nil {
		return row{}, fmt.Errorf("drift: %w", err)
	}

	return row{flow: flowName, env: envName, n: len(m.ab), res: res, drift: drift, aa: m.aaRes}, nil
}

func us(d time.Duration) string { return fmt.Sprintf("%.1f", float64(d)/float64(time.Microsecond)) }

// logRows prints the results table, then the drift per row.
func logRows(t *testing.T, rows []row) {
	t.Helper()

	var buf bytes.Buffer

	w := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "flow\tenv\tn\tknown p10 µs\tunknown p10 µs\tp10 diff µs\tp5 diff µs\t95% CI µs\t"+
		"spread µs\tnoise sd µs\tsamples needed\tobservable\tA/A p10 diff µs\tA/A 95% CI µs")

	for _, r := range rows {
		need := "∞"
		if r.res.SamplesNeeded != samplesUnbounded {
			need = fmt.Sprint(r.res.SamplesNeeded)
		}

		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t[%s, %s]\t%s\t%s\t%s\t%v\t%s\t[%s, %s]\n",
			r.flow, r.env, r.n, us(r.res.KnownP10), us(r.res.UnknownP10), us(r.res.P10Diff), us(r.res.P5Diff),
			us(r.res.CILow), us(r.res.CIHigh), us(r.res.Spread), us(r.res.NoiseSD), need, r.res.Observable,
			us(r.aa.P10Diff), us(r.aa.CILow), us(r.aa.CIHigh))
	}

	_ = w.Flush()

	buf.WriteString("\ndrift: p10 known/unknown µs per block of " +
		fmt.Sprint(measuredPairs/driftBlocks) + " pairs, in sample order\n")

	for _, r := range rows {
		parts := make([]string, len(r.drift))
		for i, p := range r.drift {
			parts[i] = us(p.Known) + "/" + us(p.Unknown)
		}

		fmt.Fprintf(&buf, "  %-32s %s  %s\n", r.flow, r.env, strings.Join(parts, " "))
	}

	t.Logf("results:\n%s", buf.String())
}

// logBudget prints the samples the default limits allow an attacker.
func logBudget(t *testing.T) {
	t.Helper()

	var buf bytes.Buffer

	w := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "flow\tsamples per candidate (default limits)\tsamples per source (default guards)")

	for _, b := range budget {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", b.flow, b.perCandidate, b.perSource)
	}

	_ = w.Flush()

	t.Logf("attacker's budget:\n%s", buf.String())
}
