package timing

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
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
}

var productionPlan = plan{warm: warmPairs, measured: measuredPairs, settle: settleGap}

// minDuration is the shortest test deadline TestEnumerationTiming accepts: a
// run takes 7-10 minutes of measurement plus container and seeding time, and
// the default go test timeout is ten.
const minDuration = 50 * time.Minute

// selfCheckSeeds are the five shuffles of the random-halves self-comparison.
var selfCheckSeeds = []uint64{11, 23, 37, 41, 53}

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
	selfObs   int
}

// TestEnumerationTiming measures, per flow, whether a known account's
// response time differs from an unknown one's against real PostgreSQL, in
// two environments: (a) the store as the helper serves it, and (b) the same
// with 1 ms ± 0.2 ms added to every store round trip. It is opt-in
// (SCRTY_TIMING=1) and prints its results; its failures are a broken path,
// too few samples or an invalid self-comparison, never a gap.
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
	t.Logf("plan: %d warm-up calls, %d pairs per flow, random order within a pair, settle gap %v (minimum), "+
		"runtime.GC() before each flow; %d users in the table, each known user used once",
		2*warmPairs, measuredPairs, settleGap, totalUsers)
	t.Logf("every gap is a LOWER BOUND: the test database runs with fsync=off, synchronous_commit=off and " +
		"full_page_writes=off, so a commit's real cost is absent and a known class that commits is measured faster " +
		"than in production")
	t.Logf("each verdict is read at the 95%% level, alone; nothing is aggregated across flows or environments. " +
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
		users, err := pop.take(productionPlan.warm + productionPlan.measured)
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

		pairs, err := measure(ctx, f, users, names, rng, productionPlan)
		if err != nil {
			t.Fatalf("environment %s: %v", e.name, err)
		}

		r, err := summarise(f.name, e.name, pairs)
		if err != nil {
			t.Fatalf("environment %s, flow %q: %v", e.name, f.name, err)
		}

		if r.selfObs*2 > len(selfCheckSeeds) {
			t.Errorf("environment %s, flow %q: INVALID RUN: the known class's random-halves self-comparison came "+
				"out observable in %d of %d shuffles", e.name, f.name, r.selfObs, len(selfCheckSeeds))
		}

		t.Logf("%s / %s: %d pairs in %v", e.name, f.name, len(pairs), time.Since(start).Round(time.Millisecond))

		rows = append(rows, r)
	}

	return rows
}

// measure runs f: runtime.GC(), p.warm uncounted pairs, then p.measured
// counted ones, each pair in random order, every call path-checked and
// followed by the settle gap. Only the library call is timed. A call that
// fails its check ends the run with an error naming the flow, the class and
// the subject; no failed call is recorded. Every pair that reaches the end
// is counted, so a class cannot finish short of p.measured samples: the run
// either returns exactly that many pairs or an error.
func measure(
	ctx context.Context, f flow, users []knownUser, names *unknownNames, rng *rand.Rand, p plan,
) ([]Pair, error) {
	if len(users) < p.warm+p.measured {
		return nil, fmt.Errorf("flow %q: %d known users, need %d", f.name, len(users), p.warm+p.measured)
	}

	runtime.GC()

	next := 0
	one := func(known bool) (time.Duration, error) {
		s := subject{known: known}
		if known {
			s.name = users[next].username
			next++
		} else {
			s.name = names.next()
		}

		start := time.Now()
		err := f.call(ctx, s)
		d := time.Since(start)

		if cerr := f.check(s, err); cerr != nil {
			class := "unknown"
			if known {
				class = "known"
			}

			return 0, fmt.Errorf("flow %q: %s call for %q: %w", f.name, class, s.name, cerr)
		}

		time.Sleep(p.settle)

		return d, nil
	}

	out := make([]Pair, 0, p.measured)

	for i := range p.warm + p.measured {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("flow %q: stopped after %d pairs: %w", f.name, len(out), err)
		}

		var (
			pair Pair
			err  error
		)

		if rng.IntN(2) == 0 {
			if pair.Known, err = one(true); err == nil {
				pair.Unknown, err = one(false)
			}
		} else {
			if pair.Unknown, err = one(false); err == nil {
				pair.Known, err = one(true)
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
		return nil, fmt.Errorf("flow %q: after the last call: %w", f.name, err)
	}

	return out, nil
}

// summarise classifies pairs and runs the self-comparison and the drift.
func summarise(flowName, envName string, pairs []Pair) (row, error) {
	res, err := classify(pairs)
	if err != nil {
		return row{}, fmt.Errorf("classify: %w", err)
	}

	known := make([]time.Duration, len(pairs))
	for i, p := range pairs {
		known[i] = p.Known
	}

	_, self, err := selfCheck(known, selfCheckSeeds)
	if err != nil {
		return row{}, fmt.Errorf("self-check: %w", err)
	}

	obs := 0
	for _, r := range self {
		if r.Observable {
			obs++
		}
	}

	drift, err := driftByBlock(pairs, driftBlocks)
	if err != nil {
		return row{}, fmt.Errorf("drift: %w", err)
	}

	return row{flow: flowName, env: envName, n: len(pairs), res: res, drift: drift, selfObs: obs}, nil
}

func us(d time.Duration) string { return fmt.Sprintf("%.1f", float64(d)/float64(time.Microsecond)) }

// logRows prints the results table, then the drift per row.
func logRows(t *testing.T, rows []row) {
	t.Helper()

	var buf bytes.Buffer

	w := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "flow\tenv\tn\tknown p10 µs\tunknown p10 µs\tp10 diff µs\tp5 diff µs\t95% CI µs\t"+
		"spread µs\tnoise sd µs\tsamples needed\tobservable\tself-check obs")

	for _, r := range rows {
		need := "∞"
		if r.res.SamplesNeeded != math.MaxInt {
			need = fmt.Sprint(r.res.SamplesNeeded)
		}

		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t[%s, %s]\t%s\t%s\t%s\t%v\t%d/%d\n",
			r.flow, r.env, r.n, us(r.res.KnownP10), us(r.res.UnknownP10), us(r.res.P10Diff), us(r.res.P5Diff),
			us(r.res.CILow), us(r.res.CIHigh), us(r.res.Spread), us(r.res.NoiseSD), need, r.res.Observable,
			r.selfObs, len(selfCheckSeeds))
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

	for _, b := range slices.Clone(budget) {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", b.flow, b.perCandidate, b.perSource)
	}

	_ = w.Flush()

	t.Logf("attacker's budget:\n%s", buf.String())
}
