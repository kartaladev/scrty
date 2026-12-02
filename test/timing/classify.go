package timing

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"time"
)

// Errors returned by classify and selfCompare.
var (
	// ErrNoPairs reports empty input.
	ErrNoPairs = errors.New("timing: no pairs")
	// ErrTooFewPairs reports fewer than minPairs pairs, too few to bootstrap.
	ErrTooFewPairs = errors.New("timing: too few pairs")
	// ErrNegativeDuration reports a negative duration in the input.
	ErrNegativeDuration = errors.New("timing: negative duration")
	// ErrNoSeeds reports an empty seed list given to selfCheck.
	ErrNoSeeds = errors.New("timing: no seeds")
	// ErrBadBlocks reports a block count that is not in 1..len(pairs).
	ErrBadBlocks = errors.New("timing: bad block count")
)

const (
	// minPairs is the fewest pairs classify accepts. Below it a block
	// bootstrap has too few distinct blocks for a meaningful interval.
	minPairs = 100
	// resamples is the bootstrap resample count.
	resamples = 1000
	// bootstrapSeed makes classify deterministic.
	bootstrapSeed = 0x5c47e11a
	// samplesUnbounded is reported in SamplesNeeded when the p10 gap is not
	// positive, so no number of samples is expected to reveal it.
	samplesUnbounded = math.MaxInt
)

// Pair is one paired observation: a known-account and an unknown-account
// duration measured back to back.
type Pair struct{ Known, Unknown time.Duration }

// Result is the outcome of classify. Positive differences mean the known
// class is slower.
type Result struct {
	// P10Diff and P5Diff are p10(known)-p10(unknown) and p5(known)-p5(unknown).
	P10Diff, P5Diff time.Duration
	// CILow and CIHigh bound the 95% paired block-bootstrap interval of P10Diff.
	CILow, CIHigh time.Duration
	// KnownP10 and UnknownP10 are the absolute 10th percentiles of each class;
	// P10Diff is their difference.
	KnownP10, UnknownP10 time.Duration
	// KnownMedian and UnknownMedian are the absolute medians of each class.
	KnownMedian, UnknownMedian time.Duration
	// Spread is p25-p5 of the known class, for context only.
	Spread time.Duration
	// NoiseSD is the sample standard deviation of the per-pair differences
	// (known-unknown), the noise an attacker averaging pairs has to beat.
	NoiseSD time.Duration
	// SamplesNeeded is max(1, ceil((NoiseSD/P10Diff)^2)), the pairs an
	// averaging attacker needs at about one standard error. It is math.MaxInt
	// when P10Diff is not positive.
	SamplesNeeded int
	// Observable is true when CILow > 0.
	Observable bool
}

// percentile returns the p-th percentile (0..1) of an ascending-sorted slice
// by linear interpolation between closest ranks (type 7). sorted must not be
// empty.
func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 1 {
		return sorted[0]
	}
	pos := p * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	if lo >= len(sorted)-1 {
		return sorted[len(sorted)-1]
	}
	frac := pos - float64(lo)
	return sorted[lo] + time.Duration(frac*float64(sorted[lo+1]-sorted[lo]))
}

func sortedCopy(d []time.Duration) []time.Duration {
	c := slices.Clone(d)
	slices.Sort(c)
	return c
}

func validate(pairs []Pair) error {
	if len(pairs) == 0 {
		return ErrNoPairs
	}
	if len(pairs) < minPairs {
		return fmt.Errorf("%w: got %d, need %d", ErrTooFewPairs, len(pairs), minPairs)
	}
	for i, p := range pairs {
		if p.Known < 0 || p.Unknown < 0 {
			return fmt.Errorf("%w: pair %d", ErrNegativeDuration, i)
		}
	}
	return nil
}

func split(pairs []Pair) (known, unknown []time.Duration) {
	known = make([]time.Duration, len(pairs))
	unknown = make([]time.Duration, len(pairs))
	for i, p := range pairs {
		known[i], unknown[i] = p.Known, p.Unknown
	}
	return known, unknown
}

// classify decides whether the known class is observably slower than the
// unknown class at the 10th percentile. The interval comes from a
// 1,000-resample paired block bootstrap: contiguous blocks of ceil(sqrt(n))
// pairs are drawn with replacement, each pair kept intact, which preserves the
// pairing and slow drift. It uses a fixed seed, so equal input gives equal
// output. The input is never modified.
func classify(pairs []Pair) (Result, error) {
	if err := validate(pairs); err != nil {
		return Result{}, err
	}
	n := len(pairs)
	known, unknown := split(pairs)
	sk, su := sortedCopy(known), sortedCopy(unknown)

	res := Result{
		P10Diff: percentile(sk, 0.10) - percentile(su, 0.10),
		P5Diff:  percentile(sk, 0.05) - percentile(su, 0.05),
		Spread:  percentile(sk, 0.25) - percentile(sk, 0.05),

		KnownP10:      percentile(sk, 0.10),
		UnknownP10:    percentile(su, 0.10),
		KnownMedian:   percentile(sk, 0.50),
		UnknownMedian: percentile(su, 0.50),
	}

	// Noise: SD of per-pair differences.
	var mean float64
	for _, p := range pairs {
		mean += float64(p.Known - p.Unknown)
	}
	mean /= float64(n)
	var ss float64
	for _, p := range pairs {
		d := float64(p.Known-p.Unknown) - mean
		ss += d * d
	}
	res.NoiseSD = time.Duration(math.Sqrt(ss / float64(n-1)))

	res.SamplesNeeded = samplesUnbounded
	if res.P10Diff > 0 {
		r := math.Ceil(math.Pow(float64(res.NoiseSD)/float64(res.P10Diff), 2))
		if r < float64(samplesUnbounded) {
			// At least one sample, even when the data show no noise at all.
			res.SamplesNeeded = max(1, int(r))
		}
	}

	// Paired block bootstrap of the p10 difference.
	block := int(math.Ceil(math.Sqrt(float64(n))))
	rng := rand.New(rand.NewPCG(bootstrapSeed, bootstrapSeed^0x9e3779b97f4a7c15)) //nolint:gosec // deterministic statistics, not security
	diffs := make([]time.Duration, resamples)
	bk := make([]time.Duration, n)
	bu := make([]time.Duration, n)
	for r := range diffs {
		for filled := 0; filled < n; {
			start := rng.IntN(n - block + 1)
			take := min(block, n-filled)
			copy(bk[filled:filled+take], known[start:start+take])
			copy(bu[filled:filled+take], unknown[start:start+take])
			filled += take
		}
		slices.Sort(bk)
		slices.Sort(bu)
		diffs[r] = percentile(bk, 0.10) - percentile(bu, 0.10)
	}
	slices.Sort(diffs)
	res.CILow = percentile(diffs, 0.025)
	res.CIHigh = percentile(diffs, 0.975)
	res.Observable = res.CILow > 0
	return res, nil
}

// selfCompare is the harness's null check: it shuffles one class with the
// given seed, splits it into two halves, pairs them and classifies. A class
// compared with itself must not be observable. The input is not modified.
func selfCompare(known []time.Duration, seed uint64) (Result, error) {
	if len(known) == 0 {
		return Result{}, ErrNoPairs
	}
	c := slices.Clone(known)
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // deterministic statistics, not security
	rng.Shuffle(len(c), func(i, j int) { c[i], c[j] = c[j], c[i] })
	half := len(c) / 2
	pairs := make([]Pair, half)
	for i := range pairs {
		pairs[i] = Pair{Known: c[i], Unknown: c[half+i]}
	}
	return classify(pairs)
}

// majorityObservable reports whether a strict majority of the results are
// Observable. An empty list is not a majority.
func majorityObservable(rs []Result) bool {
	return countObservable(rs)*2 > len(rs)
}

// countObservable returns how many of the results are Observable.
func countObservable(rs []Result) int {
	n := 0
	for _, r := range rs {
		if r.Observable {
			n++
		}
	}
	return n
}

// selfCheck runs selfCompare once per seed and voids the run only when a
// strict majority of the seeds come out Observable. One one-sided 95% check
// flags pure noise by chance about 1 run in 40, so a single selfCompare would
// void good runs; a majority over several shuffles does not, yet a class whose
// halves really differ (a defect in the harness) is flagged by most shuffles.
// It returns the per-seed results. An empty seed list is refused with
// ErrNoSeeds, and the first selfCompare error is returned wrapped.
func selfCheck(known []time.Duration, seeds []uint64) (voided bool, results []Result, err error) {
	return selfCheckWith(func(seed uint64) (Result, error) { return selfCompare(known, seed) }, seeds)
}

// selfCheckWith is selfCheck over an injectable per-seed comparison, so the
// vote can be driven with scripted results.
func selfCheckWith(compare func(seed uint64) (Result, error), seeds []uint64) (voided bool, results []Result, err error) {
	if len(seeds) == 0 {
		return false, nil, ErrNoSeeds
	}
	results = make([]Result, 0, len(seeds))
	for _, seed := range seeds {
		r, err := compare(seed)
		if err != nil {
			return false, nil, fmt.Errorf("timing: self-compare with seed %d: %w", seed, err)
		}
		results = append(results, r)
	}
	return majorityObservable(results), results, nil
}

// driftByBlock splits the pairs, in sample order, into blocks consecutive
// slices of near-equal size and returns the p10 of the known and of the
// unknown durations of each as a Pair. It shows slow drift across a run. It
// returns ErrBadBlocks unless 1 <= blocks <= len(pairs). The input is not
// modified.
func driftByBlock(pairs []Pair, blocks int) ([]Pair, error) {
	if blocks <= 0 || blocks > len(pairs) {
		return nil, fmt.Errorf("%w: %d blocks for %d pairs", ErrBadBlocks, blocks, len(pairs))
	}
	out := make([]Pair, blocks)
	for b := range out {
		lo, hi := b*len(pairs)/blocks, (b+1)*len(pairs)/blocks
		known, unknown := split(pairs[lo:hi])
		slices.Sort(known)
		slices.Sort(unknown)
		out[b] = Pair{Known: percentile(known, 0.10), Unknown: percentile(unknown, 0.10)}
	}
	return out, nil
}
