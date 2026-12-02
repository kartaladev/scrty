package timing

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"time"
)

// Errors returned by classify and driftByBlock.
var (
	// ErrNoPairs reports empty input.
	ErrNoPairs = errors.New("timing: no pairs")
	// ErrTooFewPairs reports fewer than minPairs pairs, too few to bootstrap.
	ErrTooFewPairs = errors.New("timing: too few pairs")
	// ErrNegativeDuration reports a negative duration in the input.
	ErrNegativeDuration = errors.New("timing: negative duration")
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
	// (known-unknown), reported as context: it is the noise of a per-pair
	// mean, not of the p10 estimator, and SamplesNeeded does not use it.
	NoiseSD time.Duration
	// SamplesNeeded is max(1, ceil(n·(h/P10Diff)²)), where n is the number of
	// pairs and h = (CIHigh-CILow)/2 the half-width of their CI: the pairs
	// needed to resolve P10Diff at the same one-sided 97.5% level as
	// Observable, from the p10 estimator's own spread. It is math.MaxInt when
	// P10Diff is not positive, or when the count does not fit an int.
	SamplesNeeded int
	// Observable is true when CILow > 0: the known class is slower at the
	// 10th percentile by a one-sided test at the 97.5% level.
	Observable bool
}

// samplesNeeded returns the pairs needed to resolve gap at the one-sided
// 97.5% level: max(1, ceil(n·(h/gap)²)), where h = (ciHigh-ciLow)/2 is the
// half-width of the 95% CI that n pairs gave. The CI's width shrinks as
// 1/sqrt(n), so at n·(h/gap)² pairs the half-width equals the gap and the
// lower bound reaches zero. It is samplesUnbounded when gap is not positive,
// since no number of samples reveals it, and when the result would not fit an
// int.
func samplesNeeded(n int, ciLow, ciHigh, gap time.Duration) int {
	if gap <= 0 {
		return samplesUnbounded
	}

	// In float64, so neither the width nor the square can overflow.
	h := (float64(ciHigh) - float64(ciLow)) / 2
	r := math.Ceil(float64(n) * math.Pow(h/float64(gap), 2))

	if r >= float64(samplesUnbounded) || math.IsNaN(r) {
		return samplesUnbounded
	}

	// At least one sample, even when the CI has no width at all.
	return max(1, int(r))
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
// unknown class at the 10th percentile: observable means the 95% interval's
// lower bound is above zero, a one-sided test at the 97.5% level. The interval comes from a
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
	res.SamplesNeeded = samplesNeeded(n, res.CILow, res.CIHigh, res.P10Diff)
	return res, nil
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
