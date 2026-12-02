package timing

import (
	"errors"
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// synth builds n deterministic pairs: Unknown = base + noise, Known = an
// independent draw shifted by gap. Noise is Gaussian with a standard deviation
// of noise, clamped at zero so no duration is negative.
func synth(seed uint64, n int, base, gap, noise time.Duration) []Pair {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // deterministic statistics, not security
	draw := func() time.Duration {
		if noise <= 0 {
			return 0
		}
		return time.Duration(r.NormFloat64() * float64(noise))
	}
	clamp := func(d time.Duration) time.Duration { return max(d, 0) }
	pairs := make([]Pair, n)
	for i := range pairs {
		pairs[i] = Pair{Known: clamp(base + gap + draw()), Unknown: clamp(base + draw())}
	}
	return pairs
}

// alternating builds n pairs with a constant Unknown and a Known that
// alternates between lo and hi, so every statistic is known exactly.
func alternating(n int, unknown, lo, hi time.Duration) []Pair {
	pairs := make([]Pair, n)
	for i := range pairs {
		k := lo
		if i%2 == 1 {
			k = hi
		}
		pairs[i] = Pair{Known: k, Unknown: unknown}
	}
	return pairs
}

func TestClassify(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		pairs  []Pair
		assert func(t *testing.T, res Result, err error)
	}

	cases := []testCase{
		{
			name:  "200us gap on low noise is observable",
			pairs: synth(1, 2000, 5*time.Millisecond, 200*time.Microsecond, 20*time.Microsecond),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				assert.True(t, res.Observable, "expected observable")
				assert.Positive(t, res.CILow)
				assert.GreaterOrEqual(t, res.CIHigh, res.CILow)
				assert.InDelta(t, float64(200*time.Microsecond), float64(res.P10Diff), float64(30*time.Microsecond))
				assert.Equal(t, res.P10Diff, res.KnownP10-res.UnknownP10)
				assert.Greater(t, res.KnownMedian, res.UnknownMedian)
				assert.InDelta(t, float64(5*time.Millisecond+200*time.Microsecond), float64(res.KnownMedian), float64(30*time.Microsecond))
				assert.InDelta(t, float64(5*time.Millisecond), float64(res.UnknownMedian), float64(30*time.Microsecond))
				assert.Less(t, res.UnknownP10, res.UnknownMedian)
			},
		},
		{
			name:  "zero gap is not observable",
			pairs: synth(2, 2000, 5*time.Millisecond, 0, 50*time.Microsecond),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				assert.False(t, res.Observable)
				assert.LessOrEqual(t, res.CILow, time.Duration(0))
			},
		},
		{
			// The seed is pinned: the realised p10 gap of one sample is noisy, so
			// only the verdict is asserted, and only for this seed. The
			// SamplesNeeded arithmetic is pinned by the deterministic row below.
			name:  "2us gap under 50us noise is not observable (pinned seed)",
			pairs: synth(1, 2000, 5*time.Millisecond, 2*time.Microsecond, 50*time.Microsecond),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				assert.False(t, res.Observable)
			},
		},
		{
			// 200 pairs, Unknown always 1000us, Known alternating 1100us/1900us.
			// Known p10: the lowest 100 values are 1100us, so p10 = 1100us and
			// P10Diff = 100us. Diffs are 100us/900us in equal numbers: mean 500us,
			// every deviation +-400us, SD = 400us*sqrt(200/199) = 401.0037us.
			// SamplesNeeded = ceil((401.0037/100)^2) = ceil(16*200/199) = 17.
			name:  "deterministic gap and noise give an exact SamplesNeeded",
			pairs: alternating(200, 1000*time.Microsecond, 1100*time.Microsecond, 1900*time.Microsecond),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, 100*time.Microsecond, res.P10Diff)
				assert.InDelta(t, 401003.7, float64(res.NoiseSD), 1)
				assert.Equal(t, int(math.Ceil(16.0*200/199)), res.SamplesNeeded)
				assert.Equal(t, 17, res.SamplesNeeded)
			},
		},
		{
			name:  "constant data has zero noise and still needs one sample",
			pairs: alternating(200, 5*time.Microsecond, 10*time.Microsecond, 10*time.Microsecond),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				assert.Zero(t, res.NoiseSD)
				assert.Equal(t, 1, res.SamplesNeeded)
				assert.True(t, res.Observable)
			},
		},
		{
			name:  "known faster than unknown is not observable and unbounded",
			pairs: synth(3, 2000, 5*time.Millisecond, -200*time.Microsecond, 20*time.Microsecond),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				assert.Negative(t, res.P10Diff)
				assert.False(t, res.Observable)
				assert.Equal(t, math.MaxInt, res.SamplesNeeded)
			},
		},
		{
			name:  "nil input is refused",
			pairs: nil,
			assert: func(t *testing.T, _ Result, err error) {
				require.ErrorIs(t, err, ErrNoPairs)
			},
		},
		{
			name:  "too few pairs is refused",
			pairs: synth(4, minPairs-1, time.Millisecond, 0, 10*time.Microsecond),
			assert: func(t *testing.T, _ Result, err error) {
				require.ErrorIs(t, err, ErrTooFewPairs)
			},
		},
		{
			name: "negative duration is refused",
			pairs: func() []Pair {
				p := synth(5, 500, time.Millisecond, 0, 10*time.Microsecond)
				p[17].Known = -1
				return p
			}(),
			assert: func(t *testing.T, _ Result, err error) {
				require.ErrorIs(t, err, ErrNegativeDuration)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			orig := append([]Pair(nil), tc.pairs...)
			res, err := classify(tc.pairs)
			tc.assert(t, res, err)
			if err == nil {
				assert.GreaterOrEqual(t, res.CIHigh, res.CILow, "interval must be ordered")
			}
			// Determinism: the same input gives the same Result.
			res2, err2 := classify(tc.pairs)
			assert.Equal(t, err, err2)
			assert.Equal(t, res, res2)
			assert.Equal(t, orig, tc.pairs, "input must not be mutated")
		})
	}
}

func TestSelfCompare(t *testing.T) {
	t.Parallel()

	noisy := func(seed uint64, n int) []time.Duration {
		r := rand.New(rand.NewPCG(seed, 7)) //nolint:gosec // deterministic statistics, not security
		out := make([]time.Duration, n)
		for i := range out {
			out[i] = 5*time.Millisecond + time.Duration(r.Int64N(int64(80*time.Microsecond)))
		}
		return out
	}

	// ramp is a class sorted descending with strong drift: 3ms down to 1ms.
	ramp := func(seed uint64, n int) []time.Duration {
		r := rand.New(rand.NewPCG(seed, 7)) //nolint:gosec // deterministic statistics, not security
		out := make([]time.Duration, n)
		for i := range out {
			out[i] = 3*time.Millisecond - 2*time.Millisecond*time.Duration(i)/time.Duration(n) +
				time.Duration(r.Int64N(int64(20*time.Microsecond)))
		}
		return out
	}

	type testCase struct {
		name   string
		known  []time.Duration
		assert func(t *testing.T, res Result, err error)
	}
	cases := []testCase{
		{
			// Without the shuffle the first half (the slow end) is Known and the
			// second half Unknown, a ~1ms gap that would read as observable.
			name:  "a drifting class sorted slow-first is not observable once shuffled",
			known: ramp(13, 2000),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				assert.False(t, res.Observable)
				assert.Less(t, res.P10Diff.Abs(), 100*time.Microsecond)

				// The same class, unshuffled, IS observable: the shuffle matters.
				c := ramp(13, 2000)
				half := len(c) / 2
				pairs := make([]Pair, half)
				for i := range pairs {
					pairs[i] = Pair{Known: c[i], Unknown: c[half+i]}
				}
				raw, rawErr := classify(pairs)
				require.NoError(t, rawErr)
				assert.True(t, raw.Observable)
			},
		},
		{
			name:  "odd-length class drops the odd element without error",
			known: noisy(14, 4001),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				assert.False(t, res.Observable)
			},
		},
		{
			name:  "one noisy class is not observable against itself",
			known: noisy(11, 4000),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				assert.False(t, res.Observable)
			},
		},
		{
			name:  "empty class is refused",
			known: nil,
			assert: func(t *testing.T, _ Result, err error) {
				require.Error(t, err)
			},
		},
		{
			name:  "tiny class is refused",
			known: noisy(12, 10),
			assert: func(t *testing.T, _ Result, err error) {
				require.ErrorIs(t, err, ErrTooFewPairs)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			orig := append([]time.Duration(nil), tc.known...)
			res, err := selfCompare(tc.known, 42)
			tc.assert(t, res, err)
			assert.Equal(t, orig, tc.known)
		})
	}
}

func TestMajorityObservable(t *testing.T) {
	t.Parallel()

	mk := func(obs ...bool) []Result {
		rs := make([]Result, len(obs))
		for i, o := range obs {
			rs[i].Observable = o
		}
		return rs
	}
	type testCase struct {
		name    string
		results []Result
		assert  func(t *testing.T, got bool)
	}
	cases := []testCase{
		{"empty is false", nil, func(t *testing.T, got bool) { assert.False(t, got) }},
		{"0 of 5 is false", mk(false, false, false, false, false), func(t *testing.T, got bool) { assert.False(t, got) }},
		{"2 of 5 is false", mk(true, false, true, false, false), func(t *testing.T, got bool) { assert.False(t, got) }},
		{"3 of 5 is true", mk(true, true, false, true, false), func(t *testing.T, got bool) { assert.True(t, got) }},
		{"5 of 5 is true", mk(true, true, true, true, true), func(t *testing.T, got bool) { assert.True(t, got) }},
		{"2 of 4 is not a strict majority", mk(true, true, false, false), func(t *testing.T, got bool) { assert.False(t, got) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, majorityObservable(tc.results))
		})
	}
}

func TestSelfCheck(t *testing.T) {
	t.Parallel()

	noisy := func(seed uint64, n int) []time.Duration {
		r := rand.New(rand.NewPCG(seed, 7)) //nolint:gosec // deterministic statistics, not security
		out := make([]time.Duration, n)
		for i := range out {
			out[i] = 5*time.Millisecond + time.Duration(r.Int64N(int64(80*time.Microsecond)))
		}
		return out
	}
	seeds := []uint64{1, 2, 3, 4, 5}

	type testCase struct {
		name   string
		known  []time.Duration
		seeds  []uint64
		assert func(t *testing.T, voided bool, results []Result, err error)
	}
	cases := []testCase{
		{
			name:  "pure noise with five seeds is not voided",
			known: noisy(21, 4000),
			seeds: seeds,
			assert: func(t *testing.T, voided bool, results []Result, err error) {
				require.NoError(t, err)
				assert.False(t, voided)
				assert.Len(t, results, len(seeds))
			},
		},
		{
			name:  "empty seed list is refused",
			known: noisy(22, 4000),
			seeds: nil,
			assert: func(t *testing.T, _ bool, _ []Result, err error) {
				require.ErrorIs(t, err, ErrNoSeeds)
			},
		},
		{
			name:  "a class too small to compare is refused",
			known: noisy(23, 10),
			seeds: seeds,
			assert: func(t *testing.T, voided bool, _ []Result, err error) {
				require.ErrorIs(t, err, ErrTooFewPairs)
				assert.False(t, voided)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			voided, results, err := selfCheck(tc.known, tc.seeds)
			tc.assert(t, voided, results, err)
		})
	}
}

func TestDriftByBlock(t *testing.T) {
	t.Parallel()

	// A known class ramping 1000us -> 1999us, one us per pair; unknown constant.
	ramp := make([]Pair, 1000)
	for i := range ramp {
		ramp[i] = Pair{Known: 1000*time.Microsecond + time.Duration(i)*time.Microsecond, Unknown: 500 * time.Microsecond}
	}

	type testCase struct {
		name   string
		pairs  []Pair
		blocks int
		assert func(t *testing.T, got []Pair, err error)
	}
	cases := []testCase{
		{
			// Block 0 holds ramp values 0..249us above 1000us: p10 = 24.9us.
			name:   "a ramping known class gives increasing block p10s",
			pairs:  ramp,
			blocks: 4,
			assert: func(t *testing.T, got []Pair, err error) {
				require.NoError(t, err)
				require.Len(t, got, 4)
				assert.Equal(t, 1000*time.Microsecond+24900*time.Nanosecond, got[0].Known)
				for i := 1; i < len(got); i++ {
					assert.Greater(t, got[i].Known, got[i-1].Known)
				}
				for _, g := range got {
					assert.Equal(t, 500*time.Microsecond, g.Unknown)
				}
			},
		},
		{
			name:   "one block is the whole-run p10",
			pairs:  ramp,
			blocks: 1,
			assert: func(t *testing.T, got []Pair, err error) {
				require.NoError(t, err)
				require.Len(t, got, 1)
				assert.Equal(t, 1000*time.Microsecond+99900*time.Nanosecond, got[0].Known)
			},
		},
		{
			name:   "as many blocks as pairs is allowed",
			pairs:  ramp,
			blocks: len(ramp),
			assert: func(t *testing.T, got []Pair, err error) {
				require.NoError(t, err)
				assert.Len(t, got, len(ramp))
			},
		},
		{
			name:   "zero blocks is refused",
			pairs:  ramp,
			blocks: 0,
			assert: func(t *testing.T, _ []Pair, err error) { require.ErrorIs(t, err, ErrBadBlocks) },
		},
		{
			name:   "negative blocks is refused",
			pairs:  ramp,
			blocks: -1,
			assert: func(t *testing.T, _ []Pair, err error) { require.ErrorIs(t, err, ErrBadBlocks) },
		},
		{
			name:   "more blocks than pairs is refused",
			pairs:  ramp,
			blocks: len(ramp) + 1,
			assert: func(t *testing.T, _ []Pair, err error) { require.ErrorIs(t, err, ErrBadBlocks) },
		},
		{
			name:   "no pairs is refused",
			pairs:  nil,
			blocks: 1,
			assert: func(t *testing.T, _ []Pair, err error) { require.ErrorIs(t, err, ErrBadBlocks) },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			orig := append([]Pair(nil), tc.pairs...)
			got, err := driftByBlock(tc.pairs, tc.blocks)
			tc.assert(t, got, err)
			assert.Equal(t, orig, tc.pairs, "input must not be mutated")
		})
	}
}

func TestSelfCheckWith(t *testing.T) {
	t.Parallel()

	errBoom := errors.New("boom")
	seeds := []uint64{0, 1, 2, 3, 4}
	// script returns a compare that reports obs[seed] as Observable.
	script := func(obs ...bool) func(uint64) (Result, error) {
		return func(seed uint64) (Result, error) {
			return Result{Observable: obs[seed]}, nil
		}
	}

	type testCase struct {
		name    string
		compare func(seed uint64) (Result, error)
		seeds   []uint64
		assert  func(t *testing.T, voided bool, results []Result, err error)
	}
	cases := []testCase{
		{
			name:    "3 of 5 observable voids the run",
			compare: script(true, false, true, false, true),
			seeds:   seeds,
			assert: func(t *testing.T, voided bool, results []Result, err error) {
				require.NoError(t, err)
				assert.True(t, voided)
				assert.Len(t, results, 5)
			},
		},
		{
			name:    "2 of 5 observable does not void the run",
			compare: script(true, false, true, false, false),
			seeds:   seeds,
			assert: func(t *testing.T, voided bool, results []Result, err error) {
				require.NoError(t, err)
				assert.False(t, voided)
				assert.Len(t, results, 5)
			},
		},
		{
			// An "any observable" vote would void here; only a majority may.
			name:    "1 of 5 observable does not void the run",
			compare: script(false, false, true, false, false),
			seeds:   seeds,
			assert: func(t *testing.T, voided bool, results []Result, err error) {
				require.NoError(t, err)
				assert.False(t, voided)
				assert.Len(t, results, 5)
			},
		},
		{
			name: "an error from one seed is returned wrapped",
			compare: func(seed uint64) (Result, error) {
				if seed == 2 {
					return Result{}, errBoom
				}
				return Result{Observable: true}, nil
			},
			seeds: seeds,
			assert: func(t *testing.T, voided bool, results []Result, err error) {
				require.ErrorIs(t, err, errBoom)
				assert.Contains(t, err.Error(), "seed 2")
				assert.False(t, voided)
				assert.Nil(t, results)
			},
		},
		{
			name:    "empty seed list is refused",
			compare: script(),
			seeds:   nil,
			assert: func(t *testing.T, voided bool, _ []Result, err error) {
				require.ErrorIs(t, err, ErrNoSeeds)
				assert.False(t, voided)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			voided, results, err := selfCheckWith(tc.compare, tc.seeds)
			tc.assert(t, voided, results, err)
		})
	}
}
