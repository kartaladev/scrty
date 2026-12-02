package timing

import (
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
			// Every bootstrap resample (blocks of 15 consecutive pairs) holds
			// about half 1100us values, so its known p10 is 1100us and the CI
			// is exactly [100us, 100us]: half-width 0. SamplesNeeded =
			// max(1, ceil(200·(0/100)²)) = 1; the old (sd/gap)² gave 17.
			name:  "a CI of half-width zero needs one sample, whatever the per-pair noise",
			pairs: alternating(200, 1000*time.Microsecond, 1100*time.Microsecond, 1900*time.Microsecond),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, 100*time.Microsecond, res.P10Diff)
				assert.Equal(t, 100*time.Microsecond, res.CILow)
				assert.Equal(t, 100*time.Microsecond, res.CIHigh)
				assert.InDelta(t, 401003.7, float64(res.NoiseSD), 1, "the noise SD is still reported")
				assert.Equal(t, 1, res.SamplesNeeded)
			},
		},
		{
			// n·(h/gap)², with h the CI's half-width, from the result's own CI:
			// the gap and the noise are the same statistic. It must differ from
			// (NoiseSD/gap)², which measures the per-pair mean's noise instead.
			name:  "SamplesNeeded is n times the squared ratio of the CI half-width to the gap",
			pairs: synth(6, 2000, 5*time.Millisecond, 20*time.Microsecond, 50*time.Microsecond),
			assert: func(t *testing.T, res Result, err error) {
				require.NoError(t, err)
				require.Positive(t, res.P10Diff)
				h := float64(res.CIHigh-res.CILow) / 2
				require.Positive(t, h)
				want := max(1, int(math.Ceil(2000*math.Pow(h/float64(res.P10Diff), 2))))
				assert.Equal(t, want, res.SamplesNeeded)
				old := max(1, int(math.Ceil(math.Pow(float64(res.NoiseSD)/float64(res.P10Diff), 2))))
				assert.NotEqual(t, old, res.SamplesNeeded, "the old per-pair formula")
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

func TestSamplesNeeded(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name          string
		n             int
		ciLow, ciHigh time.Duration
		gap           time.Duration
		assert        func(t *testing.T, got int)
	}

	cases := []testCase{
		{
			// h = 50us, gap = 100us: 2000·(1/2)² = 500.
			name: "n times the squared half-width over gap",
			n:    2000, ciLow: 50 * time.Microsecond, ciHigh: 150 * time.Microsecond, gap: 100 * time.Microsecond,
			assert: func(t *testing.T, got int) { assert.Equal(t, 500, got) },
		},
		{
			// h = 10us, gap = 30us: 2000/9 = 222.2, rounded up.
			name: "a fractional result is rounded up",
			n:    2000, ciLow: 20 * time.Microsecond, ciHigh: 40 * time.Microsecond, gap: 30 * time.Microsecond,
			assert: func(t *testing.T, got int) { assert.Equal(t, 223, got) },
		},
		{
			name: "a result below one is one",
			n:    100, ciLow: 999 * time.Microsecond, ciHigh: 1001 * time.Microsecond, gap: time.Millisecond,
			assert: func(t *testing.T, got int) { assert.Equal(t, 1, got) },
		},
		{
			name: "a zero gap is unbounded",
			n:    2000, ciLow: -time.Microsecond, ciHigh: time.Microsecond, gap: 0,
			assert: func(t *testing.T, got int) { assert.Equal(t, math.MaxInt, got) },
		},
		{
			name: "a negative gap is unbounded",
			n:    2000, ciLow: -3 * time.Microsecond, ciHigh: -time.Microsecond, gap: -2 * time.Microsecond,
			assert: func(t *testing.T, got int) { assert.Equal(t, math.MaxInt, got) },
		},
		{
			name: "a result past math.MaxInt is unbounded, not wrapped",
			n:    2000, ciLow: 0, ciHigh: time.Duration(math.MaxInt64), gap: 1,
			assert: func(t *testing.T, got int) { assert.Equal(t, math.MaxInt, got) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, samplesNeeded(tc.n, tc.ciLow, tc.ciHigh, tc.gap))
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
