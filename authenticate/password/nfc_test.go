package password_test

import (
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/password"
)

// countingEncoder wraps an encoder and counts Match calls, so a test can see how
// many derivations a Match through a wrapper costs.
type countingEncoder struct {
	password.Encoder
	matches atomic.Int32
}

func (c *countingEncoder) Match(input string, encoded []byte) bool {
	c.matches.Add(1)

	return c.Encoder.Match(input, encoded)
}

func TestWithNFC(t *testing.T) {
	t.Parallel()

	const (
		composed   = "café"
		decomposed = "café"
		invalid    = "\xff\xfe"
	)

	newInner := func(t *testing.T) *countingEncoder {
		t.Helper()

		inner, err := password.NewScryptEncoder()
		require.NoError(t, err)

		return &countingEncoder{Encoder: inner}
	}

	type testCase struct {
		name   string
		assert func(t *testing.T, inner *countingEncoder, wrapped password.Encoder)
	}

	cases := []testCase{
		{
			name: "a decomposed password encoded matches its composed form",
			assert: func(t *testing.T, _ *countingEncoder, wrapped password.Encoder) {
				encoded, err := wrapped.Encode(decomposed)
				require.NoError(t, err)

				assert.True(t, wrapped.Match(composed, encoded))
				assert.True(t, wrapped.Match(decomposed, encoded))
				assert.False(t, wrapped.NeedsUpgrade(encoded), "a hash of the NFC form is current")
			},
		},
		{
			name: "a hash stored before the opt-in still matches and needs an upgrade",
			assert: func(t *testing.T, inner *countingEncoder, wrapped password.Encoder) {
				raw, err := inner.Encoder.Encode(decomposed)
				require.NoError(t, err)

				assert.True(t, wrapped.Match(decomposed, raw), "the raw fallback matches")
				assert.True(t, wrapped.NeedsUpgrade(raw), "a raw-form match asks for a rehash")
			},
		},
		{
			name: "a match costs two derivations",
			assert: func(t *testing.T, inner *countingEncoder, wrapped password.Encoder) {
				encoded, err := wrapped.Encode(composed)
				require.NoError(t, err)

				inner.matches.Store(0)

				assert.True(t, wrapped.Match(composed, encoded))
				assert.EqualValues(t, 2, inner.matches.Load())
			},
		},
		{
			name: "a mismatch costs two derivations",
			assert: func(t *testing.T, inner *countingEncoder, wrapped password.Encoder) {
				encoded, err := wrapped.Encode(composed)
				require.NoError(t, err)

				inner.matches.Store(0)

				assert.False(t, wrapped.Match("other", encoded))
				assert.EqualValues(t, 2, inner.matches.Load())
			},
		},
		{
			name: "input that is not valid UTF-8 does not panic and matches its raw hash",
			assert: func(t *testing.T, inner *countingEncoder, wrapped password.Encoder) {
				raw, err := inner.Encoder.Encode(invalid)
				require.NoError(t, err)

				assert.NotPanics(t, func() {
					assert.True(t, wrapped.Match(invalid, raw))
				})

				encoded, err := wrapped.Encode(invalid)
				require.NoError(t, err)
				assert.True(t, wrapped.Match(invalid, encoded))
			},
		},
		{
			name: "the unwrapped encoder still refuses a different form",
			assert: func(t *testing.T, inner *countingEncoder, _ password.Encoder) {
				encoded, err := inner.Encoder.Encode(decomposed)
				require.NoError(t, err)

				assert.False(t, inner.Encoder.Match(composed, encoded))
			},
		},
		{
			name: "recognition is the wrapped encoder's",
			assert: func(t *testing.T, _ *countingEncoder, wrapped password.Encoder) {
				assert.False(t, wrapped.Recognizes([]byte("not a hash")))

				encoded, err := wrapped.Encode("x")
				require.NoError(t, err)
				assert.True(t, wrapped.Recognizes(encoded))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			inner := newInner(t)
			tc.assert(t, inner, password.WithNFC(inner))
		})
	}
}
