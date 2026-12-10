package password_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/password"
)

func TestWithNFC(t *testing.T) {
	t.Parallel()

	const (
		composed   = "café"
		decomposed = "café"
		invalid    = "\xff\xfe"
	)

	type testCase struct {
		name string
		// matchCalls is how many times the wrapped encoder's Match must be called;
		// zero means any number.
		matchCalls int
		assert     func(t *testing.T, plain password.Encoder, wrapped password.Encoder)
	}

	cases := []testCase{
		{
			name: "a decomposed password encoded matches its composed form",
			assert: func(t *testing.T, _ password.Encoder, wrapped password.Encoder) {
				encoded, err := wrapped.Encode(decomposed)
				require.NoError(t, err)

				assert.True(t, wrapped.Match(composed, encoded))
				assert.True(t, wrapped.Match(decomposed, encoded))
				assert.False(t, wrapped.NeedsUpgrade(encoded), "a hash of the NFC form is current")
			},
		},
		{
			name: "a hash stored before the opt-in still matches and needs an upgrade",
			assert: func(t *testing.T, plain password.Encoder, wrapped password.Encoder) {
				raw, err := plain.Encode(decomposed)
				require.NoError(t, err)

				assert.True(t, wrapped.Match(decomposed, raw), "the raw fallback matches")
				assert.True(t, wrapped.NeedsUpgrade(raw), "a raw-form match asks for a rehash")
			},
		},
		{
			name:       "a match costs two derivations",
			matchCalls: 2,
			assert: func(t *testing.T, _ password.Encoder, wrapped password.Encoder) {
				encoded, err := wrapped.Encode(composed)
				require.NoError(t, err)

				assert.True(t, wrapped.Match(composed, encoded))
			},
		},
		{
			name:       "a mismatch costs two derivations",
			matchCalls: 2,
			assert: func(t *testing.T, _ password.Encoder, wrapped password.Encoder) {
				encoded, err := wrapped.Encode(composed)
				require.NoError(t, err)

				assert.False(t, wrapped.Match("other", encoded))
			},
		},
		{
			name: "input that is not valid UTF-8 does not panic and matches its raw hash",
			assert: func(t *testing.T, plain password.Encoder, wrapped password.Encoder) {
				raw, err := plain.Encode(invalid)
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
			assert: func(t *testing.T, plain password.Encoder, _ password.Encoder) {
				encoded, err := plain.Encode(decomposed)
				require.NoError(t, err)

				assert.False(t, plain.Match(composed, encoded))
			},
		},
		{
			name: "recognition is the wrapped encoder's",
			assert: func(t *testing.T, _ password.Encoder, wrapped password.Encoder) {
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

			plain, err := password.NewScryptEncoder()
			require.NoError(t, err)

			ctrl := gomock.NewController(t)
			mock := NewMockEncoder(ctrl)
			mock.EXPECT().Encode(gomock.Any()).DoAndReturn(plain.Encode).AnyTimes()
			mock.EXPECT().Recognizes(gomock.Any()).DoAndReturn(plain.Recognizes).AnyTimes()
			mock.EXPECT().NeedsUpgrade(gomock.Any()).DoAndReturn(plain.NeedsUpgrade).AnyTimes()

			match := mock.EXPECT().Match(gomock.Any(), gomock.Any()).DoAndReturn(plain.Match)
			if tc.matchCalls > 0 {
				match.Times(tc.matchCalls)
			} else {
				match.AnyTimes()
			}

			tc.assert(t, plain, password.WithNFC(mock))
		})
	}
}

func TestWithNFC_KeepsBcryptInputLimit(t *testing.T) {
	t.Parallel()

	bcrypt, err := password.NewBcryptEncoder(password.WithBcryptCost(10))
	require.NoError(t, err)

	wrapped := password.WithNFC(bcrypt)

	limiter, ok := wrapped.(password.InputLimiter)
	require.True(t, ok, "the wrapper forwards the limit rather than hiding it")
	assert.Equal(t, 72, limiter.MaxInputBytes())

	p, err := password.NewPolicy(password.WithEncoder(wrapped))
	require.NoError(t, err)

	err = p.Check(t.Context(), checkUser(), strings.Repeat("x", 90))
	rejectedBy(password.RuleTooLong)(t, err)
}

func TestWithNFC_InputLimitIsZeroWhenInnerStatesNone(t *testing.T) {
	t.Parallel()

	wrapped := password.WithNFC(forwardingEncoder{inner: fastArgon2id(t)})

	limiter, ok := wrapped.(password.InputLimiter)
	require.True(t, ok)
	assert.Zero(t, limiter.MaxInputBytes(), "no limit stated by the wrapped encoder means none")
}

func TestWithNFC_RefusesANilEncoder(t *testing.T) {
	t.Parallel()

	var typedNil *password.Argon2idEncoder

	cases := []struct {
		name string
		enc  password.Encoder
	}{
		{name: "nil", enc: nil},
		{name: "typed nil", enc: typedNil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.PanicsWithError(t, "password: parameters the algorithm will refuse: WithNFC: encoder is nil",
				func() { password.WithNFC(tc.enc) })
		})
	}
}
