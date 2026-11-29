package password

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/identity"
)

// emptyHistory is a History with nothing in it; these tests only build policies.
type emptyHistory struct{}

func (emptyHistory) RecentPasswords(context.Context, identity.UserID, int) ([][]byte, error) {
	return nil, nil
}

func (emptyHistory) RetirePassword(context.Context, identity.UserID, []byte, int) error { return nil }

func (emptyHistory) ForgetPasswords(context.Context, identity.UserID) error { return nil }

// pepperedEncoder stands for a consumer encoder whose Match depends on its own
// configuration, so a second one of the same type is not interchangeable.
type pepperedEncoder struct{ pepper string }

func (e *pepperedEncoder) Encode(input string) ([]byte, error) {
	return []byte(e.pepper + ":" + input), nil
}

func (e *pepperedEncoder) Match(input string, encoded []byte) bool {
	return string(encoded) == e.pepper+":"+input
}

func (e *pepperedEncoder) Recognizes(encoded []byte) bool {
	return strings.HasPrefix(string(encoded), e.pepper+":")
}

func (*pepperedEncoder) NeedsUpgrade([]byte) bool { return false }

// countOfType reports how many matchers share enc's concrete type.
func countOfType(matchers []Encoder, enc Encoder) int {
	n := 0
	for _, m := range matchers {
		if reflect.TypeOf(m) == reflect.TypeOf(enc) {
			n++
		}
	}

	return n
}

func TestPolicy_NoReuse_DerivesOncePerStoredHash(t *testing.T) {
	t.Parallel()

	mustEnc := func(enc Encoder, err error) Encoder {
		require.NoError(t, err)
		return enc
	}

	argon := mustEnc(NewArgon2idEncoder())
	bc := mustEnc(NewBcryptEncoder())
	sc := mustEnc(NewScryptEncoder())
	consumer := &pepperedEncoder{pepper: "a"}

	type testCase struct {
		name   string
		enc    Encoder
		opts   []ReuseOption
		assert func(t *testing.T, g *Policy)
	}

	// onlyOwn asserts the policy's own algorithm is derived by exactly one
	// matcher, and that the other built-in algorithms are still matched.
	onlyOwn := func(total int) func(t *testing.T, g *Policy) {
		return func(t *testing.T, g *Policy) {
			assert.Same(t, g.enc, g.reuse.matchers[0], "the policy's own encoder comes first")
			assert.Equalf(t, 1, countOfType(g.reuse.matchers, g.enc),
				"a stored hash of the policy's own algorithm is derived by %d matchers, want 1",
				countOfType(g.reuse.matchers, g.enc))

			for _, builtin := range []Encoder{argon, bc, sc} {
				assert.Positivef(t, countOfType(g.reuse.matchers, builtin), "no matcher for %T", builtin)
			}

			assert.Len(t, g.reuse.matchers, total)
		}
	}

	cases := []testCase{
		{name: "an Argon2id policy", enc: argon, assert: onlyOwn(3)},
		{name: "a bcrypt policy", enc: bc, assert: onlyOwn(3)},
		{name: "a scrypt policy", enc: sc, assert: onlyOwn(3)},
		{name: "a consumer encoder policy keeps every built-in", enc: consumer, assert: onlyOwn(4)},
		{
			name: "consumer-supplied matchers of the policy's type are never left out",
			enc:  consumer,
			opts: []ReuseOption{WithReuseMatchers(&pepperedEncoder{pepper: "b"}, argon)},
			assert: func(t *testing.T, g *Policy) {
				assert.Equal(t, 2, countOfType(g.reuse.matchers, consumer))
				assert.Len(t, g.reuse.matchers, 3)
			},
		},
		{
			name: "a consumer-supplied built-in of the policy's type is kept",
			enc:  argon,
			opts: []ReuseOption{WithReuseMatchers(argon)},
			assert: func(t *testing.T, g *Policy) {
				assert.Equal(t, 2, countOfType(g.reuse.matchers, argon))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			g, err := NewPolicy(WithEncoder(tc.enc), NoReuse(emptyHistory{}, 3, tc.opts...))
			require.NoError(t, err)

			tc.assert(t, g)
		})
	}
}

// BenchmarkPolicy_NoReuse_CheckOwnAlgorithmMiss is a check against one stored hash
// of the policy's own algorithm that does not match, at default Argon2id
// parameters: it costs one derivation, not one per matcher of that algorithm.
func BenchmarkPolicy_NoReuse_CheckOwnAlgorithmMiss(b *testing.B) {
	enc, err := NewArgon2idEncoder()
	require.NoError(b, err)

	stored, err := enc.Encode("current")
	require.NoError(b, err)

	g, err := NewPolicy(WithEncoder(enc), NoReuse(emptyHistory{}, 1))
	require.NoError(b, err)

	user := &identity.Details{ID: "u-1", Password: stored}

	for b.Loop() {
		_ = g.Check(b.Context(), user, "candidate-not-the-current-one")
	}
}
