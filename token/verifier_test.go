package token_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/token"
	"github.com/kartaladev/scrty/token/signingkey"
)

// TestNewVerifierValidation pins that every wiring mistake is refused at
// construction, identifiably and without matching message text, rather than
// surfacing at the first request.
func TestNewVerifierValidation(t *testing.T) {
	t.Parallel()

	refused := func(mentions string) func(*testing.T, token.Verifier, error) {
		return func(t *testing.T, ver token.Verifier, err error) {
			t.Helper()

			require.ErrorIs(t, err, token.ErrConfig)
			assert.Nil(t, ver, "a refused configuration yields no verifier")
			assert.Contains(t, err.Error(), mentions)
		}
	}
	constructed := func(t *testing.T, ver token.Verifier, err error) {
		t.Helper()

		require.NoError(t, err)
		assert.NotNil(t, ver)
	}

	type testCase struct {
		name   string
		opts   func(t *testing.T) []token.VerifyOption
		assert func(t *testing.T, ver token.Verifier, err error)
	}

	withKeys := func(opts ...token.VerifyOption) func(*testing.T) []token.VerifyOption {
		return func(t *testing.T) []token.VerifyOption {
			t.Helper()

			return append([]token.VerifyOption{token.WithVerifyKeySource(newKeySource(t))}, opts...)
		}
	}

	// withKeysWaived is withKeys for the rows about something other than the
	// issuer and the audience: it waives both, so each row is refused, or
	// constructed, for its own reason alone.
	withKeysWaived := func(opts ...token.VerifyOption) func(*testing.T) []token.VerifyOption {
		return withKeys(append([]token.VerifyOption{
			token.WithoutVerifyIssuer(), token.WithoutVerifyAudience(),
		}, opts...)...)
	}

	// consumerVerifyAt is what a consumer's own read-only clock reports for
	// the "consumer clock" row below. consumerVerifyKeys and consumerVerifyRaw
	// are shared with it, so the row can prove the verifier judged the token
	// against that instant rather than the system clock's: iat sits a minute
	// before it and exp an hour after, a token no system clock in this test
	// run would accept.
	consumerVerifyAt := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)
	consumerVerifyKeys := newKeySource(t)
	consumerVerifyRaw := signClaims(t, consumerVerifyKeys, map[string]any{
		"sub": "alice", "jti": "s-1",
		"iat": consumerVerifyAt.Add(-time.Minute).Unix(),
		"exp": consumerVerifyAt.Add(time.Hour).Unix(),
	})

	cases := []testCase{
		{
			name:   "no key source",
			opts:   func(_ *testing.T) []token.VerifyOption { return nil },
			assert: refused("key source"),
		},
		{
			// A non-nil interface holding a nil pointer: the plain nil check
			// lets it through, and it reaches the JOSE stack at the first
			// request instead of failing at wiring time.
			name: "a typed-nil key source",
			opts: func(_ *testing.T) []token.VerifyOption {
				var missing *signingkey.Keys

				return []token.VerifyOption{token.WithVerifyKeySource(missing)}
			},
			assert: refused("key source"),
		},
		{
			name:   "a nil clock",
			opts:   withKeysWaived(token.WithVerifyClock(nil)),
			assert: refused("clock"),
		},
		{
			name: "a typed-nil clock",
			opts: func(t *testing.T) []token.VerifyOption {
				t.Helper()

				var missing *clockwork.FakeClock

				return withKeysWaived(token.WithVerifyClock(missing))(t)
			},
			assert: refused("clock"),
		},
		{
			// A Now-only consumer type: `time-source` "Read-only source for a
			// read-only component". Construction succeeds, and the verifier
			// judges the token against the consumer's own clock: iat and exp
			// are only in range around consumerVerifyAt, not around the
			// system clock's own time.
			name: "a consumer's own read-only clock is the verifier's time source",
			opts: func(t *testing.T) []token.VerifyOption {
				t.Helper()

				return []token.VerifyOption{
					token.WithVerifyKeySource(consumerVerifyKeys),
					token.WithVerifyClock(fixedClock{at: consumerVerifyAt}),
					token.WithoutVerifyIssuer(), token.WithoutVerifyAudience(),
				}
			},
			assert: func(t *testing.T, ver token.Verifier, err error) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, ver)

				claims, verifyErr := ver.Verify(t.Context(), consumerVerifyRaw)
				require.NoError(t, verifyErr, "the verifier did not read the consumer's own clock")
				assert.NotNil(t, claims)
			},
		},
		{
			name:   "a zero maximum token size",
			opts:   withKeysWaived(token.WithVerifyMaxTokenSize(0)),
			assert: refused("maximum token size"),
		},
		{
			name:   "a negative maximum token size",
			opts:   withKeysWaived(token.WithVerifyMaxTokenSize(-1)),
			assert: refused("maximum token size"),
		},
		{
			name:   "a nil option is skipped",
			opts:   withKeys(nil, token.WithVerifyIssuer("https://auth.example"), nil, token.WithoutVerifyAudience()),
			assert: constructed,
		},
		{
			name:   "a key source alone is refused",
			opts:   withKeys(),
			assert: refused("issuer"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ver, err := token.NewVerifier(tc.opts(t)...)
			tc.assert(t, ver, err)
		})
	}
}

// TestVerifyKeySelection includes the two classic verifier bypasses. Their
// tokens are built by hand: asking the library to produce them would test its
// refusal to create a forgery rather than this package's refusal to accept one.
// If either row ever passes, verification is accepting a forged token.
func TestVerifyKeySelection(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		token  func(t *testing.T, keys *signingkey.Keys) string
		ctx    func(ctx context.Context) context.Context // nil means t.Context() unchanged
		assert func(t *testing.T, claims *token.Claims, err error)
	}

	// headed signs valid claims under the current RS256 key with its kid and the
	// verifier's typ, and exactly the alg given (nil leaves it out), so a row
	// refused was refused for its alg alone.
	headed := func(alg any) func(t *testing.T, keys *signingkey.Keys) string {
		return func(t *testing.T, keys *signingkey.Keys) string {
			t.Helper()

			raw := signWithHeader(t, keys, map[string]any{"alg": alg, "typ": token.TypeSessionToken})
			_, hasAlg := decodeHeader(t, raw)["alg"]
			require.Equal(t, alg != nil, hasAlg, "the header carries alg exactly when the row gives one")

			return raw
		}
	}

	cases := []testCase{
		{name: "a hand-written header naming the key's alg RS256 verifies", token: headed("RS256"), assert: accepted},
		{name: "a header naming no alg is refused", token: headed(nil), assert: rejected},
		{name: "a header naming an empty alg is refused", token: headed(""), assert: rejected},
		{name: "a header whose alg is not a string is refused", token: headed(1), assert: rejected},
		{name: "a header naming RS384 over the key's RS256 signature is refused", token: headed("RS384"), assert: rejected},
		{name: "a header naming none over the key's RS256 signature is refused", token: headed("none"), assert: rejected},
		{
			name: "a token this key source did not sign",
			token: func(t *testing.T, _ *signingkey.Keys) string {
				other, err := token.NewGenerator(newKeySource(t), token.WithoutIssuer(), token.WithoutAudience())
				require.NoError(t, err)

				raw, err := other.Generate(t.Context(), "s-1", alice())
				require.NoError(t, err)

				return raw
			},
			assert: rejected,
		},
		{
			name: "no key identifier in the header",
			token: func(t *testing.T, keys *signingkey.Keys) string {
				_, signer, signerErr := keys.Signer(t.Context(), signingkey.RS256)
				require.NoError(t, signerErr)

				return signRaw(t, signer, "", signingkey.RS256, validClaims(time.Now()))
			},
			assert: rejected,
		},
		{
			name: "a key identifier that is not in the set",
			token: func(t *testing.T, keys *signingkey.Keys) string {
				_, signer, signerErr := keys.Signer(t.Context(), signingkey.RS256)
				require.NoError(t, signerErr)

				return signRaw(t, signer, "not-a-kid-in-the-set", signingkey.RS256, validClaims(time.Now()))
			},
			assert: rejected,
		},
		{
			name: "the same claims named by the current key are accepted",
			token: func(t *testing.T, keys *signingkey.Keys) string {
				return signClaims(t, keys, validClaims(time.Now()))
			},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.NoError(t, err)
				require.NotNil(t, claims)
				assert.Equal(t, "alice", claims.Subject())
			},
		},
		{
			name: "alg none with an empty signature",
			token: func(t *testing.T, keys *signingkey.Keys) string {
				kid, _, signerErr := keys.Signer(t.Context(), signingkey.RS256)
				require.NoError(t, signerErr)

				header := encodeSegment(t, map[string]any{"alg": "none", "typ": "JWT", "kid": kid})
				claims := encodeSegment(t, validClaims(time.Now()))

				// An empty third segment: no signature at all.
				return header + "." + claims + "."
			},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.ErrorIs(t, err, token.ErrInvalid)
				assert.Nil(t, claims)
			},
		},
		{
			name: "HS256 over an RS256 key, signed with that key's public half as the secret",
			token: func(t *testing.T, keys *signingkey.Keys) string {
				kid, signer, signerErr := keys.Signer(t.Context(), signingkey.RS256)
				require.NoError(t, signerErr)

				// The attacker knows the public key: it is published in the
				// JWK Set. Using it as an HMAC secret is the algorithm
				// confusion attack.
				public, err := x509.MarshalPKIXPublicKey(signer.Public())
				require.NoError(t, err)

				header := encodeSegment(t, map[string]any{"alg": "HS256", "typ": "JWT", "kid": kid})
				claims := encodeSegment(t, validClaims(time.Now()))

				mac := hmac.New(sha256.New, public)
				_, err = mac.Write([]byte(header + "." + claims))
				require.NoError(t, err)

				return header + "." + claims + "." +
					base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
			},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.ErrorIs(t, err, token.ErrInvalid)
				assert.Nil(t, claims)
			},
		},
		{
			name: "one payload character changed on a validly signed token",
			token: func(t *testing.T, keys *signingkey.Keys) string {
				return tamperPayload(t, signClaims(t, keys, validClaims(time.Now())))
			},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.ErrorIs(t, err, token.ErrInvalid)
				assert.Nil(t, claims)
			},
		},
		{
			name: "a cancelled context returns the context error",
			token: func(t *testing.T, keys *signingkey.Keys) string {
				return signClaims(t, keys, validClaims(time.Now()))
			},
			ctx: func(ctx context.Context) context.Context {
				cancelled, cancel := context.WithCancel(ctx)
				cancel()

				return cancelled
			},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.ErrorIs(t, err, context.Canceled)
				assert.Nil(t, claims)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			keys := newKeySource(t)

			ver, err := token.NewVerifier(token.WithVerifyKeySource(keys), token.WithoutVerifyIssuer(), token.WithoutVerifyAudience())
			require.NoError(t, err)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			claims, err := ver.Verify(ctx, tc.token(t, keys))
			tc.assert(t, claims, err)
		})
	}
}

// Standalone, a table of its own: each row signs its own claims and verifies on its own clock.
func TestVerifyTimeChecks(t *testing.T) {
	t.Parallel()

	base := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)
	expiry := base.Add(15 * time.Minute)

	type testCase struct {
		name     string
		claims   map[string]any
		verifyAt time.Time
		assert   func(t *testing.T, claims *token.Claims, err error)
	}

	accepted := func(t *testing.T, claims *token.Claims, err error) {
		require.NoError(t, err)
		assert.NotNil(t, claims)
	}
	cases := []testCase{
		{
			name:     "a token with no exp is rejected",
			claims:   map[string]any{"sub": "alice", "jti": "s-1"},
			verifyAt: base,
			assert:   rejected,
		},
		{
			name:     "one second before exp is accepted",
			claims:   map[string]any{"sub": "alice", "jti": "s-1", "exp": expiry.Unix()},
			verifyAt: expiry.Add(-time.Second),
			assert:   accepted,
		},
		{
			name:     "one second after exp is rejected, so no skew is tolerated",
			claims:   map[string]any{"sub": "alice", "jti": "s-1", "exp": expiry.Unix()},
			verifyAt: expiry.Add(time.Second),
			assert:   rejected,
		},
		{
			// At one-second resolution a sub-second tolerance is invisible:
			// the row above passes whether or not half a second of skew is
			// allowed. Expiry is exclusive, so the instant named by exp is
			// already too late, and any tolerance at all shows up here.
			name:     "the instant named by exp is already rejected, so not even sub-second skew is tolerated",
			claims:   map[string]any{"sub": "alice", "jti": "s-1", "exp": expiry.Unix()},
			verifyAt: expiry,
			assert:   rejected,
		},
		{
			name: "an iat in the future is rejected",
			claims: map[string]any{
				"sub": "alice", "jti": "s-1",
				"iat": base.Add(time.Minute).Unix(),
				"exp": base.Add(time.Hour).Unix(),
			},
			verifyAt: base,
			assert:   rejected,
		},
		{
			name: "an nbf in the future is rejected",
			claims: map[string]any{
				"sub": "alice", "jti": "s-1",
				"nbf": base.Add(time.Minute).Unix(),
				"exp": base.Add(time.Hour).Unix(),
			},
			verifyAt: base,
			assert:   rejected,
		},
		{
			name: "an iat and nbf already past are accepted",
			claims: map[string]any{
				"sub": "alice", "jti": "s-1",
				"iat": base.Add(-time.Minute).Unix(),
				"nbf": base.Add(-time.Minute).Unix(),
				"exp": base.Add(time.Hour).Unix(),
			},
			verifyAt: base,
			assert:   accepted,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			keys := newKeySource(t)
			raw := signClaims(t, keys, tc.claims)

			ver, err := token.NewVerifier(
				token.WithVerifyKeySource(keys),
				token.WithVerifyClock(clockwork.NewFakeClockAt(tc.verifyAt)),
				token.WithoutVerifyIssuer(), token.WithoutVerifyAudience(),
			)
			require.NoError(t, err)

			claims, err := ver.Verify(t.Context(), raw)
			tc.assert(t, claims, err)
		})
	}
}

// TestVerifyClaimEnforcement pins that a configured iss or aud is enforced,
// that an empty one is refused at construction rather than enforced as the
// empty string, and that a check the consumer waived by name rejects nothing.
// Each row exercises one claim and waives the other.
//
// Issuer and audience share the whole call shape, so they share one table:
// kept apart, each gained rows the other lacked and neither absence was
// visible.
// Standalone, a table of its own: each row adds a claim and its own verifier options on a fixed clock.
func TestVerifyClaimEnforcement(t *testing.T) {
	t.Parallel()

	at := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)

	const (
		mine  = "https://auth.example"
		other = "https://evil.example"
	)

	type testCase struct {
		name       string
		claim      string
		value      any // nil means the token does not carry the claim
		configured []token.VerifyOption
		assert     func(t *testing.T, claims *token.Claims, err error)
	}

	refusedAtConstruction := func(t *testing.T, claims *token.Claims, err error) {
		t.Helper()

		require.ErrorIs(t, err, token.ErrConfig)
		assert.NotErrorIs(t, err, token.ErrInvalid)
		assert.Nil(t, claims)
	}

	// waiveTheOther waives the claim a row does not exercise, so the verdict
	// rests on the row's own claim alone.
	waiveTheOther := map[string]token.VerifyOption{
		"iss": token.WithoutVerifyAudience(),
		"aud": token.WithoutVerifyIssuer(),
	}

	cases := []testCase{
		{
			name:       "a configured issuer that matches is accepted",
			claim:      "iss",
			value:      mine,
			configured: []token.VerifyOption{token.WithVerifyIssuer(mine)},
			assert:     accepted,
		},
		{
			name:       "a configured issuer that differs is rejected",
			claim:      "iss",
			value:      other,
			configured: []token.VerifyOption{token.WithVerifyIssuer(mine)},
			assert:     rejected,
		},
		{
			name:       "a configured issuer that is absent is rejected",
			claim:      "iss",
			value:      nil,
			configured: []token.VerifyOption{token.WithVerifyIssuer(mine)},
			assert:     rejected,
		},
		{
			name:       "an issuer configured as the empty string is refused at construction",
			claim:      "iss",
			value:      mine,
			configured: []token.VerifyOption{token.WithVerifyIssuer("")},
			assert:     refusedAtConstruction,
		},
		{
			name:       "a waived issuer does not reject another issuer",
			claim:      "iss",
			value:      "https://other.example",
			configured: []token.VerifyOption{token.WithoutVerifyIssuer()},
			assert:     accepted,
		},
		{
			name:       "a waived issuer does not reject an absent one",
			claim:      "iss",
			value:      nil,
			configured: []token.VerifyOption{token.WithoutVerifyIssuer()},
			assert:     accepted,
		},
		{
			name:       "a configured audience that matches is accepted",
			claim:      "aud",
			value:      []any{"api"},
			configured: []token.VerifyOption{token.WithVerifyAudience("api")},
			assert:     accepted,
		},
		{
			name:       "a configured audience that differs is rejected",
			claim:      "aud",
			value:      []any{"admin"},
			configured: []token.VerifyOption{token.WithVerifyAudience("api")},
			assert:     rejected,
		},
		{
			name:       "a configured audience that is absent is rejected",
			claim:      "aud",
			value:      nil,
			configured: []token.VerifyOption{token.WithVerifyAudience("api")},
			assert:     rejected,
		},
		{
			name:       "a configured audience present among several is accepted",
			claim:      "aud",
			value:      []any{"admin", "api"},
			configured: []token.VerifyOption{token.WithVerifyAudience("api")},
			assert:     accepted,
		},
		{
			name:       "an audience configured as the empty string is refused at construction",
			claim:      "aud",
			value:      []any{"api"},
			configured: []token.VerifyOption{token.WithVerifyAudience("")},
			assert:     refusedAtConstruction,
		},
		{
			name:       "a waived audience does not reject an audience",
			claim:      "aud",
			value:      []any{"api"},
			configured: []token.VerifyOption{token.WithoutVerifyAudience()},
			assert:     accepted,
		},
		{
			name:       "a waived audience does not reject an absent one",
			claim:      "aud",
			value:      nil,
			configured: []token.VerifyOption{token.WithoutVerifyAudience()},
			assert:     accepted,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			keys := newKeySource(t)
			claims := validClaims(at)
			if tc.value != nil {
				claims[tc.claim] = tc.value
			}
			raw := signClaims(t, keys, claims)

			opts := append([]token.VerifyOption{
				token.WithVerifyKeySource(keys),
				token.WithVerifyClock(clockwork.NewFakeClockAt(at)),
				waiveTheOther[tc.claim],
			}, tc.configured...)

			ver, err := token.NewVerifier(opts...)
			if err != nil {
				tc.assert(t, nil, err)
				return
			}

			got, err := ver.Verify(t.Context(), raw)
			tc.assert(t, got, err)
		})
	}
}

// TestVerifyErrorClassification separates a refused token from a failure to
// perform the check at all. Conflating them makes an outage look like an
// authentication failure, so the second and third rows assert the negative.
// Standalone, a table of its own: each row builds its own key source, on a fixed clock.
func TestVerifyErrorClassification(t *testing.T) {
	t.Parallel()

	at := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)
	unreachable := errors.New("key service unreachable")

	type testCase struct {
		name   string
		keys   func(t *testing.T) signingkey.KeySource
		token  func(t *testing.T, keys signingkey.KeySource) string
		ctx    func(ctx context.Context) context.Context
		assert func(t *testing.T, claims *token.Claims, err error)
	}

	cases := []testCase{
		{
			name: "an expired token is ErrInvalid and keeps the expiry cause",
			keys: func(t *testing.T) signingkey.KeySource { return newKeySource(t) },
			token: func(t *testing.T, keys signingkey.KeySource) string {
				return signClaims(t, keys, map[string]any{
					"sub": "alice", "jti": "s-1",
					"exp": at.Add(-time.Minute).Unix(),
				})
			},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.ErrorIs(t, err, token.ErrInvalid)
				assert.Nil(t, claims)
				assert.ErrorIs(t, err, jwt.TokenExpiredError{},
					"the specific cause survives the wrap")
			},
		},
		{
			name: "a key source that cannot supply its key set is not ErrInvalid",
			keys: func(t *testing.T) signingkey.KeySource {
				keys := NewMockKeySource(gomock.NewController(t))
				keys.EXPECT().VerificationKeys(gomock.Any()).Return(nil, unreachable).Times(1)

				return keys
			},
			token: func(_ *testing.T, _ signingkey.KeySource) string { return wellFormedUnsigned },
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.ErrorIs(t, err, unreachable)
				assert.Nil(t, claims)
				assert.NotErrorIs(t, err, token.ErrInvalid,
					"an unavailable key set is not a refused token")
			},
		},
		{
			name: "a key source that hands over no keys at all is not ErrInvalid",
			keys: func(t *testing.T) signingkey.KeySource {
				keys := NewMockKeySource(gomock.NewController(t))
				keys.EXPECT().VerificationKeys(gomock.Any()).Return(nil, nil).Times(1)

				return keys
			},
			token: func(t *testing.T, _ signingkey.KeySource) string {
				return signClaims(t, newKeySource(t), validClaims(at))
			},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.Error(t, err)
				assert.Nil(t, claims)
				assert.NotErrorIs(t, err, token.ErrInvalid,
					"a source that supplied no keys has not judged the token")
			},
		},
		{
			name: "a key source holding no keys at all is not ErrInvalid",
			keys: func(t *testing.T) signingkey.KeySource {
				keys := NewMockKeySource(gomock.NewController(t))
				keys.EXPECT().VerificationKeys(gomock.Any()).Return([]signingkey.PublicKey{}, nil).Times(1)

				return keys
			},
			token: func(t *testing.T, _ signingkey.KeySource) string {
				return signClaims(t, newKeySource(t), validClaims(at))
			},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.Error(t, err)
				assert.Nil(t, claims)
				assert.NotErrorIs(t, err, token.ErrInvalid,
					"with nothing to check against, the verifier has reached no verdict")
			},
		},
		{
			name: "a key this package cannot read is an outage, not a token checked against the rest",
			keys: func(t *testing.T) signingkey.KeySource {
				signing := newKeySource(t)
				published, err := signing.VerificationKeys(t.Context())
				require.NoError(t, err)

				// A source of the consumer's own hands over whatever a
				// crypto.PublicKey can hold, and this package can read only
				// some of that. The key that actually signed is published
				// alongside the unreadable one on purpose: a verifier that
				// quietly drops what it cannot read would still hold the
				// signing key, and would answer as though nothing were wrong.
				keys := NewMockKeySource(gomock.NewController(t))
				keys.EXPECT().Signer(gomock.Any(), gomock.Any()).DoAndReturn(signing.Signer).AnyTimes()
				keys.EXPECT().VerificationKeys(gomock.Any()).Return(append(
					[]signingkey.PublicKey{{
						Kid: "unreadable-1",
						Alg: signingkey.RS256,
						Key: "not a key at all",
					}},
					published...,
				), nil).AnyTimes()

				return keys
			},
			token: func(t *testing.T, keys signingkey.KeySource) string {
				return signClaims(t, keys, validClaims(at))
			},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.Error(t, err)
				assert.Nil(t, claims)
				assert.NotErrorIs(t, err, token.ErrInvalid,
					"a source supplying a key this package cannot read has not judged the token")
			},
		},
		{
			name: "a cancelled context is not ErrInvalid",
			keys: func(t *testing.T) signingkey.KeySource { return newKeySource(t) },
			token: func(t *testing.T, keys signingkey.KeySource) string {
				return signClaims(t, keys, validClaims(at))
			},
			ctx: func(ctx context.Context) context.Context {
				cancelled, cancel := context.WithCancel(ctx)
				cancel()

				return cancelled
			},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.ErrorIs(t, err, context.Canceled)
				assert.Nil(t, claims)
				assert.NotErrorIs(t, err, token.ErrInvalid,
					"a check that never ran cannot conclude the token is invalid")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			keys := tc.keys(t)

			ver, err := token.NewVerifier(
				token.WithVerifyKeySource(keys),
				token.WithVerifyClock(clockwork.NewFakeClockAt(at)),
				token.WithoutVerifyIssuer(), token.WithoutVerifyAudience(),
			)
			require.NoError(t, err)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			claims, err := ver.Verify(ctx, tc.token(t, keys))
			tc.assert(t, claims, err)
		})
	}
}

// wellFormedUnsigned is a canonical three-segment compact JWS that no key
// verifies: the header {"alg":"none"}, the payload {} and the signature "sig".
// A row that must reach the key source presents it, since a string that fails
// the encoding check is refused before the keys are asked for.
const wellFormedUnsigned = "eyJhbGciOiJub25lIn0.e30.c2ln"

// TestVerifyRejectsNonCanonicalEncoding pins that one issued token has exactly
// one presentation that verifies. jwt.Parse is lenient: it trims surrounding
// whitespace and rebuilds the signing input from the decoded segments, so
// base64 padding, the standard +/ alphabet and stray Unicode space all survive
// it. A consumer keying a revocation list, a replay cache, an idempotency
// record or a rate-limit bucket on the presented string would then fail to
// recognise a re-encoded presentation of a token it has already seen and
// refused.
//
// Unused bits set in the last character of a segment are the subtlest form:
// the string decodes to the same bytes, and jwx verifies against a signing
// input rebuilt from those bytes, so every segment of one token would have up
// to sixteen spellings that verify.
//
// Every decodable row is the issued token as far as the JOSE stack is
// concerned — the shared body proves that first — so a row rejected below is
// rejected for its encoding alone and the rejections are not vacuous. A row
// with no decoding at all (a segment length of 1 mod 4) cannot be accepted by
// anyone; what it pins is that it is refused before the key source is asked,
// which every non-canonical row asserts.
// Standalone, a table of its own: each row re-encodes an issued token and proves a naive verifier accepts it first.
func TestVerifyRejectsNonCanonicalEncoding(t *testing.T) {
	t.Parallel()

	recode := func(t *testing.T, segment string, enc *base64.Encoding) string {
		t.Helper()

		raw, err := base64.RawURLEncoding.DecodeString(segment)
		require.NoError(t, err)

		return enc.EncodeToString(raw)
	}
	// rebuild presents the token with one segment re-encoded under enc.
	rebuild := func(index int, enc *base64.Encoding) func(*testing.T, string) string {
		return func(t *testing.T, issued string) string {
			t.Helper()

			parts := strings.Split(issued, ".")
			require.Len(t, parts, 3)
			parts[index] = recode(t, parts[index], enc)

			return strings.Join(parts, ".")
		}
	}
	surround := func(prefix, suffix string) func(*testing.T, string) string {
		return func(_ *testing.T, issued string) string { return prefix + issued + suffix }
	}
	// segmentEdit presents the token with one segment rewritten by edit.
	segmentEdit := func(index int, edit func(*testing.T, string) string) func(*testing.T, string) string {
		return func(t *testing.T, issued string) string {
			t.Helper()

			parts := strings.Split(issued, ".")
			require.Len(t, parts, 3)
			parts[index] = edit(t, parts[index])

			return strings.Join(parts, ".")
		}
	}
	// flipUnusedBit sets the lowest unused bit of the segment's last
	// character. That bit is unused at both lengths that have unused bits, so
	// the segment still decodes to the same bytes under a lenient decoder.
	flipUnusedBit := func(t *testing.T, segment string) string {
		t.Helper()

		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		require.NotZero(t, len(segment)%4,
			"a segment whose length is a multiple of 4 has no unused bits to set")
		last := strings.IndexByte(alphabet, segment[len(segment)-1])
		require.GreaterOrEqual(t, last, 0)
		flipped := segment[:len(segment)-1] + string(alphabet[last^1])

		want, err := base64.RawURLEncoding.DecodeString(segment)
		require.NoError(t, err)
		got, err := base64.RawURLEncoding.DecodeString(flipped)
		require.NoError(t, err, "the lenient decoder must still read the flipped segment")
		require.Equal(t, want, got, "flipping an unused bit must not change the decoded bytes")

		return flipped
	}
	// lengthOneModFour pads the segment until its length is 1 mod 4, which
	// no byte string encodes to.
	lengthOneModFour := func(_ *testing.T, segment string) string {
		for len(segment)%4 != 1 {
			segment += "A"
		}

		return segment
	}

	type testCase struct {
		name      string
		present   func(t *testing.T, issued string) string
		canonical bool // the row presents the issued string unchanged
		// undecodable marks a row no decoder can read, so the naive
		// verifier's acceptance cannot be its provenance.
		undecodable bool
		assert      func(t *testing.T, claims *token.Claims, err error)
	}

	cases := []testCase{
		{
			name:      "the issued string itself",
			present:   func(_ *testing.T, issued string) string { return issued },
			canonical: true,
			assert:    accepted,
		},
		{
			name:    "base64 padding on the header",
			present: rebuild(0, base64.URLEncoding),
			assert:  rejected,
		},
		{
			name:    "base64 padding on the payload",
			present: rebuild(1, base64.URLEncoding),
			assert:  rejected,
		},
		{
			name:    "base64 padding on the signature",
			present: rebuild(2, base64.URLEncoding),
			assert:  rejected,
		},
		{
			name:    "the standard base64 alphabet on the signature",
			present: rebuild(2, base64.StdEncoding),
			assert:  rejected,
		},
		{
			name:    "header unused bits set",
			present: segmentEdit(0, flipUnusedBit),
			assert:  rejected,
		},
		{
			name:    "payload unused bits set",
			present: segmentEdit(1, flipUnusedBit),
			assert:  rejected,
		},
		{
			name:    "signature unused bits set",
			present: segmentEdit(2, flipUnusedBit),
			assert:  rejected,
		},
		{
			name:        "segment length ≡ 1 mod 4",
			present:     segmentEdit(2, lengthOneModFour),
			undecodable: true,
			assert:      rejected,
		},
		{
			name:    "a trailing newline",
			present: surround("", "\n"),
			assert:  rejected,
		},
		{
			name:    "leading and trailing ASCII whitespace",
			present: surround(" \t", "\r\n"),
			assert:  rejected,
		},
		{
			name:    "a trailing no-break space",
			present: surround("", " "),
			assert:  rejected,
		},
		{
			name:    "a trailing ideographic space",
			present: surround("", "　"),
			assert:  rejected,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			keys := newKeySource(t)
			set := verificationKeySet(t, keys)

			issued := signClaims(t, keys, validClaims(time.Now()))
			presented := tc.present(t, issued)
			if tc.canonical {
				require.Equal(t, issued, presented, "a canonical row presents the issued string unchanged")
			} else {
				require.NotEqual(t, issued, presented, "a non-canonical row must really differ")
			}

			// Provenance: a verifier that only pins the key set accepts this
			// exact string, so it carries the issued token's claims and its
			// valid signature. Rejecting it is a deliberate strictness.
			if !tc.undecodable {
				_, naive := jwt.Parse([]byte(presented),
					jwt.WithKeySet(set), jwt.WithRequiredClaim(jwt.ExpirationKey))
				require.NoError(t, naive,
					"the presentation must be one a naive verifier accepts, or its rejection proves nothing")
			}

			// The encoding is decidable from the string alone, so a
			// non-canonical presentation is refused before the key source is
			// asked for anything.
			source := NewMockKeySource(gomock.NewController(t))
			fetch := source.EXPECT().VerificationKeys(gomock.Any()).DoAndReturn(keys.VerificationKeys)
			if tc.canonical {
				fetch.Times(1)
			} else {
				fetch.Times(0)
			}

			ver, err := token.NewVerifier(token.WithVerifyKeySource(source), token.WithoutVerifyIssuer(), token.WithoutVerifyAudience())
			require.NoError(t, err)

			claims, err := ver.Verify(t.Context(), presented)
			tc.assert(t, claims, err)
		})
	}
}

// TestVerifyBoundsTheInputItAccepts pins that an unauthenticated string cannot
// buy unbounded work. jws.Parse base64-decodes all three segments before any
// signature is checked, so without a ceiling a single request allocates
// several times the bytes it sent.
//
// The oversized token is genuine: the row that raises the ceiling verifies
// that exact string, so the default's refusal is about its size and nothing
// else.
// Standalone, a table of its own: every row verifies one shared oversized token, with its own key source and options.
func TestVerifyBoundsTheInputItAccepts(t *testing.T) {
	t.Parallel()

	signing := newKeySource(t)

	padded := validClaims(time.Now())
	padded["pad"] = strings.Repeat("x", 12<<10)
	oversized := signClaims(t, signing, padded)
	require.Greater(t, len(oversized), 8<<10, "the token must exceed the default ceiling")

	type testCase struct {
		name   string
		keys   func(t *testing.T) signingkey.KeySource
		opts   []token.VerifyOption
		assert func(t *testing.T, claims *token.Claims, err error)
	}

	cases := []testCase{
		{
			name:   "the default ceiling refuses it",
			keys:   func(_ *testing.T) signingkey.KeySource { return signing },
			assert: rejected,
		},
		{
			name: "a consumer raises the ceiling and the same string verifies",
			keys: func(_ *testing.T) signingkey.KeySource { return signing },
			opts: []token.VerifyOption{token.WithVerifyMaxTokenSize(64 << 10)},
			assert: func(t *testing.T, claims *token.Claims, err error) {
				require.NoError(t, err)
				require.NotNil(t, claims)
				assert.Equal(t, "alice", claims.Subject())
			},
		},
		{
			name: "the refusal costs no key lookup",
			keys: func(t *testing.T) signingkey.KeySource {
				keys := NewMockKeySource(gomock.NewController(t))
				keys.EXPECT().VerificationKeys(gomock.Any()).Times(0)

				return keys
			},
			assert: rejected,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ver, err := token.NewVerifier(
				append([]token.VerifyOption{
					token.WithVerifyKeySource(tc.keys(t)),
					token.WithoutVerifyIssuer(), token.WithoutVerifyAudience(),
				}, tc.opts...)...)
			require.NoError(t, err)

			claims, err := ver.Verify(t.Context(), oversized)
			tc.assert(t, claims, err)
		})
	}
}

// TestVerifyTimeChecksResistProcessGlobalJWXSettings pins that the time checks
// this package documents as unrelaxable are not in fact relaxable by any other
// package in the consumer's binary.
//
// jwx rounds both operands of every time comparison by a process-global
// truncation that jwt.Settings writes, so a transitive dependency's init could
// widen it and make an nbf or iat far in the future acceptable. This
// verification path pins its own truncation, so the setting has no effect
// here.
//
// It mutates process-global state and therefore never runs in parallel.
// Standalone: it mutates process-global JOSE settings between verifications of one token.
func TestVerifyTimeChecksResistProcessGlobalJWXSettings(t *testing.T) {
	at := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)
	keys := newKeySource(t)

	// nbf and iat 50 minutes ahead; exp far enough out that expiry plays no
	// part in the verdict.
	raw := signClaims(t, keys, map[string]any{
		"sub": "alice", "jti": "s-1",
		"nbf": at.Add(50 * time.Minute).Unix(),
		"iat": at.Add(50 * time.Minute).Unix(),
		"exp": at.Add(24 * time.Hour).Unix(),
	})

	ver, err := token.NewVerifier(
		token.WithVerifyKeySource(keys),
		token.WithVerifyClock(clockwork.NewFakeClockAt(at)),
		token.WithoutVerifyIssuer(), token.WithoutVerifyAudience(),
	)
	require.NoError(t, err)

	// Provenance: the token is well formed and validly signed, and only its
	// nbf and iat stand between it and acceptance — an hour on, the same
	// string verifies.
	later, err := token.NewVerifier(
		token.WithVerifyKeySource(keys),
		token.WithVerifyClock(clockwork.NewFakeClockAt(at.Add(time.Hour))),
		token.WithoutVerifyIssuer(), token.WithoutVerifyAudience(),
	)
	require.NoError(t, err)
	claims, err := later.Verify(t.Context(), raw)
	accepted(t, claims, err)

	claims, err = ver.Verify(t.Context(), raw)
	rejected(t, claims, err)

	// Any package in the consumer's binary can do this, including a
	// dependency's init, which no consumer of this library ever sees.
	require.NoError(t, jwt.Settings(jwt.WithTruncation(time.Hour)))
	t.Cleanup(func() { require.NoError(t, jwt.Settings(jwt.WithTruncation(0))) })

	claims, err = ver.Verify(t.Context(), raw)
	rejected(t, claims, err)
}

// nilKeyVerificationSource is a consumer key source whose published key is a
// nil value inside a non-nil interface: the shape an unchecked constructor
// error leaves behind.
type nilKeyVerificationSource struct {
	signingkey.KeySource

	alg signingkey.Alg
	key any
}

func (s nilKeyVerificationSource) VerificationKeys(context.Context) ([]signingkey.PublicKey, error) {
	return []signingkey.PublicKey{{Kid: "k-1", Alg: s.alg, Key: s.key}}, nil
}

// Standalone, a table of its own: it verifies a generated token against a consumer key source publishing a nil key.
func TestVerify_NilPublicKeyIsAnUnusableKeySet(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		source nilKeyVerificationSource
		assert func(t *testing.T, claims *token.Claims, err error)
	}

	unusable := func(t *testing.T, claims *token.Claims, err error) {
		require.Error(t, err)
		assert.NotErrorIs(t, err, token.ErrInvalid,
			"an unusable key set is an outage, not a verdict on the token")
		assert.Nil(t, claims)
	}

	cases := []testCase{
		{
			name:   "a typed-nil RSA public key",
			source: nilKeyVerificationSource{alg: signingkey.RS256, key: (*rsa.PublicKey)(nil)},
			assert: unusable,
		},
		{
			name:   "a typed-nil ECDSA public key",
			source: nilKeyVerificationSource{alg: signingkey.ES256, key: (*ecdsa.PublicKey)(nil)},
			assert: unusable,
		},
		{
			name:   "a nil Ed25519 public key",
			source: nilKeyVerificationSource{alg: signingkey.EdDSA, key: ed25519.PublicKey(nil)},
			assert: unusable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gen, err := token.NewGenerator(newKeySource(t), token.WithoutIssuer(), token.WithoutAudience())
			require.NoError(t, err)
			raw, err := gen.Generate(t.Context(), "s-1", alice())
			require.NoError(t, err)

			ver, err := token.NewVerifier(token.WithVerifyKeySource(tc.source), token.WithoutVerifyIssuer(), token.WithoutVerifyAudience())
			require.NoError(t, err)

			var (
				claims *token.Claims
				verr   error
			)
			require.NotPanics(t, func() { claims, verr = ver.Verify(t.Context(), raw) })

			tc.assert(t, claims, verr)
		})
	}
}

// TestVerifierReturnedErrors pins the diagnostic-redaction requirement for
// Verify's own returned error (design decision 8): a key source that cannot
// supply its verification keys comes back as fixed library text, with the key
// source's own error still reachable by identity, and still not matching
// ErrInvalid — an outage in obtaining the keys is not a verdict on the
// token.
// Standalone: it verifies through a mock key source that fails to supply its keys.
func TestVerifierReturnedErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		run    func(t *testing.T) error
		assert func(t *testing.T, err error)
	}{
		{
			name: "the key source cannot supply its verification keys",
			run: func(t *testing.T) error {
				t.Helper()

				keys := NewMockKeySource(gomock.NewController(t))
				keys.EXPECT().VerificationKeys(gomock.Any()).Return(nil, errKeySourceFixture)

				ver, err := token.NewVerifier(token.WithVerifyKeySource(keys), token.WithoutVerifyIssuer(), token.WithoutVerifyAudience())
				require.NoError(t, err)

				_, verifyErr := ver.Verify(t.Context(), wellFormedUnsigned)

				return verifyErr
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.Error(t, err)
				assert.NotContains(t, err.Error(), "alice@example.com",
					"the returned error quoted the key source's own text")
				assert.NotContains(t, err.Error(), "u-123",
					"the returned error quoted the key source's own text")
				assert.ErrorIs(t, err, errKeySourceFixture, "the key source's own error is no longer reachable")
				assert.NotErrorIs(t, err, token.ErrInvalid,
					"an unavailable key set must still not be reported as a refused token")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.run(t))
		})
	}
}
