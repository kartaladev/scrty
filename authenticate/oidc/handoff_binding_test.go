package oidc_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/identity"
)

// The verifier and challenge of RFC 7636 Appendix B.
const (
	rfc7636Verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfc7636Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// s256 is the unpadded base64url SHA-256 of verifier, the challenge a client
// sends for it.
func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// mustVerifierBinding is VerifierBinding for a challenge the test knows is
// well formed.
func mustVerifierBinding(t *testing.T, challenge string) oidc.HandoffBinding {
	t.Helper()
	b, err := oidc.VerifierBinding(challenge)
	require.NoError(t, err)
	return b
}

// bindingEnv is one handoff manager over an in-memory store, with a user
// loader that resolves u-1 to an active user as often as it is asked.
type bindingEnv struct {
	mem *oidc.MemoryHandoffStore
	// rec keeps the records exactly as Issue handed them to the store, before
	// the store made its own copy.
	rec  *recordingHandoffStore
	m    *oidc.Handoff
	logs *handoffLogSink
	// given is the binding Issue was handed, before the caller cleared it.
	given oidc.HandoffBinding
}

// bindingLosingStore is a store that loses the binding: every record it
// returns carries none, as a row written before bindings existed, or a
// consumer store that does not persist them, would.
type bindingLosingStore struct{ oidc.HandoffStore }

func (s bindingLosingStore) FindByTokenID(ctx context.Context, tokenID string) (*oidc.HandoffRecord, error) {
	rec, err := s.HandoffStore.FindByTokenID(ctx, tokenID)
	if rec != nil {
		rec.Binding = oidc.HandoffBinding{}
	}
	return rec, err
}

// stored returns the record the code names.
func (e *bindingEnv) stored(t *testing.T, code string) *oidc.HandoffRecord {
	t.Helper()
	tokenID, _ := splitHandoffCode(t, code)
	rec, err := e.mem.FindByTokenID(t.Context(), tokenID)
	require.NoError(t, err)
	return rec
}

// unspent asserts the code's record is held and not consumed.
func (e *bindingEnv) unspent(t *testing.T, code string) {
	t.Helper()
	assert.Nil(t, e.stored(t, code).ConsumedAt, "a refused redemption leaves the code redeemable")
}

func TestHandoffs_RedeemRequiresTheBinding(t *testing.T) {
	t.Parallel()

	const attackerBinder = "binder-of-a-browser-that-never-started-this-login"
	// A verifier of 42 unreserved characters: one short of RFC 7636's minimum.
	shortVerifier := strings.Repeat("v", 42)
	// A verifier of 129 unreserved characters: one past RFC 7636's maximum.
	longVerifier := strings.Repeat("v", 129)
	// A verifier of 43 characters, one of them outside the unreserved set.
	plusVerifier := strings.Repeat("v", 42) + "+"

	type testCase struct {
		name    string
		binding func(t *testing.T) oidc.HandoffBinding
		// before runs between the issue and the redemption.
		before func(t *testing.T, e *bindingEnv, code string)
		// store, when set, wraps the recording memory store the manager uses.
		store  func(base oidc.HandoffStore) oidc.HandoffStore
		proof  oidc.BindingProof
		assert func(t *testing.T, e *bindingEnv, code string, issueErr error, res oidc.HandoffResult, err error)
	}

	cookie := func(*testing.T) oidc.HandoffBinding { return oidc.CookieBinding(handoffBinder) }
	verifier := func(t *testing.T) oidc.HandoffBinding { return mustVerifierBinding(t, rfc7636Challenge) }

	redeemed := func(t *testing.T, e *bindingEnv, code string, issueErr error, res oidc.HandoffResult, err error) {
		t.Helper()
		require.NoError(t, issueErr)
		require.NoError(t, err)
		assert.Equal(t, identity.UserID("u-1"), res.Principal.ID)
		assert.NotNil(t, e.stored(t, code).ConsumedAt, "a redeemed code is spent")
	}
	// refusedUnspent is the invalid-handoff outcome with the code still
	// redeemable, then proven redeemable by its own client with good.
	refusedUnspent := func(good oidc.BindingProof) func(*testing.T, *bindingEnv, string, error, oidc.HandoffResult, error) {
		return func(t *testing.T, e *bindingEnv, code string, issueErr error, res oidc.HandoffResult, err error) {
			t.Helper()
			require.NoError(t, issueErr)
			refusedAsInvalid(t, res, err)
			assert.NotErrorIs(t, err, oidc.ErrConfig, "a missing or wrong proof is the client's, never a wiring error")
			e.unspent(t, code)
			assert.Contains(t, e.logs.String(), "level=DEBUG", "a wrong or missing proof is traffic, logged at DEBUG")
			assert.NotContains(t, e.logs.String(), "level=ERROR")

			again, err := e.m.Redeem(t.Context(), code, good)
			require.NoError(t, err, "the client that started the login still redeems the code")
			assert.Equal(t, identity.UserID("u-1"), again.Principal.ID)
		}
	}
	notIssued := func(t *testing.T, e *bindingEnv, code string, issueErr error, _ oidc.HandoffResult, _ error) {
		t.Helper()
		require.ErrorIs(t, issueErr, oidc.ErrConfig)
		assert.Empty(t, code)
		n, err := e.mem.DeleteExpired(t.Context(), handoffT0.Add(24*oidc.HandoffTTL))
		require.NoError(t, err)
		assert.Zero(t, n, "nothing was inserted")
	}

	cases := []testCase{
		{
			name:    "the browser holding the binding cookie redeems",
			binding: cookie,
			proof:   handoffProof,
			assert:  redeemed,
		},
		{
			name:    "another browser's binder is refused and the code stays unspent",
			binding: cookie,
			proof:   oidc.BindingProof{Cookie: attackerBinder},
			assert:  refusedUnspent(handoffProof),
		},
		{
			name:    "a browser that dropped the binding cookie is refused and the code stays unspent",
			binding: cookie,
			proof:   oidc.BindingProof{},
			assert:  refusedUnspent(handoffProof),
		},
		{
			name:    "a cookie-bound code does not accept its binder as a verifier",
			binding: cookie,
			proof:   oidc.BindingProof{Verifier: handoffBinder},
			assert:  refusedUnspent(handoffProof),
		},
		{
			name:    "the matching verifier redeems a verifier-bound code",
			binding: verifier,
			proof:   oidc.BindingProof{Verifier: rfc7636Verifier},
			assert:  redeemed,
		},
		{
			name:    "a verifier whose hash does not match is refused and the code stays unspent",
			binding: verifier,
			proof:   oidc.BindingProof{Verifier: strings.Repeat("w", 43)},
			assert:  refusedUnspent(oidc.BindingProof{Verifier: rfc7636Verifier}),
		},
		{
			name:    "a verifier-bound code does not accept the verifier as a cookie",
			binding: verifier,
			proof:   oidc.BindingProof{Cookie: rfc7636Verifier},
			assert:  refusedUnspent(oidc.BindingProof{Verifier: rfc7636Verifier}),
		},
		{
			name:    "a verifier shorter than RFC 7636 allows is refused even when its hash matches",
			binding: func(t *testing.T) oidc.HandoffBinding { return mustVerifierBinding(t, s256(shortVerifier)) },
			proof:   oidc.BindingProof{Verifier: shortVerifier},
			assert: func(t *testing.T, e *bindingEnv, code string, issueErr error, res oidc.HandoffResult, err error) {
				require.NoError(t, issueErr)
				refusedAsInvalid(t, res, err)
				e.unspent(t, code)
			},
		},
		{
			name:    "a verifier longer than RFC 7636 allows is refused even when its hash matches",
			binding: func(t *testing.T) oidc.HandoffBinding { return mustVerifierBinding(t, s256(longVerifier)) },
			proof:   oidc.BindingProof{Verifier: longVerifier},
			assert: func(t *testing.T, e *bindingEnv, code string, issueErr error, res oidc.HandoffResult, err error) {
				require.NoError(t, issueErr)
				refusedAsInvalid(t, res, err)
				e.unspent(t, code)
			},
		},
		{
			name:    "a verifier with a character outside the unreserved set is refused even when its hash matches",
			binding: func(t *testing.T) oidc.HandoffBinding { return mustVerifierBinding(t, s256(plusVerifier)) },
			proof:   oidc.BindingProof{Verifier: plusVerifier},
			assert: func(t *testing.T, e *bindingEnv, code string, issueErr error, res oidc.HandoffResult, err error) {
				require.NoError(t, issueErr)
				refusedAsInvalid(t, res, err)
				e.unspent(t, code)
			},
		},
		{
			name:    "the zero binding is refused at issue and nothing is stored",
			binding: func(*testing.T) oidc.HandoffBinding { return oidc.HandoffBinding{} },
			assert:  notIssued,
		},
		{
			name:    "the binding of an empty binder is refused at issue",
			binding: func(*testing.T) oidc.HandoffBinding { return oidc.CookieBinding("") },
			assert:  notIssued,
		},
		{
			name: "a binding of an unknown kind is refused at issue",
			binding: func(*testing.T) oidc.HandoffBinding {
				b := oidc.CookieBinding(handoffBinder)
				b.Kind = oidc.BindingVerifier + 1
				return b
			},
			assert: notIssued,
		},
		{
			name: "a binding whose digest is not a SHA-256 digest is refused at issue",
			binding: func(*testing.T) oidc.HandoffBinding {
				return oidc.HandoffBinding{Kind: oidc.BindingCookie, Digest: []byte(handoffBinder)}
			},
			assert: notIssued,
		},
		{
			name:    "the stored record holds the binder's digest, never the binder",
			binding: cookie,
			proof:   handoffProof,
			before: func(t *testing.T, e *bindingEnv, code string) {
				rec := e.stored(t, code)
				sum := sha256.Sum256([]byte(handoffBinder))
				assert.Equal(t, oidc.BindingCookie, rec.Binding.Kind)
				assert.Equal(t, sum[:], rec.Binding.Digest, "the record holds SHA-256 of the binder")
				assert.NotEqual(t, []byte(handoffBinder), rec.Binding.Digest)
				assert.NotContains(t, fmt.Sprintf("%+v", *rec), handoffBinder, "no field holds the binder")
				assert.NotContains(t, string(rec.Binding.Digest), handoffBinder)
			},
			assert: redeemed,
		},
		{
			name:    "a verifier-bound record holds the decoded challenge, never the verifier",
			binding: verifier,
			proof:   oidc.BindingProof{Verifier: rfc7636Verifier},
			before: func(t *testing.T, e *bindingEnv, code string) {
				rec := e.stored(t, code)
				want, err := base64.RawURLEncoding.DecodeString(rfc7636Challenge)
				require.NoError(t, err)
				assert.Equal(t, oidc.BindingVerifier, rec.Binding.Kind)
				assert.Equal(t, want, rec.Binding.Digest)
				assert.NotContains(t, fmt.Sprintf("%+v", *rec), rfc7636Verifier)
			},
			assert: redeemed,
		},
		{
			name:    "Issue hands the store its own copy of the caller's digest",
			binding: cookie,
			proof:   handoffProof,
			before: func(t *testing.T, e *bindingEnv, _ string) {
				require.Len(t, e.rec.inserted, 1)
				got := e.rec.inserted[0].Binding.Digest
				require.Len(t, got, sha256.Size)
				assert.NotSame(t, &e.given.Digest[0], &got[0],
					"the record Issue built must not share the caller's backing array")
				sum := sha256.Sum256([]byte(handoffBinder))
				assert.Equal(t, sum[:], got, "the caller clearing its buffer changed what Issue built")
			},
			assert: redeemed,
		},
		{
			name:    "a read hands out a copy of the stored digest",
			binding: cookie,
			proof:   handoffProof,
			before: func(t *testing.T, e *bindingEnv, code string) {
				rec := e.stored(t, code)
				clear(rec.Binding.Digest)
				sum := sha256.Sum256([]byte(handoffBinder))
				assert.Equal(t, sum[:], e.stored(t, code).Binding.Digest, "a read hands out a copy")
			},
			assert: redeemed,
		},
		{
			name:    "a record read back with no binding is refused, whatever is presented",
			binding: cookie,
			store:   func(base oidc.HandoffStore) oidc.HandoffStore { return bindingLosingStore{base} },
			proof:   handoffProof,
			assert: func(t *testing.T, e *bindingEnv, code string, issueErr error, res oidc.HandoffResult, err error) {
				require.NoError(t, issueErr)
				refusedAsInvalid(t, res, err)
				e.unspent(t, code)
				logs := e.logs.String()
				assert.Contains(t, logs, "reason=unbound", "an unbound record is named in the log")
				assert.Contains(t, logs, "level=ERROR", "a store that loses the binding is an operator's problem, logged at ERROR")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			users := NewMockUserLoader(ctrl)
			users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(handoffUser(), nil).AnyTimes()
			e := &bindingEnv{mem: oidc.NewMemoryHandoffStore(), logs: &handoffLogSink{}}
			e.rec = &recordingHandoffStore{MemoryHandoffStore: e.mem}
			var store oidc.HandoffStore = e.rec
			if tc.store != nil {
				store = tc.store(store)
			}
			var err error
			e.m, err = oidc.NewHandoff(store, users,
				oidc.WithHandoffClock(clockwork.NewFakeClockAt(handoffT0)),
				oidc.WithHandoffLogger(e.logs.Logger()))
			require.NoError(t, err)

			b := tc.binding(t)
			e.given = b
			code, issueErr := e.m.Issue(t.Context(), handoffCallback(), b)
			if issueErr != nil {
				tc.assert(t, e, code, issueErr, oidc.HandoffResult{}, nil)
				return
			}
			clear(b.Digest) // the caller reuses its buffer; the record must not see it
			if tc.before != nil {
				tc.before(t, e, code)
			}

			res, err := e.m.Redeem(t.Context(), code, tc.proof)
			tc.assert(t, e, code, issueErr, res, err)
		})
	}
}

// TestHandoffs_BindingIsJudgedBeforeTheUserAndTheChecks pins where the
// binding is judged: in step 1, with the code itself, before the user is loaded
// and before any check runs. A redemption that cannot prove the binding learns
// nothing about the user and costs the loader and the policies nothing.
func TestHandoffs_BindingIsJudgedBeforeTheUserAndTheChecks(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name  string
		store func(base oidc.HandoffStore) oidc.HandoffStore
		proof oidc.BindingProof
	}

	cases := []testCase{
		{name: "another browser's binder", proof: oidc.BindingProof{Cookie: "binder-of-another-browser"}},
		{name: "no proof at all", proof: oidc.BindingProof{}},
		{
			name:  "a record read back with no binding",
			store: func(base oidc.HandoffStore) oidc.HandoffStore { return bindingLosingStore{base} },
			proof: handoffProof,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			users := NewMockUserLoader(ctrl)
			users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).Times(0)
			mem := oidc.NewMemoryHandoffStore()
			var store oidc.HandoffStore = mem
			if tc.store != nil {
				store = tc.store(mem)
			}
			m, err := oidc.NewHandoff(store, users,
				oidc.WithHandoffClock(clockwork.NewFakeClockAt(handoffT0)),
				oidc.WithHandoffLogger(slog.New(slog.DiscardHandler)))
			require.NoError(t, err)
			code, err := m.Issue(t.Context(), handoffCallback(), handoffBinding())
			require.NoError(t, err)

			mustNotRun := func(context.Context, oidc.RedeemCandidate) error {
				t.Error("a check ran before the binding was judged")
				return nil
			}
			res, err := m.Redeem(t.Context(), code, tc.proof, mustNotRun)

			// Every row: refused as invalid, the user never loaded (the mock's
			// Times(0)), no check run, and the code left unspent.
			refusedAsInvalid(t, res, err)
			tokenID, _ := splitHandoffCode(t, code)
			rec, err := mem.FindByTokenID(t.Context(), tokenID)
			require.NoError(t, err)
			assert.Nil(t, rec.ConsumedAt, "a refusal at step 1 spends nothing")
		})
	}
}

func TestVerifierBinding(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name      string
		challenge string
		assert    func(t *testing.T, b oidc.HandoffBinding, err error)
	}

	malformed := func(t *testing.T, b oidc.HandoffBinding, err error) {
		t.Helper()
		require.ErrorIs(t, err, oidc.ErrInvalidHandoffChallenge)
		assert.Zero(t, b, "a malformed challenge binds nothing")
	}

	cases := []testCase{
		{
			name:      "the RFC 7636 example challenge binds to its decoded digest",
			challenge: rfc7636Challenge,
			assert: func(t *testing.T, b oidc.HandoffBinding, err error) {
				require.NoError(t, err)
				want, derr := base64.RawURLEncoding.DecodeString(rfc7636Challenge)
				require.NoError(t, derr)
				assert.Equal(t, oidc.BindingVerifier, b.Kind)
				assert.Equal(t, want, b.Digest)
			},
		},
		{name: "an empty challenge", challenge: "", assert: malformed},
		{name: "a padded challenge", challenge: rfc7636Challenge + "=", assert: malformed},
		{name: "a challenge one character short", challenge: rfc7636Challenge[:42], assert: malformed},
		{name: "a challenge one character long", challenge: rfc7636Challenge + "A", assert: malformed},
		{name: "a challenge in the standard alphabet", challenge: strings.ReplaceAll(rfc7636Challenge, "-", "+"), assert: malformed},
		{name: "a challenge with a character outside base64url", challenge: rfc7636Challenge[:42] + "*", assert: malformed},
		{
			// 43 characters carry 258 bits; the last 2 must be zero.
			name: "a challenge whose unused trailing bits are set", challenge: rfc7636Challenge[:42] + "N",
			assert: malformed,
		},
		{name: "the verifier itself is not a challenge of 43 characters", challenge: rfc7636Verifier + "x", assert: malformed},
		{name: "a challenge with surrounding space", challenge: " " + rfc7636Challenge[1:], assert: malformed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := oidc.VerifierBinding(tc.challenge)
			tc.assert(t, b, err)
		})
	}
}

func TestCookieBinding(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		binder string
		assert func(t *testing.T, b oidc.HandoffBinding)
	}

	cases := []testCase{
		{
			name:   "a binder binds to its SHA-256 digest",
			binder: handoffBinder,
			assert: func(t *testing.T, b oidc.HandoffBinding) {
				sum := sha256.Sum256([]byte(handoffBinder))
				assert.Equal(t, oidc.BindingCookie, b.Kind)
				assert.Equal(t, sum[:], b.Digest)
			},
		},
		{
			name:   "an empty binder binds nothing, so Issue refuses it",
			binder: "",
			assert: func(t *testing.T, b oidc.HandoffBinding) {
				assert.Zero(t, b)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, oidc.CookieBinding(tc.binder))
		})
	}
}
