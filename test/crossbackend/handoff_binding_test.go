package crossbackend_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/identity"
	identitytest "github.com/kartaladev/scrty/test/identity"
)

// handoffBindingVerifier and handoffBindingChallenge are RFC 7636 Appendix B's
// verifier and its S256 challenge.
const (
	handoffBindingVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	handoffBindingChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// handoffsOver returns a handoff manager over the named backend's store and
// a user provisioned in users.
func handoffsOver(t *testing.T, b backends, name string, users *identitytest.InMemoryStore) *oidc.Handoff {
	t.Helper()

	h, err := oidc.NewHandoff(b.handoffStore(t, name), users)
	require.NoError(t, err)

	return h
}

// provisionHandoffUser provisions username in users and returns its principal.
func provisionHandoffUser(t *testing.T, users *identitytest.InMemoryStore, username string) *identity.Principal {
	t.Helper()

	d, err := users.Provision(t.Context(), username)
	require.NoError(t, err)

	return &identity.Principal{ID: d.ID, Username: d.Username}
}

// testHandoffVerifierBindingShared proves a code issued through one backend,
// bound to a verifier, is refused through every other backend without the
// verifier or with the wrong one, and then redeems there with the right one:
// the binding's kind and digest survive the round trip between backends.
func testHandoffVerifierBindingShared(t *testing.T, b backends) {
	t.Helper()

	for _, writer := range backendNames {
		for _, reader := range backendNames {
			if writer == reader {
				continue
			}

			t.Run(writer+"_issues_"+reader+"_redeems", func(t *testing.T) {
				t.Parallel()

				users := identitytest.NewInMemoryStore()
				principal := provisionHandoffUser(t, users, "verifier-"+writer+"-"+reader)
				binding, err := oidc.VerifierBinding(handoffBindingChallenge)
				require.NoError(t, err)

				code, err := handoffsOver(t, b, writer, users).Issue(t.Context(), oidc.CallbackResult{
					Principal: principal, Provider: "corp", Issuer: "https://idp.example", Next: "/home",
				}, binding)
				require.NoError(t, err)

				tokenID, _, ok := strings.Cut(code, ".")
				require.True(t, ok)
				stored, err := b.handoffStore(t, reader).FindByTokenID(t.Context(), tokenID)
				require.NoError(t, err)
				assert.Equal(t, binding, stored.Binding, "the reader sees the writer's binding unchanged")

				redeemer := handoffsOver(t, b, reader, users)
				for _, proof := range []oidc.BindingProof{
					{},
					{Cookie: handoffBindingVerifier},
					{Verifier: strings.Repeat("a", 43)},
				} {
					_, err := redeemer.Redeem(t.Context(), code, proof)
					require.ErrorIs(t, err, oidc.ErrInvalidHandoff, "a missing or wrong proof is refused")
				}

				res, err := redeemer.Redeem(t.Context(), code, oidc.BindingProof{Verifier: handoffBindingVerifier})
				require.NoError(t, err, "the refusals left the code unspent, and the verifier redeems it")
				assert.Equal(t, principal.ID, res.Principal.ID)
				assert.Equal(t, "/home", res.Next)
			})
		}
	}
}

// testHandoffUnboundRowRefused proves a handoff row with no binding, as one
// stored before the binding columns existed, reads back unbound through every
// backend, and that its code is refused at redemption whatever is presented.
func testHandoffUnboundRowRefused(t *testing.T, b backends) {
	t.Helper()

	users := identitytest.NewInMemoryStore()
	principal := provisionHandoffUser(t, users, "unbound-row")
	const binder = "binder-of-the-unbound-row"

	code, err := handoffsOver(t, b, "sqlstore", users).Issue(t.Context(), oidc.CallbackResult{
		Principal: principal, Provider: "corp", Issuer: "https://idp.example",
	}, oidc.CookieBinding(binder))
	require.NoError(t, err)
	tokenID, _, ok := strings.Cut(code, ".")
	require.True(t, ok)

	// The row a deployment holds from before the migration: both columns NULL.
	res, err := b.conn.DB.ExecContext(t.Context(),
		`UPDATE scrty_oidc_handoffs SET binding_kind = NULL, binding_digest = NULL WHERE token_id = $1`, tokenID)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, n)

	for _, name := range backendNames {
		t.Run(name, func(t *testing.T) {
			got, err := b.handoffStore(t, name).FindByTokenID(t.Context(), tokenID)
			require.NoError(t, err, "an unbound row still reads")
			assert.Equal(t, oidc.HandoffBinding{}, got.Binding, "a NULL binding reads back as no binding")
			assert.Nil(t, got.ConsumedAt)

			_, err = handoffsOver(t, b, name, users).Redeem(t.Context(), code, oidc.BindingProof{Cookie: binder})
			require.ErrorIs(t, err, oidc.ErrInvalidHandoff, "an unbound code is refused, even with the old binder")
		})
	}

	got, err := b.handoffStore(t, "sqlstore").FindByTokenID(t.Context(), tokenID)
	require.NoError(t, err)
	assert.Nil(t, got.ConsumedAt, "refusing an unbound code spends nothing")
}
