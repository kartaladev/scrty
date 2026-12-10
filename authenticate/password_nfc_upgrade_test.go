package authenticate_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/identity"
)

// TestPasswordUpgrade_NFCWrapperUpgradesARawHash pins the opt-in end to end: a
// hash stored before the consumer wrapped their encoder, of a password in
// decomposed form, still logs in, and the upgrade the login asks for stores the
// NFC form, which an unwrapped encoder then matches in composed form.
func TestPasswordUpgrade_NFCWrapperUpgradesARawHash(t *testing.T) {
	t.Parallel()

	const (
		decomposed = "café au lait 42"
		composed   = "café au lait 42"
	)

	plain := cheapEncoder(t)

	raw, err := plain.Encode(decomposed)
	require.NoError(t, err)

	stored := &identity.Details{
		ID:                identity.UserID("u1"),
		Name:              "Ada Lovelace",
		Username:          "ada",
		Password:          raw,
		Active:            true,
		PasswordChangedAt: passwordChangedAt,
	}

	users := NewMockUserLoader(gomock.NewController(t))
	users.EXPECT().LoadByUsername(gomock.Any(), "ada").Return(stored, nil)

	auth, err := authenticate.NewUsernamePasswordAuthenticator(users,
		authenticate.WithPasswordEncoder(password.WithNFC(plain)))
	require.NoError(t, err)

	ctx, upgrade := authenticate.RequestPasswordUpgrade(t.Context())

	_, err = auth.Authenticate(ctx, identity.NewUsernamePassword("ada", []byte(decomposed)))
	require.NoError(t, err)

	_, replaced, upgraded, ok := upgrade.Result()
	require.True(t, ok, "a raw-form match asked for no upgrade")
	assert.Equal(t, raw, replaced)
	assert.True(t, plain.Match(composed, upgraded), "the upgraded hash is of the NFC form")
	assert.False(t, plain.Match(decomposed, upgraded), "an unwrapped encoder refuses the other form")
}
