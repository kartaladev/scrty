package passwordreset_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
)

func TestRedeem_Invitation(t *testing.T) {
	t.Parallel()

	// env is one Resets over an invited user, with the messages it sent.
	type env struct {
		f    *fixture
		r    *passwordreset.Resets
		row  *userRow
		sent *capture
	}

	// invite invites the user and returns the token the message carried.
	invite := func(t *testing.T, e *env) string {
		t.Helper()

		before := len(e.sent.all())
		require.NoError(t, e.r.Invite(t.Context(), adaID))

		msgs := e.sent.all()
		require.Len(t, msgs, before+1)

		return tokenFromLink(t, linkIn(t, msgs[before]))
	}
	// requestReset requests a reset and returns the token the message carried.
	requestReset := func(t *testing.T, e *env) string {
		t.Helper()

		before := len(e.sent.all())
		e.r.Request(t.Context(), adaEmail)

		msgs := e.sent.all()
		require.Len(t, msgs, before+1)

		return tokenFromLink(t, linkIn(t, msgs[before]))
	}
	storedPasswordIs := func(t *testing.T, e *env, plain string) {
		t.Helper()

		enc, err := password.NewArgon2idEncoder()
		require.NoError(t, err)
		assert.True(t, enc.Match(plain, e.row.load().Password), "the stored password is the one redeemed")
	}

	type testCase struct {
		name   string
		assert func(t *testing.T, e *env)
	}

	cases := []testCase{
		{
			name: "redeeming sets the first password",
			assert: func(t *testing.T, e *env) {
				token := invite(t, e)
				require.Empty(t, e.row.load().Password)

				res, err := e.r.Redeem(t.Context(), token, goodPassword)
				require.NoError(t, err)

				assert.Equal(t, passwordreset.Result{User: adaID, Username: adaName, Invitation: true}, res)
				storedPasswordIs(t, e, goodPassword)
				assert.Nil(t, e.row.expected, "an invitation writes with the empty hash as its condition")
			},
		},
		{
			name: "a second invitation is refused once the first set a password",
			assert: func(t *testing.T, e *env) {
				first := invite(t, e)
				second := invite(t, e)

				_, err := e.r.Redeem(t.Context(), first, goodPassword)
				require.NoError(t, err)

				stored := e.row.load().Password
				_, err = e.r.Redeem(t.Context(), second, "another correct horse battery staple")
				require.ErrorIs(t, err, passwordreset.ErrInvalidReset)
				assert.Equal(t, stored, e.row.load().Password, "the password is unchanged")
			},
		},
		{
			name: "an invitation 71 hours old redeems",
			assert: func(t *testing.T, e *env) {
				token := invite(t, e)
				e.f.clock.Advance(71 * time.Hour)

				_, err := e.r.Redeem(t.Context(), token, goodPassword)
				require.NoError(t, err)
				storedPasswordIs(t, e, goodPassword)
			},
		},
		{
			name: "an invitation 73 hours old is refused",
			assert: func(t *testing.T, e *env) {
				token := invite(t, e)
				e.f.clock.Advance(73 * time.Hour)

				_, err := e.r.Redeem(t.Context(), token, goodPassword)
				require.ErrorIs(t, err, passwordreset.ErrInvalidReset)
				assert.Empty(t, e.row.load().Password)
			},
		},
		{
			name: "a reset token for an invited user sets the password and closes the invitations",
			assert: func(t *testing.T, e *env) {
				invitation := invite(t, e)
				// Time passes so the reset is issued after the invitation.
				e.f.clock.Advance(time.Minute)
				reset := requestReset(t, e)

				res, err := e.r.Redeem(t.Context(), reset, goodPassword)
				require.NoError(t, err)
				assert.False(t, res.Invitation, "a reset token was redeemed")
				storedPasswordIs(t, e, goodPassword)

				_, err = e.r.Redeem(t.Context(), invitation, "another correct horse battery staple")
				require.ErrorIs(t, err, passwordreset.ErrInvalidReset, "the open invitation is closed")
				storedPasswordIs(t, e, goodPassword)
			},
		},
		{
			name: "an invitation redeemed for a user who then gets a password by other means is refused",
			assert: func(t *testing.T, e *env) {
				token := invite(t, e)
				e.row.set(func(d *identity.Details) { d.Password = []byte("$set-elsewhere") })

				_, err := e.r.Redeem(t.Context(), token, goodPassword)
				require.ErrorIs(t, err, passwordreset.ErrInvalidReset)
				assert.Equal(t, []byte("$set-elsewhere"), e.row.load().Password)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)

			d := ada(t)
			d.Password = nil
			row := f.storeUser(d)

			sent := &capture{}
			f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).
				DoAndReturn(func(ctx context.Context, msg notify.Message) error { return sent.send(ctx, msg) }).
				AnyTimes()
			f.sessions.EXPECT().DeleteByUser(gomock.Any(), adaID).Return(nil).AnyTimes()

			tc.assert(t, &env{f: f, r: f.resets(t), row: row, sent: sent})

			// No record carries the address, the user reference or a token.
			logs := f.logs.String()
			for _, secret := range []string{adaEmail, string(adaID), "#token="} {
				assert.NotContains(t, logs, secret)
			}
		})
	}
}
