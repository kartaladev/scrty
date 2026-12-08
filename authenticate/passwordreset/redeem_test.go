package passwordreset_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/pkg/id"
)

// redeemEnv is one redemption under test.
type redeemEnv struct {
	f     *fixture
	row   *userRow
	r     *passwordreset.Resets
	sent  *capture
	token string
}

// requestToken asks for a reset for ada through Request and returns the token
// its link carries.
func (e *redeemEnv) requestToken(t *testing.T) string {
	t.Helper()

	before := len(e.sent.all())
	e.r.Request(t.Context(), adaEmail)

	msgs := e.sent.all()
	require.Len(t, msgs, before+1, "the request sent no link")

	return tokenFromLink(t, linkIn(t, msgs[len(msgs)-1]))
}

// consumed reports whether the store holds token as spent.
func (e *redeemEnv) consumed(t *testing.T, token string) bool {
	t.Helper()

	raw, _, ok := strings.Cut(token, ".")
	require.True(t, ok)

	tokenID, err := id.Parse(raw)
	require.NoError(t, err)

	tok, err := e.f.store.FindByID(t.Context(), tokenID)
	require.NoError(t, err)

	return !tok.ConsumedAt.IsZero()
}

// kept asserts err is ErrInvalidReset itself and the token was not spent.
func kept(t *testing.T, e *redeemEnv, err error) {
	t.Helper()

	require.ErrorIs(t, err, passwordreset.ErrInvalidReset)
	assert.Same(t, passwordreset.ErrInvalidReset, err, "every refusal is the same error value")
	assert.False(t, e.consumed(t, e.token), "a refusal before the consume keeps the token")
	assert.Zero(t, e.row.writes, "nothing written")
}

// hashOf encodes a password with the default encoder.
func hashOf(t *testing.T, plain string) []byte {
	t.Helper()

	enc, err := password.NewArgon2idEncoder()
	require.NoError(t, err)

	h, err := enc.Encode(plain)
	require.NoError(t, err)

	return h
}

func TestRedeem(t *testing.T) {
	t.Parallel()

	storeAda := func(t *testing.T, e *redeemEnv) { e.row = e.f.storeUser(ada(t)) }
	storeAdaWith := func(change func(d *identity.Details)) func(t *testing.T, e *redeemEnv) {
		return func(t *testing.T, e *redeemEnv) {
			d := ada(t)
			change(d)
			e.row = e.f.storeUser(d)
		}
	}
	// loadOnly serves ada by reference from load, with no Update expected.
	loadOnly := func(load func() (*identity.Details, error)) func(t *testing.T, e *redeemEnv) {
		return func(_ *testing.T, e *redeemEnv) {
			e.row = &userRow{}
			e.f.users.EXPECT().LoadByUserID(gomock.Any(), adaID).
				DoAndReturn(func(context.Context, identity.UserID) (*identity.Details, error) { return load() }).
				AnyTimes()
		}
	}
	issued := func(purpose string) func(t *testing.T, e *redeemEnv) string {
		return func(t *testing.T, e *redeemEnv) string { return e.f.issue(t, purpose, adaID) }
	}

	type testCase struct {
		name     string
		setup    func(t *testing.T, e *redeemEnv)
		opts     func(f *fixture) []passwordreset.Option
		token    func(t *testing.T, e *redeemEnv) string
		password *string
		ctx      func(ctx context.Context) context.Context
		assert   func(t *testing.T, e *redeemEnv, res passwordreset.Result, err error)
	}

	pw := func(s string) *string { return &s }

	cases := []testCase{
		{
			name: "valid reset writes conditionally on the old hash",
			assert: func(t *testing.T, e *redeemEnv, res passwordreset.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, passwordreset.Result{User: adaID, Username: adaName}, res)
				assert.Equal(t, []byte("$old-hash"), e.row.expected, "the write is conditional on the loaded hash")

				stored := e.row.load()
				assert.NotEqual(t, []byte("$old-hash"), stored.Password)
				enc, encErr := password.NewArgon2idEncoder()
				require.NoError(t, encErr)
				assert.True(t, enc.Match(goodPassword, stored.Password), "the new password is stored")
				assert.Equal(t, e.f.clock.Now(), stored.PasswordChangedAt)
				assert.True(t, e.consumed(t, e.token))
			},
		},
		{
			name: "caller gone before the write still completes it",
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				require.NoError(t, err, "the write runs detached once the token is spent")
				assert.Equal(t, 1, e.row.writes)
			},
		},
		{
			name: "expired with the default lifetime",
			token: func(t *testing.T, e *redeemEnv) string {
				tok := e.requestToken(t)
				e.f.clock.Advance(31 * time.Minute)

				return tok
			},
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name: "expired with a consumer lifetime",
			opts: opt(passwordreset.WithResetLifetime(10 * time.Minute)),
			token: func(t *testing.T, e *redeemEnv) string {
				tok := e.requestToken(t)
				e.f.clock.Advance(11 * time.Minute)

				return tok
			},
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name: "spent",
			token: func(t *testing.T, e *redeemEnv) string {
				tok := e.requestToken(t)
				e.f.clock.Advance(time.Second)
				_, err := e.r.Redeem(t.Context(), tok, goodPassword)
				require.NoError(t, err)
				e.row.set(func(d *identity.Details) { d.PasswordChangedAt = time.Time{} })
				e.row.writes = 0

				return tok
			},
			assert: func(t *testing.T, _ *redeemEnv, _ passwordreset.Result, err error) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
			},
		},
		{
			name: "unknown",
			token: func(t *testing.T, _ *redeemEnv) string {
				return newFixture(t).issue(t, passwordreset.PurposeReset, adaID)
			},
			assert: func(t *testing.T, _ *redeemEnv, _ passwordreset.Result, err error) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
			},
		},
		{
			name:  "malformed",
			token: func(*testing.T, *redeemEnv) string { return "not-a-token" },
			assert: func(t *testing.T, _ *redeemEnv, _ passwordreset.Result, err error) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
			},
		},
		{
			name:  "empty",
			token: func(*testing.T, *redeemEnv) string { return "" },
			assert: func(t *testing.T, _ *redeemEnv, _ passwordreset.Result, err error) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
			},
		},
		{
			name:  "administrator-triggered purpose redeems like a reset",
			token: issued(passwordreset.PurposeAdminReset),
			assert: func(t *testing.T, e *redeemEnv, res passwordreset.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, passwordreset.Result{User: adaID, Username: adaName}, res)
				assert.True(t, e.consumed(t, e.token), "the triggered token is spent")
				assert.Equal(t, 1, e.row.writes, "the password was written")
				assert.Equal(t, []byte("$old-hash"), e.row.expected, "written only over the hash loaded")
			},
		},
		{
			name:  "magic-link purpose in the same store",
			token: issued("magic-link"),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name: "user deactivated after issue",
			token: func(t *testing.T, e *redeemEnv) string {
				tok := e.requestToken(t)
				e.row.set(func(d *identity.Details) { d.Active = false })

				return tok
			},
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)

				e.row.set(func(d *identity.Details) { d.Active = true })
				_, err = e.r.Redeem(t.Context(), e.token, goodPassword)
				require.NoError(t, err, "the kept token still redeems")
			},
		},
		{
			name:  "user deleted after issue",
			setup: loadOnly(func() (*identity.Details, error) { return nil, identity.ErrUserNotFound }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name: "loader answers another user",
			setup: loadOnly(func() (*identity.Details, error) {
				d := ada(t)
				d.ID = "u-other"

				return d, nil
			}),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "loader answers no user and no error",
			setup: loadOnly(func() (*identity.Details, error) { return nil, nil }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "password changed after the token was issued",
			setup: storeAdaWith(func(d *identity.Details) { d.PasswordChangedAt = epoch.Add(time.Second) }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "password changed at the instant the token was issued",
			setup: storeAdaWith(func(d *identity.Details) { d.PasswordChangedAt = epoch }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "password changed before the token was issued",
			setup: storeAdaWith(func(d *identity.Details) { d.PasswordChangedAt = epoch.Add(-time.Hour) }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, _ *redeemEnv, _ passwordreset.Result, err error) {
				require.NoError(t, err)
			},
		},
		{
			name: "earlier token after a later one was redeemed",
			token: func(t *testing.T, e *redeemEnv) string {
				first := e.requestToken(t)
				e.f.clock.Advance(time.Second)
				second := e.requestToken(t)
				e.f.clock.Advance(time.Second)
				_, err := e.r.Redeem(t.Context(), second, goodPassword)
				require.NoError(t, err)
				e.row.writes = 0

				return first
			},
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "email verified after the token was issued",
			setup: storeAdaWith(func(d *identity.Details) { d.EmailVerifiedAt = epoch.Add(time.Second) }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "email verified at the instant the token was issued",
			setup: storeAdaWith(func(d *identity.Details) { d.EmailVerifiedAt = epoch }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "email no longer verified",
			setup: storeAdaWith(func(d *identity.Details) { d.EmailVerifiedAt = time.Time{} }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			// The link was sent to the address the user had then; a change
			// of address since means the link is no longer the user's.
			name: "email changed after the reset was issued",
			setup: storeAdaWith(func(d *identity.Details) {
				d.EmailChangedAt = epoch.Add(time.Second)
			}),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "email changed at the instant the reset was issued",
			setup: storeAdaWith(func(d *identity.Details) { d.EmailChangedAt = epoch }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "email changed after the triggered reset was issued",
			setup: storeAdaWith(func(d *identity.Details) { d.EmailChangedAt = epoch.Add(time.Second) }),
			token: issued(passwordreset.PurposeAdminReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name: "email changed after the invitation was issued",
			setup: storeAdaWith(func(d *identity.Details) {
				d.Password = nil
				d.EmailChangedAt = epoch.Add(time.Second)
			}),
			token: issued(passwordreset.PurposeInvitation),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "email changed before the reset was issued",
			setup: storeAdaWith(func(d *identity.Details) { d.EmailChangedAt = epoch.Add(-time.Hour) }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, 1, e.row.writes, "the password was written")
			},
		},
		{
			name: "email changed before the invitation was issued",
			setup: storeAdaWith(func(d *identity.Details) {
				d.Password = nil
				d.EmailChangedAt = epoch.Add(-time.Hour)
			}),
			token: issued(passwordreset.PurposeInvitation),
			assert: func(t *testing.T, e *redeemEnv, res passwordreset.Result, err error) {
				require.NoError(t, err)
				assert.True(t, res.Invitation, "redeemed as an invitation")
				assert.Equal(t, 1, e.row.writes, "the password was written")
			},
		},
		{
			name:  "invitation for a user who has a password",
			token: issued(passwordreset.PurposeInvitation),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:  "consumer check refusal",
			token: issued(passwordreset.PurposeReset),
			opts: opt(passwordreset.WithChecks(func(context.Context, *identity.Details) error {
				return errors.New("sso only")
			})),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				kept(t, e, err)
			},
		},
		{
			name:     "empty password is refused by the policy and the token then redeems",
			password: pw(""),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				require.ErrorIs(t, err, password.ErrPasswordRejected)
				var rejected password.RejectedError
				require.ErrorAs(t, err, &rejected)
				assert.Equal(t, password.RuleTooShort, rejected.Rule)
				assert.False(t, e.consumed(t, e.token))

				_, err = e.r.Redeem(t.Context(), e.token, goodPassword)
				require.NoError(t, err, "the same token redeems with an acceptable password")
			},
		},
		{
			name: "reused password is refused by the policy and the token then redeems",
			setup: func(t *testing.T, e *redeemEnv) {
				history := NewMockHistory(e.f.ctrl)
				history.EXPECT().RecentPasswords(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, nil).AnyTimes()
				history.EXPECT().RetirePassword(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil).AnyTimes()
				e.f.policy = mustPolicy(t, password.WithClock(e.f.clock), password.NoReuse(history, 1))
				storeAdaWith(func(d *identity.Details) { d.Password = hashOf(t, "the old long password") })(t, e)
			},
			password: pw("the old long password"),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				require.ErrorIs(t, err, password.ErrReused)
				assert.False(t, e.consumed(t, e.token))

				_, err = e.r.Redeem(t.Context(), e.token, goodPassword)
				require.NoError(t, err, "the same token redeems with an acceptable password")
			},
		},
		{
			name: "history unavailable before the consume passes through",
			setup: func(t *testing.T, e *redeemEnv) {
				history := NewMockHistory(e.f.ctrl)
				history.EXPECT().RecentPasswords(gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil, errDown).AnyTimes()
				e.f.policy = mustPolicy(t, password.WithClock(e.f.clock), password.NoReuse(history, 2))
				storeAda(t, e)
			},
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				require.ErrorIs(t, err, password.ErrHistoryUnavailable)
				assert.NotErrorIs(t, err, passwordreset.ErrInvalidReset)
				assert.False(t, e.consumed(t, e.token))
				assert.Zero(t, e.row.writes)
			},
		},
		{
			name:  "user-store outage before the consume passes through",
			setup: loadOnly(func() (*identity.Details, error) { return nil, errDown }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				require.ErrorIs(t, err, errDown)
				assert.NotErrorIs(t, err, passwordreset.ErrInvalidReset)
				assert.False(t, e.consumed(t, e.token))
			},
		},
		{
			name:  "hostile loader error is a dependency failure, not a refusal",
			setup: loadOnly(func() (*identity.Details, error) { return nil, cyclicNotFound{} }),
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				require.ErrorIs(t, err, porterr.ErrUnwalkable)
				assert.NotErrorIs(t, err, passwordreset.ErrInvalidReset)
				assert.False(t, e.consumed(t, e.token))
			},
		},
		{
			name: "password changed meanwhile: ErrNotUpdated, token spent",
			setup: func(t *testing.T, e *redeemEnv) {
				e.row = &userRow{}
				e.f.users.EXPECT().LoadByUserID(gomock.Any(), adaID).Return(ada(t), nil).AnyTimes()
				e.f.users.EXPECT().Update(gomock.Any(), adaName, gomock.Any()).Return(nil, identity.ErrNotUpdated)
			},
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				require.ErrorIs(t, err, identity.ErrNotUpdated)
				assert.True(t, e.consumed(t, e.token))
				assertSpent(t, err, false)
			},
		},
		{
			name: "password with a NUL byte: a policy refusal before the consume, token kept",
			setup: func(t *testing.T, e *redeemEnv) {
				bcrypt, err := password.NewBcryptEncoder()
				require.NoError(t, err)
				e.f.policy = mustPolicy(t, password.WithClock(e.f.clock), password.WithEncoder(bcrypt))
				storeAda(t, e)
			},
			password: pw("correct horse\x00battery staple"),
			assert: func(t *testing.T, e *redeemEnv, _ passwordreset.Result, err error) {
				var rejected password.RejectedError
				require.ErrorAs(t, err, &rejected)
				assert.Equal(t, passwordreset.RuleContainsNUL, rejected.Rule)
				require.ErrorIs(t, err, password.ErrPasswordRejected)
				assert.False(t, e.consumed(t, e.token))
				assert.Zero(t, e.row.writes)
			},
		},
		{
			name: "invitation whose write fails after the consume: reported spent, as an invitation",
			setup: func(t *testing.T, e *redeemEnv) {
				d := ada(t)
				d.Password = nil
				e.row = &userRow{}
				e.f.users.EXPECT().LoadByUserID(gomock.Any(), adaID).Return(d, nil).AnyTimes()
				e.f.users.EXPECT().Update(gomock.Any(), adaName, gomock.Any()).Return(nil, errDown)
			},
			token: issued(passwordreset.PurposeInvitation),
			assert: func(t *testing.T, e *redeemEnv, res passwordreset.Result, err error) {
				require.ErrorIs(t, err, errDown)
				assert.Zero(t, res)
				assert.True(t, e.consumed(t, e.token))
				assertSpent(t, err, true)
			},
		},
		{
			name: "update answers another user: an error and an alert",
			setup: func(t *testing.T, e *redeemEnv) {
				e.row = &userRow{}
				e.f.users.EXPECT().LoadByUserID(gomock.Any(), adaID).Return(ada(t), nil).AnyTimes()
				e.f.users.EXPECT().Update(gomock.Any(), adaName, gomock.Any()).
					Return(&identity.Details{ID: "u-other", Username: adaName}, nil)
			},
			token: issued(passwordreset.PurposeReset),
			assert: func(t *testing.T, e *redeemEnv, res passwordreset.Result, err error) {
				require.Error(t, err)
				assert.NotErrorIs(t, err, passwordreset.ErrInvalidReset)
				assert.Zero(t, res)
				assert.Contains(t, e.f.logs.String(), "level=ERROR")
				assert.Contains(t, e.f.logs.String(), "alert=true")
				assertSpent(t, err, false)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := &redeemEnv{f: newFixture(t), sent: &capture{}}
			setup := tc.setup
			if setup == nil {
				setup = storeAda
			}
			setup(t, e)

			e.f.sessions.EXPECT().DeleteByUser(gomock.Any(), adaID).Return(nil).AnyTimes()
			e.f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).DoAndReturn(e.sent.send).AnyTimes()

			var opts []passwordreset.Option
			if tc.opts != nil {
				opts = tc.opts(e.f)
			}
			e.r = e.f.resets(t, opts...)

			tokenOf := tc.token
			if tokenOf == nil {
				tokenOf = func(t *testing.T, e *redeemEnv) string { return e.requestToken(t) }
			}
			e.token = tokenOf(t, e)

			candidate := goodPassword
			if tc.password != nil {
				candidate = *tc.password
			}

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			res, err := e.r.Redeem(ctx, e.token, candidate)
			tc.assert(t, e, res, err)

			// No record carries the address, the user reference, a token or a
			// password.
			logs := e.f.logs.String()
			for _, secret := range []string{adaEmail, string(adaID), e.token, goodPassword, "#token="} {
				if secret != "" {
					assert.NotContains(t, logs, secret)
				}
			}
		})
	}
}

func mustPolicy(t *testing.T, opts ...password.PolicyOption) *password.Policy {
	t.Helper()

	p, err := password.NewPolicy(opts...)
	require.NoError(t, err)

	return p
}

func TestRedeem_RaceOneWinner(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	row := f.storeUser(ada(t))
	f.sessions.EXPECT().DeleteByUser(gomock.Any(), adaID).Return(nil).AnyTimes()

	var sent capture
	f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).DoAndReturn(sent.send).AnyTimes()

	r := f.resets(t)
	token := f.issue(t, passwordreset.PurposeReset, adaID)

	const racers = 8

	var (
		wg      sync.WaitGroup
		start   = make(chan struct{})
		errs    [racers]error
		results [racers]passwordreset.Result
	)

	for i := range racers {
		wg.Go(func() {
			<-start
			results[i], errs[i] = r.Redeem(t.Context(), token, passwordFor(i))
		})
	}

	close(start)
	wg.Wait()

	var (
		winner = -1
		won    passwordreset.Result
	)
	for i, err := range errs {
		if err == nil {
			require.Equal(t, -1, winner, "racers %d and %d both won", winner, i)
			winner, won = i, results[i]

			continue
		}

		assert.Same(t, passwordreset.ErrInvalidReset, err, "a loser is refused as invalid")
	}

	require.NotEqual(t, -1, winner, "no racer won")
	assert.Equal(t, adaID, won.User)
	assert.Equal(t, 1, row.writes, "exactly one write")

	enc, err := password.NewArgon2idEncoder()
	require.NoError(t, err)
	assert.True(t, enc.Match(passwordFor(winner), row.load().Password), "the stored hash is the winner's")
}

func passwordFor(i int) string {
	return goodPassword + " " + strconv.Itoa(i)
}

var _ notify.Sender = nonBlockingSender{}

// cyclicNotFound is an error whose chain never ends, and which would claim to
// be identity.ErrUserNotFound to a walk that trusted it.
type cyclicNotFound struct{}

func (cyclicNotFound) Error() string { return "cyclic" }
func (e cyclicNotFound) Unwrap() []error {
	return []error{identity.ErrUserNotFound, e}
}

// assertSpent asserts err reports a token spent for ada, and whether it was an
// invitation.
func assertSpent(t *testing.T, err error, invitation bool) {
	t.Helper()

	var spent passwordreset.SpentError
	require.ErrorAs(t, err, &spent)
	assert.Equal(t, adaID, spent.User)
	assert.Equal(t, invitation, spent.Invitation)
}
