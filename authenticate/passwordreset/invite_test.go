package passwordreset_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/token/onetime"
)

func TestInvite(t *testing.T) {
	t.Parallel()

	// loads answers LoadByUserID(adaID) with details and err.
	loads := func(details *identity.Details, err error) func(t *testing.T, f *fixture) {
		return func(_ *testing.T, f *fixture) {
			f.users.EXPECT().LoadByUserID(gomock.Any(), adaID).Return(details, err).AnyTimes()
		}
	}
	// invitee is ada created with no password.
	invitee := func(change func(d *identity.Details)) func(t *testing.T, f *fixture) {
		return func(t *testing.T, f *fixture) {
			d := ada(t)
			d.Password = nil
			if change != nil {
				change(d)
			}
			loads(d, nil)(t, f)
		}
	}
	refused := func(reason string) func(t *testing.T, f *fixture, sent []notify.Message, err error) {
		return func(t *testing.T, f *fixture, sent []notify.Message, err error) {
			t.Helper()

			require.ErrorIs(t, err, passwordreset.ErrInvitationNotAllowed)
			assert.ErrorContains(t, err, reason)
			assert.Empty(t, sent)
			assert.Zero(t, f.store.Len(), "nothing may be issued")
		}
	}

	type testCase struct {
		name    string
		setup   func(t *testing.T, f *fixture)
		opts    func(f *fixture) []passwordreset.Option
		sendErr error
		assert  func(t *testing.T, f *fixture, sent []notify.Message, err error)
	}

	cases := []testCase{
		{
			name:  "user with no password gets an invitation of the invitation purpose, valid for 72 hours",
			setup: invitee(nil),
			opts: opt(passwordreset.WithInvitationRenderer(func(link string, expiresAt time.Time) notify.Message {
				return notify.Message{Subject: "invite", TextBody: link + "\n" + expiresAt.UTC().Format(time.RFC3339)}
			})),
			assert: func(t *testing.T, f *fixture, sent []notify.Message, err error) {
				require.NoError(t, err)
				require.Len(t, sent, 1)
				assert.Equal(t, adaEmail, sent[0].To)
				assert.Regexp(t, `^https://app\.example/password-reset/confirm#token=\S+\n2026-03-04T12:00:00Z$`,
					sent[0].TextBody)

				token := tokenFromLink(t, linkIn(t, sent[0]))
				invitations, mErr := onetime.New(passwordreset.PurposeInvitation,
					onetime.WithStore(f.store), onetime.WithClock(f.clock))
				require.NoError(t, mErr)
				_, cErr := invitations.Check(t.Context(), token, "")
				require.NoError(t, cErr, "the token is an invitation token")

				resets, mErr := onetime.New(passwordreset.PurposeReset,
					onetime.WithStore(f.store), onetime.WithClock(f.clock))
				require.NoError(t, mErr)
				_, cErr = resets.Check(t.Context(), token, "")
				require.Error(t, cErr, "and not a reset token")
			},
		},
		{
			name:  "consumer invitation lifetime",
			setup: invitee(nil),
			opts: opt(
				passwordreset.WithInvitationLifetime(time.Hour),
				passwordreset.WithInvitationRenderer(func(link string, expiresAt time.Time) notify.Message {
					return notify.Message{TextBody: link + "\n" + expiresAt.UTC().Format(time.RFC3339)}
				})),
			assert: func(t *testing.T, _ *fixture, sent []notify.Message, err error) {
				require.NoError(t, err)
				require.Len(t, sent, 1)
				assert.Contains(t, sent[0].TextBody, "\n2026-03-01T13:00:00Z")
			},
		},
		{
			name:  "renderer cannot choose the recipient",
			setup: invitee(nil),
			opts: opt(passwordreset.WithInvitationRenderer(func(link string, _ time.Time) notify.Message {
				return notify.Message{To: "attacker@example.com", TextBody: link}
			})),
			assert: func(t *testing.T, _ *fixture, sent []notify.Message, err error) {
				require.NoError(t, err)
				require.Len(t, sent, 1)
				assert.Equal(t, adaEmail, sent[0].To)
			},
		},
		{
			name:   "user who has a password",
			setup:  func(t *testing.T, f *fixture) { loads(ada(t), nil)(t, f) },
			assert: refused("has a password"),
		},
		{
			name:   "inactive user",
			setup:  invitee(func(d *identity.Details) { d.Active = false }),
			assert: refused("not active"),
		},
		{
			name:   "no verified email",
			setup:  invitee(func(d *identity.Details) { d.EmailVerifiedAt = time.Time{} }),
			assert: refused("verified email"),
		},
		{
			name:  "refused by a consumer check",
			setup: invitee(nil),
			opts: opt(passwordreset.WithChecks(func(context.Context, *identity.Details) error {
				return errors.New("sso only")
			})),
			assert: refused("check"),
		},
		{
			name:  "unknown user",
			setup: loads(nil, identity.ErrUserNotFound),
			assert: func(t *testing.T, f *fixture, sent []notify.Message, err error) {
				require.ErrorIs(t, err, identity.ErrUserNotFound)
				assert.NotErrorIs(t, err, passwordreset.ErrInvitationNotAllowed)
				assert.Empty(t, sent)
				assert.Zero(t, f.store.Len())
			},
		},
		{
			name:  "user store failure is returned, nothing issued",
			setup: loads(nil, errDown),
			assert: func(t *testing.T, f *fixture, sent []notify.Message, err error) {
				require.ErrorIs(t, err, errDown)
				assert.NotErrorIs(t, err, passwordreset.ErrInvitationNotAllowed)
				assert.Empty(t, sent)
				assert.Zero(t, f.store.Len())
			},
		},
		{
			name:  "loader answers a different user",
			setup: loads(&identity.Details{ID: "u-other", Active: true, Email: adaEmail, EmailVerifiedAt: epoch}, nil),
			assert: func(t *testing.T, f *fixture, sent []notify.Message, err error) {
				require.Error(t, err)
				assert.Empty(t, sent)
				assert.Zero(t, f.store.Len())
			},
		},
		{
			name:    "send failure under synchronous delivery is returned",
			setup:   invitee(nil),
			opts:    opt(passwordreset.WithSynchronousDelivery()),
			sendErr: errDown,
			assert: func(t *testing.T, _ *fixture, _ []notify.Message, err error) {
				require.ErrorIs(t, err, errDown)
			},
		},
		{
			name:    "send failure is logged and not returned otherwise",
			setup:   invitee(nil),
			sendErr: errDown,
			assert: func(t *testing.T, f *fixture, _ []notify.Message, err error) {
				require.NoError(t, err)
				assert.Contains(t, f.logs.String(), "level=ERROR")
				assert.Contains(t, f.logs.String(), "invitation")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			tc.setup(t, f)

			var sent capture
			f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).
				DoAndReturn(func(ctx context.Context, msg notify.Message) error {
					_ = sent.send(ctx, msg)

					return tc.sendErr
				}).AnyTimes()

			var opts []passwordreset.Option
			if tc.opts != nil {
				opts = tc.opts(f)
			}
			r := f.resets(t, opts...)

			err := r.Invite(t.Context(), adaID)
			tc.assert(t, f, sent.all(), err)

			// No record carries the address, the user reference or a token.
			logs := f.logs.String()
			for _, secret := range []string{adaEmail, "ADA@", string(adaID), "#token=", "attacker@"} {
				assert.NotContains(t, logs, secret)
			}
		})
	}
}
