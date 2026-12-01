package passwordreset_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
)

var errDown = errors.New("dial tcp: connection refused")

func TestRequest(t *testing.T) {
	t.Parallel()

	// loads answers LoadByEmail(adaEmail) with details and err.
	loads := func(details *identity.Details, err error) func(t *testing.T, f *fixture) {
		return func(_ *testing.T, f *fixture) {
			f.users.EXPECT().LoadByEmail(gomock.Any(), adaEmail).Return(details, err).AnyTimes()
		}
	}
	nothingSent := func(t *testing.T, f *fixture, sent []notify.Message) {
		t.Helper()

		assert.Empty(t, sent)
		assert.Zero(t, f.store.Len(), "no token may be issued")
	}

	type testCase struct {
		name     string
		address  string
		requests int
		setup    func(t *testing.T, f *fixture)
		opts     func(f *fixture) []passwordreset.Option
		sendErr  error
		ctx      func(ctx context.Context) context.Context
		assert   func(t *testing.T, f *fixture, sent []notify.Message)
	}

	cases := []testCase{
		{
			name:  "active user gets one link in the fragment of the configured page",
			setup: func(t *testing.T, f *fixture) { loads(ada(t), nil)(t, f) },
			assert: func(t *testing.T, f *fixture, sent []notify.Message) {
				require.Len(t, sent, 1)
				assert.Equal(t, adaEmail, sent[0].To)

				link := linkIn(t, sent[0])
				assert.Regexp(t, `^https://app\.example/password-reset/confirm#token=[^&?#\s]+$`, link)
				assert.Equal(t, 1, f.store.Len())
			},
		},
		{
			name:  "renderer cannot choose the recipient",
			setup: func(t *testing.T, f *fixture) { loads(ada(t), nil)(t, f) },
			opts: opt(passwordreset.WithResetRenderer(func(link string, _ time.Time) notify.Message {
				return notify.Message{To: "attacker@example.com", Subject: "x", TextBody: link}
			})),
			assert: func(t *testing.T, _ *fixture, sent []notify.Message) {
				require.Len(t, sent, 1)
				assert.Equal(t, adaEmail, sent[0].To)
			},
		},
		{
			name:  "renderer is given the link and the expiry",
			setup: func(t *testing.T, f *fixture) { loads(ada(t), nil)(t, f) },
			opts: func(*fixture) []passwordreset.Option {
				return []passwordreset.Option{
					passwordreset.WithPagePath("/auth/forgot/confirm"),
					passwordreset.WithResetLifetime(10 * time.Minute),
					passwordreset.WithResetRenderer(func(link string, expiresAt time.Time) notify.Message {
						return notify.Message{TextBody: link + "\n" + expiresAt.UTC().Format(time.RFC3339)}
					}),
				}
			},
			assert: func(t *testing.T, _ *fixture, sent []notify.Message) {
				require.Len(t, sent, 1)
				assert.Regexp(t, `^https://app\.example/auth/forgot/confirm#token=\S+\n2026-03-01T12:10:00Z$`,
					sent[0].TextBody)
			},
		},
		{
			name:   "unknown address",
			setup:  loads(nil, identity.ErrUserNotFound),
			assert: nothingSent,
		},
		{
			name: "unverified email",
			setup: func(t *testing.T, f *fixture) {
				d := ada(t)
				d.EmailVerifiedAt = time.Time{}
				loads(d, nil)(t, f)
			},
			assert: nothingSent,
		},
		{
			name: "inactive user",
			setup: func(t *testing.T, f *fixture) {
				d := ada(t)
				d.Active = false
				loads(d, nil)(t, f)
			},
			assert: nothingSent,
		},
		{
			name: "user with no reference",
			setup: func(t *testing.T, f *fixture) {
				d := ada(t)
				d.ID = ""
				loads(d, nil)(t, f)
			},
			assert: nothingSent,
		},
		{
			name: "user with no email",
			setup: func(t *testing.T, f *fixture) {
				d := ada(t)
				d.Email = ""
				loads(d, nil)(t, f)
			},
			assert: nothingSent,
		},
		{
			name:   "loader answers no user and no error",
			setup:  loads(nil, nil),
			assert: nothingSent,
		},
		{
			name:  "refused by a consumer check",
			setup: func(t *testing.T, f *fixture) { loads(ada(t), nil)(t, f) },
			opts: opt(passwordreset.WithChecks(func(context.Context, *identity.Details) error {
				return errors.New("sso only")
			})),
			assert: nothingSent,
		},
		{
			name:  "allowed by a consumer check that sees a copy",
			setup: func(t *testing.T, f *fixture) { loads(ada(t), nil)(t, f) },
			opts: opt(passwordreset.WithChecks(func(_ context.Context, u *identity.Details) error {
				u.Email = "attacker@example.com"

				return nil
			})),
			assert: func(t *testing.T, _ *fixture, sent []notify.Message) {
				require.Len(t, sent, 1)
				assert.Equal(t, adaEmail, sent[0].To)
			},
		},
		{
			name:  "loader failure is logged without the address",
			setup: loads(nil, errDown),
			assert: func(t *testing.T, f *fixture, sent []notify.Message) {
				nothingSent(t, f, sent)
				assert.Contains(t, f.logs.String(), "level=ERROR")
			},
		},
		{
			name:  "caller hanging up during the lookup is not an outage",
			setup: loads(nil, context.Canceled),
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, f *fixture, sent []notify.Message) {
				nothingSent(t, f, sent)
				assert.NotContains(t, f.logs.String(), "level=ERROR")
			},
		},
		{
			name: "token-store failure is logged without the address",
			setup: func(t *testing.T, f *fixture) {
				loads(ada(t), nil)(t, f)

				store := NewMockTokenStore(f.ctrl)
				store.EXPECT().InsertWithin(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(false, errDown)
				f.tokens = store
			},
			assert: func(t *testing.T, f *fixture, sent []notify.Message) {
				assert.Empty(t, sent)
				assert.Contains(t, f.logs.String(), "level=ERROR")
			},
		},
		{
			name:    "sender failure is logged without the address",
			setup:   func(t *testing.T, f *fixture) { loads(ada(t), nil)(t, f) },
			sendErr: errDown,
			assert: func(t *testing.T, f *fixture, sent []notify.Message) {
				assert.Len(t, sent, 1)
				assert.Contains(t, f.logs.String(), "level=ERROR")
			},
		},
		{
			name:     "fourth request inside the window issues nothing",
			requests: 4,
			setup:    func(t *testing.T, f *fixture) { loads(ada(t), nil)(t, f) },
			assert: func(t *testing.T, f *fixture, sent []notify.Message) {
				assert.Len(t, sent, 3)
				assert.Equal(t, 3, f.store.Len())
			},
		},
		{
			name:     "consumer issuance limit",
			requests: 2,
			setup:    func(t *testing.T, f *fixture) { loads(ada(t), nil)(t, f) },
			opts:     opt(passwordreset.WithIssuanceLimit(1)),
			assert: func(t *testing.T, f *fixture, sent []notify.Message) {
				assert.Len(t, sent, 1)
				assert.Equal(t, 1, f.store.Len())
			},
		},
		{
			name:    "address in other letter case and with spaces is passed as given",
			address: "  ADA@Example.COM ",
			setup: func(t *testing.T, f *fixture) {
				f.users.EXPECT().LoadByEmail(gomock.Any(), "  ADA@Example.COM ").Return(ada(t), nil)
			},
			assert: func(t *testing.T, _ *fixture, sent []notify.Message) {
				require.Len(t, sent, 1)
				assert.Equal(t, adaEmail, sent[0].To, "sent to the verified email, not the typed address")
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

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			address := tc.address
			if address == "" {
				address = adaEmail
			}

			for range max(tc.requests, 1) {
				r.Request(ctx, address)
			}

			tc.assert(t, f, sent.all())

			// No record carries the address, the user reference or a token.
			logs := f.logs.String()
			for _, secret := range []string{adaEmail, "ADA@", string(adaID), "#token=", "attacker@"} {
				assert.NotContains(t, logs, secret)
			}
		})
	}
}

func TestRequest_ConcurrentIssuanceBounded(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.users.EXPECT().LoadByEmail(gomock.Any(), adaEmail).Return(ada(t), nil).AnyTimes()

	var sent capture
	f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).DoAndReturn(sent.send).AnyTimes()

	r := f.resets(t)

	const racers = 10

	var (
		wg    sync.WaitGroup
		start = make(chan struct{})
	)

	for range racers {
		wg.Go(func() {
			<-start
			r.Request(t.Context(), adaEmail)
		})
	}

	close(start)
	wg.Wait()

	assert.Equal(t, 3, f.store.Len(), "at most the issuance limit of tokens")
	assert.Len(t, sent.all(), 3)
}
