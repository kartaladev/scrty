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
)

func TestEmailChangeNotifierRendersAndSends(t *testing.T) {
	t.Parallel()

	const (
		previous = "ada.old@example.com"
		newAddr  = "mallory@evil.example"
	)

	changedAt := epoch.Add(-90 * time.Minute)
	errSend := errors.New("smtp: queue refused " + previous)

	type testCase struct {
		name     string
		opts     []passwordreset.Option
		previous string
		sendErr  error
		// ctx modifies the context the notifier is called with; nil leaves it.
		ctx    func(ctx context.Context) context.Context
		assert func(t *testing.T, sent []notify.Message, logs string, err error)
	}

	cases := []testCase{
		{
			name:     "default renderer: sent to the previous address, no link and no new address",
			previous: previous,
			assert: func(t *testing.T, sent []notify.Message, _ string, err error) {
				require.NoError(t, err)
				require.Len(t, sent, 1)

				msg := sent[0]
				assert.Equal(t, previous, msg.To)
				assert.NotEmpty(t, msg.Subject)
				assert.Contains(t, msg.TextBody, "1 March 2026 10:30 UTC", "the time of the change, in UTC")
				assert.Contains(t, msg.TextBody, "contact", "says whom to ask when it was not the user")
				assert.NotContains(t, msg.TextBody, "http", "no link")
				assert.NotContains(t, msg.TextBody, "#token=")
				assert.NotContains(t, msg.TextBody, newAddr, "never the new address")
			},
		},
		{
			name:     "consumer renderer: its wording, given the time of the change",
			previous: previous,
			opts: []passwordreset.Option{
				passwordreset.WithEmailChangeNoticeRenderer(func(at time.Time) notify.Message {
					return notify.Message{Subject: "custom", TextBody: "changed " + at.UTC().Format(time.RFC3339)}
				}),
			},
			assert: func(t *testing.T, sent []notify.Message, _ string, err error) {
				require.NoError(t, err)
				require.Len(t, sent, 1)
				assert.Equal(t, "custom", sent[0].Subject)
				assert.Equal(t, "changed 2026-03-01T10:30:00Z", sent[0].TextBody)
				assert.Equal(t, previous, sent[0].To)
			},
		},
		{
			name:     "renderer sets the recipient elsewhere: still sent to the previous address",
			previous: previous,
			opts: []passwordreset.Option{
				passwordreset.WithEmailChangeNoticeRenderer(func(time.Time) notify.Message {
					return notify.Message{To: newAddr, Subject: "s", TextBody: "b"}
				}),
			},
			assert: func(t *testing.T, sent []notify.Message, _ string, err error) {
				require.NoError(t, err)
				require.Len(t, sent, 1)
				assert.Equal(t, previous, sent[0].To, "a renderer is for wording, not for choosing the recipient")
			},
		},
		{
			name:     "the changed-password renderer does not shape the email notice",
			previous: previous,
			opts: []passwordreset.Option{
				passwordreset.WithChangedNoticeRenderer(func(time.Time) notify.Message {
					return notify.Message{Subject: "password", TextBody: "password"}
				}),
			},
			assert: func(t *testing.T, sent []notify.Message, _ string, err error) {
				require.NoError(t, err)
				require.Len(t, sent, 1)
				assert.NotEqual(t, "password", sent[0].Subject)
			},
		},
		{
			name:     "sender refuses: its error is returned",
			previous: previous,
			sendErr:  errSend,
			assert: func(t *testing.T, sent []notify.Message, _ string, err error) {
				require.ErrorIs(t, err, errSend)
				assert.Empty(t, sent)
			},
		},
		{
			name:     "queue full: the sender's sentinel is reachable",
			previous: previous,
			sendErr:  notify.ErrQueueFull,
			assert: func(t *testing.T, _ []notify.Message, _ string, err error) {
				require.ErrorIs(t, err, notify.ErrQueueFull)
			},
		},
		{
			name:     "no previous address: nothing sent, nil, the omission logged",
			previous: "",
			assert: func(t *testing.T, sent []notify.Message, logs string, err error) {
				require.NoError(t, err)
				assert.Empty(t, sent)
				assert.Contains(t, logs, "level=ERROR")
				assert.Contains(t, logs, "user=u-ada", "the omission names the user, so it can be traced")
			},
		},
		{
			name:     "blank previous address: nothing sent",
			previous: " \t",
			assert: func(t *testing.T, sent []notify.Message, logs string, err error) {
				require.NoError(t, err)
				assert.Empty(t, sent)
				assert.Contains(t, logs, "level=ERROR")
			},
		},
		{
			name:     "caller's context already ended: the sender is still given the call and decides",
			previous: previous,
			sendErr:  context.Canceled,
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, sent []notify.Message, _ string, err error) {
				require.ErrorIs(t, err, context.Canceled)
				assert.Empty(t, sent)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			sent := &capture{}
			f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).
				DoAndReturn(func(ctx context.Context, msg notify.Message) error {
					if tc.sendErr != nil {
						return tc.sendErr
					}

					return sent.send(ctx, msg)
				}).AnyTimes()

			notifier := f.resets(t, tc.opts...).EmailChangeNotifier()
			require.NotNil(t, notifier)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			err := notifier(ctx, identity.UserID("u-ada"), tc.previous, changedAt)
			tc.assert(t, sent.all(), f.logs.String(), err)

			if tc.previous != "" {
				assert.NotContains(t, f.logs.String(), previous, "the address is never logged")
			}
		})
	}
}
