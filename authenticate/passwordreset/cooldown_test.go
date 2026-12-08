package passwordreset_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
)

// The email-change cool-down is one rule for every path that mails a link:
// the public Request, Invite and Trigger. An administrator who sets a new
// address and marks it verified in one write must not get a link to it from
// any of them until the cool-down has passed.
func TestCR_EmailChangeCooldownHoldsOnEveryIssuingPath(t *testing.T) {
	t.Parallel()

	// moved is ada whose email was set, and marked verified, at changedAt.
	// Without a password she is someone Invite serves.
	moved := func(changedAt time.Time, withPassword bool) func(t *testing.T) *identity.Details {
		return func(t *testing.T) *identity.Details {
			u := ada(t)
			u.EmailChangedAt = changedAt
			u.EmailVerifiedAt = changedAt
			if changedAt.IsZero() {
				u.EmailVerifiedAt = epoch.Add(-time.Hour)
			}
			if !withPassword {
				u.Password = nil
			}

			return u
		}
	}
	anHourAgo := epoch.Add(-time.Hour)
	aDayAndAMinuteAgo := epoch.Add(-24*time.Hour - time.Minute)

	request := func(ctx context.Context, r *passwordreset.Resets) error {
		r.Request(ctx, adaEmail)

		return nil
	}
	invite := func(ctx context.Context, r *passwordreset.Resets) error {
		return r.Invite(ctx, adaID)
	}
	trigger := func(ctx context.Context, r *passwordreset.Resets) error {
		_, err := r.Trigger(asAdmin(ctx), adaID)

		return err
	}

	sentOne := func(t *testing.T, f *fixture, sent []notify.Message, err error) {
		t.Helper()

		require.NoError(t, err)
		require.Len(t, sent, 1)
		assert.Equal(t, adaEmail, sent[0].To)
		assert.Equal(t, 1, f.store.Len())
	}
	requestHeld := func(t *testing.T, f *fixture, sent []notify.Message, err error) {
		t.Helper()

		require.NoError(t, err)
		assert.Empty(t, sent, "a reset link went to an address whose email changed within the cool-down")
		assert.Zero(t, f.store.Len(), "nothing may be issued")

		logs := f.logs.String()
		assert.Contains(t, logs, "level=DEBUG")
		assert.Contains(t, logs, "email changed within the cool-down")
		assert.NotContains(t, logs, string(adaID), "Request's refusal names neither the address nor the user reference")
	}
	inviteRefused := func(reason string) func(t *testing.T, f *fixture, sent []notify.Message, err error) {
		return func(t *testing.T, f *fixture, sent []notify.Message, err error) {
			t.Helper()

			require.ErrorIs(t, err, passwordreset.ErrInvitationNotAllowed)
			assert.ErrorContains(t, err, reason)
			assert.Empty(t, sent, "an invitation went out")
			assert.Zero(t, f.store.Len(), "nothing may be issued")
		}
	}
	inviteHeld := inviteRefused(passwordreset.ReasonEmailRecentlyChanged)

	type testCase struct {
		name   string
		user   func(t *testing.T) *identity.Details
		opts   []passwordreset.Option
		call   func(ctx context.Context, r *passwordreset.Resets) error
		assert func(t *testing.T, f *fixture, sent []notify.Message, err error)
	}

	cases := []testCase{
		{
			name: "control: Trigger within the cool-down refuses",
			user: moved(anHourAgo, true),
			call: trigger,
			assert: func(t *testing.T, f *fixture, sent []notify.Message, err error) {
				t.Helper()

				var refusal *passwordreset.TriggerRefusal
				require.ErrorAs(t, err, &refusal)
				assert.Equal(t, passwordreset.ReasonEmailRecentlyChanged, refusal.Reason)
				assert.Empty(t, sent)
				assert.Zero(t, f.store.Len())
			},
		},
		{
			name:   "Request within the cool-down answers as always and sends nothing",
			user:   moved(anHourAgo, true),
			call:   request,
			assert: requestHeld,
		},
		{
			name:   "Invite within the cool-down is refused, email recently changed",
			user:   moved(anHourAgo, false),
			call:   invite,
			assert: inviteHeld,
		},
		{
			name:   "Request after the cool-down sends",
			user:   moved(aDayAndAMinuteAgo, true),
			call:   request,
			assert: sentOne,
		},
		{
			name:   "Invite after the cool-down sends",
			user:   moved(aDayAndAMinuteAgo, false),
			call:   invite,
			assert: sentOne,
		},
		{
			name:   "Request with the cool-down turned off sends",
			user:   moved(epoch.Add(-time.Minute), true),
			opts:   []passwordreset.Option{passwordreset.WithoutEmailChangeCooldown()},
			call:   request,
			assert: sentOne,
		},
		{
			name:   "Invite with the cool-down turned off sends",
			user:   moved(epoch.Add(-time.Minute), false),
			opts:   []passwordreset.Option{passwordreset.WithoutEmailChangeCooldown()},
			call:   invite,
			assert: sentOne,
		},
		{
			name:   "Request under a consumer cool-down of an hour, changed 90 minutes ago, sends",
			user:   moved(epoch.Add(-90*time.Minute), true),
			opts:   []passwordreset.Option{passwordreset.WithEmailChangeCooldown(time.Hour)},
			call:   request,
			assert: sentOne,
		},
		{
			name:   "Request under a consumer cool-down of two days, changed a day ago, sends nothing",
			user:   moved(epoch.Add(-24*time.Hour), true),
			opts:   []passwordreset.Option{passwordreset.WithEmailChangeCooldown(48 * time.Hour)},
			call:   request,
			assert: requestHeld,
		},
		{
			name:   "Request for an unknown change time (zero) sends",
			user:   moved(time.Time{}, true),
			call:   request,
			assert: sentOne,
		},
		{
			name:   "Invite for an unknown change time (zero) sends",
			user:   moved(time.Time{}, false),
			call:   invite,
			assert: sentOne,
		},
		{
			name:   "Request for a change time in the future sends nothing",
			user:   moved(epoch.Add(time.Hour), true),
			call:   request,
			assert: requestHeld,
		},
		{
			name:   "Invite for a change time in the future is refused",
			user:   moved(epoch.Add(time.Hour), false),
			call:   invite,
			assert: inviteHeld,
		},
		{
			name: "Invite: inactive is reported before the cool-down",
			user: func(t *testing.T) *identity.Details {
				u := moved(anHourAgo, false)(t)
				u.Active = false

				return u
			},
			call:   invite,
			assert: inviteRefused("not active"),
		},
		{
			// An administrator's change clears verification, so the cool-down
			// is the reason worth reporting, as Trigger reports it.
			name: "Invite: the cool-down is reported before no verified email",
			user: func(t *testing.T) *identity.Details {
				u := moved(anHourAgo, false)(t)
				u.EmailVerifiedAt = time.Time{}

				return u
			},
			call:   invite,
			assert: inviteHeld,
		},
		{
			// An administrator's change to a user who has a password: the
			// cool-down is judged before has-password, as Trigger judges it.
			name:   "Invite: the cool-down is reported before has-password",
			user:   moved(anHourAgo, true),
			call:   invite,
			assert: inviteHeld,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.storeUser(tc.user(t))
			sent := &capture{}
			f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).DoAndReturn(sent.send).AnyTimes()

			r := f.resets(t, tc.opts...)
			err := tc.call(t.Context(), r)
			tc.assert(t, f, sent.all(), err)

			// No record carries the address or a token, on any path.
			logs := f.logs.String()
			for _, secret := range []string{adaEmail, "#token="} {
				assert.NotContains(t, logs, secret)
			}
		})
	}
}
