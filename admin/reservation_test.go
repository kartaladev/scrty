package admin_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
)

const reservationFor = 90 * time.Minute

func TestNewUsers_ReservationPeriod(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		period time.Duration
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{name: "Invalid period, zero", period: 0, assert: func(t *testing.T, err error) {
			require.ErrorIs(t, err, admin.ErrConfig)
			assert.Contains(t, err.Error(), "WithUsernameReservation")
		}},
		{name: "Invalid period, negative", period: -time.Second, assert: func(t *testing.T, err error) {
			require.ErrorIs(t, err, admin.ErrConfig)
			assert.NotContains(t, err.Error(), "1s", "the error names no value")
		}},
		{name: "Valid period", period: time.Hour, assert: func(t *testing.T, err error) { require.NoError(t, err) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := admin.NewUsers(NewMockUserStore(gomock.NewController(t)), admin.WithUsernameReservation(tc.period))
			tc.assert(t, err)
		})
	}
}

func TestNewImporter_ReservationPeriod(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		period time.Duration
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{name: "Invalid period, zero", period: 0, assert: func(t *testing.T, err error) {
			require.ErrorIs(t, err, admin.ErrConfig)
			assert.Contains(t, err.Error(), "WithImportUsernameReservation")
		}},
		{name: "Invalid period, negative", period: -time.Hour, assert: func(t *testing.T, err error) {
			require.ErrorIs(t, err, admin.ErrConfig)
		}},
		{name: "Valid period", period: time.Hour, assert: func(t *testing.T, err error) { require.NoError(t, err) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			_, err := admin.NewImporter(NewMockImportStore(ctrl), NewMockRecognizer(ctrl), admin.WithImportUsernameReservation(tc.period))
			tc.assert(t, err)
		})
	}
}

func TestUsers_Update_ReleaseGiven(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []admin.UsersOption
		change admin.UserChange
		want   admin.UsernameRelease
	}

	cases := []testCase{
		{name: "Default", change: admin.UserChange{Username: ptr("ada.lovelace")}, want: admin.UsernameRelease{}},
		{
			name: "Consumer opts in", opts: []admin.UsersOption{admin.WithUsernameReservation(reservationFor)},
			change: admin.UserChange{Username: ptr("ada.lovelace")},
			want:   admin.UsernameRelease{ReservedUntil: testNow.Add(reservationFor)},
		},
		{
			name: "A change without a username", opts: []admin.UsersOption{admin.WithUsernameReservation(reservationFor)},
			change: admin.UserChange{Name: ptr("Ada")}, want: admin.UsernameRelease{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := NewMockUserStore(gomock.NewController(t))
			if tc.change.Username != nil {
				expectRenameRead(store, "u-1", 1)
			}

			store.EXPECT().UpdateUser(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), tc.want).Return(admin.User{}, false, nil)

			u := newUsers(t, store, append([]admin.UsersOption{admin.WithClock(fixedClock())}, tc.opts...)...)
			_, err := u.Update(actorCtx(t), "u-1", 1, tc.change)
			require.NoError(t, err)
		})
	}
}

func TestUsers_PurgeExpiredReservations(t *testing.T) {
	t.Parallel()

	errStore := errors.New("store down")

	type testCase struct {
		name   string
		setup  func(s *MockUserStore)
		assert func(t *testing.T, n int, err error)
	}

	cases := []testCase{
		{
			name: "Purges at the service clock",
			setup: func(s *MockUserStore) {
				s.EXPECT().PurgeUsernameReservations(gomock.Any(), testNow).Return(3, nil)
			},
			assert: func(t *testing.T, n int, err error) { require.NoError(t, err); assert.Equal(t, 3, n) },
		},
		{
			name: "Store error is wrapped",
			setup: func(s *MockUserStore) {
				s.EXPECT().PurgeUsernameReservations(gomock.Any(), testNow).Return(0, errStore)
			},
			assert: func(t *testing.T, _ int, err error) { require.ErrorIs(t, err, errStore) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := NewMockUserStore(gomock.NewController(t))
			tc.setup(store)
			u := newUsers(t, store, admin.WithClock(fixedClock()))

			n, err := u.PurgeExpiredReservations(t.Context())
			tc.assert(t, n, err)
		})
	}
}

func TestUsernameReservationExpiryTask(t *testing.T) {
	t.Parallel()

	t.Run("Name and interval are stable", func(t *testing.T) {
		t.Parallel()

		task := admin.UsernameReservationExpiryTask(newUsers(t, NewMockUserStore(gomock.NewController(t))))
		assert.Equal(t, "username-reservations", task.Name)
		assert.Zero(t, task.Interval)
		require.NotNil(t, task.Run)
	})

	t.Run("Runs the purge and wraps a store error", func(t *testing.T) {
		t.Parallel()

		errStore := errors.New("store down")
		store := NewMockUserStore(gomock.NewController(t))
		store.EXPECT().PurgeUsernameReservations(gomock.Any(), testNow).Return(0, errStore)

		task := admin.UsernameReservationExpiryTask(newUsers(t, store, admin.WithClock(fixedClock())))
		_, err := task.Run(t.Context())
		require.ErrorIs(t, err, errStore)
	})

	t.Run("A nil service refuses at run, not construction", func(t *testing.T) {
		t.Parallel()

		task := admin.UsernameReservationExpiryTask(nil)
		assert.Equal(t, "username-reservations", task.Name)

		var err error
		require.NotPanics(t, func() { _, err = task.Run(context.Background()) })
		require.ErrorIs(t, err, admin.ErrConfig)
	})
}

func TestImporter_ReleaseGiven(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		opts []admin.ImporterOption
		want admin.UsernameRelease
	}

	cases := []testCase{
		{name: "Default", want: admin.UsernameRelease{}},
		{
			name: "Consumer opts in", opts: []admin.ImporterOption{admin.WithImportUsernameReservation(reservationFor)},
			want: admin.UsernameRelease{ReservedUntil: testNow.Add(reservationFor)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store, rec := NewMockImportStore(ctrl), NewMockRecognizer(ctrl)
			rec.EXPECT().Recognizes(gomock.Any()).Return(true)
			store.EXPECT().ImportUser(gomock.Any(), gomock.Any(), tc.want).Return(admin.ImportResult{Outcome: admin.ImportUpdated}, nil)

			im, err := admin.NewImporter(store, rec, append([]admin.ImporterOption{admin.WithClock(fixedClock())}, tc.opts...)...)
			require.NoError(t, err)

			_, err = im.Import(actorCtx(t), importedAda())
			require.NoError(t, err)
		})
	}
}
