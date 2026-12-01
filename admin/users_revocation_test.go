package admin_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
)

// ada is the user whose account changes in these tests; root is the
// administrator who changes it.
const (
	ada  = identity.UserID("ada")
	root = identity.UserID("root")
)

var (
	adaActive   = admin.User{ID: ada, Username: "ada", Active: true, Version: 4}
	adaInactive = admin.User{ID: ada, Username: "ada", Active: false, Version: 5}
)

// principalCtx returns a context whose principal is the user with id.
func principalCtx(t *testing.T, id identity.UserID) context.Context {
	t.Helper()

	return identity.WithPrincipal(t.Context(), &identity.Principal{ID: id})
}

// TestUsers_AccountChangesRevokeSessions pins that each account change that
// should sign a user out does so once it has committed, with a session revoker
// configured: a deactivation, a deletion and an administrator's password set.
func TestUsers_AccountChangesRevokeSessions(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		setup  func(s *MockUserStore)
		change func(ctx context.Context, u *admin.Users) error
	}

	cases := []testCase{
		{
			name: "deactivation",
			setup: func(s *MockUserStore) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(adaInactive, true, nil)
			},
			change: func(ctx context.Context, u *admin.Users) error {
				_, err := u.Deactivate(ctx, ada, 4)
				return err
			},
		},
		{
			name: "deletion",
			setup: func(s *MockUserStore) {
				s.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).Return(nil)
			},
			change: func(ctx context.Context, u *admin.Users) error {
				return u.Delete(ctx, ada, 4)
			},
		},
		{
			name: "password set by an administrator",
			setup: func(s *MockUserStore) {
				s.EXPECT().GetUser(gomock.Any(), ada).Return(adaActive, nil)
				s.EXPECT().CurrentPasswordHash(gomock.Any(), ada).Return(nil, nil)
				s.EXPECT().SetPassword(gomock.Any(), ada, int64(4), gomock.Any(), gomock.Any()).
					Return(admin.User{ID: ada, Username: "ada", Active: true, Version: 5}, nil)
			},
			change: func(ctx context.Context, u *admin.Users) error {
				_, err := u.SetPassword(ctx, ada, 4, []byte(goodPassword))
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store := NewMockUserStore(ctrl)
			revoker := NewMockSessionRevoker(ctrl)

			tc.setup(store)
			revoker.EXPECT().DeleteByUser(gomock.Any(), ada).Return(nil).Times(1)

			err := tc.change(principalCtx(t, root), newUsers(t, store, admin.WithSessionRevocation(revoker)))
			require.NoError(t, err)
		})
	}
}

// revokeAfterEvent answers a revocation with err, after asserting that the
// change's one event was already reported: the revocation follows the report.
func revokeAfterEvent(t *testing.T, events *eventRecorder, err error) func(context.Context, identity.UserID) error {
	t.Helper()

	return func(context.Context, identity.UserID) error {
		assert.Len(t, events.all(), 1, "the event is reported before the revocation")

		return err
	}
}

// assertNotRevoked asserts err is the sessions-not-revoked reason wrapping
// cause, and none of the other administration reasons.
func assertNotRevoked(t *testing.T, err, cause error) {
	t.Helper()

	require.ErrorIs(t, err, admin.ErrSessionsNotRevoked)
	require.ErrorIs(t, err, cause)

	for _, r := range reasons {
		if errors.Is(r, admin.ErrSessionsNotRevoked) {
			continue
		}

		assert.NotErrorIs(t, err, r)
	}
}

// assertEvents asserts the events are exactly the named ones, in order.
func assertEvents(t *testing.T, events []event.Event, names ...string) {
	t.Helper()

	got := make([]string, 0, len(events))
	for _, e := range events {
		got = append(got, e.Name)
	}

	if len(names) == 0 {
		names = []string{}
	}

	assert.Equal(t, names, got)
}

func TestUsers_DeactivateRevocation(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// noRevoker leaves the session revoker out.
		noRevoker bool
		// reactivate calls Reactivate instead of Deactivate.
		reactivate bool
		ctx        func(ctx context.Context) context.Context
		setup      func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder)
		assert     func(t *testing.T, u admin.User, err error, events []event.Event)
	}

	notRevoked := func(r *MockSessionRevoker) {
		r.EXPECT().DeleteByUser(gomock.Any(), gomock.Any()).Times(0)
	}

	cases := []testCase{
		{
			name: "committed deactivation revokes once",
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(adaInactive, true, nil)
				r.EXPECT().DeleteByUser(gomock.Any(), ada).DoAndReturn(revokeAfterEvent(t, events, nil)).Times(1)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event) {
				require.NoError(t, err)
				assert.Equal(t, adaInactive, u)
				assertEvents(t, events, event.UserArchived)
			},
		},
		{
			name: "repeat deactivation writes nothing and revokes nothing",
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, _ *eventRecorder) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(adaInactive, false, nil)
				notRevoked(r)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event) {
				require.NoError(t, err)
				assert.Equal(t, adaInactive, u)
				assertEvents(t, events)
			},
		},
		{
			name: "stale deactivation revokes nothing",
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, _ *eventRecorder) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(admin.User{}, false, admin.ErrStaleUpdate)
				notRevoked(r)
			},
			assert: func(t *testing.T, _ admin.User, err error, events []event.Event) {
				require.ErrorIs(t, err, admin.ErrStaleUpdate)
				assert.NotErrorIs(t, err, admin.ErrSessionsNotRevoked)
				assertEvents(t, events)
			},
		},
		{
			name: "deactivation of a missing user revokes nothing",
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, _ *eventRecorder) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(admin.User{}, false, admin.ErrNotFound)
				notRevoked(r)
			},
			assert: func(t *testing.T, _ admin.User, err error, events []event.Event) {
				require.ErrorIs(t, err, admin.ErrNotFound)
				assert.NotErrorIs(t, err, admin.ErrSessionsNotRevoked)
				assertEvents(t, events)
			},
		},
		{
			name: "reactivation revokes nothing", reactivate: true,
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, _ *eventRecorder) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), true).Return(adaActive, true, nil)
				notRevoked(r)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event) {
				require.NoError(t, err)
				assert.Equal(t, adaActive, u)
				assertEvents(t, events, event.UserReactivated)
			},
		},
		{
			name: "no revoker configured revokes nothing", noRevoker: true,
			setup: func(_ *testing.T, s *MockUserStore, _ *MockSessionRevoker, _ *eventRecorder) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(adaInactive, true, nil)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event) {
				require.NoError(t, err)
				assert.Equal(t, adaInactive, u)
				assertEvents(t, events, event.UserArchived)
			},
		},
		{
			name: "no actor is refused before the store",
			ctx:  func(ctx context.Context) context.Context { return identity.WithPrincipal(ctx, nil) },
			setup: func(_ *testing.T, _ *MockUserStore, r *MockSessionRevoker, _ *eventRecorder) {
				notRevoked(r)
			},
			assert: func(t *testing.T, _ admin.User, err error, events []event.Event) {
				require.ErrorIs(t, err, admin.ErrNoActor)
				assertEvents(t, events)
			},
		},
		{
			name: "revoker error returns the inactive user and the reason",
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(adaInactive, true, nil)
				r.EXPECT().DeleteByUser(gomock.Any(), ada).DoAndReturn(revokeAfterEvent(t, events, errBoom)).Times(1)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event) {
				assertNotRevoked(t, err, errBoom)
				assert.Equal(t, adaInactive, u)
				assertEvents(t, events, event.UserArchived)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store := NewMockUserStore(ctrl)
			revoker := NewMockSessionRevoker(ctrl)
			events := &eventRecorder{}

			tc.setup(t, store, revoker, events)

			opts := []admin.UsersOption{admin.WithEventSink(events.sink)}
			if !tc.noRevoker {
				opts = append(opts, admin.WithSessionRevocation(revoker))
			}

			ctx := principalCtx(t, root)
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			users := newUsers(t, store, opts...)

			var (
				u   admin.User
				err error
			)

			if tc.reactivate {
				u, err = users.Reactivate(ctx, ada, 4)
			} else {
				u, err = users.Deactivate(ctx, ada, 4)
			}

			tc.assert(t, u, err, events.all())
		})
	}
}

func TestUsers_DeleteRevocation(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// noRevoker leaves the session revoker out.
		noRevoker bool
		ctx       func(ctx context.Context) context.Context
		setup     func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder)
		assert    func(t *testing.T, users *admin.Users, err error, events []event.Event)
	}

	notRevoked := func(r *MockSessionRevoker) {
		r.EXPECT().DeleteByUser(gomock.Any(), gomock.Any()).Times(0)
	}

	cases := []testCase{
		{
			name: "committed deletion revokes once",
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder) {
				s.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).Return(nil)
				r.EXPECT().DeleteByUser(gomock.Any(), ada).DoAndReturn(revokeAfterEvent(t, events, nil)).Times(1)
			},
			assert: func(t *testing.T, _ *admin.Users, err error, events []event.Event) {
				require.NoError(t, err)
				assertEvents(t, events, event.UserDeleted)
			},
		},
		{
			name: "deletion of a missing user revokes nothing",
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, _ *eventRecorder) {
				s.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).Return(admin.ErrNotFound)
				notRevoked(r)
			},
			assert: func(t *testing.T, _ *admin.Users, err error, events []event.Event) {
				require.ErrorIs(t, err, admin.ErrNotFound)
				assert.NotErrorIs(t, err, admin.ErrSessionsNotRevoked)
				assertEvents(t, events)
			},
		},
		{
			name: "stale deletion revokes nothing",
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, _ *eventRecorder) {
				s.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).Return(admin.ErrStaleUpdate)
				notRevoked(r)
			},
			assert: func(t *testing.T, _ *admin.Users, err error, events []event.Event) {
				require.ErrorIs(t, err, admin.ErrStaleUpdate)
				assert.NotErrorIs(t, err, admin.ErrSessionsNotRevoked)
				assertEvents(t, events)
			},
		},
		{
			name: "no revoker configured revokes nothing", noRevoker: true,
			setup: func(_ *testing.T, s *MockUserStore, _ *MockSessionRevoker, _ *eventRecorder) {
				s.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).Return(nil)
			},
			assert: func(t *testing.T, _ *admin.Users, err error, events []event.Event) {
				require.NoError(t, err)
				assertEvents(t, events, event.UserDeleted)
			},
		},
		{
			name: "no actor is refused before the store",
			ctx:  func(ctx context.Context) context.Context { return identity.WithPrincipal(ctx, nil) },
			setup: func(_ *testing.T, _ *MockUserStore, r *MockSessionRevoker, _ *eventRecorder) {
				notRevoked(r)
			},
			assert: func(t *testing.T, _ *admin.Users, err error, events []event.Event) {
				require.ErrorIs(t, err, admin.ErrNoActor)
				assertEvents(t, events)
			},
		},
		{
			name: "revoker error returns only the reason and leaves the deletion committed",
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder) {
				s.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).Return(nil)
				r.EXPECT().DeleteByUser(gomock.Any(), ada).DoAndReturn(revokeAfterEvent(t, events, errBoom)).Times(1)
				// The deletion is not undone: the next read finds no user.
				s.EXPECT().GetUser(gomock.Any(), ada).Return(admin.User{}, admin.ErrNotFound)
			},
			assert: func(t *testing.T, users *admin.Users, err error, events []event.Event) {
				assertNotRevoked(t, err, errBoom)
				assertEvents(t, events, event.UserDeleted)

				_, getErr := users.Get(t.Context(), ada)
				assert.ErrorIs(t, getErr, admin.ErrNotFound)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store := NewMockUserStore(ctrl)
			revoker := NewMockSessionRevoker(ctrl)
			events := &eventRecorder{}

			tc.setup(t, store, revoker, events)

			opts := []admin.UsersOption{admin.WithEventSink(events.sink)}
			if !tc.noRevoker {
				opts = append(opts, admin.WithSessionRevocation(revoker))
			}

			ctx := principalCtx(t, root)
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			users := newUsers(t, store, opts...)
			err := users.Delete(ctx, ada, 4)
			tc.assert(t, users, err, events.all())
		})
	}
}

func TestUsers_SetPasswordRevocation(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		target identity.UserID
		plain  string
		// ctx builds the caller's context from a bare one.
		ctx    func(ctx context.Context) context.Context
		setup  func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder, stored *[]byte)
		assert func(t *testing.T, u admin.User, err error, events []event.Event, stored []byte)
	}

	as := func(id identity.UserID) func(ctx context.Context) context.Context {
		return func(ctx context.Context) context.Context {
			return identity.WithPrincipal(ctx, &identity.Principal{ID: id})
		}
	}

	written := func(target identity.UserID) admin.User {
		return admin.User{ID: target, Username: string(target), Active: true, Version: 5}
	}

	// commit expects a password set of target that the store writes, keeping
	// the hash it was given in stored.
	commit := func(s *MockUserStore, target identity.UserID, stored *[]byte) {
		s.EXPECT().GetUser(gomock.Any(), target).
			Return(admin.User{ID: target, Username: string(target), Active: true, Version: 4}, nil)
		s.EXPECT().CurrentPasswordHash(gomock.Any(), target).Return(nil, nil)
		s.EXPECT().SetPassword(gomock.Any(), target, int64(4), gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, _ identity.UserID, _ int64, hash []byte, _ time.Time) (admin.User, error) {
				*stored = bytes.Clone(hash)

				return written(target), nil
			})
	}

	revoked := func(t *testing.T, r *MockSessionRevoker, events *eventRecorder, target identity.UserID) {
		r.EXPECT().DeleteByUser(gomock.Any(), target).DoAndReturn(revokeAfterEvent(t, events, nil)).Times(1)
	}

	notRevoked := func(r *MockSessionRevoker) {
		r.EXPECT().DeleteByUser(gomock.Any(), gomock.Any()).Times(0)
	}

	committed := func(target identity.UserID) func(t *testing.T, u admin.User, err error, events []event.Event, _ []byte) {
		return func(t *testing.T, u admin.User, err error, events []event.Event, _ []byte) {
			require.NoError(t, err)
			assert.Equal(t, written(target), u)
			assertEvents(t, events, event.AuthnPasswordChange)
		}
	}

	cases := []testCase{
		{
			name: "administrator's password set revokes once", target: ada, ctx: as(root),
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder, stored *[]byte) {
				commit(s, ada, stored)
				revoked(t, r, events, ada)
			},
			assert: committed(ada),
		},
		{
			name: "self-service password set revokes nothing", target: ada, ctx: as(ada),
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, _ *eventRecorder, stored *[]byte) {
				commit(s, ada, stored)
				notRevoked(r)
			},
			assert: committed(ada),
		},
		{
			name: "system actor counts as an administrator", target: ada,
			ctx: func(ctx context.Context) context.Context { return admin.WithSystemActor(ctx, "migrate") },
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder, stored *[]byte) {
				commit(s, ada, stored)
				revoked(t, r, events, ada)
			},
			assert: committed(ada),
		},
		{
			name: "system actor never counts as a target named like it", target: "system:migrate",
			ctx: func(ctx context.Context) context.Context { return admin.WithSystemActor(ctx, "migrate") },
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder, stored *[]byte) {
				commit(s, "system:migrate", stored)
				revoked(t, r, events, "system:migrate")
			},
			assert: committed("system:migrate"),
		},
		{
			name: "principal differing only in case is an administrator", target: ada, ctx: as("ADA"),
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder, stored *[]byte) {
				commit(s, ada, stored)
				revoked(t, r, events, ada)
			},
			assert: committed(ada),
		},
		{
			name: "refused password revokes nothing", target: ada, ctx: as(root), plain: "short",
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, _ *eventRecorder, _ *[]byte) {
				s.EXPECT().GetUser(gomock.Any(), ada).Return(adaActive, nil)
				s.EXPECT().CurrentPasswordHash(gomock.Any(), ada).Return(nil, nil)
				notRevoked(r)
			},
			assert: func(t *testing.T, _ admin.User, err error, events []event.Event, _ []byte) {
				require.ErrorIs(t, err, password.ErrPasswordRejected)
				assert.NotErrorIs(t, err, admin.ErrSessionsNotRevoked)
				assertEvents(t, events)
			},
		},
		{
			name: "stale password set revokes nothing", target: ada, ctx: as(root),
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, _ *eventRecorder, _ *[]byte) {
				s.EXPECT().GetUser(gomock.Any(), ada).Return(adaActive, nil)
				s.EXPECT().CurrentPasswordHash(gomock.Any(), ada).Return(nil, nil)
				s.EXPECT().SetPassword(gomock.Any(), ada, int64(4), gomock.Any(), gomock.Any()).
					Return(admin.User{}, admin.ErrStaleUpdate)
				notRevoked(r)
			},
			assert: func(t *testing.T, _ admin.User, err error, events []event.Event, _ []byte) {
				require.ErrorIs(t, err, admin.ErrStaleUpdate)
				assert.NotErrorIs(t, err, admin.ErrSessionsNotRevoked)
				assertEvents(t, events)
			},
		},
		{
			name: "no actor is refused before the store", target: ada,
			setup: func(_ *testing.T, _ *MockUserStore, r *MockSessionRevoker, _ *eventRecorder, _ *[]byte) {
				notRevoked(r)
			},
			assert: func(t *testing.T, _ admin.User, err error, events []event.Event, _ []byte) {
				require.ErrorIs(t, err, admin.ErrNoActor)
				assertEvents(t, events)
			},
		},
		{
			name: "revoker error returns the user, the reason and the stored hash", target: ada, ctx: as(root),
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, events *eventRecorder, stored *[]byte) {
				commit(s, ada, stored)
				r.EXPECT().DeleteByUser(gomock.Any(), ada).DoAndReturn(revokeAfterEvent(t, events, errBoom)).Times(1)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event, stored []byte) {
				assertNotRevoked(t, err, errBoom)
				assert.Equal(t, written(ada), u)
				assertEvents(t, events, event.AuthnPasswordChange)

				encoder, encErr := password.NewArgon2idEncoder()
				require.NoError(t, encErr)
				assert.True(t, encoder.Match(goodPassword, stored), "the new password is stored")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store := NewMockUserStore(ctrl)
			revoker := NewMockSessionRevoker(ctrl)
			events := &eventRecorder{}

			var stored []byte

			tc.setup(t, store, revoker, events, &stored)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			plain := tc.plain
			if plain == "" {
				plain = goodPassword
			}

			u, err := newUsers(t, store, admin.WithEventSink(events.sink), admin.WithSessionRevocation(revoker)).
				SetPassword(ctx, tc.target, 4, []byte(plain))
			tc.assert(t, u, err, events.all(), stored)
		})
	}
}
