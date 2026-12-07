package admin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/oidcprovider"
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

// TestUsers_DeactivateRepeatRevokes pins that a deactivation of a user already
// inactive writes nothing and reports no event, but runs the configured
// revocations again and returns their outcome with the stored record, so
// repeating a deactivation whose revocation failed retries it.
func TestUsers_DeactivateRepeatRevokes(t *testing.T) {
	t.Parallel()

	type revokers struct {
		sessions, grants bool
	}

	type testCase struct {
		name     string
		revokers revokers
		setup    func(s *MockUserStore, r *MockSessionRevoker, g *MockGrantRevoker)
		// calls is how many deactivations the case makes, in order; assert
		// receives the outcome of each.
		calls  int
		assert func(t *testing.T, users []admin.User, errs []error, events []event.Event)
	}

	// adaStored is ada as the store holds her: inactive, at version 7.
	adaStored := admin.User{ID: ada, Username: "ada", Active: false, Version: 7}

	unchanged := func(s *MockUserStore, times int) {
		s.EXPECT().SetActive(gomock.Any(), ada, int64(7), false).Return(adaStored, false, nil).Times(times)
	}

	cases := []testCase{
		{
			name:  "no revoker: succeeds, writes nothing, reports nothing",
			calls: 1,
			setup: func(s *MockUserStore, _ *MockSessionRevoker, _ *MockGrantRevoker) { unchanged(s, 1) },
			assert: func(t *testing.T, users []admin.User, errs []error, events []event.Event) {
				require.NoError(t, errs[0])
				assert.Equal(t, adaStored, users[0])
				assertEvents(t, events)
			},
		},
		{
			name: "session revoker that succeeds is called once", revokers: revokers{sessions: true},
			calls: 1,
			setup: func(s *MockUserStore, r *MockSessionRevoker, _ *MockGrantRevoker) {
				unchanged(s, 1)
				r.EXPECT().DeleteByUser(gomock.Any(), ada).Return(nil).Times(1)
			},
			assert: func(t *testing.T, users []admin.User, errs []error, events []event.Event) {
				require.NoError(t, errs[0])
				assert.Equal(t, adaStored, users[0])
				assertEvents(t, events)
			},
		},
		{
			name: "session revoker that fails, then succeeds on the repeat", revokers: revokers{sessions: true},
			calls: 2,
			setup: func(s *MockUserStore, r *MockSessionRevoker, _ *MockGrantRevoker) {
				gomock.InOrder(
					s.EXPECT().SetActive(gomock.Any(), ada, int64(7), false).Return(adaStored, true, nil),
					r.EXPECT().DeleteByUser(gomock.Any(), ada).Return(errBoom),
					s.EXPECT().SetActive(gomock.Any(), ada, int64(7), false).Return(adaStored, false, nil),
					r.EXPECT().DeleteByUser(gomock.Any(), ada).Return(nil),
				)
			},
			assert: func(t *testing.T, users []admin.User, errs []error, events []event.Event) {
				assertNotRevoked(t, errs[0], errBoom)
				require.NoError(t, errs[1])
				assert.Equal(t, adaStored, users[1])
				// Only the committed deactivation is reported.
				assertEvents(t, events, event.UserArchived)
			},
		},
		{
			name: "repeat that fails again reports the failure", revokers: revokers{sessions: true},
			calls: 1,
			setup: func(s *MockUserStore, r *MockSessionRevoker, _ *MockGrantRevoker) {
				unchanged(s, 1)
				r.EXPECT().DeleteByUser(gomock.Any(), ada).Return(errBoom).Times(1)
			},
			assert: func(t *testing.T, users []admin.User, errs []error, events []event.Event) {
				assertNotRevoked(t, errs[0], errBoom)
				assert.Equal(t, adaStored, users[0])
				assertEvents(t, events)
			},
		},
		{
			name: "grant revoker only is called with the deactivation cause", revokers: revokers{grants: true},
			calls: 1,
			setup: func(s *MockUserStore, _ *MockSessionRevoker, g *MockGrantRevoker) {
				unchanged(s, 1)
				g.EXPECT().RevokeUserGrants(gomock.Any(), ada, "admin_deactivation").Return(nil).Times(1)
			},
			assert: func(t *testing.T, users []admin.User, errs []error, events []event.Event) {
				require.NoError(t, errs[0])
				assert.Equal(t, adaStored, users[0])
				assertEvents(t, events)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store := NewMockUserStore(ctrl)
			sessions := NewMockSessionRevoker(ctrl)
			grants := NewMockGrantRevoker(ctrl)
			events := &eventRecorder{}

			tc.setup(store, sessions, grants)

			opts := []admin.UsersOption{admin.WithEventSink(events.sink), admin.WithLogger(discardLogger())}
			if tc.revokers.sessions {
				opts = append(opts, admin.WithSessionRevocation(sessions))
			}

			if tc.revokers.grants {
				opts = append(opts, admin.WithGrantRevocation(grants))
			}

			users := newUsers(t, store, opts...)

			got := make([]admin.User, tc.calls)
			errs := make([]error, tc.calls)

			for i := range tc.calls {
				got[i], errs[i] = users.Deactivate(principalCtx(t, root), ada, 7)
			}

			tc.assert(t, got, errs, events.all())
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
			name: "self-service password set revokes no session", target: ada, ctx: as(ada),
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

// The OpenID Provider is the grant revoker WithGrantRevocation is made for; it
// must satisfy the port as it is.
var _ admin.GrantRevoker = (*oidcprovider.Provider)(nil)

// TestUsers_GrantRevocation pins which committed account changes revoke the
// user's provider grants, with which cause, and that a grant revoker works
// with or without a session revoker beside it.
func TestUsers_GrantRevocation(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// noSessions leaves the session revoker out.
		noSessions bool
		ctx        func(ctx context.Context) context.Context
		setup      func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, g *MockGrantRevoker, events *eventRecorder)
		change     func(ctx context.Context, u *admin.Users) (admin.User, error)
		// assert also receives the error-level log records, decoded.
		assert func(t *testing.T, u admin.User, err error, events []event.Event, logs []map[string]any)
	}

	as := func(id identity.UserID) func(ctx context.Context) context.Context {
		return func(ctx context.Context) context.Context {
			return identity.WithPrincipal(ctx, &identity.Principal{ID: id})
		}
	}

	deactivate := func(ctx context.Context, u *admin.Users) (admin.User, error) { return u.Deactivate(ctx, ada, 4) }
	reactivate := func(ctx context.Context, u *admin.Users) (admin.User, error) { return u.Reactivate(ctx, ada, 4) }
	deleteAda := func(ctx context.Context, u *admin.Users) (admin.User, error) {
		return admin.User{}, u.Delete(ctx, ada, 4)
	}
	setPassword := func(ctx context.Context, u *admin.Users) (admin.User, error) {
		return u.SetPassword(ctx, ada, 4, []byte(goodPassword))
	}
	rename := func(ctx context.Context, u *admin.Users) (admin.User, error) {
		return u.Update(ctx, ada, 4, admin.UserChange{Username: ptr(newUsername)})
	}

	adaPasswordSet := admin.User{ID: ada, Username: "ada", Active: true, Version: 5}
	adaRenamedTo := admin.User{ID: ada, Username: newUsername, Active: true, Version: 5}

	commitPassword := func(s *MockUserStore) {
		s.EXPECT().GetUser(gomock.Any(), ada).Return(adaActive, nil)
		s.EXPECT().CurrentPasswordHash(gomock.Any(), ada).Return(nil, nil)
		s.EXPECT().SetPassword(gomock.Any(), ada, int64(4), gomock.Any(), gomock.Any()).Return(adaPasswordSet, nil)
	}

	// grantsRevoked expects one grant revocation of ada with cause, after the
	// change's event, answering err.
	grantsRevoked := func(t *testing.T, g *MockGrantRevoker, events *eventRecorder, cause string, err error) {
		g.EXPECT().RevokeUserGrants(gomock.Any(), ada, cause).
			DoAndReturn(func(context.Context, identity.UserID, string) error {
				assert.Len(t, events.all(), 1, "the event is reported before the revocation")

				return err
			}).Times(1)
	}

	noGrantsRevoked := func(g *MockGrantRevoker) {
		g.EXPECT().RevokeUserGrants(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
	}

	sessionsRevoked := func(r *MockSessionRevoker, err error) {
		r.EXPECT().DeleteByUser(gomock.Any(), ada).Return(err).Times(1)
	}

	noSessionsRevoked := func(r *MockSessionRevoker) {
		r.EXPECT().DeleteByUser(gomock.Any(), gomock.Any()).Times(0)
	}

	cases := []testCase{
		{
			name: "deactivation revokes grants with its cause", ctx: as(root), change: deactivate,
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, g *MockGrantRevoker, events *eventRecorder) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(adaInactive, true, nil)
				sessionsRevoked(r, nil)
				grantsRevoked(t, g, events, "admin_deactivation", nil)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event, _ []map[string]any) {
				require.NoError(t, err)
				assert.Equal(t, adaInactive, u)
				assertEvents(t, events, event.UserArchived)
			},
		},
		{
			name: "deletion revokes grants with its cause", ctx: as(root), change: deleteAda,
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, g *MockGrantRevoker, events *eventRecorder) {
				s.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).Return(nil)
				sessionsRevoked(r, nil)
				grantsRevoked(t, g, events, "admin_deletion", nil)
			},
			assert: func(t *testing.T, _ admin.User, err error, events []event.Event, _ []map[string]any) {
				require.NoError(t, err)
				assertEvents(t, events, event.UserDeleted)
			},
		},
		{
			name: "administrator's password set revokes grants with its cause", ctx: as(root), change: setPassword,
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, g *MockGrantRevoker, events *eventRecorder) {
				commitPassword(s)
				sessionsRevoked(r, nil)
				grantsRevoked(t, g, events, "admin_password_set", nil)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event, _ []map[string]any) {
				require.NoError(t, err)
				assert.Equal(t, adaPasswordSet, u)
				assertEvents(t, events, event.AuthnPasswordChange)
			},
		},
		{
			name: "rename revokes sessions but no grant", ctx: as(root), change: rename,
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, g *MockGrantRevoker, _ *eventRecorder) {
				expectRenameRead(s, ada, 4)
				s.EXPECT().UpdateUser(gomock.Any(), ada, int64(4), gomock.Any(), admin.UsernameRelease{}).
					Return(adaRenamedTo, true, nil)
				sessionsRevoked(r, nil)
				noGrantsRevoked(g)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event, _ []map[string]any) {
				require.NoError(t, err)
				assert.Equal(t, adaRenamedTo, u)
				assertEvents(t, events, event.UserUpdated)
			},
		},
		{
			name: "self-service password set revokes grants but no session", ctx: as(ada), change: setPassword,
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, g *MockGrantRevoker, events *eventRecorder) {
				commitPassword(s)
				noSessionsRevoked(r)
				grantsRevoked(t, g, events, "admin_password_set", nil)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event, _ []map[string]any) {
				require.NoError(t, err)
				assert.Equal(t, adaPasswordSet, u)
				assertEvents(t, events, event.AuthnPasswordChange)
			},
		},
		{
			name: "reactivation revokes no grant", ctx: as(root), change: reactivate,
			setup: func(_ *testing.T, s *MockUserStore, r *MockSessionRevoker, g *MockGrantRevoker, _ *eventRecorder) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), true).Return(adaActive, true, nil)
				noSessionsRevoked(r)
				noGrantsRevoked(g)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event, _ []map[string]any) {
				require.NoError(t, err)
				assert.Equal(t, adaActive, u)
				assertEvents(t, events, event.UserReactivated)
			},
		},
		{
			name: "grant revoker alone revokes grants on deletion", ctx: as(root), noSessions: true, change: deleteAda,
			setup: func(t *testing.T, s *MockUserStore, _ *MockSessionRevoker, g *MockGrantRevoker, events *eventRecorder) {
				s.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).Return(nil)
				grantsRevoked(t, g, events, "admin_deletion", nil)
			},
			assert: func(t *testing.T, _ admin.User, err error, events []event.Event, _ []map[string]any) {
				require.NoError(t, err)
				assertEvents(t, events, event.UserDeleted)
			},
		},
		{
			name: "grant revoker error leaves the deletion committed", ctx: as(root), noSessions: true, change: deleteAda,
			setup: func(t *testing.T, s *MockUserStore, _ *MockSessionRevoker, g *MockGrantRevoker, events *eventRecorder) {
				s.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).Return(nil)
				grantsRevoked(t, g, events, "admin_deletion", errBoom)
			},
			assert: func(t *testing.T, _ admin.User, err error, events []event.Event, logs []map[string]any) {
				assertNotRevoked(t, err, errBoom)
				assertEvents(t, events, event.UserDeleted, event.GrantRevokeFailed)
				require.Len(t, events, 2)
				assert.Equal(t, ada, events[1].User, "the failure names the user")
				assert.Equal(t, event.OutcomeFailure, events[1].Outcome)
				assertRevocationLogged(t, logs, "grant-revoker")
			},
		},
		{
			name: "session revoker error still revokes grants", ctx: as(root), change: deactivate,
			setup: func(t *testing.T, s *MockUserStore, r *MockSessionRevoker, g *MockGrantRevoker, events *eventRecorder) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(adaInactive, true, nil)
				sessionsRevoked(r, errBoom)
				grantsRevoked(t, g, events, "admin_deactivation", nil)
			},
			assert: func(t *testing.T, u admin.User, err error, events []event.Event, logs []map[string]any) {
				assertNotRevoked(t, err, errBoom)
				assert.Equal(t, adaInactive, u)
				assertEvents(t, events, event.UserArchived)
				assertRevocationLogged(t, logs, "session-revoker")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store := NewMockUserStore(ctrl)
			sessions := NewMockSessionRevoker(ctrl)
			grants := NewMockGrantRevoker(ctrl)
			events := &eventRecorder{}

			tc.setup(t, store, sessions, grants, events)

			logs := &bytes.Buffer{}
			opts := []admin.UsersOption{
				admin.WithEventSink(events.sink), admin.WithGrantRevocation(grants),
				admin.WithLogger(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelError}))),
			}
			if !tc.noSessions {
				opts = append(opts, admin.WithSessionRevocation(sessions))
			}

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			u, err := tc.change(ctx, newUsers(t, store, opts...))
			tc.assert(t, u, err, events.all(), logRecords(t, logs))
		})
	}
}

// assertRevocationLogged asserts logs hold exactly one record, at error
// level, naming the failed revoker as its reason and carrying none of the
// revoker's error text.
func assertRevocationLogged(t *testing.T, logs []map[string]any, reason string) {
	t.Helper()

	require.Len(t, logs, 1)
	assert.Equal(t, "ERROR", logs[0]["level"])
	assert.Equal(t, reason, logs[0]["reason"])
	assert.NotContains(t, fmt.Sprint(logs[0]), errBoom.Error(), "the revoker's error text is never logged")
}

// logRecords decodes the JSON log records written to buf.
func logRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()

	var records []map[string]any

	dec := json.NewDecoder(buf)
	for dec.More() {
		var r map[string]any
		require.NoError(t, dec.Decode(&r))

		records = append(records, r)
	}

	return records
}

// TestUsers_GrantRevocationWiring pins that a grant revoker that is nil, as
// an interface or as a typed pointer, is a configuration error.
func TestUsers_GrantRevocationWiring(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		revoker admin.GrantRevoker
		assert  func(t *testing.T, u *admin.Users, err error)
	}

	refused := func(t *testing.T, u *admin.Users, err error) {
		require.ErrorIs(t, err, admin.ErrConfig)
		assert.Nil(t, u)
	}

	cases := []testCase{
		{name: "nil revoker", revoker: nil, assert: refused},
		{name: "typed nil revoker", revoker: (*MockGrantRevoker)(nil), assert: refused},
		{
			name: "a revoker", revoker: NewMockGrantRevoker(gomock.NewController(t)),
			assert: func(t *testing.T, u *admin.Users, err error) {
				require.NoError(t, err)
				assert.NotNil(t, u)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			u, err := admin.NewUsers(NewMockUserStore(gomock.NewController(t)), admin.WithGrantRevocation(tc.revoker))
			tc.assert(t, u, err)
		})
	}
}

// TestUsers_AccountChangeRevocationDetached pins that the revocation after a
// committed deactivation, deletion or administrator's password set runs, for
// each revoker, on a context the caller's cancellation does not reach and that
// carries the library's bound, and that a revoker that never returns holds the
// caller only until that bound. Time is the synctest bubble's, so the bound
// passes without a real wait.
func TestUsers_AccountChangeRevocationDetached(t *testing.T) {
	t.Parallel()

	// observed is what a revoker saw of its context when it was called.
	type observed struct {
		called      bool
		err         error
		deadline    time.Time
		hasDeadline bool
		now         time.Time
	}

	// change is one account change: commit expects its store write, calling
	// onWrite as the write commits, and call makes it.
	type change struct {
		name   string
		commit func(s *MockUserStore, onWrite func())
		call   func(ctx context.Context, u *admin.Users) (admin.User, error)
		// committed is the user the call returns after the commit; zero for a
		// deletion, which returns none.
		committed admin.User
	}

	// revoker is the revokers a case configures: wire configures them, the
	// observed one answering with answer after recording its context in seen.
	type revoker struct {
		name string
		wire func(ctrl *gomock.Controller, answer func(ctx context.Context) error, seen *observed) []admin.UsersOption
	}

	// scenario is what happens around the revocation.
	type scenario struct {
		name string
		// cancelOnCommit cancels the caller's context as the store commits.
		cancelOnCommit bool
		answer         func(ctx context.Context) error
		assert         func(t *testing.T, c change, u admin.User, err error, seen observed, elapsed time.Duration)
	}

	type testCase struct {
		name     string
		change   change
		revoker  revoker
		scenario scenario
	}

	adaPasswordSet := admin.User{ID: ada, Username: "ada", Active: true, Version: 5}

	changes := []change{
		{
			name: "deactivation",
			commit: func(s *MockUserStore, onWrite func()) {
				s.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).
					DoAndReturn(func(context.Context, identity.UserID, int64, bool) (admin.User, bool, error) {
						onWrite()

						return adaInactive, true, nil
					})
			},
			call:      func(ctx context.Context, u *admin.Users) (admin.User, error) { return u.Deactivate(ctx, ada, 4) },
			committed: adaInactive,
		},
		{
			name: "deletion",
			commit: func(s *MockUserStore, onWrite func()) {
				s.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).
					DoAndReturn(func(context.Context, identity.UserID, int64) error {
						onWrite()

						return nil
					})
			},
			call: func(ctx context.Context, u *admin.Users) (admin.User, error) {
				return admin.User{}, u.Delete(ctx, ada, 4)
			},
		},
		{
			name: "administrator's password set",
			commit: func(s *MockUserStore, onWrite func()) {
				s.EXPECT().GetUser(gomock.Any(), ada).Return(adaActive, nil)
				s.EXPECT().CurrentPasswordHash(gomock.Any(), ada).Return(nil, nil)
				s.EXPECT().SetPassword(gomock.Any(), ada, int64(4), gomock.Any(), gomock.Any()).
					DoAndReturn(func(context.Context, identity.UserID, int64, []byte, time.Time) (admin.User, error) {
						onWrite()

						return adaPasswordSet, nil
					})
			},
			call: func(ctx context.Context, u *admin.Users) (admin.User, error) {
				return u.SetPassword(ctx, ada, 4, []byte(goodPassword))
			},
			committed: adaPasswordSet,
		},
	}

	observe := func(ctx context.Context, seen *observed) {
		deadline, ok := ctx.Deadline()
		*seen = observed{called: true, err: ctx.Err(), deadline: deadline, hasDeadline: ok, now: time.Now()}
	}

	revokers := []revoker{
		{
			name: "session revoker",
			wire: func(ctrl *gomock.Controller, answer func(ctx context.Context) error, seen *observed) []admin.UsersOption {
				r := NewMockSessionRevoker(ctrl)
				r.EXPECT().DeleteByUser(gomock.Any(), ada).
					DoAndReturn(func(ctx context.Context, _ identity.UserID) error {
						observe(ctx, seen)

						return answer(ctx)
					}).Times(1)

				return []admin.UsersOption{admin.WithSessionRevocation(r)}
			},
		},
		{
			name: "grant revoker",
			wire: func(ctrl *gomock.Controller, answer func(ctx context.Context) error, seen *observed) []admin.UsersOption {
				g := NewMockGrantRevoker(ctrl)
				g.EXPECT().RevokeUserGrants(gomock.Any(), ada, gomock.Any()).
					DoAndReturn(func(ctx context.Context, _ identity.UserID, _ string) error {
						observe(ctx, seen)

						return answer(ctx)
					}).Times(1)

				return []admin.UsersOption{admin.WithGrantRevocation(g)}
			},
		},
	}

	scenarios := []scenario{
		{
			name: "caller hangs up after the commit", cancelOnCommit: true,
			answer: func(ctx context.Context) error { return ctx.Err() },
			assert: func(t *testing.T, c change, u admin.User, err error, seen observed, _ time.Duration) {
				require.NoError(t, err)
				assert.Equal(t, c.committed, u)
				require.True(t, seen.called)
				require.NoError(t, seen.err, "the caller's cancellation does not reach the revoker")
				require.True(t, seen.hasDeadline, "the revoker's context is bounded")
				assert.True(t, seen.deadline.After(seen.now), "the bound is still ahead")
				assert.False(t, seen.deadline.After(seen.now.Add(detach.RevocationTimeout)))
			},
		},
		{
			name: "revoker never returns",
			answer: func(ctx context.Context) error {
				<-ctx.Done()

				return ctx.Err()
			},
			assert: func(t *testing.T, c change, u admin.User, err error, _ observed, elapsed time.Duration) {
				require.ErrorIs(t, err, admin.ErrSessionsNotRevoked)
				require.ErrorIs(t, err, context.DeadlineExceeded)
				assert.ErrorContains(t, err, "before its time limit passed")
				assert.Equal(t, c.committed, u, "the change stays committed")
				assert.Equal(t, detach.RevocationTimeout, elapsed, "the call returns at the bound")
			},
		},
	}

	var cases []testCase

	for _, c := range changes {
		for _, r := range revokers {
			for _, s := range scenarios {
				cases = append(cases, testCase{name: c.name + "/" + r.name + "/" + s.name, change: c, revoker: r, scenario: s})
			}
		}
	}

	// Both revokers configured, with the session revoker using its whole
	// bound: the grant revoker, observed, still gets a live context with a
	// whole bound of its own.
	sessionHangs := revoker{
		name: "session revoker never returns, grant revoker",
		wire: func(ctrl *gomock.Controller, answer func(ctx context.Context) error, seen *observed) []admin.UsersOption {
			r := NewMockSessionRevoker(ctrl)
			r.EXPECT().DeleteByUser(gomock.Any(), ada).
				DoAndReturn(func(ctx context.Context, _ identity.UserID) error {
					<-ctx.Done()

					return ctx.Err()
				}).Times(1)

			g := NewMockGrantRevoker(ctrl)
			g.EXPECT().RevokeUserGrants(gomock.Any(), ada, gomock.Any()).
				DoAndReturn(func(ctx context.Context, _ identity.UserID, _ string) error {
					observe(ctx, seen)

					return answer(ctx)
				}).Times(1)

			return []admin.UsersOption{admin.WithSessionRevocation(r), admin.WithGrantRevocation(g)}
		},
	}

	grantsStillRevoked := scenario{
		name:   "grants are revoked on a bound of their own",
		answer: func(ctx context.Context) error { return ctx.Err() },
		assert: func(t *testing.T, c change, u admin.User, err error, seen observed, elapsed time.Duration) {
			require.ErrorIs(t, err, admin.ErrSessionsNotRevoked)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, c.committed, u, "the change stays committed")
			require.True(t, seen.called, "the grant revoker is still called")
			require.NoError(t, seen.err, "the session revoker's spent bound does not reach the grant revoker")
			require.True(t, seen.hasDeadline, "the grant revoker's context is bounded")
			assert.Equal(t, seen.now.Add(detach.RevocationTimeout), seen.deadline, "the grant revoker gets a whole bound")
			assert.Equal(t, detach.RevocationTimeout, elapsed, "the call returns once the session bound passed")
		},
	}

	for _, c := range changes {
		cases = append(cases, testCase{
			name: c.name + "/" + sessionHangs.name + "/" + grantsStillRevoked.name, change: c,
			revoker: sessionHangs, scenario: grantsStillRevoked,
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				store := NewMockUserStore(ctrl)

				ctx, cancel := context.WithCancel(principalCtx(t, root))
				defer cancel()

				onWrite := func() {}
				if tc.scenario.cancelOnCommit {
					onWrite = cancel
				}

				tc.change.commit(store, onWrite)

				var seen observed

				users := newUsers(t, store, tc.revoker.wire(ctrl, tc.scenario.answer, &seen)...)

				start := time.Now()
				u, err := tc.change.call(ctx, users)
				tc.scenario.assert(t, tc.change, u, err, seen, time.Since(start))
			})
		})
	}
}
