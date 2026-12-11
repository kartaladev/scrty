package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
)

// importCause is the cause an import's grant revocation records.
const importCause = "admin_import"

// TestImporter_RevokesOnPasswordOrDeactivation pins when an import ends the
// user's sign-ins: only with a revoker given, only after the store committed
// and the event was reported, and only for a changed password hash or active
// going to inactive. A failed revocation keeps the import and returns the
// sessions-not-revoked error.
func TestImporter_RevokesOnPasswordOrDeactivation(t *testing.T) {
	t.Parallel()

	type mocks struct {
		sessions *MockSessionRevoker
		grants   *MockGrantRevoker
		events   *eventRecorder
	}

	type testCase struct {
		name string
		// input changes importedAda; nil keeps it.
		input func(u *admin.ImportedUser)
		// stored is what the store reports.
		stored admin.ImportResult
		// opts are the importer's revocation options.
		opts   func(m mocks) []admin.ImporterOption
		ctx    func(ctx context.Context) context.Context
		expect func(t *testing.T, m mocks)
		assert func(t *testing.T, res admin.ImportResult, err error, events []event.Event)
	}

	sessionsOnly := func(m mocks) []admin.ImporterOption {
		return []admin.ImporterOption{admin.WithImportSessionRevocation(m.sessions)}
	}
	both := func(m mocks) []admin.ImporterOption {
		return []admin.ImporterOption{
			admin.WithImportSessionRevocation(m.sessions), admin.WithImportGrantRevocation(m.grants),
		}
	}
	nothingEnded := func(*testing.T, mocks) {} // the mocks fail on any call
	newHash := admin.ImportResult{Outcome: admin.ImportUpdated, Changed: admin.ImportChangedPasswordHash}
	deactivated := admin.ImportResult{
		Outcome: admin.ImportUpdated, Changed: admin.ImportChangedActive, Deactivated: true,
	}
	inactive := func(u *admin.ImportedUser) { u.Active = false }
	kept := func(want admin.ImportResult) func(*testing.T, admin.ImportResult, error, []event.Event) {
		return func(t *testing.T, res admin.ImportResult, err error, events []event.Event) {
			t.Helper()
			require.NoError(t, err)
			assert.Equal(t, want, res)
			assertEvents(t, events, event.UserImported)
		}
	}
	errRevoker := errors.New("session store unreachable")

	cases := []testCase{
		{
			name: "a new hash with a session revoker ends the sessions once", stored: newHash, opts: sessionsOnly,
			expect: func(t *testing.T, m mocks) {
				m.sessions.EXPECT().DeleteByUser(gomock.Any(), importID).
					DoAndReturn(revokeAfterEvent(t, m.events, nil)).Times(1)
			},
			assert: kept(newHash),
		},
		{
			name: "a new hash with both revokers ends the sessions, then the grants", stored: newHash, opts: both,
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), importID).Return(nil).Times(1),
					m.grants.EXPECT().RevokeUserGrants(gomock.Any(), importID, importCause).Return(nil).Times(1),
				)
			},
			assert: kept(newHash),
		},
		{
			name: "an equal hash with a new display name ends nothing", opts: both,
			stored: admin.ImportResult{Outcome: admin.ImportUpdated}, expect: nothingEnded,
			assert: kept(admin.ImportResult{Outcome: admin.ImportUpdated}),
		},
		{
			name: "a deactivation with a grant revoker revokes the grants", input: inactive, stored: deactivated,
			opts: func(m mocks) []admin.ImporterOption {
				return []admin.ImporterOption{admin.WithImportGrantRevocation(m.grants)}
			},
			expect: func(_ *testing.T, m mocks) {
				m.grants.EXPECT().RevokeUserGrants(gomock.Any(), importID, importCause).Return(nil).Times(1)
			},
			assert: kept(deactivated),
		},
		{
			name: "a deactivation with a session revoker ends the sessions", input: inactive, stored: deactivated,
			opts: sessionsOnly,
			expect: func(_ *testing.T, m mocks) {
				m.sessions.EXPECT().DeleteByUser(gomock.Any(), importID).Return(nil).Times(1)
			},
			assert: kept(deactivated),
		},
		{
			name: "a new hash and a deactivation end the sign-ins once", input: inactive, opts: both,
			stored: admin.ImportResult{
				Outcome: admin.ImportUpdated, Changed: admin.ImportChangedPasswordHash | admin.ImportChangedActive,
				Deactivated: true,
			},
			expect: func(_ *testing.T, m mocks) {
				m.sessions.EXPECT().DeleteByUser(gomock.Any(), importID).Return(nil).Times(1)
				m.grants.EXPECT().RevokeUserGrants(gomock.Any(), importID, importCause).Return(nil).Times(1)
			},
			assert: kept(admin.ImportResult{
				Outcome: admin.ImportUpdated, Changed: admin.ImportChangedPasswordHash | admin.ImportChangedActive,
				Deactivated: true,
			}),
		},
		{
			name: "a new hash not opted in ends nothing", stored: newHash,
			opts:   func(mocks) []admin.ImporterOption { return nil },
			expect: nothingEnded, assert: kept(newHash),
		},
		{
			name: "a reactivation ends nothing", opts: both,
			stored: admin.ImportResult{Outcome: admin.ImportUpdated, Changed: admin.ImportChangedActive},
			expect: nothingEnded,
			assert: kept(admin.ImportResult{Outcome: admin.ImportUpdated, Changed: admin.ImportChangedActive}),
		},
		{
			name: "a rename and a new email end nothing", opts: both,
			stored: admin.ImportResult{
				Outcome: admin.ImportUpdated, Changed: admin.ImportChangedUsername | admin.ImportChangedEmail,
			},
			expect: nothingEnded,
			assert: kept(admin.ImportResult{
				Outcome: admin.ImportUpdated, Changed: admin.ImportChangedUsername | admin.ImportChangedEmail,
			}),
		},
		{
			name: "a creation ends nothing", opts: both,
			stored: admin.ImportResult{Outcome: admin.ImportCreated}, expect: nothingEnded,
			assert: kept(admin.ImportResult{Outcome: admin.ImportCreated}),
		},
		{
			name: "an unchanged import ends nothing", opts: both,
			stored: admin.ImportResult{Outcome: admin.ImportUnchanged}, expect: nothingEnded,
			assert: func(t *testing.T, res admin.ImportResult, err error, events []event.Event) {
				require.NoError(t, err)
				assert.Equal(t, admin.ImportResult{Outcome: admin.ImportUnchanged}, res)
				assertEvents(t, events)
			},
		},
		{
			name: "a failed session revocation keeps the import and is sessions-not-revoked", stored: newHash,
			opts: sessionsOnly,
			expect: func(_ *testing.T, m mocks) {
				m.sessions.EXPECT().DeleteByUser(gomock.Any(), importID).Return(errRevoker).Times(1)
			},
			assert: func(t *testing.T, res admin.ImportResult, err error, events []event.Event) {
				assertNotRevoked(t, err, errRevoker)
				assert.Equal(t, newHash, res, "the committed import is still reported")
				assertEvents(t, events, event.UserImported)
			},
		},
		{
			name:  "a failed grant revocation keeps the import, is sessions-not-revoked and is reported",
			input: inactive, stored: deactivated, opts: both,
			expect: func(_ *testing.T, m mocks) {
				m.sessions.EXPECT().DeleteByUser(gomock.Any(), importID).Return(nil).Times(1)
				m.grants.EXPECT().RevokeUserGrants(gomock.Any(), importID, importCause).Return(errRevoker).Times(1)
			},
			assert: func(t *testing.T, res admin.ImportResult, err error, events []event.Event) {
				assertNotRevoked(t, err, errRevoker)
				assert.Equal(t, deactivated, res, "the committed import is still reported")
				assertEvents(t, events, event.UserImported, event.GrantRevokeFailed)
			},
		},
		{
			name: "a caller that hung up still ends the sessions", stored: newHash, opts: sessionsOnly,
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			expect: func(t *testing.T, m mocks) {
				m.sessions.EXPECT().DeleteByUser(gomock.Any(), importID).DoAndReturn(
					func(ctx context.Context, _ identity.UserID) error {
						assert.NoError(t, ctx.Err(), "the revocation runs detached from the caller's cancellation")
						_, bounded := ctx.Deadline()
						assert.True(t, bounded, "the revocation is bounded")

						return nil
					}).Times(1)
			},
			assert: kept(newHash),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store, rec := NewMockImportStore(ctrl), NewMockRecognizer(ctrl)
			m := mocks{sessions: NewMockSessionRevoker(ctrl), grants: NewMockGrantRevoker(ctrl), events: &eventRecorder{}}

			rec.EXPECT().Recognizes(importHash).Return(true).AnyTimes()
			store.EXPECT().ImportUser(gomock.Any(), gomock.Any(), admin.UsernameRelease{}).Return(tc.stored, nil)
			tc.expect(t, m)

			opts := append([]admin.ImporterOption{admin.WithEventSink(m.events.sink), admin.WithClock(fixedClock())},
				tc.opts(m)...)
			im, err := admin.NewImporter(store, rec, opts...)
			require.NoError(t, err)

			ctx := actorCtx(t)
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			in := importedAda()
			if tc.input != nil {
				tc.input(&in)
			}

			res, err := im.Import(ctx, in)
			tc.assert(t, res, err, m.events.all())
		})
	}
}

// TestImporter_ReportsChangedFields pins that the result and the UserImported
// event name the security-relevant fields the store reports changed, and
// never their values, and that a report contradicting itself or the payload
// is an error that reports and revokes nothing.
func TestImporter_ReportsChangedFields(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		input  func(u *admin.ImportedUser)
		stored admin.ImportResult
		// refused marks a report the importer must refuse: it then ends no
		// sign-in.
		refused bool
		assert  func(t *testing.T, res admin.ImportResult, err error, events []event.Event)
	}

	contradicts := func(t *testing.T, res admin.ImportResult, err error, events []event.Event) {
		require.Error(t, err)
		assert.Zero(t, res)
		assert.Empty(t, events, "a contradictory report is not reported as an import")
	}
	inactive := func(u *admin.ImportedUser) { u.Active = false }

	cases := []testCase{
		{
			name: "a new hash and a new email name both and carry neither value",
			input: func(u *admin.ImportedUser) {
				u.Email = "lovelace@example.org"
			},
			stored: admin.ImportResult{
				Outcome: admin.ImportUpdated, Changed: admin.ImportChangedPasswordHash | admin.ImportChangedEmail,
			},
			assert: func(t *testing.T, res admin.ImportResult, err error, events []event.Event) {
				require.NoError(t, err)
				assert.Equal(t, []string{"password", "email"}, res.Changed.Fields())
				require.Len(t, events, 1)
				assert.Equal(t, event.UserImported, events[0].Name)
				assert.Equal(t, []string{"password", "email"}, events[0].Changed)

				raw, err := json.Marshal(events[0])
				require.NoError(t, err)
				assert.NotContains(t, string(raw), "lovelace@example.org", "the event carries no email")
				assert.NotContains(t, string(raw), string(importHash), "the event carries no hash")
			},
		},
		{
			name:   "an update of other fields names none",
			stored: admin.ImportResult{Outcome: admin.ImportUpdated},
			assert: func(t *testing.T, res admin.ImportResult, err error, events []event.Event) {
				require.NoError(t, err)
				assert.Nil(t, res.Changed.Fields())
				require.Len(t, events, 1)
				assert.Empty(t, events[0].Changed)
			},
		},
		{
			name: "every field names all four in a fixed order", input: inactive,
			stored: admin.ImportResult{
				Outcome: admin.ImportUpdated, Deactivated: true,
				Changed: admin.ImportChangedEmail | admin.ImportChangedUsername | admin.ImportChangedActive |
					admin.ImportChangedPasswordHash,
			},
			assert: func(t *testing.T, _ admin.ImportResult, err error, events []event.Event) {
				require.NoError(t, err)
				require.Len(t, events, 1)
				assert.Equal(t, []string{"password", "active", "username", "email"}, events[0].Changed)
			},
		},
		{
			name: "a field the package does not define is an error", stored: admin.ImportResult{
				Outcome: admin.ImportUpdated, Changed: admin.ImportChangedEmail << 1,
			},
			refused: true, assert: contradicts,
		},
		{
			name: "a changed field on an unchanged import is an error", stored: admin.ImportResult{
				Outcome: admin.ImportUnchanged, Changed: admin.ImportChangedPasswordHash,
			},
			refused: true, assert: contradicts,
		},
		{
			name: "a changed field on a creation is an error", stored: admin.ImportResult{
				Outcome: admin.ImportCreated, Changed: admin.ImportChangedPasswordHash,
			},
			refused: true, assert: contradicts,
		},
		{
			name: "a deactivation without the active flag changed is an error", input: inactive,
			stored:  admin.ImportResult{Outcome: admin.ImportUpdated, Deactivated: true},
			refused: true, assert: contradicts,
		},
		{
			name: "a deactivation of a user imported active is an error",
			stored: admin.ImportResult{
				Outcome: admin.ImportUpdated, Changed: admin.ImportChangedActive, Deactivated: true,
			},
			refused: true, assert: contradicts,
		},
		{
			name: "the active flag turned off without a deactivation is an error", input: inactive,
			stored:  admin.ImportResult{Outcome: admin.ImportUpdated, Changed: admin.ImportChangedActive},
			refused: true, assert: contradicts,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store, rec := NewMockImportStore(ctrl), NewMockRecognizer(ctrl)
			sessions, grants := NewMockSessionRevoker(ctrl), NewMockGrantRevoker(ctrl)
			// A refused report ends nothing; an accepted one may.
			if !tc.refused {
				sessions.EXPECT().DeleteByUser(gomock.Any(), importID).Return(nil).AnyTimes()
				grants.EXPECT().RevokeUserGrants(gomock.Any(), importID, importCause).Return(nil).AnyTimes()
			}

			rec.EXPECT().Recognizes(importHash).Return(true).AnyTimes()
			store.EXPECT().ImportUser(gomock.Any(), gomock.Any(), admin.UsernameRelease{}).Return(tc.stored, nil)

			events := &eventRecorder{}
			im, err := admin.NewImporter(store, rec, admin.WithEventSink(events.sink), admin.WithClock(fixedClock()),
				admin.WithImportSessionRevocation(sessions), admin.WithImportGrantRevocation(grants))
			require.NoError(t, err)

			in := importedAda()
			if tc.input != nil {
				tc.input(&in)
			}

			res, err := im.Import(actorCtx(t), in)
			tc.assert(t, res, err, events.all())
		})
	}
}
