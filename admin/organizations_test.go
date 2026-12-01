package admin_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/pkg/id"
)

func TestNewOrganizations_Construction(t *testing.T) {
	t.Parallel()

	var nilStore *MockOrganizationStore

	type testCase struct {
		name   string
		store  func(t *testing.T) admin.OrganizationStore
		opts   func(t *testing.T) []admin.OrganizationsOption
		assert func(t *testing.T, o *admin.Organizations, err error)
	}

	store := func(t *testing.T) admin.OrganizationStore { return NewMockOrganizationStore(gomock.NewController(t)) }
	refused := func(t *testing.T, o *admin.Organizations, err error) {
		assert.ErrorIs(t, err, admin.ErrConfig)
		assert.Nil(t, o)
	}
	accepted := func(t *testing.T, o *admin.Organizations, err error) {
		require.NoError(t, err)
		assert.NotNil(t, o)
	}
	opts := func(o ...admin.OrganizationsOption) func(*testing.T) []admin.OrganizationsOption {
		return func(*testing.T) []admin.OrganizationsOption { return o }
	}

	cases := []testCase{
		{name: "store only", store: store, assert: accepted},
		{name: "nil store", store: func(*testing.T) admin.OrganizationStore { return nil }, assert: refused},
		{name: "typed nil store", store: func(*testing.T) admin.OrganizationStore { return nilStore }, assert: refused},
		{name: "nil logger", store: store, opts: opts(admin.WithLogger(nil)), assert: refused},
		{name: "nil audit sink", store: store, opts: opts(admin.WithAudit(nil)), assert: refused},
		{name: "page size default above maximum", store: store, opts: opts(admin.WithPageSize(600, 500)), assert: refused},
		{name: "nil identifier generator", store: store, opts: opts(admin.WithIDGenerator(nil)), assert: refused},
		{
			name: "identifier generator accepted", store: store,
			opts: func(t *testing.T) []admin.OrganizationsOption {
				return []admin.OrganizationsOption{admin.WithIDGenerator(fixedIDs(t, id.MustParse(orgID)))}
			},
			assert: accepted,
		},
		{
			name: "page sizes reach the list",
			store: func(t *testing.T) admin.OrganizationStore {
				s := NewMockOrganizationStore(gomock.NewController(t))
				s.EXPECT().ListOrganizations(gomock.Any(), admin.OrganizationQuery{Limit: 10}).Return(nil, nil)

				return s
			},
			opts: opts(admin.WithPageSize(10, 20)),
			assert: func(t *testing.T, o *admin.Organizations, err error) {
				require.NoError(t, err)

				_, err = o.List(t.Context(), admin.OrganizationFilter{})
				require.NoError(t, err)

				_, err = o.List(t.Context(), admin.OrganizationFilter{PageSize: 21})
				assert.ErrorIs(t, err, admin.ErrInvalidInput)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var opt []admin.OrganizationsOption
			if tc.opts != nil {
				opt = tc.opts(t)
			}

			o, err := admin.NewOrganizations(tc.store(t), opt...)
			tc.assert(t, o, err)
		})
	}
}

func TestOrganizations(t *testing.T) {
	t.Parallel()

	const (
		name    = "Acme"
		renamed = "Acme Corp"
		other   = "0192f1e2-3c4d-7e5f-8a9b-0c1d2e3f4a03"
	)

	stamp := testNow.Add(-time.Hour)
	stored := admin.Organization{ID: orgID, Name: name, Group: groupID, Version: 2, CreatedAt: stamp, UpdatedAt: stamp}
	written := stored
	written.Name, written.Version, written.UpdatedAt = renamed, 3, testNow
	resent := stored
	resent.Version, resent.UpdatedAt = 3, testNow
	cleared := resent
	cleared.Group = ""
	newName, oldName, oldGroup, none := renamed, name, groupID, ""

	type testCase struct {
		name   string
		ctx    func(t *testing.T) context.Context
		ids    func(t *testing.T) id.Generator
		audit  *error
		setup  func(store *MockOrganizationStore)
		call   func(ctx context.Context, o *admin.Organizations) (any, error)
		assert func(t *testing.T, o recordOutcome)
	}

	noCall := func(*MockOrganizationStore) {}
	invalidNoWrite := func(t *testing.T, o recordOutcome) {
		require.ErrorIs(t, o.err, admin.ErrInvalidInput)
		assert.Empty(t, o.events)
	}
	create := func(org admin.Organization) func(ctx context.Context, o *admin.Organizations) (any, error) {
		return func(ctx context.Context, o *admin.Organizations) (any, error) { return o.Create(ctx, org) }
	}
	update := func(id string, version int64, c admin.OrganizationChange) func(ctx context.Context, o *admin.Organizations) (any, error) {
		return func(ctx context.Context, o *admin.Organizations) (any, error) { return o.Update(ctx, id, version, c) }
	}
	list := func(f admin.OrganizationFilter) func(ctx context.Context, o *admin.Organizations) (any, error) {
		return func(ctx context.Context, o *admin.Organizations) (any, error) { return o.List(ctx, f) }
	}
	get := func(id string) func(ctx context.Context, o *admin.Organizations) (any, error) {
		return func(ctx context.Context, o *admin.Organizations) (any, error) { return o.Get(ctx, id) }
	}
	del := func(id string, version int64) func(ctx context.Context, o *admin.Organizations) (any, error) {
		return func(ctx context.Context, o *admin.Organizations) (any, error) { return nil, o.Delete(ctx, id, version) }
	}
	updated := func(changed ...string) func(t *testing.T, o recordOutcome) {
		return func(t *testing.T, o recordOutcome) {
			require.NoError(t, o.err)
			require.Len(t, o.events, 1)
			assert.Equal(t, event.OrganizationUpdated, o.events[0].Name)
			assert.Equal(t, changed, o.events[0].Changed)
		}
	}
	auditFails := errors.New("audit store refused " + renamed)
	tooLong := strings.Repeat("x", admin.MaxTextBytes+1)
	noActor := func(t *testing.T) context.Context { return t.Context() }
	isNoActor := func(t *testing.T, o recordOutcome) { require.ErrorIs(t, o.err, admin.ErrNoActor) }

	cases := []testCase{
		{
			name: "create with a generated identifier and no group",
			ids:  func(t *testing.T) id.Generator { return fixedIDs(t, id.MustParse(orgID)) },
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().CreateOrganization(gomock.Any(), admin.Organization{ID: orgID, Name: name}).
					Return(admin.Organization{ID: orgID, Name: name, Version: 1}, nil)
			},
			call: create(admin.Organization{Name: name}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				assert.Equal(t, admin.Organization{ID: orgID, Name: name, Version: 1}, o.got)
				require.Len(t, o.events, 1)
				assert.Equal(t, event.Event{
					Name: event.OrganizationCreated, At: testNow, Outcome: event.OutcomeSuccess,
					Actor: "admin-1", Target: orgID, Changed: []string{"name"},
				}, o.events[0])
			},
		},
		{
			name: "create with a given identifier and a group",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().CreateOrganization(gomock.Any(), admin.Organization{ID: "acme-1", Name: name, Group: groupID}).
					Return(admin.Organization{ID: "acme-1", Name: name, Group: groupID, Version: 1}, nil)
			},
			call: create(admin.Organization{ID: "acme-1", Name: name, Group: groupID, Version: 5, CreatedAt: stamp}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				require.Len(t, o.events, 1)
				assert.Equal(t, "acme-1", o.events[0].Target)
				assert.Equal(t, []string{"name", "group"}, o.events[0].Changed)
			},
		},
		{
			name: "generator error writes nothing",
			ids: func(t *testing.T) id.Generator {
				g := NewMockGenerator(gomock.NewController(t))
				g.EXPECT().NewID().Return(id.Nil, errStorage)

				return g
			},
			setup: noCall, call: create(admin.Organization{Name: name}),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, errStorage)
				assert.Empty(t, o.events)
			},
		},
		{name: "blank name", setup: noCall, call: create(admin.Organization{Name: ""}), assert: invalidNoWrite},
		{name: "name too long", setup: noCall, call: create(admin.Organization{Name: tooLong}), assert: invalidNoWrite},
		{name: "name with NUL", setup: noCall, call: create(admin.Organization{Name: "a\x00"}), assert: invalidNoWrite},
		{name: "given identifier too long", setup: noCall, call: create(admin.Organization{ID: tooLong, Name: name}), assert: invalidNoWrite},
		{name: "given identifier with NUL", setup: noCall, call: create(admin.Organization{ID: "\x00", Name: name}), assert: invalidNoWrite},
		{name: "group reference too long", setup: noCall, call: create(admin.Organization{Name: name, Group: tooLong}), assert: invalidNoWrite},
		{name: "group reference with NUL", setup: noCall, call: create(admin.Organization{Name: name, Group: "g\x00"}), assert: invalidNoWrite},
		{
			name: "identifier the store cannot represent",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().CreateOrganization(gomock.Any(), gomock.Any()).
					Return(admin.Organization{}, fmt.Errorf("store: %w", admin.ErrInvalidInput))
			},
			call: create(admin.Organization{ID: "acme-1", Name: name}), assert: invalidNoWrite,
		},
		{
			name: "unknown group",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().CreateOrganization(gomock.Any(), admin.Organization{ID: "acme-1", Name: name, Group: other}).
					Return(admin.Organization{}, fmt.Errorf("store: %w", admin.ErrInvalidInput))
			},
			call: create(admin.Organization{ID: "acme-1", Name: name, Group: other}), assert: invalidNoWrite,
		},
		{
			name: "unknown group on update",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().UpdateOrganization(gomock.Any(), orgID, int64(2), admin.OrganizationChange{Group: new(other)}).
					Return(admin.Organization{}, admin.Organization{}, fmt.Errorf("store: %w", admin.ErrInvalidInput))
			},
			call: update(orgID, 2, admin.OrganizationChange{Group: new(other)}), assert: invalidNoWrite,
		},
		{name: "create without an actor", ctx: noActor, setup: noCall, call: create(admin.Organization{Name: name}), assert: isNoActor},
		{name: "update without an actor", ctx: noActor, setup: noCall, call: update(orgID, 2, admin.OrganizationChange{Name: &newName}), assert: isNoActor},
		{name: "delete without an actor", ctx: noActor, setup: noCall, call: del(orgID, 2), assert: isNoActor},
		{name: "empty change", setup: noCall, call: update(orgID, 2, admin.OrganizationChange{}), assert: invalidNoWrite},
		{name: "update to a blank name", setup: noCall, call: update(orgID, 2, admin.OrganizationChange{Name: new("\t")}), assert: invalidNoWrite},
		{name: "update to a group with NUL", setup: noCall, call: update(orgID, 2, admin.OrganizationChange{Group: new("\x00")}), assert: invalidNoWrite},
		{name: "update with version zero", setup: noCall, call: update(orgID, 0, admin.OrganizationChange{Name: &newName}), assert: invalidNoWrite},
		{name: "delete with version zero", setup: noCall, call: del(orgID, 0), assert: invalidNoWrite},
		{name: "delete an empty identifier", setup: noCall, call: del("", 2), assert: invalidNoWrite},
		{
			name: "rename names the field, not the value",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().UpdateOrganization(gomock.Any(), orgID, int64(2), admin.OrganizationChange{Name: &newName}).
					Return(written, stored, nil)
			},
			call:   update(orgID, 2, admin.OrganizationChange{Name: &newName}),
			assert: updated("name"),
		},
		{
			name: "re-sent name and group are a write whose event names no field",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().UpdateOrganization(gomock.Any(), orgID, int64(2), gomock.Any()).Return(resent, stored, nil)
			},
			call: update(orgID, 2, admin.OrganizationChange{Name: &oldName, Group: &oldGroup}),
			assert: func(t *testing.T, o recordOutcome) {
				updated()(t, o)
				assert.Equal(t, int64(3), o.got.(admin.Organization).Version)
			},
		},
		{
			name: "the empty group clears it",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().UpdateOrganization(gomock.Any(), orgID, int64(2), admin.OrganizationChange{Group: &none}).
					Return(cleared, stored, nil)
			},
			call:   update(orgID, 2, admin.OrganizationChange{Group: &none}),
			assert: updated("group"),
		},
		{
			name: "stale update",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().UpdateOrganization(gomock.Any(), orgID, int64(1), gomock.Any()).
					Return(admin.Organization{}, admin.Organization{}, admin.ErrStaleUpdate)
			},
			call: update(orgID, 1, admin.OrganizationChange{Name: &newName}),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, admin.ErrStaleUpdate)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "stale delete",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().DeleteOrganization(gomock.Any(), orgID, int64(1)).Return(admin.ErrStaleUpdate)
			},
			call: del(orgID, 1),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, admin.ErrStaleUpdate)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "still assigned delete",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().DeleteOrganization(gomock.Any(), orgID, int64(2)).Return(admin.ErrStillAssigned)
			},
			call: del(orgID, 2),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, admin.ErrStillAssigned)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "delete reports the organization with no field",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().DeleteOrganization(gomock.Any(), orgID, int64(2)).Return(nil)
			},
			call: del(orgID, 2),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				require.Len(t, o.events, 1)
				assert.Equal(t, event.Event{
					Name: event.OrganizationDeleted, At: testNow, Outcome: event.OutcomeSuccess, Actor: "admin-1", Target: orgID,
				}, o.events[0])
			},
		},
		{
			name:  "audit receives before and after of an update",
			audit: new(error(nil)),
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().GetOrganization(gomock.Any(), orgID).Return(stored, nil)
				s.EXPECT().UpdateOrganization(gomock.Any(), orgID, int64(2), gomock.Any()).Return(written, stored, nil)
			},
			call: update(orgID, 2, admin.OrganizationChange{Name: &newName}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				require.Len(t, o.audit, 1)
				assert.Equal(t, admin.Change{
					Actor: "admin-1", Action: event.OrganizationUpdated, Target: orgID, Before: stored, After: written,
				}, o.audit[0])
			},
		},
		{
			name:  "audit read at another version is stale before the write",
			audit: new(error(nil)),
			setup: func(s *MockOrganizationStore) { s.EXPECT().GetOrganization(gomock.Any(), orgID).Return(stored, nil) },
			call:  update(orgID, 1, admin.OrganizationChange{Name: &newName}),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, admin.ErrStaleUpdate)
				assert.Empty(t, o.events)
				assert.Empty(t, o.audit)
			},
		},
		{
			name:  "audit receives the deleted organization",
			audit: new(error(nil)),
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().GetOrganization(gomock.Any(), orgID).Return(stored, nil)
				s.EXPECT().DeleteOrganization(gomock.Any(), orgID, int64(2)).Return(nil)
			},
			call: del(orgID, 2),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				require.Len(t, o.audit, 1)
				assert.Equal(t, admin.Change{Actor: "admin-1", Action: event.OrganizationDeleted, Target: orgID, Before: stored}, o.audit[0])
			},
		},
		{
			name:  "audit failure is logged and the change kept",
			audit: &auditFails,
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().GetOrganization(gomock.Any(), orgID).Return(stored, nil)
				s.EXPECT().UpdateOrganization(gomock.Any(), orgID, int64(2), gomock.Any()).Return(written, stored, nil)
			},
			call: update(orgID, 2, admin.OrganizationChange{Name: &newName}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				assert.Equal(t, written, o.got)
				require.Len(t, o.events, 1)
				require.Len(t, o.audit, 1)
				assert.Contains(t, o.logs, `"action":"scrty_organization_updated"`)
				assert.Contains(t, o.logs, `"target":"`+orgID+`"`)
				assert.NotContains(t, o.logs, renamed)
			},
		},
		{
			name: "list passes the search and the group, and continues by an organization cursor",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().ListOrganizations(gomock.Any(), admin.OrganizationQuery{Search: "a%", Group: groupID, Limit: 1}).
					Return([]admin.Organization{{ID: orgID, Name: name}}, nil)
			},
			call: list(admin.OrganizationFilter{Search: "a%", Group: groupID, PageSize: 1}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				page := o.got.(admin.OrganizationPage)
				assert.Equal(t, []admin.Organization{{ID: orgID, Name: name}}, page.Organizations)
				assert.Equal(t, groupCursor('o', name, orgID), page.Next)
			},
		},
		{
			name: "an organization cursor reaches the store as the last pair",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().ListOrganizations(gomock.Any(), admin.OrganizationQuery{AfterName: name, AfterID: orgID, Limit: 50}).
					Return([]admin.Organization{{ID: other, Name: "Globex"}}, nil)
			},
			call: list(admin.OrganizationFilter{Cursor: groupCursor('o', name, orgID)}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				assert.Empty(t, o.got.(admin.OrganizationPage).Next)
			},
		},
		{name: "group filter with NUL", setup: noCall, call: list(admin.OrganizationFilter{Group: "g\x00"}), assert: invalidNoWrite},
		{name: "group filter above the bound", setup: noCall, call: list(admin.OrganizationFilter{Group: tooLong}), assert: invalidNoWrite},
		{name: "search above the bound", setup: noCall, call: list(admin.OrganizationFilter{Search: strings.Repeat("s", admin.MaxSearchBytes+1)}), assert: invalidNoWrite},
		{name: "search with NUL", setup: noCall, call: list(admin.OrganizationFilter{Search: "\x00"}), assert: invalidNoWrite},
		{name: "page size above the bound", setup: noCall, call: list(admin.OrganizationFilter{PageSize: admin.DefaultMaxPageSize + 1}), assert: invalidNoWrite},
		{name: "cursor of a group list", setup: noCall, call: list(admin.OrganizationFilter{Cursor: groupCursor('g', name, groupID)}), assert: invalidNoWrite},
		{name: "cursor of a user list", setup: noCall, call: list(admin.OrganizationFilter{Cursor: cursorOf(1, "ada", orgID)}), assert: invalidNoWrite},
		{
			name: "read an unknown identifier",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().GetOrganization(gomock.Any(), orgID).Return(admin.Organization{}, admin.ErrNotFound)
			},
			call:   get(orgID),
			assert: func(t *testing.T, o recordOutcome) { require.ErrorIs(t, o.err, admin.ErrNotFound) },
		},
		{name: "read an identifier with NUL", setup: noCall, call: get("o\x00"), assert: invalidNoWrite},
		{
			name: "storage failure matches no reason",
			setup: func(s *MockOrganizationStore) {
				s.EXPECT().DeleteOrganization(gomock.Any(), orgID, int64(2)).Return(errStorage)
			},
			call: del(orgID, 2),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, errStorage)
				for _, reason := range reasons {
					assert.NotErrorIs(t, o.err, reason)
				}

				assert.Empty(t, o.events)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := NewMockOrganizationStore(gomock.NewController(t))
			tc.setup(store)

			gen := noIDs(t)
			if tc.ids != nil {
				gen = tc.ids(t)
			}

			events := &eventRecorder{}
			audit := &auditRecorder{}
			logs := &syncBuffer{}
			opts := []admin.OrganizationsOption{
				admin.WithEventSink(events.sink), admin.WithClock(fixedClock()), admin.WithIDGenerator(gen),
				admin.WithLogger(slog.New(slog.NewJSONHandler(logs, nil))),
			}

			if tc.audit != nil {
				audit.err = *tc.audit
				opts = append(opts, admin.WithAudit(audit.sink))
			}

			svc, err := admin.NewOrganizations(store, opts...)
			require.NoError(t, err)

			ctx := actorCtx(t)
			if tc.ctx != nil {
				ctx = tc.ctx(t)
			}

			got, err := tc.call(ctx, svc)
			tc.assert(t, recordOutcome{got: got, err: err, events: events.all(), audit: audit.all(), logs: logs.String()})
		})
	}
}
