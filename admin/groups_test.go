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

func TestNewGroups_Construction(t *testing.T) {
	t.Parallel()

	var nilStore *MockGroupStore

	type testCase struct {
		name   string
		store  func(t *testing.T) admin.GroupStore
		opts   func(t *testing.T) []admin.GroupsOption
		assert func(t *testing.T, g *admin.Groups, err error)
	}

	store := func(t *testing.T) admin.GroupStore { return NewMockGroupStore(gomock.NewController(t)) }
	refused := func(t *testing.T, g *admin.Groups, err error) {
		assert.ErrorIs(t, err, admin.ErrConfig)
		assert.Nil(t, g)
	}
	accepted := func(t *testing.T, g *admin.Groups, err error) {
		require.NoError(t, err)
		assert.NotNil(t, g)
	}
	opts := func(o ...admin.GroupsOption) func(*testing.T) []admin.GroupsOption {
		return func(*testing.T) []admin.GroupsOption { return o }
	}

	cases := []testCase{
		{name: "store only", store: store, assert: accepted},
		{name: "nil store", store: func(*testing.T) admin.GroupStore { return nil }, assert: refused},
		{name: "typed nil store", store: func(*testing.T) admin.GroupStore { return nilStore }, assert: refused},
		{name: "nil logger", store: store, opts: opts(admin.WithLogger(nil)), assert: refused},
		{name: "nil audit sink", store: store, opts: opts(admin.WithAudit(nil)), assert: refused},
		{name: "page size default above maximum", store: store, opts: opts(admin.WithPageSize(600, 500)), assert: refused},
		{name: "nil identifier generator", store: store, opts: opts(admin.WithIDGenerator(nil)), assert: refused},
		{
			name: "identifier generator accepted", store: store,
			opts: func(t *testing.T) []admin.GroupsOption {
				return []admin.GroupsOption{admin.WithIDGenerator(fixedIDs(t, id.MustParse(groupID)))}
			},
			assert: accepted,
		},
		{
			name: "page sizes reach the list",
			store: func(t *testing.T) admin.GroupStore {
				s := NewMockGroupStore(gomock.NewController(t))
				s.EXPECT().ListGroups(gomock.Any(), admin.GroupQuery{Limit: 10}).Return(nil, nil)

				return s
			},
			opts: opts(admin.WithPageSize(10, 20)),
			assert: func(t *testing.T, g *admin.Groups, err error) {
				require.NoError(t, err)

				_, err = g.List(t.Context(), admin.GroupFilter{})
				require.NoError(t, err)

				_, err = g.List(t.Context(), admin.GroupFilter{PageSize: 21})
				assert.ErrorIs(t, err, admin.ErrInvalidInput)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var o []admin.GroupsOption
			if tc.opts != nil {
				o = tc.opts(t)
			}

			g, err := admin.NewGroups(tc.store(t), o...)
			tc.assert(t, g, err)
		})
	}
}

// recordOutcome is what one call of a group or organization service did.
type recordOutcome struct {
	got    any
	err    error
	events []event.Event
	audit  []admin.Change
	logs   string
}

// noIDs is a generator that fails the test when it is called.
func noIDs(t *testing.T) id.Generator { return NewMockGenerator(gomock.NewController(t)) }

func TestGroups(t *testing.T) {
	t.Parallel()

	const (
		name    = "Suppliers"
		renamed = "Vendors"
	)

	stamp := testNow.Add(-time.Hour)
	stored := admin.Group{ID: groupID, Name: name, Version: 3, CreatedAt: stamp, UpdatedAt: stamp}
	written := stored
	written.Name, written.Version, written.UpdatedAt = renamed, 4, testNow
	resent := stored
	resent.Version, resent.UpdatedAt = 4, testNow
	newName, oldName, yes := renamed, name, true

	type testCase struct {
		name string
		// ctx replaces the administrator's context.
		ctx func(t *testing.T) context.Context
		// ids is the identifier generator; nil is one that must not be called.
		ids func(t *testing.T) id.Generator
		// audit, when set, is the audit sink's answer, and the sink is wired.
		audit  *error
		setup  func(store *MockGroupStore)
		call   func(ctx context.Context, g *admin.Groups) (any, error)
		assert func(t *testing.T, o recordOutcome)
	}

	noCall := func(*MockGroupStore) {}
	invalidNoWrite := func(t *testing.T, o recordOutcome) {
		require.ErrorIs(t, o.err, admin.ErrInvalidInput)
		assert.Empty(t, o.events)
	}
	create := func(gr admin.Group) func(ctx context.Context, g *admin.Groups) (any, error) {
		return func(ctx context.Context, g *admin.Groups) (any, error) { return g.Create(ctx, gr) }
	}
	update := func(id string, version int64, c admin.GroupChange) func(ctx context.Context, g *admin.Groups) (any, error) {
		return func(ctx context.Context, g *admin.Groups) (any, error) { return g.Update(ctx, id, version, c) }
	}
	list := func(f admin.GroupFilter) func(ctx context.Context, g *admin.Groups) (any, error) {
		return func(ctx context.Context, g *admin.Groups) (any, error) { return g.List(ctx, f) }
	}
	get := func(id string) func(ctx context.Context, g *admin.Groups) (any, error) {
		return func(ctx context.Context, g *admin.Groups) (any, error) { return g.Get(ctx, id) }
	}
	del := func(id string, version int64) func(ctx context.Context, g *admin.Groups) (any, error) {
		return func(ctx context.Context, g *admin.Groups) (any, error) { return nil, g.Delete(ctx, id, version) }
	}
	auditFails := errors.New("audit store refused " + renamed)
	tooLong := strings.Repeat("x", admin.MaxTextBytes+1)

	cases := []testCase{
		{
			name: "create with a generated identifier",
			ids:  func(t *testing.T) id.Generator { return fixedIDs(t, id.MustParse(groupID)) },
			setup: func(s *MockGroupStore) {
				s.EXPECT().CreateGroup(gomock.Any(), admin.Group{ID: groupID, Name: name}).
					Return(admin.Group{ID: groupID, Name: name, Version: 1}, nil)
			},
			call: create(admin.Group{Name: name}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				assert.Equal(t, admin.Group{ID: groupID, Name: name, Version: 1}, o.got)
				require.Len(t, o.events, 1)
				assert.Equal(t, event.Event{
					Name: event.GroupCreated, At: testNow, Outcome: event.OutcomeSuccess,
					Actor: "admin-1", Target: groupID, Changed: []string{"name"},
				}, o.events[0])
			},
		},
		{
			name: "create with a given identifier calls no generator, and ignores version and times",
			setup: func(s *MockGroupStore) {
				s.EXPECT().CreateGroup(gomock.Any(), admin.Group{ID: "acme-1", Name: name, Internal: true}).
					Return(admin.Group{ID: "acme-1", Name: name, Internal: true, Version: 1}, nil)
			},
			call: create(admin.Group{ID: "acme-1", Name: name, Internal: true, Version: 9, CreatedAt: stamp, UpdatedAt: stamp}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				require.Len(t, o.events, 1)
				assert.Equal(t, "acme-1", o.events[0].Target)
				assert.Equal(t, []string{"name", "internal"}, o.events[0].Changed)
			},
		},
		{
			name: "generator error writes nothing",
			ids: func(t *testing.T) id.Generator {
				g := NewMockGenerator(gomock.NewController(t))
				g.EXPECT().NewID().Return(id.Nil, errStorage)

				return g
			},
			setup: noCall, call: create(admin.Group{Name: name}),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, errStorage)
				assert.Empty(t, o.events)
			},
		},
		{
			name:  "generator answering the zero identifier writes nothing",
			ids:   func(t *testing.T) id.Generator { return fixedIDs(t, id.Nil) },
			setup: noCall, call: create(admin.Group{Name: name}),
			assert: func(t *testing.T, o recordOutcome) {
				require.Error(t, o.err)
				assert.Empty(t, o.events)
			},
		},
		{name: "blank name", setup: noCall, call: create(admin.Group{Name: "  "}), assert: invalidNoWrite},
		{name: "name too long", setup: noCall, call: create(admin.Group{Name: tooLong}), assert: invalidNoWrite},
		{name: "name with NUL", setup: noCall, call: create(admin.Group{Name: "a\x00b"}), assert: invalidNoWrite},
		{name: "given identifier too long", setup: noCall, call: create(admin.Group{ID: tooLong, Name: name}), assert: invalidNoWrite},
		{name: "given identifier with NUL", setup: noCall, call: create(admin.Group{ID: "a\x00b", Name: name}), assert: invalidNoWrite},
		{
			name: "identifier the store cannot represent",
			setup: func(s *MockGroupStore) {
				s.EXPECT().CreateGroup(gomock.Any(), gomock.Any()).Return(admin.Group{}, fmt.Errorf("store: %w", admin.ErrInvalidInput))
			},
			call: create(admin.Group{ID: "acme-1", Name: name}), assert: invalidNoWrite,
		},
		{
			name: "identifier taken",
			setup: func(s *MockGroupStore) {
				s.EXPECT().CreateGroup(gomock.Any(), gomock.Any()).Return(admin.Group{}, admin.AlreadyExistsError{Field: admin.FieldID})
			},
			call: create(admin.Group{ID: groupID, Name: name}),
			assert: func(t *testing.T, o recordOutcome) {
				var ae admin.AlreadyExistsError
				require.ErrorAs(t, o.err, &ae)
				assert.Equal(t, admin.FieldID, ae.Field)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "create without an actor", ctx: func(t *testing.T) context.Context { return t.Context() },
			setup: noCall, call: create(admin.Group{Name: name}),
			assert: func(t *testing.T, o recordOutcome) { require.ErrorIs(t, o.err, admin.ErrNoActor) },
		},
		{
			name: "update without an actor", ctx: func(t *testing.T) context.Context { return t.Context() },
			setup: noCall, call: update(groupID, 3, admin.GroupChange{Name: &newName}),
			assert: func(t *testing.T, o recordOutcome) { require.ErrorIs(t, o.err, admin.ErrNoActor) },
		},
		{
			name: "delete without an actor", ctx: func(t *testing.T) context.Context { return t.Context() },
			setup: noCall, call: del(groupID, 3),
			assert: func(t *testing.T, o recordOutcome) { require.ErrorIs(t, o.err, admin.ErrNoActor) },
		},
		{name: "empty change", setup: noCall, call: update(groupID, 3, admin.GroupChange{}), assert: invalidNoWrite},
		{name: "update to a blank name", setup: noCall, call: update(groupID, 3, admin.GroupChange{Name: new(" ")}), assert: invalidNoWrite},
		{name: "update with version zero", setup: noCall, call: update(groupID, 0, admin.GroupChange{Name: &newName}), assert: invalidNoWrite},
		{name: "update an empty identifier", setup: noCall, call: update("", 3, admin.GroupChange{Name: &newName}), assert: invalidNoWrite},
		{name: "delete with version zero", setup: noCall, call: del(groupID, 0), assert: invalidNoWrite},
		{name: "delete an identifier with NUL", setup: noCall, call: del("a\x00b", 3), assert: invalidNoWrite},
		{
			name: "rename names the field, not the value",
			setup: func(s *MockGroupStore) {
				s.EXPECT().UpdateGroup(gomock.Any(), groupID, int64(3), admin.GroupChange{Name: &newName}).Return(written, stored, nil)
			},
			call: update(groupID, 3, admin.GroupChange{Name: &newName}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				assert.Equal(t, written, o.got)
				require.Len(t, o.events, 1)
				assert.Equal(t, event.Event{
					Name: event.GroupUpdated, At: testNow, Outcome: event.OutcomeSuccess,
					Actor: "admin-1", Target: groupID, Changed: []string{"name"},
				}, o.events[0])
			},
		},
		{
			name: "re-sent values are a write whose event names no field",
			setup: func(s *MockGroupStore) {
				s.EXPECT().UpdateGroup(gomock.Any(), groupID, int64(3), gomock.Any()).Return(resent, stored, nil)
			},
			call: update(groupID, 3, admin.GroupChange{Name: &oldName, Internal: new(false)}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				assert.Equal(t, int64(4), o.got.(admin.Group).Version)
				require.Len(t, o.events, 1)
				assert.Equal(t, event.GroupUpdated, o.events[0].Name)
				assert.Empty(t, o.events[0].Changed)
			},
		},
		{
			name: "only the field whose value changed is named",
			setup: func(s *MockGroupStore) {
				after := resent
				after.Internal = true
				s.EXPECT().UpdateGroup(gomock.Any(), groupID, int64(3), gomock.Any()).Return(after, stored, nil)
			},
			call: update(groupID, 3, admin.GroupChange{Name: &oldName, Internal: &yes}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				require.Len(t, o.events, 1)
				assert.Equal(t, []string{"internal"}, o.events[0].Changed)
			},
		},
		{
			name: "stale update",
			setup: func(s *MockGroupStore) {
				s.EXPECT().UpdateGroup(gomock.Any(), groupID, int64(2), gomock.Any()).
					Return(admin.Group{}, admin.Group{}, admin.ErrStaleUpdate)
			},
			call: update(groupID, 2, admin.GroupChange{Name: &newName}),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, admin.ErrStaleUpdate)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "stale delete",
			setup: func(s *MockGroupStore) {
				s.EXPECT().DeleteGroup(gomock.Any(), groupID, int64(2)).Return(admin.ErrStaleUpdate)
			},
			call: del(groupID, 2),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, admin.ErrStaleUpdate)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "still assigned delete",
			setup: func(s *MockGroupStore) {
				s.EXPECT().DeleteGroup(gomock.Any(), groupID, int64(3)).Return(admin.ErrStillAssigned)
			},
			call: del(groupID, 3),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, admin.ErrStillAssigned)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "delete reports the group with no field",
			setup: func(s *MockGroupStore) {
				s.EXPECT().DeleteGroup(gomock.Any(), groupID, int64(3)).Return(nil)
			},
			call: del(groupID, 3),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				require.Len(t, o.events, 1)
				assert.Equal(t, event.Event{
					Name: event.GroupDeleted, At: testNow, Outcome: event.OutcomeSuccess, Actor: "admin-1", Target: groupID,
				}, o.events[0])
			},
		},
		{
			name:  "audit receives before and after of an update",
			audit: new(error(nil)),
			setup: func(s *MockGroupStore) {
				s.EXPECT().GetGroup(gomock.Any(), groupID).Return(stored, nil)
				s.EXPECT().UpdateGroup(gomock.Any(), groupID, int64(3), gomock.Any()).Return(written, stored, nil)
			},
			call: update(groupID, 3, admin.GroupChange{Name: &newName}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				require.Len(t, o.audit, 1)
				assert.Equal(t, admin.Change{
					Actor: "admin-1", Action: event.GroupUpdated, Target: groupID, Before: stored, After: written,
				}, o.audit[0])
			},
		},
		{
			name:  "audit read at another version is stale before the write",
			audit: new(error(nil)),
			setup: func(s *MockGroupStore) {
				s.EXPECT().GetGroup(gomock.Any(), groupID).Return(stored, nil)
			},
			call: del(groupID, 2),
			assert: func(t *testing.T, o recordOutcome) {
				require.ErrorIs(t, o.err, admin.ErrStaleUpdate)
				assert.Empty(t, o.events)
				assert.Empty(t, o.audit)
			},
		},
		{
			name:  "audit receives the deleted group",
			audit: new(error(nil)),
			setup: func(s *MockGroupStore) {
				s.EXPECT().GetGroup(gomock.Any(), groupID).Return(stored, nil)
				s.EXPECT().DeleteGroup(gomock.Any(), groupID, int64(3)).Return(nil)
			},
			call: del(groupID, 3),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				require.Len(t, o.audit, 1)
				assert.Equal(t, admin.Change{
					Actor: "admin-1", Action: event.GroupDeleted, Target: groupID, Before: stored,
				}, o.audit[0])
			},
		},
		{
			name:  "audit failure is logged and the change kept",
			audit: &auditFails,
			ids:   func(t *testing.T) id.Generator { return fixedIDs(t, id.MustParse(groupID)) },
			setup: func(s *MockGroupStore) {
				s.EXPECT().CreateGroup(gomock.Any(), gomock.Any()).Return(admin.Group{ID: groupID, Name: renamed, Version: 1}, nil)
			},
			call: create(admin.Group{Name: renamed}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				assert.Equal(t, int64(1), o.got.(admin.Group).Version)
				require.Len(t, o.events, 1)
				require.Len(t, o.audit, 1)
				assert.Equal(t, admin.Change{
					Actor: "admin-1", Action: event.GroupCreated, Target: groupID,
					After: admin.Group{ID: groupID, Name: renamed, Version: 1},
				}, o.audit[0])
				assert.Contains(t, o.logs, `"action":"scrty_group_created"`)
				assert.Contains(t, o.logs, `"target":"`+groupID+`"`)
				assert.NotContains(t, o.logs, renamed)
			},
		},
		{
			name: "list passes the search and continues by a group cursor",
			setup: func(s *MockGroupStore) {
				s.EXPECT().ListGroups(gomock.Any(), admin.GroupQuery{Search: "a_b", Limit: 1}).
					Return([]admin.Group{{ID: groupID, Name: "A_b"}, {ID: "extra", Name: "z"}}, nil)
			},
			call: list(admin.GroupFilter{Search: "a_b", PageSize: 1}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				page := o.got.(admin.GroupPage)
				assert.Equal(t, []admin.Group{{ID: groupID, Name: "A_b"}}, page.Groups)
				assert.Equal(t, groupCursor('g', "A_b", groupID), page.Next)
			},
		},
		{
			name: "a group cursor reaches the store as the last pair",
			setup: func(s *MockGroupStore) {
				s.EXPECT().ListGroups(gomock.Any(), admin.GroupQuery{AfterName: "A_b", AfterID: groupID, Limit: 50}).Return(nil, nil)
			},
			call: list(admin.GroupFilter{Cursor: groupCursor('g', "A_b", groupID)}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				assert.Empty(t, o.got.(admin.GroupPage).Next)
			},
		},
		{
			name: "a group with an empty name still continues the list",
			setup: func(s *MockGroupStore) {
				s.EXPECT().ListGroups(gomock.Any(), admin.GroupQuery{Limit: 1}).Return([]admin.Group{{ID: groupID}}, nil)
			},
			call: list(admin.GroupFilter{PageSize: 1}),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				assert.Equal(t, groupCursor('g', "", groupID), o.got.(admin.GroupPage).Next)
			},
		},
		{name: "search above the bound", setup: noCall, call: list(admin.GroupFilter{Search: strings.Repeat("s", admin.MaxSearchBytes+1)}), assert: invalidNoWrite},
		{name: "search with NUL", setup: noCall, call: list(admin.GroupFilter{Search: "a\x00"}), assert: invalidNoWrite},
		{name: "page size above the bound", setup: noCall, call: list(admin.GroupFilter{PageSize: admin.DefaultMaxPageSize + 1}), assert: invalidNoWrite},
		{name: "negative page size", setup: noCall, call: list(admin.GroupFilter{PageSize: -1}), assert: invalidNoWrite},
		{name: "cursor of an organization list", setup: noCall, call: list(admin.GroupFilter{Cursor: groupCursor('o', "Acme", orgID)}), assert: invalidNoWrite},
		{name: "cursor of a user list", setup: noCall, call: list(admin.GroupFilter{Cursor: cursorOf(1, "ada", groupID)}), assert: invalidNoWrite},
		{name: "cursor that does not decode", setup: noCall, call: list(admin.GroupFilter{Cursor: "%%%"}), assert: invalidNoWrite},
		{name: "cursor with an empty identifier", setup: noCall, call: list(admin.GroupFilter{Cursor: groupCursor('g', "A", "")}), assert: invalidNoWrite},
		{
			name:  "read",
			setup: func(s *MockGroupStore) { s.EXPECT().GetGroup(gomock.Any(), groupID).Return(stored, nil) },
			call:  get(groupID),
			assert: func(t *testing.T, o recordOutcome) {
				require.NoError(t, o.err)
				assert.Equal(t, stored, o.got)
			},
		},
		{
			name: "read an unknown identifier",
			setup: func(s *MockGroupStore) {
				s.EXPECT().GetGroup(gomock.Any(), groupID).Return(admin.Group{}, admin.ErrNotFound)
			},
			call:   get(groupID),
			assert: func(t *testing.T, o recordOutcome) { require.ErrorIs(t, o.err, admin.ErrNotFound) },
		},
		{name: "read an empty identifier", setup: noCall, call: get(""), assert: invalidNoWrite},
		{name: "read an identifier above the bound", setup: noCall, call: get(tooLong), assert: invalidNoWrite},
		{
			name: "storage failure matches no reason",
			setup: func(s *MockGroupStore) {
				s.EXPECT().UpdateGroup(gomock.Any(), groupID, int64(3), gomock.Any()).Return(admin.Group{}, admin.Group{}, errStorage)
			},
			call: update(groupID, 3, admin.GroupChange{Name: &newName}),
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

			store := NewMockGroupStore(gomock.NewController(t))
			tc.setup(store)

			gen := noIDs(t)
			if tc.ids != nil {
				gen = tc.ids(t)
			}

			events := &eventRecorder{}
			audit := &auditRecorder{}
			logs := &syncBuffer{}
			opts := []admin.GroupsOption{
				admin.WithEventSink(events.sink), admin.WithClock(fixedClock()), admin.WithIDGenerator(gen),
				admin.WithLogger(slog.New(slog.NewJSONHandler(logs, nil))),
			}

			if tc.audit != nil {
				audit.err = *tc.audit
				opts = append(opts, admin.WithAudit(audit.sink))
			}

			g, err := admin.NewGroups(store, opts...)
			require.NoError(t, err)

			ctx := actorCtx(t)
			if tc.ctx != nil {
				ctx = tc.ctx(t)
			}

			got, err := tc.call(ctx, g)
			tc.assert(t, recordOutcome{got: got, err: err, events: events.all(), audit: audit.all(), logs: logs.String()})
		})
	}
}
