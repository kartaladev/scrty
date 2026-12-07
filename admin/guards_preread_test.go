package admin_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// Stores that implement every optional port, built from the generated doubles.
type (
	guardedRoleStore struct {
		admin.RoleStore
		admin.GuardReporter
		admin.TargetChecker
	}
	guardedAssignmentStore struct {
		admin.AssignmentStore
		admin.GuardReporter
		admin.TargetChecker
	}
	guardedGrantStore struct {
		admin.GrantStore
		admin.GuardReporter
		admin.TargetChecker
	}
	guardedGroupStore struct {
		admin.GroupStore
		admin.GuardReporter
		admin.TargetChecker
	}
	guardedOrganizationStore struct {
		admin.OrganizationStore
		admin.GuardReporter
		admin.TargetChecker
	}
	guardedImportStore struct {
		admin.ImportStore
		admin.GuardReporter
		admin.TargetChecker
	}
)

// preRead is one guarded pre-read case's doubles: every store port the
// services take, the target check, and recorders for what a call reports.
// A double with no expectation set fails the case if it is called, so a
// case that sets none on a store proves the store was never read.
type preRead struct {
	checker *MockTargetChecker
	users   *MockUserStore
	roles   *MockRoleStore
	grants  *MockGrantStore
	assigns *MockAssignmentStore
	groups  *MockGroupStore
	orgs    *MockOrganizationStore

	reporter admin.GuardReporter
	events   *eventRecorder
	audit    *auditRecorder
	// noAudit builds the services without an audit sink.
	noAudit bool
}

func (p *preRead) opts() []admin.Option {
	o := []admin.Option{admin.WithEventSink(p.events.sink), admin.WithLogger(discardLogger())}
	if !p.noAudit {
		o = append(o, admin.WithAudit(p.audit.sink))
	}

	return o
}

func (p *preRead) usersService(t *testing.T) *admin.Users {
	t.Helper()

	var opts []admin.UsersOption
	for _, o := range p.opts() {
		opts = append(opts, o)
	}

	return newUsers(t, guardedUserStore{p.users, p.reporter, p.checker}, opts...)
}

func (p *preRead) rolesService(t *testing.T) *admin.Roles {
	t.Helper()

	var opts []admin.RolesOption
	for _, o := range p.opts() {
		opts = append(opts, o)
	}
	s, err := admin.NewRoles(guardedRoleStore{p.roles, p.reporter, p.checker}, opts...)
	require.NoError(t, err)

	return s
}

func (p *preRead) grantsService(t *testing.T) *admin.Grants {
	t.Helper()

	var opts []admin.GrantsOption
	for _, o := range p.opts() {
		opts = append(opts, o)
	}
	s, err := admin.NewGrants(guardedGrantStore{p.grants, p.reporter, p.checker}, crmCatalogue(t), opts...)
	require.NoError(t, err)

	return s
}

func (p *preRead) assignmentsService(t *testing.T) *admin.Assignments {
	t.Helper()

	var opts []admin.AssignmentsOption
	for _, o := range p.opts() {
		opts = append(opts, o)
	}
	s, err := admin.NewAssignments(guardedAssignmentStore{p.assigns, p.reporter, p.checker}, opts...)
	require.NoError(t, err)

	return s
}

func (p *preRead) groupsService(t *testing.T) *admin.Groups {
	t.Helper()

	var opts []admin.GroupsOption
	for _, o := range p.opts() {
		opts = append(opts, o)
	}
	s, err := admin.NewGroups(guardedGroupStore{p.groups, p.reporter, p.checker}, opts...)
	require.NoError(t, err)

	return s
}

func (p *preRead) organizationsService(t *testing.T) *admin.Organizations {
	t.Helper()

	var opts []admin.OrganizationsOption
	for _, o := range p.opts() {
		opts = append(opts, o)
	}
	s, err := admin.NewOrganizations(guardedOrganizationStore{p.orgs, p.reporter, p.checker}, opts...)
	require.NoError(t, err)

	return s
}

// TestServicesGuardPreRead pins that, under the write guards, a service call
// that reads its target before writing (a rename, or any call with an audit
// sink) asks the store's target check first: CheckTarget for a user target,
// CheckActor for a role, its grants, a group or an organization. A refusal
// returns the check's error unchanged, before the read, so a non-super actor
// learns only that, and a super actor on themselves gets self whatever the
// version; nothing is written and nothing is reported.
func TestServicesGuardPreRead(t *testing.T) {
	t.Parallel()

	superActor := admin.EscalationError{Rule: admin.RuleSuperActor}
	self := admin.EscalationError{Rule: admin.RuleSelf}
	on := admin.GuardReport{Enabled: true}

	const (
		unknown = identity.UserID("nobody")
		stale   = int64(3) // adaActive is at version 4
	)

	refusedAs := func(rule admin.EscalationRule) func(t *testing.T, err error, p *preRead) {
		return func(t *testing.T, err error, p *preRead) {
			t.Helper()
			var ee admin.EscalationError
			require.ErrorAs(t, err, &ee)
			assert.Equal(t, rule, ee.Rule)
			assert.NotErrorIs(t, err, admin.ErrStaleUpdate)
			assert.NotErrorIs(t, err, admin.ErrNotFound)
			assert.Empty(t, p.events.all(), "a guarded refusal emits no event")
			assert.Empty(t, p.audit.all(), "a guarded refusal records no audit entry")
		}
	}

	type testCase struct {
		name    string
		report  admin.GuardReport
		noAudit bool
		// actor is the principal's id; empty means root.
		actor identity.UserID
		// ctx, when set, replaces the principal's context.
		ctx    func(t *testing.T) context.Context
		expect func(p *preRead)
		call   func(ctx context.Context, t *testing.T, p *preRead) error
		assert func(t *testing.T, err error, p *preRead)
	}

	deactivate := func(user identity.UserID, version int64) func(ctx context.Context, t *testing.T, p *preRead) error {
		return func(ctx context.Context, t *testing.T, p *preRead) error {
			_, err := p.usersService(t).Deactivate(ctx, user, version)
			return err
		}
	}
	updateRole := func(ctx context.Context, t *testing.T, p *preRead) error {
		_, err := p.rolesService(t).Update(ctx, "sales", 2, admin.RoleChange{Description: new("d")})
		return err
	}

	cases := []testCase{
		{
			name:   "audited deactivation of an unknown id by a non-super actor: super-actor, user never read",
			report: on, actor: "alice",
			expect: func(p *preRead) { p.checker.EXPECT().CheckTarget(gomock.Any(), unknown).Return(superActor) },
			call:   deactivate(unknown, 1), assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name:   "audited deactivation at a stale version by a non-super actor: super-actor, user never read",
			report: on, actor: "alice",
			expect: func(p *preRead) { p.checker.EXPECT().CheckTarget(gomock.Any(), ada).Return(superActor) },
			call:   deactivate(ada, stale), assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name:   "audited deactivation of themselves at a stale version by a super actor: self",
			report: on,
			expect: func(p *preRead) { p.checker.EXPECT().CheckTarget(gomock.Any(), root).Return(self) },
			call:   deactivate(root, stale), assert: refusedAs(admin.RuleSelf),
		},
		{
			name:   "a super actor renaming themselves at a stale version, no audit sink: self",
			report: on, noAudit: true,
			expect: func(p *preRead) { p.checker.EXPECT().CheckTarget(gomock.Any(), root).Return(self) },
			call: func(ctx context.Context, t *testing.T, p *preRead) error {
				_, err := p.usersService(t).Update(ctx, root, stale, admin.UserChange{Username: new("boss")})
				return err
			},
			assert: refusedAs(admin.RuleSelf),
		},
		{
			name:   "audited profile update by a non-super actor: super-actor",
			report: on, actor: "alice",
			expect: func(p *preRead) { p.checker.EXPECT().CheckTarget(gomock.Any(), ada).Return(superActor) },
			call: func(ctx context.Context, t *testing.T, p *preRead) error {
				_, err := p.usersService(t).Update(ctx, ada, stale, admin.UserChange{Name: new("Ada L")})
				return err
			},
			assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name:   "audited deletion by a non-super actor: super-actor",
			report: on, actor: "alice",
			expect: func(p *preRead) { p.checker.EXPECT().CheckTarget(gomock.Any(), unknown).Return(superActor) },
			call: func(ctx context.Context, t *testing.T, p *preRead) error {
				return p.usersService(t).Delete(ctx, unknown, 1)
			},
			assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name:   "a storage error from the check stops before the read",
			report: on,
			expect: func(p *preRead) {
				p.checker.EXPECT().CheckTarget(gomock.Any(), ada).Return(errors.New("connection reset"))
			},
			call: deactivate(ada, 4),
			assert: func(t *testing.T, err error, p *preRead) {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "connection reset")
				assert.Empty(t, p.events.all())
			},
		},
		{
			name:   "a storage error from the check on a rename names the operation",
			report: on, noAudit: true,
			expect: func(p *preRead) {
				p.checker.EXPECT().CheckTarget(gomock.Any(), ada).Return(errors.New("connection reset"))
			},
			call: func(ctx context.Context, t *testing.T, p *preRead) error {
				_, err := p.usersService(t).Update(ctx, ada, 4, admin.UserChange{Username: new("ada2")})
				return err
			},
			assert: func(t *testing.T, err error, p *preRead) {
				assert.EqualError(t, err, "admin: update user: connection reset")
				assert.Empty(t, p.events.all())
			},
		},
		{
			name:   "an allowed audited deactivation checks, then reads, then writes",
			report: on,
			expect: func(p *preRead) {
				gomock.InOrder(
					p.checker.EXPECT().CheckTarget(gomock.Any(), ada).Return(nil),
					p.users.EXPECT().GetUser(gomock.Any(), ada).Return(adaActive, nil),
					p.users.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(adaInactive, true, nil),
				)
			},
			call: deactivate(ada, 4),
			assert: func(t *testing.T, err error, p *preRead) {
				require.NoError(t, err)
				assert.Len(t, p.audit.all(), 1)
			},
		},
		{
			name:   "an allowed audited deactivation at a stale version is stale-update from the read",
			report: on,
			expect: func(p *preRead) {
				gomock.InOrder(
					p.checker.EXPECT().CheckTarget(gomock.Any(), ada).Return(nil),
					p.users.EXPECT().GetUser(gomock.Any(), ada).Return(adaActive, nil),
				)
			},
			call:   deactivate(ada, stale),
			assert: func(t *testing.T, err error, _ *preRead) { assert.ErrorIs(t, err, admin.ErrStaleUpdate) },
		},
		{
			name:   "guards off: the check is not asked, the read runs",
			report: admin.GuardReport{},
			expect: func(p *preRead) {
				p.users.EXPECT().GetUser(gomock.Any(), ada).Return(adaActive, nil)
				p.users.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(adaInactive, true, nil)
			},
			call:   deactivate(ada, 4),
			assert: func(t *testing.T, err error, _ *preRead) { assert.NoError(t, err) },
		},
		{
			name:   "no pre-read: the check is not asked, the store judges alone",
			report: on, noAudit: true,
			expect: func(p *preRead) {
				p.users.EXPECT().SetActive(gomock.Any(), ada, int64(4), false).Return(adaInactive, true, nil)
			},
			call:   deactivate(ada, 4),
			assert: func(t *testing.T, err error, _ *preRead) { assert.NoError(t, err) },
		},
		{
			name:   "audited role update by a non-super actor: super-actor, role never read",
			report: on, actor: "alice",
			expect: func(p *preRead) { p.checker.EXPECT().CheckActor(gomock.Any()).Return(superActor) },
			call:   updateRole, assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name:   "audited role deletion by a non-super actor: super-actor",
			report: on, actor: "alice",
			expect: func(p *preRead) { p.checker.EXPECT().CheckActor(gomock.Any()).Return(superActor) },
			call: func(ctx context.Context, t *testing.T, p *preRead) error {
				return p.rolesService(t).Delete(ctx, "sales", 2, true)
			},
			assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name:   "an allowed audited role update checks the actor, then reads, then writes",
			report: on,
			expect: func(p *preRead) {
				gomock.InOrder(
					p.checker.EXPECT().CheckActor(gomock.Any()).Return(nil),
					p.roles.EXPECT().GetRole(gomock.Any(), "sales").Return(admin.Role{Name: "sales", Version: 2}, nil),
					p.roles.EXPECT().UpdateRole(gomock.Any(), "sales", int64(2), gomock.Any()).
						Return(admin.Role{Name: "sales", Description: "d", Version: 3}, nil),
				)
			},
			call: updateRole,
			assert: func(t *testing.T, err error, p *preRead) {
				require.NoError(t, err)
				assert.Len(t, p.audit.all(), 1)
			},
		},
		{
			name:   "no actor: refused before the actor check is asked",
			report: on, ctx: func(t *testing.T) context.Context { return t.Context() },
			call: updateRole,
			assert: func(t *testing.T, err error, p *preRead) {
				assert.ErrorIs(t, err, admin.ErrNoActor)
				assert.Empty(t, p.events.all())
			},
		},
		{
			name:   "a system actor the actor check passes reaches the read and the write",
			report: on, ctx: func(t *testing.T) context.Context { return admin.WithSystemActor(t.Context(), "sync") },
			expect: func(p *preRead) {
				gomock.InOrder(
					p.checker.EXPECT().CheckActor(gomock.Any()).Return(nil),
					p.roles.EXPECT().GetRole(gomock.Any(), "sales").Return(admin.Role{Name: "sales", Version: 2}, nil),
					p.roles.EXPECT().UpdateRole(gomock.Any(), "sales", int64(2), gomock.Any()).
						Return(admin.Role{Name: "sales", Description: "d", Version: 3}, nil),
				)
			},
			call:   updateRole,
			assert: func(t *testing.T, err error, _ *preRead) { assert.NoError(t, err) },
		},
		{
			name:   "guards off: a role update with an audit sink does not ask the actor check",
			report: admin.GuardReport{},
			expect: func(p *preRead) {
				p.roles.EXPECT().GetRole(gomock.Any(), "sales").Return(admin.Role{Name: "sales", Version: 2}, nil)
				p.roles.EXPECT().UpdateRole(gomock.Any(), "sales", int64(2), gomock.Any()).
					Return(admin.Role{Name: "sales", Version: 3}, nil)
			},
			call:   updateRole,
			assert: func(t *testing.T, err error, _ *preRead) { assert.NoError(t, err) },
		},
		{
			name:   "audited grant replacement by a non-super actor: super-actor, grants never read",
			report: on, actor: "alice",
			expect: func(p *preRead) { p.checker.EXPECT().CheckActor(gomock.Any()).Return(superActor) },
			call: func(ctx context.Context, t *testing.T, p *preRead) error {
				_, err := p.grantsService(t).Replace(ctx, "sales", 2,
					admin.ResourceGrants{Group: "crm", Resource: "lead"})
				return err
			},
			assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name:   "audited assignment of themselves by a super actor at a stale version: self",
			report: on,
			expect: func(p *preRead) { p.checker.EXPECT().CheckTarget(gomock.Any(), root).Return(self) },
			call: func(ctx context.Context, t *testing.T, p *preRead) error {
				_, err := p.assignmentsService(t).Add(ctx, root, stale, admin.Assignment{Role: "sales"})
				return err
			},
			assert: refusedAs(admin.RuleSelf),
		},
		{
			name:   "audited group deletion by a non-super actor: super-actor, group never read",
			report: on, actor: "alice",
			expect: func(p *preRead) { p.checker.EXPECT().CheckActor(gomock.Any()).Return(superActor) },
			call: func(ctx context.Context, t *testing.T, p *preRead) error {
				return p.groupsService(t).Delete(ctx, groupID, 1)
			},
			assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name:   "audited organization deletion by a non-super actor: super-actor, organization never read",
			report: on, actor: "alice",
			expect: func(p *preRead) { p.checker.EXPECT().CheckActor(gomock.Any()).Return(superActor) },
			call: func(ctx context.Context, t *testing.T, p *preRead) error {
				return p.organizationsService(t).Delete(ctx, orgID, 1)
			},
			assert: refusedAs(admin.RuleSuperActor),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			p := &preRead{
				checker: NewMockTargetChecker(ctrl),
				users:   NewMockUserStore(ctrl),
				roles:   NewMockRoleStore(ctrl),
				grants:  NewMockGrantStore(ctrl),
				assigns: NewMockAssignmentStore(ctrl),
				groups:  NewMockGroupStore(ctrl),
				orgs:    NewMockOrganizationStore(ctrl),

				reporter: reporterOf(t, tc.report),
				events:   &eventRecorder{},
				audit:    &auditRecorder{},
				noAudit:  tc.noAudit,
			}
			if tc.expect != nil {
				tc.expect(p)
			}

			actor := tc.actor
			if actor == "" {
				actor = root
			}

			ctx := principalCtx(t, actor)
			if tc.ctx != nil {
				ctx = tc.ctx(t)
			}

			tc.assert(t, tc.call(ctx, t, p), p)
		})
	}
}
