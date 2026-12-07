package admin_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/identity"
)

func TestErrEscalation(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		err    error
		assert func(t *testing.T, err error)
	}

	others := []error{admin.ErrConfig, admin.ErrNotFound, admin.ErrAlreadyExists, admin.ErrStillAssigned,
		admin.ErrStaleUpdate, admin.ErrUnknownPrivilege, admin.ErrInvalidInput, admin.ErrNoActor,
		admin.ErrSessionsNotRevoked}

	cases := []testCase{
		{name: "super-actor matches escalation", err: admin.EscalationError{Rule: admin.RuleSuperActor},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrEscalation) }},
		{name: "self matches escalation", err: admin.EscalationError{Rule: admin.RuleSelf},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrEscalation) }},
		{name: "escalation matches no other reason", err: admin.EscalationError{Rule: admin.RuleSelf},
			assert: func(t *testing.T, err error) {
				for _, other := range append(others, admin.ErrLastHolder) {
					assert.NotErrorIs(t, err, other)
				}
			}},
		{name: "escalation text names the rule only", err: admin.EscalationError{Rule: admin.RuleSuperActor},
			assert: func(t *testing.T, err error) {
				assert.Equal(t, admin.ErrEscalation.Error()+": super-actor", err.Error())
				assert.Contains(t, admin.ErrEscalation.Error(), "exceeds what the actor may do")
			}},
		{name: "rule reachable through errors.As", err: errors.Join(errors.New("x"), admin.EscalationError{Rule: admin.RuleSelf}),
			assert: func(t *testing.T, err error) {
				var ee admin.EscalationError
				require.ErrorAs(t, err, &ee)
				assert.Equal(t, admin.RuleSelf, ee.Rule)
			}},
		{name: "rule constants", err: nil,
			assert: func(t *testing.T, _ error) {
				assert.Equal(t, "super-actor", admin.RuleSuperActor)
				assert.Equal(t, "self", admin.RuleSelf)
			}},
		{name: "ErrEscalation is not the last-holder reason", err: admin.ErrEscalation,
			assert: func(t *testing.T, err error) { assert.NotErrorIs(t, err, admin.ErrLastHolder) }},
		{name: "last super holder matches last-holder only", err: admin.LastSuperHolderError(),
			assert: func(t *testing.T, err error) {
				assert.ErrorIs(t, err, admin.ErrLastHolder)
				assert.NotErrorIs(t, err, admin.ErrEscalation)
				for _, other := range others {
					assert.NotErrorIs(t, err, other)
				}
				assert.EqualError(t, err, "admin: the change would remove the last super-role holder")
			}},
		{name: "last-holder does not match escalation", err: admin.LastHolderError(admin.ProtectedPrivilege{}),
			assert: func(t *testing.T, err error) { assert.NotErrorIs(t, err, admin.ErrEscalation) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, tc.err)
		})
	}
}

func TestIsSystemActor(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		ctx    func(t *testing.T) context.Context
		assert func(t *testing.T, got bool)
	}

	system := func(ctx context.Context) context.Context { return admin.WithSystemActor(ctx, "sync") }
	isFalse := func(t *testing.T, got bool) { assert.False(t, got) }

	cases := []testCase{
		{name: "bare context", ctx: func(t *testing.T) context.Context { return t.Context() }, assert: isFalse},
		{name: "system actor only", ctx: func(t *testing.T) context.Context { return system(t.Context()) },
			assert: func(t *testing.T, got bool) { assert.True(t, got) }},
		{name: "principal with an id", ctx: func(t *testing.T) context.Context { return principalCtx(t, root) }, assert: isFalse},
		{name: "principal with an id and a system actor: principal wins",
			ctx: func(t *testing.T) context.Context { return system(principalCtx(t, root)) }, assert: isFalse},
		{name: "principal with an empty id and a system actor",
			ctx:    func(t *testing.T) context.Context { return system(principalCtx(t, "")) },
			assert: func(t *testing.T, got bool) { assert.True(t, got) }},
		{name: "blank system actor name is no actor",
			ctx:    func(t *testing.T) context.Context { return admin.WithSystemActor(t.Context(), "  ") },
			assert: isFalse},
		{name: "system actor name with a control character is no actor",
			ctx:    func(t *testing.T) context.Context { return admin.WithSystemActor(t.Context(), "a\x00b") },
			assert: isFalse},
		{name: "principal with a system-prefixed id is not a system actor",
			ctx:    func(t *testing.T) context.Context { return system(principalCtx(t, "system:x")) },
			assert: isFalse},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, admin.IsSystemActor(tc.ctx(t)))
		})
	}
}

// Stores that implement the optional ports, built from the generated doubles.
type (
	guardedUserStore struct {
		admin.UserStore
		admin.GuardReporter
		admin.TargetChecker
	}
	reportingUserStore struct {
		admin.UserStore
		admin.GuardReporter
	}
	reportingRoleStore struct {
		admin.RoleStore
		admin.GuardReporter
	}
	reportingAssignmentStore struct {
		admin.AssignmentStore
		admin.GuardReporter
	}
	reportingGrantStore struct {
		admin.GrantStore
		admin.GuardReporter
	}
	reportingGroupStore struct {
		admin.GroupStore
		admin.GuardReporter
	}
	reportingOrganizationStore struct {
		admin.OrganizationStore
		admin.GuardReporter
	}
	reportingImportStore struct {
		admin.ImportStore
		admin.GuardReporter
	}
)

func reporterOf(t *testing.T, report admin.GuardReport) *MockGuardReporter {
	t.Helper()

	r := NewMockGuardReporter(gomock.NewController(t))
	r.EXPECT().WriteGuards().Return(report).AnyTimes()

	return r
}

// switchableReporter is a GuardReporter whose answer a test changes after the
// service is built.
type switchableReporter struct {
	report atomic.Pointer[admin.GuardReport]
}

func (r *switchableReporter) set(report admin.GuardReport) { r.report.Store(&report) }

func (r *switchableReporter) WriteGuards() admin.GuardReport { return *r.report.Load() }

var superOnly = []admin.ProtectedPrivilege{{Group: "g", Resource: "r", Privilege: "p"}}

func TestServicesReportGuards(t *testing.T) {
	t.Parallel()

	ctrl := func(t *testing.T) *gomock.Controller { return gomock.NewController(t) }

	// One builder per service: a plain store (no port) when r is nil; with r,
	// a store that also implements the target port when checker is set.
	type builder func(t *testing.T, r admin.GuardReporter, checker bool) (func() admin.GuardReport, error)

	services := map[string]builder{
		"roles": func(t *testing.T, r admin.GuardReporter, checker bool) (func() admin.GuardReport, error) {
			var st admin.RoleStore = NewMockRoleStore(ctrl(t))
			switch {
			case r != nil && checker:
				st = guardedRoleStore{st, r, NewMockTargetChecker(ctrl(t))}
			case r != nil:
				st = reportingRoleStore{st, r}
			}
			s, err := admin.NewRoles(st)
			if err != nil {
				return nil, err
			}
			return s.Guards, nil
		},
		"assignments": func(t *testing.T, r admin.GuardReporter, checker bool) (func() admin.GuardReport, error) {
			var st admin.AssignmentStore = NewMockAssignmentStore(ctrl(t))
			switch {
			case r != nil && checker:
				st = guardedAssignmentStore{st, r, NewMockTargetChecker(ctrl(t))}
			case r != nil:
				st = reportingAssignmentStore{st, r}
			}
			s, err := admin.NewAssignments(st)
			if err != nil {
				return nil, err
			}
			return s.Guards, nil
		},
		"grants": func(t *testing.T, r admin.GuardReporter, checker bool) (func() admin.GuardReport, error) {
			var st admin.GrantStore = NewMockGrantStore(ctrl(t))
			switch {
			case r != nil && checker:
				st = guardedGrantStore{st, r, NewMockTargetChecker(ctrl(t))}
			case r != nil:
				st = reportingGrantStore{st, r}
			}
			s, err := admin.NewGrants(st, crmCatalogue(t))
			if err != nil {
				return nil, err
			}
			return s.Guards, nil
		},
		"groups": func(t *testing.T, r admin.GuardReporter, checker bool) (func() admin.GuardReport, error) {
			var st admin.GroupStore = NewMockGroupStore(ctrl(t))
			switch {
			case r != nil && checker:
				st = guardedGroupStore{st, r, NewMockTargetChecker(ctrl(t))}
			case r != nil:
				st = reportingGroupStore{st, r}
			}
			s, err := admin.NewGroups(st)
			if err != nil {
				return nil, err
			}
			return s.Guards, nil
		},
		"organizations": func(t *testing.T, r admin.GuardReporter, checker bool) (func() admin.GuardReport, error) {
			var st admin.OrganizationStore = NewMockOrganizationStore(ctrl(t))
			switch {
			case r != nil && checker:
				st = guardedOrganizationStore{st, r, NewMockTargetChecker(ctrl(t))}
			case r != nil:
				st = reportingOrganizationStore{st, r}
			}
			s, err := admin.NewOrganizations(st)
			if err != nil {
				return nil, err
			}
			return s.Guards, nil
		},
		"importer": func(t *testing.T, r admin.GuardReporter, checker bool) (func() admin.GuardReport, error) {
			var st admin.ImportStore = NewMockImportStore(ctrl(t))
			switch {
			case r != nil && checker:
				st = guardedImportStore{st, r, NewMockTargetChecker(ctrl(t))}
			case r != nil:
				st = reportingImportStore{st, r}
			}
			s, err := admin.NewImporter(st, NewMockRecognizer(ctrl(t)))
			if err != nil {
				return nil, err
			}
			return s.Guards, nil
		},
		"users": func(t *testing.T, r admin.GuardReporter, checker bool) (func() admin.GuardReport, error) {
			var st admin.UserStore = NewMockUserStore(ctrl(t))
			switch {
			case r != nil && checker:
				st = guardedUserStore{st, r, NewMockTargetChecker(ctrl(t))}
			case r != nil:
				st = reportingUserStore{st, r}
			}
			s, err := admin.NewUsers(st)
			if err != nil {
				return nil, err
			}
			return s.Guards, nil
		},
	}

	on := admin.GuardReport{Enabled: true, Protected: superOnly}
	off := admin.GuardReport{}

	type scenario struct {
		name   string
		report *admin.GuardReport
		// noChecker builds the reporting store without the target port.
		noChecker bool
		assert    func(t *testing.T, got admin.GuardReport, err error)
	}

	scenarios := []scenario{
		{name: "reports on", report: &on, assert: func(t *testing.T, got admin.GuardReport, err error) {
			require.NoError(t, err)
			assert.Equal(t, on, got)
		}},
		{name: "reports on without the target port: ErrConfig", report: &on, noChecker: true,
			assert: func(t *testing.T, _ admin.GuardReport, err error) {
				require.ErrorIs(t, err, admin.ErrConfig)
				assert.Contains(t, err.Error(), "admin.TargetChecker")
			}},
		{name: "reports off", report: &off, assert: func(t *testing.T, got admin.GuardReport, err error) {
			require.NoError(t, err)
			assert.Equal(t, off, got)
		}},
		{name: "reports off without the target port: accepted", report: &off, noChecker: true,
			assert: func(t *testing.T, got admin.GuardReport, err error) {
				require.NoError(t, err)
				assert.Equal(t, off, got)
			}},
		{name: "store has no port: zero value", report: nil, assert: func(t *testing.T, got admin.GuardReport, err error) {
			require.NoError(t, err)
			assert.Equal(t, admin.GuardReport{}, got)
		}},
	}

	for svc, build := range services {
		for _, sc := range scenarios {
			t.Run(svc+"/"+sc.name, func(t *testing.T) {
				t.Parallel()

				var r admin.GuardReporter
				if sc.report != nil {
					rep := *sc.report
					rep.Protected = append([]admin.ProtectedPrivilege(nil), rep.Protected...)
					r = reporterOf(t, rep)
				}

				guards, err := build(t, r, !sc.noChecker)
				if err != nil {
					sc.assert(t, admin.GuardReport{}, err)
					return
				}
				sc.assert(t, guards(), nil)
			})
		}
	}

}

func TestServicesReportGuards_ProtectedIsACopy(t *testing.T) {
	t.Parallel()

	store := guardedUserStore{
		NewMockUserStore(gomock.NewController(t)),
		reporterOf(t, admin.GuardReport{Enabled: true, Protected: []admin.ProtectedPrivilege{{Group: "g", Resource: "r", Privilege: "p"}}}),
		NewMockTargetChecker(gomock.NewController(t)),
	}
	u := newUsers(t, store)

	first := u.Guards()
	require.Len(t, first.Protected, 1)
	first.Protected[0].Group = "mutated"

	assert.Equal(t, "g", u.Guards().Protected[0].Group)
}

func TestServicesReportGuards_ProtectedIsACopyOfTheStoresSlice(t *testing.T) {
	t.Parallel()

	shared := []admin.ProtectedPrivilege{{Group: "g", Resource: "r", Privilege: "p"}}
	st := guardedRoleStore{NewMockRoleStore(gomock.NewController(t)),
		reporterOf(t, admin.GuardReport{Enabled: true, Protected: shared}), NewMockTargetChecker(gomock.NewController(t))}
	roles, err := admin.NewRoles(st)
	require.NoError(t, err)

	got := roles.Guards()
	require.Len(t, got.Protected, 1)
	got.Protected[0].Group = "mutated"

	assert.Equal(t, "g", shared[0].Group, "the store's own slice is not aliased")
}

func TestServicesReportGuards_UsersGuardsOnWithoutTargetPort(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		store  func(t *testing.T) admin.UserStore
		assert func(t *testing.T, u *admin.Users, err error)
	}

	cases := []testCase{
		{name: "reports on without the target port: ErrConfig", store: func(t *testing.T) admin.UserStore {
			return reportingUserStore{NewMockUserStore(gomock.NewController(t)),
				reporterOf(t, admin.GuardReport{Enabled: true})}
		}, assert: func(t *testing.T, u *admin.Users, err error) {
			assert.ErrorIs(t, err, admin.ErrConfig)
			assert.Nil(t, u)
		}},
		{name: "reports off without the target port: accepted", store: func(t *testing.T) admin.UserStore {
			return reportingUserStore{NewMockUserStore(gomock.NewController(t)), reporterOf(t, admin.GuardReport{})}
		}, assert: func(t *testing.T, u *admin.Users, err error) {
			require.NoError(t, err)
			assert.NotNil(t, u)
		}},
		{name: "reports on with the target port", store: func(t *testing.T) admin.UserStore {
			return guardedUserStore{NewMockUserStore(gomock.NewController(t)),
				reporterOf(t, admin.GuardReport{Enabled: true}), NewMockTargetChecker(gomock.NewController(t))}
		}, assert: func(t *testing.T, u *admin.Users, err error) {
			require.NoError(t, err)
			assert.NotNil(t, u)
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u, err := admin.NewUsers(tc.store(t))
			tc.assert(t, u, err)
		})
	}
}

func TestUsersReportsRevocation(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   func(t *testing.T) []admin.UsersOption
		assert func(t *testing.T, u *admin.Users)
	}

	sessions := func(t *testing.T) admin.UsersOption {
		return admin.WithSessionRevocation(NewMockSessionRevoker(gomock.NewController(t)))
	}
	grants := func(t *testing.T) admin.UsersOption {
		return admin.WithGrantRevocation(NewMockGrantRevoker(gomock.NewController(t)))
	}

	cases := []testCase{
		{name: "neither", opts: func(t *testing.T) []admin.UsersOption { return nil },
			assert: func(t *testing.T, u *admin.Users) {
				assert.False(t, u.RevokesSessions())
				assert.False(t, u.RevokesGrants())
			}},
		{name: "sessions only", opts: func(t *testing.T) []admin.UsersOption { return []admin.UsersOption{sessions(t)} },
			assert: func(t *testing.T, u *admin.Users) {
				assert.True(t, u.RevokesSessions())
				assert.False(t, u.RevokesGrants())
			}},
		{name: "grants only", opts: func(t *testing.T) []admin.UsersOption { return []admin.UsersOption{grants(t)} },
			assert: func(t *testing.T, u *admin.Users) {
				assert.False(t, u.RevokesSessions())
				assert.True(t, u.RevokesGrants())
			}},
		{name: "both", opts: func(t *testing.T) []admin.UsersOption { return []admin.UsersOption{sessions(t), grants(t)} },
			assert: func(t *testing.T, u *admin.Users) {
				assert.True(t, u.RevokesSessions())
				assert.True(t, u.RevokesGrants())
			}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, newUsers(t, NewMockUserStore(gomock.NewController(t)), tc.opts(t)...))
		})
	}
}

func TestUsersCheckTarget(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		ctx    func(t *testing.T) context.Context
		report admin.GuardReport
		// after, when non-nil, is the report the store gives once NewUsers has
		// returned, so the store's answer changes between build and check.
		after *admin.GuardReport
		// noChecker builds the store without the TargetChecker port.
		noChecker bool
		target    identity.UserID
		// expect sets the port's expectations; nil means it must not be called.
		expect func(c *MockTargetChecker)
		assert func(t *testing.T, err error)
	}

	storageErr := errors.New("connection reset")

	cases := []testCase{
		{name: "no actor: refused before the port", ctx: func(t *testing.T) context.Context { return t.Context() },
			report: admin.GuardReport{Enabled: true}, target: ada,
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrNoActor) }},
		{name: "no actor with guards off: still refused", ctx: func(t *testing.T) context.Context { return t.Context() },
			report: admin.GuardReport{}, target: ada,
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrNoActor) }},
		{name: "guards off: nil, port not called", ctx: func(t *testing.T) context.Context { return principalCtx(t, root) },
			report: admin.GuardReport{}, target: ada,
			assert: func(t *testing.T, err error) { assert.NoError(t, err) }},
		{name: "port allows", ctx: func(t *testing.T) context.Context { return principalCtx(t, root) },
			report: admin.GuardReport{Enabled: true}, target: ada,
			expect: func(c *MockTargetChecker) { c.EXPECT().CheckTarget(gomock.Any(), ada).Return(nil) },
			assert: func(t *testing.T, err error) { assert.NoError(t, err) }},
		{name: "port allows a system actor", ctx: func(t *testing.T) context.Context { return admin.WithSystemActor(t.Context(), "sync") },
			report: admin.GuardReport{Enabled: true}, target: ada,
			expect: func(c *MockTargetChecker) { c.EXPECT().CheckTarget(gomock.Any(), ada).Return(nil) },
			assert: func(t *testing.T, err error) { assert.NoError(t, err) }},
		{name: "port refuses with super-actor", ctx: func(t *testing.T) context.Context { return principalCtx(t, root) },
			report: admin.GuardReport{Enabled: true}, target: ada,
			expect: func(c *MockTargetChecker) {
				c.EXPECT().CheckTarget(gomock.Any(), ada).Return(admin.EscalationError{Rule: admin.RuleSuperActor})
			},
			assert: func(t *testing.T, err error) {
				var ee admin.EscalationError
				require.ErrorAs(t, err, &ee)
				assert.Equal(t, admin.RuleSuperActor, ee.Rule)
				assert.ErrorIs(t, err, admin.ErrEscalation)
			}},
		{name: "port refuses with self", ctx: func(t *testing.T) context.Context { return principalCtx(t, root) },
			report: admin.GuardReport{Enabled: true}, target: root,
			expect: func(c *MockTargetChecker) {
				c.EXPECT().CheckTarget(gomock.Any(), root).Return(admin.EscalationError{Rule: admin.RuleSelf})
			},
			assert: func(t *testing.T, err error) {
				var ee admin.EscalationError
				require.ErrorAs(t, err, &ee)
				assert.Equal(t, admin.RuleSelf, ee.Rule)
			}},
		{name: "a canonical-form variant of the actor's own id reaches the port, which decides",
			ctx:    func(t *testing.T) context.Context { return principalCtx(t, "0190F2A4-0000-7000-8000-000000000001") },
			report: admin.GuardReport{Enabled: true}, target: "0190f2a4-0000-7000-8000-000000000001",
			expect: func(c *MockTargetChecker) {
				c.EXPECT().CheckTarget(gomock.Any(), identity.UserID("0190f2a4-0000-7000-8000-000000000001")).
					Return(admin.EscalationError{Rule: admin.RuleSelf})
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrEscalation) }},
		{name: "port answers not found", ctx: func(t *testing.T) context.Context { return principalCtx(t, root) },
			report: admin.GuardReport{Enabled: true}, target: ada,
			expect: func(c *MockTargetChecker) { c.EXPECT().CheckTarget(gomock.Any(), ada).Return(admin.ErrNotFound) },
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrNotFound) }},
		{name: "storage error passed through unchanged", ctx: func(t *testing.T) context.Context { return principalCtx(t, root) },
			report: admin.GuardReport{Enabled: true}, target: ada,
			expect: func(c *MockTargetChecker) { c.EXPECT().CheckTarget(gomock.Any(), ada).Return(storageErr) },
			assert: func(t *testing.T, err error) { assert.Equal(t, storageErr, err) }},
		{name: "last-holder refusal passed through", ctx: func(t *testing.T) context.Context { return principalCtx(t, root) },
			report: admin.GuardReport{Enabled: true}, target: ada,
			expect: func(c *MockTargetChecker) {
				c.EXPECT().CheckTarget(gomock.Any(), ada).Return(admin.LastSuperHolderError())
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrLastHolder) }},
		{name: "report turned on after construction by a store without the port: refused as config",
			ctx:    func(t *testing.T) context.Context { return principalCtx(t, root) },
			report: admin.GuardReport{}, after: &admin.GuardReport{Enabled: true}, noChecker: true, target: ada,
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrConfig) }},
		{name: "report turned off after construction: nil, port not called",
			ctx:    func(t *testing.T) context.Context { return principalCtx(t, root) },
			report: admin.GuardReport{Enabled: true}, after: &admin.GuardReport{}, target: ada,
			assert: func(t *testing.T, err error) { assert.NoError(t, err) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			checker := NewMockTargetChecker(gomock.NewController(t))
			if tc.expect != nil {
				tc.expect(checker)
			}

			reporter := &switchableReporter{}
			reporter.set(tc.report)

			var store admin.UserStore = guardedUserStore{NewMockUserStore(gomock.NewController(t)), reporter, checker}
			if tc.noChecker {
				store = reportingUserStore{NewMockUserStore(gomock.NewController(t)), reporter}
			}

			u, err := admin.NewUsers(store)
			require.NoError(t, err)

			if tc.after != nil {
				reporter.set(*tc.after)
			}

			tc.assert(t, u.CheckTarget(tc.ctx(t), tc.target))
		})
	}
}

func TestUsersSetPasswordChecksTargetFirst(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		report admin.GuardReport
		expect func(c *MockTargetChecker, s *MockUserStore, h *MockHistory)
		assert func(t *testing.T, u admin.User, err error)
	}

	const pw = "correct horse battery staple"

	cases := []testCase{
		{name: "refused target never reaches the policy and records no history",
			report: admin.GuardReport{Enabled: true},
			expect: func(c *MockTargetChecker, s *MockUserStore, h *MockHistory) {
				c.EXPECT().CheckTarget(gomock.Any(), ada).Return(admin.EscalationError{Rule: admin.RuleSuperActor})
				// No store or history call is expected: gomock fails on any.
			},
			assert: func(t *testing.T, _ admin.User, err error) {
				assert.ErrorIs(t, err, admin.ErrEscalation)
			}},
		{name: "a storage error from the check stops before the policy",
			report: admin.GuardReport{Enabled: true},
			expect: func(c *MockTargetChecker, s *MockUserStore, h *MockHistory) {
				c.EXPECT().CheckTarget(gomock.Any(), ada).Return(errors.New("boom"))
			},
			assert: func(t *testing.T, _ admin.User, err error) { assert.EqualError(t, err, "boom") }},
		{name: "allowed target reaches the policy and the store",
			report: admin.GuardReport{Enabled: true},
			expect: func(c *MockTargetChecker, s *MockUserStore, h *MockHistory) {
				gomock.InOrder(
					c.EXPECT().CheckTarget(gomock.Any(), ada).Return(nil),
					s.EXPECT().GetUser(gomock.Any(), ada).Return(adaActive, nil),
					s.EXPECT().CurrentPasswordHash(gomock.Any(), ada).Return(nil, nil),
					h.EXPECT().RecentPasswords(gomock.Any(), ada, 2).Return(nil, nil),
					h.EXPECT().RetirePassword(gomock.Any(), ada, gomock.Any(), gomock.Any()).Return(nil).AnyTimes(),
					s.EXPECT().SetPassword(gomock.Any(), ada, int64(4), gomock.Any(), gomock.Any()).
						Return(admin.User{ID: ada, Version: 5}, nil),
				)
			},
			assert: func(t *testing.T, u admin.User, err error) {
				require.NoError(t, err)
				assert.Equal(t, int64(5), u.Version)
			}},
		{name: "guards off: the check is not called",
			report: admin.GuardReport{},
			expect: func(c *MockTargetChecker, s *MockUserStore, h *MockHistory) {
				s.EXPECT().GetUser(gomock.Any(), ada).Return(adaActive, nil)
				s.EXPECT().CurrentPasswordHash(gomock.Any(), ada).Return(nil, nil)
				h.EXPECT().RecentPasswords(gomock.Any(), ada, 2).Return(nil, nil)
				h.EXPECT().RetirePassword(gomock.Any(), ada, gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
				s.EXPECT().SetPassword(gomock.Any(), ada, int64(4), gomock.Any(), gomock.Any()).
					Return(admin.User{ID: ada, Version: 5}, nil)
			},
			assert: func(t *testing.T, _ admin.User, err error) { assert.NoError(t, err) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			checker := NewMockTargetChecker(ctrl)
			users := NewMockUserStore(ctrl)
			history := NewMockHistory(ctrl)
			tc.expect(checker, users, history)

			policy, err := password.NewPolicy(password.NoReuse(history, 3))
			require.NoError(t, err)

			store := guardedUserStore{users, reporterOf(t, tc.report), checker}
			u, err := newUsers(t, store, admin.WithPasswordPolicy(policy)).
				SetPassword(principalCtx(t, root), ada, 4, []byte(pw))
			tc.assert(t, u, err)
		})
	}
}
