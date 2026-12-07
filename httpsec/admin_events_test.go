package httpsec_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/session"
)

// TestAdminAccessDeniedEvent pins the event a refusal of who may administer
// emits (D11): one AdminAccessDenied naming the caller as Actor, the route's
// target when it names one, the rule as Cause and the operation, and nothing
// the caller sent or any username, in any field. A refusal that is not about
// who may administer emits none.
func TestAdminAccessDeniedEvent(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name  string
		setup adminUsersSetup
		req   adminUsersRequest
		// expect programs the strict store doubles; nil expects no store call.
		expect func(w *adminUsersWorld)
		assert func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome)
	}

	// Values a refused request carries or a store holds, none of which may
	// reach an event, besides the callers' usernames.
	const (
		leakName  = "Leaky Name"
		leakEmail = "leaky@example.com"
		leakUser  = "leaky-user"
	)

	forbidden := []string{leakName, leakEmail, leakUser, "root@example.com", "ops@example.com"}

	ops := &identity.AssignedRole{ID: "g-ops", Name: "ops", Primary: true}
	nonSuper := &identity.Principal{ID: "u-ops", Username: "ops@example.com", Roles: []*identity.AssignedRole{ops}, ActiveRole: ops}

	updateBody := `{"name":"` + leakName + `","email":"` + leakEmail + `"}`
	update := adminUsersRequest{method: http.MethodPatch, path: adminAdaPath, body: updateBody, ifMatch: []string{`"3"`}}
	create := adminUsersRequest{method: http.MethodPost, path: "/admin/users", body: `{"username":"` + leakUser + `","name":"` + leakName + `"}`}

	expectUpdateError := func(err error) func(w *adminUsersWorld) {
		return func(w *adminUsersWorld) {
			w.store.EXPECT().UpdateUser(gomock.Any(), adminAda, int64(3), gomock.Any(), gomock.Any()).
				Return(admin.User{}, false, err)
		}
	}

	// denied asserts exactly one event was emitted, an AdminAccessDenied
	// whose every field is as the rule says: the caller's identifier only.
	denied := func(caller identity.UserID, status int, target, cause, operation string) func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
		return func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
			t.Helper()

			require.ErrorIs(t, out.err, admin.ErrEscalation)
			assert.Equal(t, status, out.status)

			all := w.events.all()
			require.Len(t, all, 1, "exactly one event, the refusal's")

			got := all[0]
			assert.Equal(t, event.AdminAccessDenied, got.Name)
			assert.NotEmpty(t, got.Session, "the session is named by its digest")
			assert.NotContains(t, got.Session, "s-admin", "never the session identifier itself")
			assert.Equal(t, "203.0.113.7", got.ClientIP)

			// Every other field is exactly the refusal's: a field the table
			// did not name stays at its zero value.
			got.At, got.Session, got.ClientIP = time.Time{}, "", ""
			assert.Equal(t, event.Event{
				Name:      event.AdminAccessDenied,
				Outcome:   event.OutcomeFailure,
				User:      caller,
				Factor:    factor.Password,
				Actor:     string(caller),
				Target:    target,
				Cause:     cause,
				Operation: operation,
			}, got)

			dump := fmt.Sprintf("%#v", all[0])
			for _, secret := range forbidden {
				assert.NotContains(t, dump, secret, "no username, request value or body value in any field")
			}
		}
	}

	// noEvent asserts a refusal of another kind, with its status and cause,
	// emitted no event at all.
	noEvent := func(status int, cause error) func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
		return func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
			t.Helper()

			require.ErrorIs(t, out.err, cause)
			assert.Equal(t, status, out.status)
			assert.Empty(t, w.events.all(), "a refusal that is not about who may administer emits no event")
		}
	}

	cases := []testCase{
		{
			name:   "the HTTP super check, on a route naming a target",
			setup:  adminUsersSetup{principal: nonSuper},
			req:    update,
			assert: denied("u-ops", http.StatusForbidden, "u-ada", string(admin.RuleSuperActor), httpsec.OperationAdminUsersUpdate),
		},
		{
			name:   "the HTTP super check, on a collection route naming none",
			setup:  adminUsersSetup{principal: nonSuper},
			req:    create,
			assert: denied("u-ops", http.StatusForbidden, "", string(admin.RuleSuperActor), httpsec.OperationAdminUsersCreate),
		},
		{
			name:   "the store's super-actor rule, on a route naming a target",
			req:    update,
			expect: expectUpdateError(admin.EscalationError{Rule: admin.RuleSuperActor}),
			assert: denied(adminSelf, http.StatusForbidden, "u-ada", string(admin.RuleSuperActor), httpsec.OperationAdminUsersUpdate),
		},
		{
			name: "the store's super-actor rule, on a collection route naming none",
			req:  create,
			expect: func(w *adminUsersWorld) {
				w.store.EXPECT().CreateUser(gomock.Any(), gomock.Any()).
					Return(admin.User{}, admin.EscalationError{Rule: admin.RuleSuperActor})
			},
			assert: denied(adminSelf, http.StatusForbidden, "", string(admin.RuleSuperActor), httpsec.OperationAdminUsersCreate),
		},
		{
			name:   "the store's self rule",
			req:    adminUsersRequest{method: http.MethodPatch, path: "/admin/users/u-admin", body: updateBody, ifMatch: []string{`"3"`}},
			expect: func(w *adminUsersWorld) { expectSelf(w) },
			assert: denied(adminSelf, http.StatusForbidden, string(adminSelf), string(admin.RuleSelf), httpsec.OperationAdminUsersUpdate),
		},
		{
			name: "an added requirement's denial",
			setup: adminUsersSetup{admin: []httpsec.AdminOption{
				httpsec.WithAdminOperation(httpsec.OperationAdminUsersDeactivate, authorize.HasAnyRole("owner")),
			}},
			req:    adminUsersRequest{method: http.MethodPost, path: adminAdaPath + "/deactivate", ifMatch: []string{`"3"`}},
			assert: deniedRequirement(forbidden),
		},
		{
			name:   "a store's escalation that names no rule",
			req:    update,
			expect: expectUpdateError(fmt.Errorf("store %s: %w", leakEmail, admin.ErrEscalation)),
			assert: denied(adminSelf, http.StatusForbidden, "u-ada", "escalation", httpsec.OperationAdminUsersUpdate),
		},
		{
			name:   "a consumer store's own rule is reported as escalation, never as its text",
			req:    update,
			expect: expectUpdateError(admin.EscalationError{Rule: "tenant-boundary"}),
			assert: denied(adminSelf, http.StatusForbidden, "u-ada", "escalation", httpsec.OperationAdminUsersUpdate),
		},
		{
			name:   "a consumer store's own rule on a pointer is reported as escalation",
			req:    update,
			expect: expectUpdateError(&admin.EscalationError{Rule: "tenant-boundary"}),
			assert: denied(adminSelf, http.StatusForbidden, "u-ada", "escalation", httpsec.OperationAdminUsersUpdate),
		},
		{
			name:   "a stale version is 412 and emits no event",
			req:    update,
			expect: expectUpdateError(admin.ErrStaleUpdate),
			assert: noEvent(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "a username taken is 409 and emits no event",
			req:  create,
			expect: func(w *adminUsersWorld) {
				w.store.EXPECT().CreateUser(gomock.Any(), gomock.Any()).
					Return(admin.User{}, admin.AlreadyExistsError{Field: admin.FieldUsername})
			},
			assert: noEvent(http.StatusConflict, admin.ErrAlreadyExists),
		},
		{
			name:   "a field the endpoint refuses is 422 and emits no event",
			req:    adminUsersRequest{method: http.MethodPatch, path: adminAdaPath, body: `{"version":9}`, ifMatch: []string{`"3"`}},
			assert: noEvent(http.StatusUnprocessableEntity, httpsec.ErrAdminFieldRefused),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminUsersWorld(t, tc.setup)
			if tc.expect != nil {
				tc.expect(w)
			}

			tc.assert(t, w, w.send(t, tc.req))
		})
	}
}

// expectSelf programs the store's refusal of the caller's own record.
func expectSelf(w *adminUsersWorld) {
	w.store.EXPECT().UpdateUser(gomock.Any(), adminSelf, int64(3), gomock.Any(), gomock.Any()).
		Return(admin.User{}, false, admin.EscalationError{Rule: admin.RuleSelf})
}

// deniedRequirement asserts one AdminAccessDenied of cause "requirement" for
// the deactivation of u-ada by the super administrator, with none of forbidden
// anywhere in it.
func deniedRequirement(forbidden []string) func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
	return func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
		t.Helper()

		require.ErrorIs(t, out.err, authorize.ErrAccessDenied)
		assert.Equal(t, http.StatusForbidden, out.status)

		all := w.events.all()
		require.Len(t, all, 1, "exactly one event, the refusal's")

		got := all[0]
		assert.Equal(t, event.AdminAccessDenied, got.Name)
		assert.Equal(t, string(adminSelf), got.Actor)
		assert.Equal(t, "u-ada", got.Target)
		assert.Equal(t, "requirement", got.Cause)
		assert.Equal(t, httpsec.OperationAdminUsersDeactivate, got.Operation)
		assert.Nil(t, got.Changed)

		dump := fmt.Sprintf("%#v", got)
		for _, secret := range forbidden {
			assert.NotContains(t, dump, secret)
		}
	}
}

// auditTxKey marks the context the fake transaction hands the write.
type auditTxKey struct{}

// auditTxCounter counts the commits and rollbacks of the audited transaction
// its mock stands in for.
type auditTxCounter struct {
	mu                    sync.Mutex
	committed, rolledBack int
}

// mock returns a store's audited transaction: it runs the write with a
// context marked as the transaction's, commits when the write returns nil
// and rolls back otherwise, counting both.
func (f *auditTxCounter) mock(ctrl *gomock.Controller) *MockAdminAuditInTx {
	m := NewMockAdminAuditInTx(ctrl)
	m.EXPECT().InAuditedTx(gomock.Any(), gomock.Any()).
		DoAndReturn(func(ctx context.Context, fn func(ctx context.Context) error) error {
			err := fn(context.WithValue(ctx, auditTxKey{}, "tx"))

			f.mu.Lock()
			defer f.mu.Unlock()

			if err != nil {
				f.rolledBack++

				return err
			}

			f.committed++

			return nil
		}).AnyTimes()

	return m
}

func (f *auditTxCounter) counts() (committed, rolledBack int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.committed, f.rolledBack
}

// inAuditTx matches a context the fake transaction handed the write.
func inAuditTx() gomock.Matcher {
	return gomock.Cond(func(ctx context.Context) bool { return ctx.Value(auditTxKey{}) == "tx" })
}

// TestAdminAuditRequired pins that WithAdminAuditRequired, over services that
// require audit (admin.WithAuditRequired), makes an audit failure answer 500
// and leave nothing written, no ETag and no event; that the sink's own error
// text never reaches the answer; and that a sink that succeeds is served.
// The refusals at construction have their rows in TestAdminEndpointsConstruction.
func TestAdminAuditRequired(t *testing.T) {
	t.Parallel()

	type outcome struct {
		out      adminSimple
		tx       *auditTxCounter
		events   *eventRecorder
		logs     *capturingHandler
		sinkRuns int
	}

	type testCase struct {
		name string
		sink func(ctx context.Context, c admin.Change) error
		// timeout is the audit timeout, the service's default when zero.
		timeout time.Duration
		// route is the write the case makes: the update of the role ops when
		// nil.
		route  *auditRoute
		assert func(t *testing.T, o outcome)
	}

	const leak = "audit store at 10.9.8.7 refused password=hunter2"

	failed := func(t *testing.T, o outcome) {
		t.Helper()

		require.ErrorIs(t, o.out.err, admin.ErrAuditFailed)
		assert.Equal(t, http.StatusInternalServerError, o.out.status)
		assert.Empty(t, o.out.header.Get("ETag"), "a change that was not made has no tag")
		assert.Empty(t, o.out.body, "no document of the change")
		assert.Empty(t, o.events.all(), "no event that the change happened")

		committed, rolledBack := o.tx.counts()
		assert.Equal(t, 0, committed, "nothing committed")
		assert.Equal(t, 1, rolledBack, "the write ran inside the transaction and was rolled back")
		assert.Equal(t, 1, o.sinkRuns)

		// The answer is a bare status, so the error that reaches the caller's
		// handler is what is read, and the records the chain wrote: the sink's
		// text is in neither.
		texts := []string{o.out.err.Error(), o.out.body}
		for _, r := range o.logs.records() {
			texts = append(texts, recordText(r))
		}

		for _, text := range texts {
			assert.NotContains(t, text, "hunter2", "the sink's error text never reaches the answer or a log")
			assert.NotContains(t, text, "10.9.8.7")
		}
	}

	cases := []testCase{
		{
			name:   "a sink that returns an error",
			sink:   func(context.Context, admin.Change) error { return errors.New(leak) },
			assert: failed,
		},
		{
			name:   "a sink that panics",
			sink:   func(context.Context, admin.Change) error { panic(leak) },
			assert: failed,
		},
		{
			name: "a sink that outlasts the audit timeout",
			sink: func(ctx context.Context, _ admin.Change) error {
				<-ctx.Done()

				return errors.New(leak)
			},
			timeout: admin.MinAuditTimeout,
			assert: func(t *testing.T, o outcome) {
				t.Helper()

				failed(t, o)
				assert.ErrorIs(t, o.out.err, context.DeadlineExceeded, "a timeout is told from a sink's own failure")
			},
		},
		{
			name:   "a deactivation under a sink that returns an error",
			sink:   func(context.Context, admin.Change) error { return errors.New(leak) },
			route:  &auditRoute{method: http.MethodPost, path: adminAdaPath + "/deactivate", ifMatch: `"3"`, wire: wireAuditUsers},
			assert: failed,
		},
		{
			name:   "an assignment add under a sink that returns an error",
			sink:   func(context.Context, admin.Change) error { return errors.New(leak) },
			route:  &auditRoute{method: http.MethodPost, path: adminAdaPath + "/roles", body: `{"role":"ops"}`, ifMatch: `"3"`, wire: wireAuditAssignments},
			assert: failed,
		},
		{
			name: "a sink that succeeds",
			sink: func(context.Context, admin.Change) error { return nil },
			assert: func(t *testing.T, o outcome) {
				t.Helper()

				require.NoError(t, o.out.err)
				assert.Equal(t, http.StatusOK, o.out.status)
				assert.Equal(t, `"4"`, o.out.header.Get("ETag"))

				committed, rolledBack := o.tx.counts()
				assert.Equal(t, 1, committed)
				assert.Equal(t, 0, rolledBack)
				assert.Equal(t, 1, o.sinkRuns)
				assert.NotEmpty(t, o.events.all(), "the change's own event follows the commit")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				mu       sync.Mutex
				sinkRuns int
			)

			sink := func(ctx context.Context, c admin.Change) error {
				mu.Lock()
				sinkRuns++
				mu.Unlock()

				return tc.sink(ctx, c)
			}

			tx := &auditTxCounter{}
			events := &eventRecorder{}
			logs := &capturingHandler{}

			route := auditRoute{
				method: http.MethodPatch, path: "/admin/roles/ops", body: `{"display_name":"Operations"}`, ifMatch: `"3"`,
				wire: wireAuditRoles,
			}
			if tc.route != nil {
				route = *tc.route
			}

			deps := adminDepsFor(t, adminSetup{auditRequired: true})
			route.wire(t, gomock.NewController(t), tx, auditWiring{sink: sink, timeout: tc.timeout}, &deps)

			principal := adminSuperPrincipal()
			clk := clockwork.NewFakeClockAt(adminSignedIn)

			opts := []httpsec.Option{
				httpsec.WithClock(clk),
				httpsec.WithLogger(slog.New(logs)),
				httpsec.EnableSecurityEvents(events.sink),
				httpsec.RegisterInterceptor(adminSessionCarrier{s: adminSessionOf(principal, clk.Now()), principal: principal}, httpsec.OrderBearerToken),
			}
			opts = append(opts, adminCookieChain()...)
			opts = append(opts, httpsec.EnableAdminEndpoints(deps, httpsec.WithAdminAuditRequired()))

			chain, err := httpsec.New(opts...)
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(t.Context(), route.method, route.path, strings.NewReader(route.body))
			req.RemoteAddr = "203.0.113.7:51000"
			req.Header.Set(httpsec.DefaultCSRFTokenHeader, adminCSRFToken)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("If-Match", route.ifMatch)

			served := serve(t, chain, req)

			status := served.rec.Code
			if served.err != nil {
				status = httpsec.StatusForError(served.err)
			}

			mu.Lock()
			runs := sinkRuns
			mu.Unlock()

			tc.assert(t, outcome{
				out:      adminSimple{err: served.err, status: status, header: served.rec.Header(), body: served.rec.Body.String()},
				tx:       tx,
				events:   events,
				logs:     logs,
				sinkRuns: runs,
			})
		})
	}
}

// TestAdminAuditFailOpen pins the default of the audit port: without
// WithAdminAuditRequired (and without admin.WithAuditRequired on the service)
// a failing audit sink does not undo the change. The write answers 200 with
// the new ETag, the change's event is emitted, and the failure is logged once
// with the action and the target, never the sink's error text.
func TestAdminAuditFailOpen(t *testing.T) {
	t.Parallel()

	// route is the write a row makes: the request, the wiring of the one
	// service it reaches (its audit sink given), and the event it emits, which
	// is also the audit record's action, with its target.
	type route struct {
		method, path, body, ifMatch string
		event, target               string

		wire func(t *testing.T, ctrl *gomock.Controller, sink admin.AuditSink, deps *httpsec.AdminDeps)
	}

	type testCase struct {
		name   string
		route  route
		sink   func(ctx context.Context, c admin.Change) error
		assert func(t *testing.T, r route, out adminSimple, events *eventRecorder, logs *capturingHandler, sinkRuns int)
	}

	const leak = "audit store at 10.9.8.7 refused password=hunter2"

	roleUpdate := route{
		method: http.MethodPatch, path: "/admin/roles/ops", body: `{"display_name":"Operations"}`, ifMatch: `"3"`,
		event: event.AuthzAdmin, target: "ops",
		wire: func(t *testing.T, ctrl *gomock.Controller, sink admin.AuditSink, deps *httpsec.AdminDeps) {
			t.Helper()

			// Not required: the write is not wrapped in the audited
			// transaction, so the store sees plain contexts.
			roles := NewMockAdminRoleStore(ctrl)
			roles.EXPECT().GetRole(gomock.Any(), "ops").Return(admin.Role{Name: "ops", Version: 3}, nil).AnyTimes()
			roles.EXPECT().UpdateRole(gomock.Any(), "ops", int64(3), gomock.Any()).
				Return(admin.Role{Name: "ops", DisplayName: "Operations", Version: 4}, nil).Times(1)

			targets := NewMockAdminTargetChecker(ctrl)
			targets.EXPECT().CheckActor(gomock.Any()).Return(nil).AnyTimes()

			var err error

			deps.Roles, err = admin.NewRoles(adminRoleStore{
				RoleStore: roles, GuardReporter: adminReporter(t, true), TargetChecker: targets, AuditInTx: NewMockAdminAuditInTx(ctrl),
			}, admin.WithAudit(sink))
			require.NoError(t, err)
		},
	}

	userDeactivate := route{
		method: http.MethodPost, path: adminAdaPath + "/deactivate", ifMatch: `"3"`,
		event: event.UserArchived, target: string(adminAda),
		wire: func(t *testing.T, ctrl *gomock.Controller, sink admin.AuditSink, deps *httpsec.AdminDeps) {
			t.Helper()

			users := NewMockAdminUserStore(ctrl)
			users.EXPECT().GetUser(gomock.Any(), adminAda).Return(adminAdaAt(3, true), nil).AnyTimes()
			users.EXPECT().SetActive(gomock.Any(), adminAda, int64(3), false).
				Return(adminAdaAt(4, false), true, nil).Times(1)

			targets := NewMockAdminTargetChecker(ctrl)
			targets.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil).AnyTimes()

			revoker, err := session.New()
			require.NoError(t, err)

			deps.Users, err = admin.NewUsers(adminUserStore{
				UserStore: users, GuardReporter: adminReporter(t, true), TargetChecker: targets, AuditInTx: NewMockAdminAuditInTx(ctrl),
			}, admin.WithAudit(sink), admin.WithSessionRevocation(revoker))
			require.NoError(t, err)
		},
	}

	committed := func(t *testing.T, r route, out adminSimple, events *eventRecorder, sinkRuns int) {
		t.Helper()

		require.NoError(t, out.err)
		assert.Equal(t, http.StatusOK, out.status)
		assert.Equal(t, `"4"`, out.header.Get("ETag"), "the change was made, so it has its new tag")
		assert.Equal(t, 1, sinkRuns)

		emitted := events.all()
		require.Len(t, emitted, 1, "the change's own event is emitted, once")
		assert.Equal(t, r.event, emitted[0].Name)
		assert.Equal(t, r.target, emitted[0].Target)
	}

	// failedOpen asserts the sink's failure was logged exactly once, with the
	// action and the target, without the sink's text, and not shown to the
	// caller.
	failedOpen := func(t *testing.T, r route, out adminSimple, events *eventRecorder, logs *capturingHandler, sinkRuns int) {
		t.Helper()

		committed(t, r, out, events, sinkRuns)

		recs := logs.records()
		require.Len(t, recs, 1, "the failure is logged exactly once")
		assert.Equal(t, slog.LevelError, recs[0].Level)
		assert.Contains(t, recs[0].Message, "audit sink failed")

		action, found := attrValue(recs[0], "action")
		require.True(t, found, "the record carries the action")
		assert.Equal(t, r.event, action.String())

		target, found := attrValue(recs[0], "target")
		require.True(t, found, "the record carries the target")
		assert.Equal(t, r.target, target.String())

		texts := []string{out.body, recordText(recs[0])}
		for _, text := range texts {
			assert.NotContains(t, text, "hunter2", "the sink's error text reaches neither the answer nor the log")
			assert.NotContains(t, text, "10.9.8.7")
		}
	}

	cases := []testCase{
		{
			name:   "a sink that returns an error",
			route:  roleUpdate,
			sink:   func(context.Context, admin.Change) error { return errors.New(leak) },
			assert: failedOpen,
		},
		{
			name:   "a sink that panics",
			route:  roleUpdate,
			sink:   func(context.Context, admin.Change) error { panic(leak) },
			assert: failedOpen,
		},
		{
			name:  "a sink that succeeds",
			route: roleUpdate,
			sink:  func(context.Context, admin.Change) error { return nil },
			assert: func(t *testing.T, r route, out adminSimple, events *eventRecorder, logs *capturingHandler, sinkRuns int) {
				committed(t, r, out, events, sinkRuns)
				assert.Empty(t, logs.records(), "nothing failed, so nothing is logged")
			},
		},
		{
			name:   "a committed deactivation under a sink that returns an error",
			route:  userDeactivate,
			sink:   func(context.Context, admin.Change) error { return errors.New(leak) },
			assert: failedOpen,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				mu       sync.Mutex
				sinkRuns int
			)

			sink := func(ctx context.Context, c admin.Change) error {
				mu.Lock()
				sinkRuns++
				mu.Unlock()

				return tc.sink(ctx, c)
			}

			events := &eventRecorder{}
			logs := &capturingHandler{}

			ctrl := gomock.NewController(t)

			deps := adminDepsFor(t, adminSetup{})
			tc.route.wire(t, ctrl, sink, &deps)

			principal := adminSuperPrincipal()
			clk := clockwork.NewFakeClockAt(adminSignedIn)

			opts := []httpsec.Option{
				httpsec.WithClock(clk),
				httpsec.WithLogger(slog.New(logs)),
				httpsec.EnableSecurityEvents(events.sink),
				httpsec.RegisterInterceptor(adminSessionCarrier{s: adminSessionOf(principal, clk.Now()), principal: principal}, httpsec.OrderBearerToken),
			}
			opts = append(opts, adminCookieChain()...)
			opts = append(opts, httpsec.EnableAdminEndpoints(deps))

			chain, err := httpsec.New(opts...)
			require.NoError(t, err)

			var body io.Reader = http.NoBody
			if tc.route.body != "" {
				body = strings.NewReader(tc.route.body)
			}

			req := httptest.NewRequestWithContext(t.Context(), tc.route.method, tc.route.path, body)
			req.RemoteAddr = "203.0.113.7:51000"
			req.Header.Set(httpsec.DefaultCSRFTokenHeader, adminCSRFToken)

			if tc.route.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}

			req.Header.Set("If-Match", tc.route.ifMatch)

			served := serve(t, chain, req)

			status := served.rec.Code
			if served.err != nil {
				status = httpsec.StatusForError(served.err)
			}

			mu.Lock()
			runs := sinkRuns
			mu.Unlock()

			tc.assert(t, tc.route, adminSimple{err: served.err, status: status, header: served.rec.Header(), body: served.rec.Body.String()}, events, logs, runs)
		})
	}
}

// adminSimple is an answer as the audit test reads it: the refusal, the
// status, the headers and the body written.
type adminSimple struct {
	err    error
	status int
	header http.Header
	body   string
}

// auditWiring is what a route's service is given: the counting sink and the
// audit timeout (the service's default when zero).
type auditWiring struct {
	sink    admin.AuditSink
	timeout time.Duration
}

// auditRoute is a write TestAdminAuditRequired makes, and the wiring of the one
// service it reaches: a store of strict doubles inside the fake transaction,
// with audit required.
type auditRoute struct {
	method, path, body, ifMatch string

	wire func(t *testing.T, ctrl *gomock.Controller, tx *auditTxCounter, a auditWiring, deps *httpsec.AdminDeps)
}

// options is the audit options every service of the test gets: the sink, and
// the options that require it.
func (a auditWiring) options() (sink admin.Option, required []admin.RequiredAuditOption) {
	required = []admin.RequiredAuditOption{admin.WithAuditRequired()}
	if a.timeout > 0 {
		required = append(required, admin.WithAuditTimeout(a.timeout))
	}

	return admin.WithAudit(a.sink), required
}

// wireAuditRoles serves the update of the role ops at version 3, which would
// answer version 4.
func wireAuditRoles(t *testing.T, ctrl *gomock.Controller, tx *auditTxCounter, a auditWiring, deps *httpsec.AdminDeps) {
	t.Helper()

	roles := NewMockAdminRoleStore(ctrl)
	roles.EXPECT().GetRole(inAuditTx(), "ops").Return(admin.Role{Name: "ops", Version: 3}, nil).AnyTimes()
	roles.EXPECT().UpdateRole(inAuditTx(), "ops", int64(3), gomock.Any()).
		Return(admin.Role{Name: "ops", DisplayName: "Operations", Version: 4}, nil).Times(1)

	targets := NewMockAdminTargetChecker(ctrl)
	targets.EXPECT().CheckActor(inAuditTx()).Return(nil).AnyTimes()

	sink, required := a.options()
	opts := []admin.RolesOption{sink}

	for _, o := range required {
		opts = append(opts, o)
	}

	var err error

	deps.Roles, err = admin.NewRoles(adminRoleStore{
		RoleStore: roles, GuardReporter: adminReporter(t, true), TargetChecker: targets, AuditInTx: tx.mock(ctrl),
	}, opts...)
	require.NoError(t, err)
}

// wireAuditUsers serves the deactivation of the active user u-ada at version
// 3. The write runs inside the transaction and would make her inactive at
// version 4; the transaction decides whether it stays.
func wireAuditUsers(t *testing.T, ctrl *gomock.Controller, tx *auditTxCounter, a auditWiring, deps *httpsec.AdminDeps) {
	t.Helper()

	users := NewMockAdminUserStore(ctrl)
	users.EXPECT().GetUser(inAuditTx(), adminAda).Return(admin.User{ID: adminAda, Username: "ada", Active: true, Version: 3}, nil).AnyTimes()
	users.EXPECT().SetActive(inAuditTx(), adminAda, int64(3), false).
		Return(admin.User{ID: adminAda, Username: "ada", Version: 4}, true, nil).Times(1)

	targets := NewMockAdminTargetChecker(ctrl)
	targets.EXPECT().CheckTarget(inAuditTx(), adminAda).Return(nil).AnyTimes()

	revoker, err := session.New()
	require.NoError(t, err)

	sink, required := a.options()
	opts := []admin.UsersOption{sink, admin.WithSessionRevocation(revoker)}

	for _, o := range required {
		opts = append(opts, o)
	}

	deps.Users, err = admin.NewUsers(adminUserStore{
		UserStore: users, GuardReporter: adminReporter(t, true), TargetChecker: targets, AuditInTx: tx.mock(ctrl),
	}, opts...)
	require.NoError(t, err)
}

// wireAuditAssignments serves the grant of the role ops to u-ada at version 3,
// which would make her version 4.
func wireAuditAssignments(t *testing.T, ctrl *gomock.Controller, tx *auditTxCounter, a auditWiring, deps *httpsec.AdminDeps) {
	t.Helper()

	store := NewMockAdminAssignmentStore(ctrl)
	gomock.InOrder(
		store.EXPECT().ListAssignments(inAuditTx(), adminAda).Return([]*identity.AssignedRole{}, int64(3), nil),
		store.EXPECT().AddAssignment(inAuditTx(), adminAda, int64(3), admin.Assignment{Role: "ops"}).Return(int64(4), nil).Times(1),
		store.EXPECT().ListAssignments(inAuditTx(), adminAda).
			Return([]*identity.AssignedRole{{ID: "g-ops", Name: "ops"}}, int64(4), nil),
	)

	targets := NewMockAdminTargetChecker(ctrl)
	targets.EXPECT().CheckTarget(inAuditTx(), adminAda).Return(nil).AnyTimes()

	sink, required := a.options()
	opts := []admin.AssignmentsOption{sink}

	for _, o := range required {
		opts = append(opts, o)
	}

	var err error

	deps.Assignments, err = admin.NewAssignments(adminAssignmentStore{
		AssignmentStore: store, GuardReporter: adminReporter(t, true), TargetChecker: targets, AuditInTx: tx.mock(ctrl),
	}, opts...)
	require.NoError(t, err)
}
