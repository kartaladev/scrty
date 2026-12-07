package httpsec_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
)

// assignmentWritten asserts a write answered with status and the user's new
// ETag, and no body.
func assignmentWritten(status int, etag string) func(t *testing.T, w *roleWorld, a roleAnswer) {
	return func(t *testing.T, _ *roleWorld, a roleAnswer) {
		t.Helper()

		require.NoError(t, a.err)
		assert.Equal(t, status, a.status)
		assert.Equal(t, etag, a.header.Get("ETag"))
		assert.Empty(t, a.body)
	}
}

// assignmentDenied asserts a 403 for rule, reported as one access denial that
// names the user the route addresses.
func assignmentDenied(op, rule string) func(t *testing.T, w *roleWorld, a roleAnswer) {
	return func(t *testing.T, w *roleWorld, a roleAnswer) {
		t.Helper()

		roleRefused(http.StatusForbidden, admin.ErrEscalation)(t, w, a)

		route := adminRoute{op: op, target: "42"}
		adminDeniedEvent(t, w.events.all(), "u-admin", route, rule, "root@example.com")
	}
}

// TestAdminAssignments holds the assignment routes' scenarios: each is
// conditional on the user's version and answers the user's ETag, a refusal of
// the request's form never reaches the store, and the store's own refusals
// are rendered by the status table. Every answer is marked Cache-Control:
// no-store.
func TestAdminAssignments(t *testing.T) {
	t.Parallel()

	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(2027, 6, 30, 12, 0, 0, 0, time.UTC)

	type testCase struct {
		name   string
		expect func(w *roleWorld)
		req    roleReq
		assert func(t *testing.T, w *roleWorld, a roleAnswer)
	}

	cases := []testCase{
		// List.
		{
			name: "list answers the grants with their dates and the user's ETag",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().ListAssignments(gomock.Any(), identity.UserID("42")).Return([]*identity.AssignedRole{
					{ID: "g-1", Name: "ops", Primary: true, SuperRole: true},
					{ID: "g-2", Name: "audit", StartDate: start, ValidUntil: end},
				}, int64(7), nil)
			},
			req: roleReq{method: http.MethodGet, path: "/admin/users/42/roles"},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.NoError(t, a.err)
				assert.Equal(t, http.StatusOK, a.status)
				assert.Equal(t, `"7"`, a.header.Get("ETag"))
				assert.Equal(t, "application/json", a.header.Get("Content-Type"))

				items := roleItems(t, a, "roles")
				require.Len(t, items, 2)
				assert.Equal(t, "g-1", items[0]["id"])
				assert.Equal(t, "ops", items[0]["role"])
				assert.Equal(t, true, items[0]["primary"])
				assert.Equal(t, true, items[0]["super_role"])
				assert.NotContains(t, items[0], "start", "an unbounded side is left out")
				assert.NotContains(t, items[0], "end")
				assert.Equal(t, "2027-01-01T00:00:00Z", items[1]["start"])
				assert.Equal(t, "2027-06-30T12:00:00Z", items[1]["end"])
			},
		},
		{
			name: "a user with no grants is an empty list with an ETag",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().ListAssignments(gomock.Any(), identity.UserID("42")).Return(nil, int64(1), nil)
			},
			req: roleReq{method: http.MethodGet, path: "/admin/users/42/roles"},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.NoError(t, a.err)
				assert.Equal(t, `"1"`, a.header.Get("ETag"))
				assert.Equal(t, []map[string]any{}, roleItems(t, a, "roles"))
			},
		},
		{
			name: "a store that answers the user's version as zero on a list is an outage, with no ETag",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().ListAssignments(gomock.Any(), identity.UserID("42")).Return(nil, int64(0), nil)
			},
			req:    roleReq{method: http.MethodGet, path: "/admin/users/42/roles"},
			assert: roleVersionOutage,
		},
		{
			name: "list of an unknown user is 404",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().ListAssignments(gomock.Any(), identity.UserID("42")).Return(nil, int64(0), admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodGet, path: "/admin/users/42/roles"},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name:   "an oversized user identifier is 422 from the service and reaches no store",
			req:    roleReq{method: http.MethodGet, path: "/admin/users/" + strings.Repeat("u", 300) + "/roles"},
			assert: roleRefused(http.StatusUnprocessableEntity, admin.ErrInvalidInput),
		},
		{
			name: "a store outage on list answers 500 and no grants",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().ListAssignments(gomock.Any(), identity.UserID("42")).Return(nil, int64(0), errors.New("db down: secret-dsn"))
			},
			req: roleReq{method: http.MethodGet, path: "/admin/users/42/roles"},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.Error(t, a.err)
				assert.Equal(t, http.StatusInternalServerError, a.status)
				assert.Empty(t, a.body)
			},
		},

		// Add.
		{
			name: "add with dates answers 201 and the user's new ETag",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().AddAssignment(gomock.Any(), identity.UserID("42"), int64(7), admin.Assignment{
					Role: "ops", Primary: true, Start: start, End: end,
				}).Return(int64(8), nil)
			},
			req: roleReq{
				method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`,
				body: `{"role":"ops","primary":true,"start":"2027-01-01T00:00:00Z","end":"2027-06-30T12:00:00Z"}`,
			},
			assert: assignmentWritten(http.StatusCreated, `"8"`),
		},
		{
			name: "add with no dates leaves both sides unbounded",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().AddAssignment(gomock.Any(), identity.UserID("42"), int64(7), admin.Assignment{Role: "ops"}).Return(int64(8), nil)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ops"}`},
			assert: assignmentWritten(http.StatusCreated, `"8"`),
		},
		{
			name: "add reads a list of tags against the user's version",
			expect: func(w *roleWorld) {
				gomock.InOrder(
					w.targets.EXPECT().CheckTarget(gomock.Any(), identity.UserID("42")).Return(nil),
					w.assignments.EXPECT().ListAssignments(gomock.Any(), identity.UserID("42")).Return(nil, int64(7), nil),
					w.assignments.EXPECT().AddAssignment(gomock.Any(), identity.UserID("42"), int64(7), admin.Assignment{Role: "ops"}).Return(int64(8), nil),
				)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"6", W/"7", "7"`, body: `{"role":"ops"}`},
			assert: assignmentWritten(http.StatusCreated, `"8"`),
		},
		{
			name:   "a date that is not a time is 422 naming start, not its value",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ops","start":"yesterday"}`},
			assert: roleFieldRefused("start", "yesterday"),
		},
		{
			name:   "a date of the wrong type is 422 naming end",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ops","end":20270630}`},
			assert: roleFieldRefused("end", "20270630"),
		},
		{
			name:   "an end before the start is 422 and reaches no store",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ops","start":"2027-06-30T12:00:00Z","end":"2027-01-01T00:00:00Z"}`},
			assert: roleRefused(http.StatusUnprocessableEntity, admin.ErrInvalidInput),
		},
		{
			name:   "an end equal to the start is 422",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ops","start":"2027-01-01T00:00:00Z","end":"2027-01-01T00:00:00Z"}`},
			assert: roleRefused(http.StatusUnprocessableEntity, admin.ErrInvalidInput),
		},
		{
			name:   "a body without a role is 422",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"primary":true}`},
			assert: roleRefused(http.StatusUnprocessableEntity, admin.ErrInvalidInput),
		},
		{
			name:   "a field the endpoint does not accept is 422 naming it",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ops","user":"7"}`},
			assert: roleFieldRefused("user", "7"),
		},
		{
			name:   "a field given twice is 422 naming it",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ops","role":"root"}`},
			assert: roleFieldRefused("role", "root"),
		},
		{
			name:   "a body that is not JSON is 415",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `role=ops`, headers: map[string]string{"Content-Type": "text/plain"}},
			assert: roleRefused(http.StatusUnsupportedMediaType, httpsec.ErrAdminMediaType),
		},
		{
			name:   "a body that is an array is 400",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `["ops"]`},
			assert: roleRefused(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},
		{
			name:   "the body is judged before If-Match",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", body: `{"role":"ops"}{}`},
			assert: roleRefused(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},
		{
			name:   "add without If-Match is 428",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", body: `{"role":"ops"}`},
			assert: roleRefused(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired),
		},
		{
			name: "add with a weak tag is 412 once the store's rules allow the user, and writes nothing",
			expect: func(w *roleWorld) {
				w.targets.EXPECT().CheckTarget(gomock.Any(), identity.UserID("42")).Return(nil)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `W/"7"`, body: `{"role":"ops"}`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "add with a weak tag on the caller's own user is 403, the rules before the version",
			expect: func(w *roleWorld) {
				w.targets.EXPECT().CheckTarget(gomock.Any(), identity.UserID("42")).Return(admin.EscalationError{Rule: admin.RuleSelf})
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `W/"7"`, body: `{"role":"ops"}`},
			assert: assignmentDenied(httpsec.OperationAdminAssignmentsAdd, "self"),
		},
		{
			name: "add with a list of tags none of which is current is 412 and writes nothing",
			expect: func(w *roleWorld) {
				w.targets.EXPECT().CheckTarget(gomock.Any(), identity.UserID("42")).Return(nil)
				w.assignments.EXPECT().ListAssignments(gomock.Any(), identity.UserID("42")).Return(nil, int64(7), nil)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"5", "6"`, body: `{"role":"ops"}`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "add with a stale tag is 412 and writes nothing",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().AddAssignment(gomock.Any(), identity.UserID("42"), int64(6), gomock.Any()).Return(int64(0), admin.ErrStaleUpdate)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"6"`, body: `{"role":"ops"}`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "a store that answers the user's version as zero after an add is an outage, with no ETag",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().AddAssignment(gomock.Any(), identity.UserID("42"), int64(7), gomock.Any()).Return(int64(0), nil)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ops"}`},
			assert: roleVersionOutage,
		},
		{
			name: "add of a role the store does not hold is 404",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().AddAssignment(gomock.Any(), identity.UserID("42"), int64(7), gomock.Any()).Return(int64(0), admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ghost"}`},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name: "an administrator's own assignments are 403 and reported as self",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().AddAssignment(gomock.Any(), identity.UserID("42"), int64(7), gomock.Any()).Return(int64(0), admin.EscalationError{Rule: admin.RuleSelf})
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"root"}`},
			assert: assignmentDenied(httpsec.OperationAdminAssignmentsAdd, "self"),
		},
		{
			name: "a primary grant that leaves a privilege with no holder is 409",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().AddAssignment(gomock.Any(), identity.UserID("42"), int64(7), gomock.Any()).Return(int64(0), admin.ErrLastHolder)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ops","primary":true}`},
			assert: roleRefused(http.StatusConflict, admin.ErrLastHolder),
		},
		{
			name: "a store outage on add answers 500 and writes nothing",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().AddAssignment(gomock.Any(), identity.UserID("42"), int64(7), gomock.Any()).Return(int64(0), errors.New("db down"))
			},
			req: roleReq{method: http.MethodPost, path: "/admin/users/42/roles", ifMatch: `"7"`, body: `{"role":"ops"}`},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.Error(t, a.err)
				assert.Equal(t, http.StatusInternalServerError, a.status)
				assert.Empty(t, a.header.Get("ETag"), "a refused write answers no version")
			},
		},

		// Remove.
		{
			name: "remove answers 204 and the user's new ETag",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().RemoveAssignment(gomock.Any(), identity.UserID("42"), int64(7), "g-1").Return(int64(8), nil)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/g-1", ifMatch: `"7"`},
			assert: assignmentWritten(http.StatusNoContent, `"8"`),
		},
		{
			name:   "remove without If-Match is 428",
			req:    roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/g-1"},
			assert: roleRefused(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired),
		},
		{
			name: "remove with version zero on the caller's own user is 403, the rules before the version",
			expect: func(w *roleWorld) {
				w.targets.EXPECT().CheckTarget(gomock.Any(), identity.UserID("42")).Return(admin.EscalationError{Rule: admin.RuleSelf})
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/g-1", ifMatch: `"0"`},
			assert: assignmentDenied(httpsec.OperationAdminAssignmentsRemove, "self"),
		},
		{
			name:   "remove with a malformed If-Match is 400",
			req:    roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/g-1", ifMatch: `"07"`},
			assert: roleRefused(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},
		{
			name: "remove with a stale tag is 412",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().RemoveAssignment(gomock.Any(), identity.UserID("42"), int64(6), "g-1").Return(int64(0), admin.ErrStaleUpdate)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/g-1", ifMatch: `"6"`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "a store that answers the user's version as zero after a removal is an outage, with no ETag",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().RemoveAssignment(gomock.Any(), identity.UserID("42"), int64(7), "g-1").Return(int64(0), nil)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/g-1", ifMatch: `"7"`},
			assert: roleVersionOutage,
		},
		{
			name: "remove of an unknown grant is 404",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().RemoveAssignment(gomock.Any(), identity.UserID("42"), int64(7), "g-9").Return(int64(0), admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/g-9", ifMatch: `"7"`},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name:   "an oversized grant identifier is 422 from the service and reaches no store",
			req:    roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/" + strings.Repeat("g", 300), ifMatch: `"7"`},
			assert: roleRefused(http.StatusUnprocessableEntity, admin.ErrInvalidInput),
		},
		{
			name: "removing an administrator's own grant is 403 and reported as self",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().RemoveAssignment(gomock.Any(), identity.UserID("42"), int64(7), "g-1").Return(int64(0), admin.EscalationError{Rule: admin.RuleSelf})
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/g-1", ifMatch: `"7"`},
			assert: assignmentDenied(httpsec.OperationAdminAssignmentsRemove, "self"),
		},
		{
			name: "removing the last super-role holder's grant is 409",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().RemoveAssignment(gomock.Any(), identity.UserID("42"), int64(7), "g-1").Return(int64(0), admin.ErrLastHolder)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/g-1", ifMatch: `"7"`},
			assert: roleRefused(http.StatusConflict, admin.ErrLastHolder),
		},
		{
			name: "a store outage on remove answers 500",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().RemoveAssignment(gomock.Any(), identity.UserID("42"), int64(7), "g-1").Return(int64(0), errors.New("db down"))
			},
			req: roleReq{method: http.MethodDelete, path: "/admin/users/42/roles/g-1", ifMatch: `"7"`},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.Error(t, a.err)
				assert.Equal(t, http.StatusInternalServerError, a.status)
				assert.Empty(t, a.header.Get("ETag"))
			},
		},

		// Primary.
		{
			name: "primary answers 204 and the user's new ETag",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().SetPrimary(gomock.Any(), identity.UserID("42"), int64(7), "g-2").Return(int64(8), nil)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles/g-2/primary", ifMatch: `"7"`},
			assert: assignmentWritten(http.StatusNoContent, `"8"`),
		},
		{
			name:   "primary without If-Match is 428",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles/g-2/primary"},
			assert: roleRefused(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired),
		},
		{
			name:   "primary with a star If-Match is 428",
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles/g-2/primary", ifMatch: `*`},
			assert: roleRefused(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired),
		},
		{
			name: "primary with a stale tag is 412",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().SetPrimary(gomock.Any(), identity.UserID("42"), int64(6), "g-2").Return(int64(0), admin.ErrStaleUpdate)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles/g-2/primary", ifMatch: `"6"`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "primary with a weak tag on an unknown user is 404, existence before the version",
			expect: func(w *roleWorld) {
				w.targets.EXPECT().CheckTarget(gomock.Any(), identity.UserID("42")).Return(admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles/g-2/primary", ifMatch: `W/"7"`},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name: "primary of an unknown grant is 404",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().SetPrimary(gomock.Any(), identity.UserID("42"), int64(7), "g-9").Return(int64(0), admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles/g-9/primary", ifMatch: `"7"`},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name: "marking an administrator's own grant primary is 403 and reported as self",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().SetPrimary(gomock.Any(), identity.UserID("42"), int64(7), "g-2").Return(int64(0), admin.EscalationError{Rule: admin.RuleSelf})
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles/g-2/primary", ifMatch: `"7"`},
			assert: assignmentDenied(httpsec.OperationAdminAssignmentsPrimary, "self"),
		},
		{
			name: "a primary change that leaves a privilege with no holder is 409",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().SetPrimary(gomock.Any(), identity.UserID("42"), int64(7), "g-2").Return(int64(0), admin.ErrLastHolder)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/users/42/roles/g-2/primary", ifMatch: `"7"`},
			assert: roleRefused(http.StatusConflict, admin.ErrLastHolder),
		},
		{
			name: "a store outage on primary answers 500",
			expect: func(w *roleWorld) {
				w.assignments.EXPECT().SetPrimary(gomock.Any(), identity.UserID("42"), int64(7), "g-2").Return(int64(0), errors.New("db down"))
			},
			req: roleReq{method: http.MethodPost, path: "/admin/users/42/roles/g-2/primary", ifMatch: `"7"`},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.Error(t, a.err)
				assert.Equal(t, http.StatusInternalServerError, a.status)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newRoleWorld(t, roleWorldSetup{})
			if tc.expect != nil {
				tc.expect(w)
			}

			a := w.send(t, tc.req)
			tc.assert(t, w, a)

			// Every administration answer, a refusal included, is never stored.
			assert.Equal(t, "no-store", a.header.Get("Cache-Control"))
		})
	}
}
