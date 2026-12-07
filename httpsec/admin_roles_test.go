package httpsec_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/ratelimit"
)

// roleRefused asserts a refusal: its status and the sentinel it matches, with
// the refusal's own text carrying nothing a client sent.
func roleRefused(status int, kind error) func(t *testing.T, w *roleWorld, a roleAnswer) {
	return func(t *testing.T, _ *roleWorld, a roleAnswer) {
		t.Helper()

		require.Error(t, a.err, "the request is refused")
		require.ErrorIs(t, a.err, kind)
		assert.Equal(t, status, a.status)
	}
}

// roleFieldRefused asserts a 422 naming field, and not the value sent.
func roleFieldRefused(field, secret string) func(t *testing.T, w *roleWorld, a roleAnswer) {
	return func(t *testing.T, _ *roleWorld, a roleAnswer) {
		t.Helper()

		require.ErrorIs(t, a.err, httpsec.ErrAdminFieldRefused)
		assert.Equal(t, http.StatusUnprocessableEntity, a.status)
		assert.Contains(t, a.err.Error(), fmt.Sprintf("%q", field))

		if secret != "" {
			assert.NotContains(t, a.err.Error(), secret, "the refusal never repeats a value")
		}
	}
}

// roleServedETag asserts a 200 or 201 answering the record's ETag.
func roleServedETag(status int, etag string) func(t *testing.T, w *roleWorld, a roleAnswer) {
	return func(t *testing.T, _ *roleWorld, a roleAnswer) {
		t.Helper()

		require.NoError(t, a.err)
		assert.Equal(t, status, a.status)
		assert.Equal(t, etag, a.header.Get("ETag"))
		assert.Equal(t, "application/json", a.header.Get("Content-Type"))
	}
}

// roleVersionOutage asserts the answer to a store's version below one: 500,
// no ETag and nothing that echoes the version.
func roleVersionOutage(t *testing.T, _ *roleWorld, a roleAnswer) {
	t.Helper()

	require.Error(t, a.err)
	assert.Equal(t, http.StatusInternalServerError, a.status)
	assert.Empty(t, a.header.Get("ETag"), "a version no client can echo is never sent as a tag")
	assert.Empty(t, a.body)
}

// roleDeleted asserts a 204 with no body.
func roleDeleted(t *testing.T, _ *roleWorld, a roleAnswer) {
	t.Helper()

	require.NoError(t, a.err)
	assert.Equal(t, http.StatusNoContent, a.status)
	assert.Empty(t, a.body)
}

// TestAdminRoles holds the role routes' scenarios: what each answers, the
// refusals that never reach the store, and the store's own refusals as the
// status table renders them. Every answer is marked Cache-Control: no-store,
// whoever wrote it.
func TestAdminRoles(t *testing.T) {
	t.Parallel()

	ops := admin.Role{Name: "ops", DisplayName: "Operations", Description: "runs it", Labels: []string{"eu"}, Version: 3, Assigned: 2}
	root := admin.Role{Name: "root", DisplayName: "Root", SuperRole: true, Version: 1, Assigned: 1}

	updated := ops
	updated.SuperRole, updated.Version = true, 4

	type testCase struct {
		name   string
		setup  roleWorldSetup
		expect func(w *roleWorld)
		before []roleReq
		req    roleReq
		assert func(t *testing.T, w *roleWorld, a roleAnswer)
	}

	cases := []testCase{
		// List.
		{
			name: "list answers every role with its user count",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().ListRoles(gomock.Any(), "").Return([]admin.Role{ops, root}, nil)
			},
			req: roleReq{method: http.MethodGet, path: "/admin/roles"},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.NoError(t, a.err)
				assert.Equal(t, http.StatusOK, a.status)
				assert.Equal(t, "application/json", a.header.Get("Content-Type"))

				items := roleItems(t, a, "roles")
				require.Len(t, items, 2)
				assert.Equal(t, "ops", items[0]["name"])
				assert.EqualValues(t, 2, items[0]["user_count"])
				assert.Equal(t, false, items[0]["super_role"])
				assert.Equal(t, []any{"eu"}, items[0]["labels"])
				assert.Equal(t, true, items[1]["super_role"])
				assert.Equal(t, []any{}, items[1]["labels"], "no labels is an empty list, not null")
			},
		},
		{
			name: "a list holding a role at version zero is an outage, and lists nothing",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().ListRoles(gomock.Any(), "").Return([]admin.Role{ops, {Name: "ghost"}}, nil)
			},
			req:    roleReq{method: http.MethodGet, path: "/admin/roles"},
			assert: roleVersionOutage,
		},
		{
			name: "list with no roles is an empty list",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().ListRoles(gomock.Any(), "").Return(nil, nil)
			},
			req: roleReq{method: http.MethodGet, path: "/admin/roles"},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.NoError(t, a.err)
				assert.Equal(t, http.StatusOK, a.status)
				assert.Equal(t, []map[string]any{}, roleItems(t, a, "roles"))
			},
		},
		{
			name: "a spent budget answers 429 with Retry-After and reads no role",
			setup: func() roleWorldSetup {
				l, err := ratelimit.NewMemoryLimiter(1, time.Minute)
				require.NoError(t, err)

				return roleWorldSetup{admin: []httpsec.AdminOption{httpsec.WithAdminListLimiter(l, time.Minute)}}
			}(),
			expect: func(w *roleWorld) {
				w.roles.EXPECT().ListRoles(gomock.Any(), "").Return([]admin.Role{ops}, nil).Times(1)
			},
			before: []roleReq{{method: http.MethodGet, path: "/admin/roles"}},
			req:    roleReq{method: http.MethodGet, path: "/admin/roles"},
			assert: func(t *testing.T, w *roleWorld, a roleAnswer) {
				roleRefused(http.StatusTooManyRequests, httpsec.ErrAdminListThrottled)(t, w, a)
				assert.Equal(t, "60", a.header.Get("Retry-After"))
			},
		},
		{
			name: "a budget that cannot be decided refuses the listing with 503",
			setup: roleWorldSetup{admin: []httpsec.AdminOption{
				httpsec.WithAdminListLimiter(roleChargerDown{}, time.Minute),
			}},
			req: roleReq{method: http.MethodGet, path: "/admin/roles"},
			assert: func(t *testing.T, w *roleWorld, a roleAnswer) {
				roleRefused(http.StatusServiceUnavailable, httpsec.ErrAdminListUnavailable)(t, w, a)
				assert.NotContains(t, a.err.Error(), "budget store down")
			},
		},
		{
			name:  "a consumer who turned the budget off lists past the default budget",
			setup: roleWorldSetup{admin: []httpsec.AdminOption{httpsec.WithoutAdminListLimit()}},
			expect: func(w *roleWorld) {
				w.roles.EXPECT().ListRoles(gomock.Any(), "").Return([]admin.Role{ops}, nil).Times(61)
			},
			before: func() []roleReq {
				reqs := make([]roleReq, 60)
				for i := range reqs {
					reqs[i] = roleReq{method: http.MethodGet, path: "/admin/roles"}
				}

				return reqs
			}(),
			req: roleReq{method: http.MethodGet, path: "/admin/roles"},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.NoError(t, a.err)
				assert.Equal(t, http.StatusOK, a.status)
			},
		},
		{
			name: "a store outage on list answers 500 and no roles",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().ListRoles(gomock.Any(), "").Return(nil, errors.New("db down: secret-dsn"))
			},
			req: roleReq{method: http.MethodGet, path: "/admin/roles"},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.Error(t, a.err)
				assert.Equal(t, http.StatusInternalServerError, a.status)
				assert.Empty(t, a.body)
			},
		},

		// Create.
		{
			name: "create answers 201 with the role and its ETag",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().CreateRole(gomock.Any(), admin.Role{
					Name: "eu-ops", DisplayName: "EU ops", Description: "runs eu", Labels: []string{"eu"}, SuperRole: true,
				}).Return(admin.Role{
					Name: "eu-ops", DisplayName: "EU ops", Description: "runs eu", Labels: []string{"eu"}, SuperRole: true, Version: 1,
				}, nil)
			},
			req: roleReq{
				method: http.MethodPost, path: "/admin/roles",
				body: `{"name":"eu-ops","display_name":"EU ops","description":"runs eu","labels":["eu"],"super_role":true}`,
			},
			assert: func(t *testing.T, w *roleWorld, a roleAnswer) {
				roleServedETag(http.StatusCreated, `"1"`)(t, w, a)

				doc := roleDoc(t, a)
				assert.Equal(t, "eu-ops", doc["name"])
				assert.Equal(t, true, doc["super_role"])
				assert.EqualValues(t, 1, doc["version"])
			},
		},
		{
			name:   "a role name containing a slash is 422 naming name and creates nothing",
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":"ops/eu"}`},
			assert: roleFieldRefused("name", "ops/eu"),
		},
		{
			name:   "a role name that is a dot segment is 422 naming name",
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":".."}`},
			assert: roleFieldRefused("name", ""),
		},
		{
			name:   "a role name that is a single dot is 422 naming name",
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":"."}`},
			assert: roleFieldRefused("name", ""),
		},
		{
			name:   "a body without a name is 422 from the service and creates nothing",
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"display_name":"x"}`},
			assert: roleRefused(http.StatusUnprocessableEntity, admin.ErrInvalidInput),
		},
		{
			name:   "a server-owned version is 422 naming version",
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":"ops","version":9}`},
			assert: roleFieldRefused("version", ""),
		},
		{
			name:   "a name of the wrong type is 422 naming name, not its value",
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":12345}`},
			assert: roleFieldRefused("name", "12345"),
		},
		{
			name:   "a key given twice is 422 naming it",
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":"a","name":"b"}`},
			assert: roleFieldRefused("name", ""),
		},
		{
			name:   "a body that is not JSON is 415",
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `name=ops`, headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
			assert: roleRefused(http.StatusUnsupportedMediaType, httpsec.ErrAdminMediaType),
		},
		{
			name:   "trailing data after the object is 400",
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":"ops"}{}`},
			assert: roleRefused(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},
		{
			name:   "a body over the consumer's limit is 413",
			setup:  roleWorldSetup{admin: []httpsec.AdminOption{httpsec.WithAdminBodyLimit(32)}},
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":"ops","description":"` + strings.Repeat("x", 64) + `"}`},
			assert: roleRefused(http.StatusRequestEntityTooLarge, httpsec.ErrAdminBodyTooLarge),
		},
		{
			name: "a taken name is 409",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().CreateRole(gomock.Any(), gomock.Any()).Return(admin.Role{}, admin.AlreadyExistsError{Field: admin.FieldRole})
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":"ops"}`},
			assert: roleRefused(http.StatusConflict, admin.ErrAlreadyExists),
		},
		{
			name: "a store outage on create answers 500 and no role",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().CreateRole(gomock.Any(), gomock.Any()).Return(admin.Role{}, errors.New("db down"))
			},
			req: roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":"ops"}`},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.Error(t, a.err)
				assert.Equal(t, http.StatusInternalServerError, a.status)
				assert.Empty(t, a.body)
			},
		},
		{
			name: "a store that answers a created role at version zero is an outage, with no ETag",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().CreateRole(gomock.Any(), gomock.Any()).Return(admin.Role{Name: "ops"}, nil)
			},
			req:    roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":"ops"}`},
			assert: roleVersionOutage,
		},
		{
			name: "the store's refusal of the actor is 403 and reported as an access denial",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().CreateRole(gomock.Any(), gomock.Any()).Return(admin.Role{}, admin.EscalationError{Rule: admin.RuleSuperActor})
			},
			req: roleReq{method: http.MethodPost, path: "/admin/roles", body: `{"name":"ops"}`},
			assert: func(t *testing.T, w *roleWorld, a roleAnswer) {
				roleRefused(http.StatusForbidden, admin.ErrEscalation)(t, w, a)
				adminDeniedEvent(t, w.events.all(), "u-admin", adminRouteFor(t, httpsec.OperationAdminRolesCreate), "super-actor", "root@example.com")
			},
		},

		// Get.
		{
			name: "get answers the role with its ETag",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops").Return(ops, nil)
			},
			req: roleReq{method: http.MethodGet, path: "/admin/roles/ops"},
			assert: func(t *testing.T, w *roleWorld, a roleAnswer) {
				roleServedETag(http.StatusOK, `"3"`)(t, w, a)
				assert.Equal(t, "Operations", roleDoc(t, a)["display_name"])
			},
		},
		{
			name: "a store that answers a role at version zero is an outage, with no ETag",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops").Return(admin.Role{Name: "ops"}, nil)
			},
			req:    roleReq{method: http.MethodGet, path: "/admin/roles/ops"},
			assert: roleVersionOutage,
		},
		{
			name: "get of an unknown role is 404",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ghost").Return(admin.Role{}, admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodGet, path: "/admin/roles/ghost"},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name: "get names a role by its decoded path value",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops team").Return(admin.Role{Name: "ops team", Version: 2}, nil)
			},
			req:    roleReq{method: http.MethodGet, path: "/admin/roles/ops%20team"},
			assert: roleServedETag(http.StatusOK, `"2"`),
		},
		{
			name: "a store outage on get answers 500",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops").Return(admin.Role{}, errors.New("db down"))
			},
			req: roleReq{method: http.MethodGet, path: "/admin/roles/ops"},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.Error(t, a.err)
				assert.Equal(t, http.StatusInternalServerError, a.status)
			},
		},

		// Update.
		{
			name: "patch clearing nothing but setting the super flag answers 200 with the new ETag",
			expect: func(w *roleWorld) {
				super := true

				w.roles.EXPECT().UpdateRole(gomock.Any(), "ops", int64(3), admin.RoleChange{SuperRole: &super}).Return(updated, nil)
			},
			req: roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}`, ifMatch: `"3"`},
			assert: func(t *testing.T, w *roleWorld, a roleAnswer) {
				roleServedETag(http.StatusOK, `"4"`)(t, w, a)
				assert.Equal(t, true, roleDoc(t, a)["super_role"])
			},
		},
		{
			name: "patch carries every field it names, and an empty labels list removes them",
			expect: func(w *roleWorld) {
				name, desc, labels := "New", "d2", []string{}

				w.roles.EXPECT().UpdateRole(gomock.Any(), "ops", int64(3), admin.RoleChange{
					DisplayName: &name, Description: &desc, Labels: &labels,
				}).Return(updated, nil)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"display_name":"New","description":"d2","labels":[]}`, ifMatch: `"3"`},
			assert: roleServedETag(http.StatusOK, `"4"`),
		},
		{
			name: "clearing the super flag of the last holder is 409 and changes nothing",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().UpdateRole(gomock.Any(), "root", int64(1), gomock.Any()).Return(admin.Role{}, admin.ErrLastHolder)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/root", body: `{"super_role":false}`, ifMatch: `"1"`},
			assert: roleRefused(http.StatusConflict, admin.ErrLastHolder),
		},
		{
			name: "a list of tags holding the current one is served, against the role's version",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops").Return(ops, nil)
				w.roles.EXPECT().UpdateRole(gomock.Any(), "ops", int64(3), gomock.Any()).Return(updated, nil)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}`, ifMatch: `"2", W/"3", "3"`},
			assert: roleServedETag(http.StatusOK, `"4"`),
		},
		{
			name: "a list of tags none of which is current is 412 and writes nothing",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops").Return(ops, nil)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}`, ifMatch: `"2", "1"`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "a stale tag is 412 and writes nothing",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().UpdateRole(gomock.Any(), "ops", int64(2), gomock.Any()).Return(admin.Role{}, admin.ErrStaleUpdate)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}`, ifMatch: `"2"`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "a weak tag is 412 once the role is known, and writes nothing",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops").Return(ops, nil)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}`, ifMatch: `W/"3"`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "version zero never matches, and is 412 rather than a store error",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops").Return(ops, nil)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}`, ifMatch: `"0"`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "a weak tag on an unknown role is 404, existence before the version",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ghost").Return(admin.Role{}, admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ghost", body: `{"super_role":true}`, ifMatch: `W/"3"`},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name: "version zero on deleting an unknown role is 404, existence before the version",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ghost").Return(admin.Role{}, admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/ghost", ifMatch: `"0"`},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name:   "no If-Match is 428",
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}`},
			assert: roleRefused(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired),
		},
		{
			name:   "a star If-Match is 428",
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}`, ifMatch: `*`},
			assert: roleRefused(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired),
		},
		{
			name:   "an If-Match that is no entity tag is 400",
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}`, ifMatch: `3`},
			assert: roleRefused(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},
		{
			name:   "an If-Match overflowing int64 is 400",
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}`, ifMatch: `"99999999999999999999"`},
			assert: roleRefused(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},
		{
			name:   "the body is judged before If-Match",
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":true}{}`},
			assert: roleRefused(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},
		{
			name:   "the name cannot be patched",
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"name":"other"}`, ifMatch: `"3"`},
			assert: roleFieldRefused("name", "other"),
		},
		{
			name:   "a super flag of the wrong type is 422 naming super_role",
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"super_role":"yes"}`, ifMatch: `"3"`},
			assert: roleFieldRefused("super_role", "yes"),
		},
		{
			name: "an empty patch changes nothing and answers the current role with its ETag",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops").Return(ops, nil)
			},
			req: roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{}`, ifMatch: `"3"`},
			assert: func(t *testing.T, w *roleWorld, a roleAnswer) {
				roleServedETag(http.StatusOK, `"3"`)(t, w, a)

				doc := roleDoc(t, a)
				assert.EqualValues(t, 3, doc["version"], "the version is unchanged")
				assert.Equal(t, "Operations", doc["display_name"])
			},
		},
		{
			name: "a patch naming only nulls changes nothing, as an empty one",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops").Return(ops, nil)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"labels":null,"super_role":null}`, ifMatch: `"3"`},
			assert: roleServedETag(http.StatusOK, `"3"`),
		},
		{
			name: "an empty patch with a stale tag is 412 and writes nothing",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ops").Return(ops, nil)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{}`, ifMatch: `"2"`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name:   "an empty patch without If-Match is 428 and reads nothing",
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{}`},
			assert: roleRefused(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired),
		},
		{
			name: "an empty patch of an unknown role is 404",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().GetRole(gomock.Any(), "ghost").Return(admin.Role{}, admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ghost", body: `{}`, ifMatch: `"3"`},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name: "patch of an unknown role is 404",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().UpdateRole(gomock.Any(), "ghost", int64(3), gomock.Any()).Return(admin.Role{}, admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodPatch, path: "/admin/roles/ghost", body: `{"description":"x"}`, ifMatch: `"3"`},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name: "the role demoted-actor refusal on patch is 403 and reported",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().UpdateRole(gomock.Any(), "ops", int64(3), gomock.Any()).Return(admin.Role{}, admin.EscalationError{Rule: admin.RuleSuperActor})
			},
			req: roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"description":"x"}`, ifMatch: `"3"`},
			assert: func(t *testing.T, w *roleWorld, a roleAnswer) {
				roleRefused(http.StatusForbidden, admin.ErrEscalation)(t, w, a)
				adminDeniedEvent(t, w.events.all(), "u-admin", adminRouteFor(t, httpsec.OperationAdminRolesUpdate), "super-actor", "root@example.com")
			},
		},
		{
			name: "a store outage on patch answers 500 and writes nothing",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().UpdateRole(gomock.Any(), "ops", int64(3), gomock.Any()).Return(admin.Role{}, errors.New("db down"))
			},
			req: roleReq{method: http.MethodPatch, path: "/admin/roles/ops", body: `{"description":"x"}`, ifMatch: `"3"`},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.Error(t, a.err)
				assert.Equal(t, http.StatusInternalServerError, a.status)
				assert.Empty(t, a.body)
			},
		},

		// Delete.
		{
			name: "delete answers 204 and removes an unassigned role",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().DeleteRole(gomock.Any(), "ops", int64(3), false).Return(nil)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/ops", ifMatch: `"3"`},
			assert: roleDeleted,
		},
		{
			name: "force=true deletes an assigned role",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().DeleteRole(gomock.Any(), "ops", int64(3), true).Return(nil)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/ops?force=true", ifMatch: `"3"`},
			assert: roleDeleted,
		},
		{
			name: "force=false is the default",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().DeleteRole(gomock.Any(), "ops", int64(3), false).Return(nil)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/ops?force=false", ifMatch: `"3"`},
			assert: roleDeleted,
		},
		{
			name:   "force=1 is 422 naming force and deletes nothing",
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/ops?force=1", ifMatch: `"3"`},
			assert: roleFieldRefused("force", ""),
		},
		{
			name:   "force sent twice is 422 naming force",
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/ops?force=true&force=true", ifMatch: `"3"`},
			assert: roleFieldRefused("force", ""),
		},
		{
			name: "an assigned role without force is 409",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().DeleteRole(gomock.Any(), "ops", int64(3), false).Return(admin.ErrStillAssigned)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/ops", ifMatch: `"3"`},
			assert: roleRefused(http.StatusConflict, admin.ErrStillAssigned),
		},
		{
			name: "a forced delete that would leave no super holder is 409",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().DeleteRole(gomock.Any(), "root", int64(1), true).Return(admin.ErrLastHolder)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/root?force=true", ifMatch: `"1"`},
			assert: roleRefused(http.StatusConflict, admin.ErrLastHolder),
		},
		{
			name:   "delete without If-Match is 428",
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/ops"},
			assert: roleRefused(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired),
		},
		{
			name: "delete with a stale tag is 412",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().DeleteRole(gomock.Any(), "ops", int64(2), false).Return(admin.ErrStaleUpdate)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/ops", ifMatch: `"2"`},
			assert: roleRefused(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name: "delete of an unknown role is 404",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().DeleteRole(gomock.Any(), "ghost", int64(3), false).Return(admin.ErrNotFound)
			},
			req:    roleReq{method: http.MethodDelete, path: "/admin/roles/ghost", ifMatch: `"3"`},
			assert: roleRefused(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name: "a store outage on delete answers 500",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().DeleteRole(gomock.Any(), "ops", int64(3), false).Return(errors.New("db down"))
			},
			req: roleReq{method: http.MethodDelete, path: "/admin/roles/ops", ifMatch: `"3"`},
			assert: func(t *testing.T, _ *roleWorld, a roleAnswer) {
				require.Error(t, a.err)
				assert.Equal(t, http.StatusInternalServerError, a.status)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newRoleWorld(t, tc.setup)
			if tc.expect != nil {
				tc.expect(w)
			}

			for _, req := range tc.before {
				w.send(t, req)
			}

			a := w.send(t, tc.req)
			tc.assert(t, w, a)

			// Every administration answer, a refusal included, is never stored.
			assert.Equal(t, "no-store", a.header.Get("Cache-Control"))
		})
	}
}

// TestAdminListBudget holds the per-administrator list budget as it spans
// the user and role listings: the default of 60 within a minute with no
// option, one budget per administrator that both routes spend, and a charge
// made before the query is judged.
func TestAdminListBudget(t *testing.T) {
	t.Parallel()

	const (
		users = "/admin/users"
		roles = "/admin/roles"
	)

	type step struct {
		req    roleReq
		status int
	}

	get := func(path string) roleReq { return roleReq{method: http.MethodGet, path: path} }

	// other is the request of the second administrator.
	other := func(path string) roleReq {
		return roleReq{method: http.MethodGet, path: path, headers: map[string]string{roleActorHeader: "second"}}
	}

	// times is n identical steps answered with status.
	times := func(n int, req roleReq, status int) []step {
		steps := make([]step, n)
		for i := range steps {
			steps[i] = step{req: req, status: status}
		}

		return steps
	}

	secondAdmin := adminSuperPrincipal()
	secondAdmin.ID = "u-admin-2"

	budgetOf := func(limit int) []httpsec.AdminOption {
		l, err := ratelimit.NewMemoryLimiter(limit, time.Minute)
		require.NoError(t, err)

		return []httpsec.AdminOption{httpsec.WithAdminListLimiter(l, time.Minute)}
	}

	throttled := func(t *testing.T, _ *roleWorld, a roleAnswer) {
		t.Helper()

		require.ErrorIs(t, a.err, httpsec.ErrAdminListThrottled)
		assert.Equal(t, http.StatusTooManyRequests, a.status)
		assert.Equal(t, "60", a.header.Get("Retry-After"), "the window, in seconds")
	}

	served := func(t *testing.T, _ *roleWorld, a roleAnswer) {
		t.Helper()

		require.NoError(t, a.err)
		assert.Equal(t, http.StatusOK, a.status)
	}

	type testCase struct {
		name   string
		setup  roleWorldSetup
		expect func(w *roleWorld)
		before []step
		req    roleReq
		assert func(t *testing.T, w *roleWorld, a roleAnswer)
	}

	cases := []testCase{
		{
			name: "with no option, 60 listings are served within the window and the 61st is 429 with Retry-After the window",
			expect: func(w *roleWorld) {
				w.roles.EXPECT().ListRoles(gomock.Any(), "").Return(nil, nil).Times(60)
			},
			before: times(60, get(roles), http.StatusOK),
			req:    get(roles),
			assert: throttled,
		},
		{
			name:  "another administrator is served when the first has spent the budget",
			setup: roleWorldSetup{other: secondAdmin},
			expect: func(w *roleWorld) {
				w.roles.EXPECT().ListRoles(gomock.Any(), "").Return(nil, nil).Times(61)
			},
			before: append(times(60, get(roles), http.StatusOK), step{req: get(roles), status: http.StatusTooManyRequests}),
			req:    other(roles),
			assert: served,
		},
		{
			name:  "a refused query is 422 and spends one unit of the budget",
			setup: roleWorldSetup{admin: budgetOf(2)},
			expect: func(w *roleWorld) {
				w.users.EXPECT().ListUsers(gomock.Any(), gomock.Any()).Return(nil, nil).Times(1)
			},
			before: []step{
				{req: get(users + "?active=maybe"), status: http.StatusUnprocessableEntity},
				{req: get(users), status: http.StatusOK},
			},
			req:    get(users),
			assert: throttled,
		},
		{
			name: "query parameters the route does not know are ignored",
			expect: func(w *roleWorld) {
				w.users.EXPECT().ListUsers(gomock.Any(), gomock.Any()).DoAndReturn(
					func(_ context.Context, q admin.UserQuery) ([]admin.User, error) {
						assert.Equal(t, admin.UserQuery{Limit: admin.DefaultPageSize}, q)

						return nil, nil
					})
			},
			req:    get(users + "?utm_source=mail&sort=name&Active=no"),
			assert: served,
		},
		{
			name:  "role listings ignore unknown query parameters too",
			setup: roleWorldSetup{},
			expect: func(w *roleWorld) {
				w.roles.EXPECT().ListRoles(gomock.Any(), "").Return(nil, nil)
			},
			req:    get(roles + "?utm_source=mail&sort=name"),
			assert: served,
		},
		{
			name:  "user and role listings spend one budget: users spent, roles refused",
			setup: roleWorldSetup{admin: budgetOf(1)},
			expect: func(w *roleWorld) {
				w.users.EXPECT().ListUsers(gomock.Any(), gomock.Any()).Return(nil, nil).Times(1)
			},
			before: []step{{req: get(users), status: http.StatusOK}},
			req:    get(roles),
			assert: throttled,
		},
		{
			name:  "user and role listings spend one budget: roles spent, users refused",
			setup: roleWorldSetup{admin: budgetOf(1)},
			expect: func(w *roleWorld) {
				w.roles.EXPECT().ListRoles(gomock.Any(), "").Return(nil, nil).Times(1)
			},
			before: []step{{req: get(roles), status: http.StatusOK}},
			req:    get(users),
			assert: throttled,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newRoleWorld(t, tc.setup)
			if tc.expect != nil {
				tc.expect(w)
			}

			for i, s := range tc.before {
				a := w.send(t, s.req)
				require.Equal(t, s.status, a.status, "request %d before the one judged: %v", i+1, a.err)
			}

			tc.assert(t, w, w.send(t, tc.req))
		})
	}
}
