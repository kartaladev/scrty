package httpsec_test

import (
	"context"
	"encoding/json"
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
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/ratelimit"
)

// The user routes run end to end here: the chain's checks, the route's
// handler, the real admin.Users service, and strict doubles for its store,
// its write-guard checker and the session store its revocations go through.
// A store call no row expects fails that row, so a row that expects none
// proves nothing was read or written.

const adminAdaPath = "/admin/users/u-ada"

// adminDenied asserts exactly one AdminAccessDenied naming the super
// administrator as actor, target, operation and the store's rule.
func adminDenied(t *testing.T, w *adminUsersWorld, target, operation string, rule admin.EscalationRule) {
	t.Helper()

	denied := w.deniedEvents()
	require.Len(t, denied, 1)
	assert.Equal(t, string(adminSelf), denied[0].Actor)
	assert.Equal(t, target, denied[0].Target)
	assert.Equal(t, operation, denied[0].Operation)
	assert.Equal(t, string(rule), denied[0].Cause)
}

// adminVersionOutage asserts the answer to a store's version below one: 500,
// no ETag and nothing that echoes the version.
func adminVersionOutage(t *testing.T, out adminUsersOutcome) {
	t.Helper()

	require.Error(t, out.err)
	assert.Equal(t, http.StatusInternalServerError, out.status)
	assert.Empty(t, out.header.Get("ETag"), "a version no client can echo is never sent as a tag")
	assert.Empty(t, out.body)
	assertNoStore(t, out)
}

func TestAdminUsersList(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		setup  func(t *testing.T) adminUsersSetup
		expect func(t *testing.T, w *adminUsersWorld)
		// before runs requests ahead of the one judged.
		before func(t *testing.T, w *adminUsersWorld)
		query  string
		assert func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome)
	}

	cases := []testCase{
		{
			name: "every filter and the page size reach the service, and a full page carries next",
			expect: func(t *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().ListUsers(gomock.Any(), gomock.Any()).DoAndReturn(
					func(_ context.Context, q admin.UserQuery) ([]admin.User, error) {
						assert.Equal(t, "ad", q.Search)
						require.NotNil(t, q.Active)
						assert.False(t, *q.Active)
						assert.Equal(t, "ops", q.Role)
						assert.Equal(t, "o-1", q.Organization)
						assert.Equal(t, "g-1", q.Group)
						require.NotNil(t, q.Attribute)
						assert.Equal(t, admin.AttributeMatch{Name: "team", Value: "engines"}, *q.Attribute)
						assert.Equal(t, 1, q.Limit)
						assert.Zero(t, q.Offset)

						return []admin.User{adminAdaAt(3, true)}, nil
					})
			},
			query: "?search=ad&active=false&role=ops&organization=o-1&group=g-1&attribute_name=team&attribute_value=engines&page_size=1",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.NoError(t, out.err)
				assert.Equal(t, http.StatusOK, out.status)
				assertNoStore(t, out)
				assert.Empty(t, out.header.Get("ETag"), "a list carries no single version")

				page := out.pageDoc(t)
				require.Len(t, page.Users, 1)
				assert.Equal(t, "u-ada", page.Users[0].ID)
				assert.Equal(t, "ada", page.Users[0].Username)
				assert.Equal(t, int64(3), page.Users[0].Version)
				assert.NotEmpty(t, page.Next)
			},
		},
		{
			name: "no filter lists the default page from the start, and a short page has no next",
			expect: func(t *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().ListUsers(gomock.Any(), gomock.Any()).DoAndReturn(
					func(_ context.Context, q admin.UserQuery) ([]admin.User, error) {
						assert.Equal(t, admin.UserQuery{Limit: admin.DefaultPageSize}, q)

						return nil, nil
					})
			},
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.NoError(t, out.err)
				assert.Equal(t, http.StatusOK, out.status)

				page := out.pageDoc(t)
				assert.NotNil(t, page.Users)
				assert.Empty(t, page.Users)
				assert.Empty(t, page.Next)
				assert.Contains(t, string(out.body), `"users":[]`, "an empty page is an empty array, not null")
			},
		},
		{
			name: "an offset jumps to a page",
			expect: func(t *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().ListUsers(gomock.Any(), gomock.Any()).DoAndReturn(
					func(_ context.Context, q admin.UserQuery) ([]admin.User, error) {
						assert.Equal(t, 20, q.Offset)
						assert.Equal(t, 10, q.Limit)

						return []admin.User{adminAdaAt(1, true)}, nil
					})
			},
			query: "?offset=20&page_size=10",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.NoError(t, out.err)
				assert.Equal(t, http.StatusOK, out.status)
				assert.Len(t, out.pageDoc(t).Users, 1)
			},
		},
		{
			name:  "a page size above the service's maximum is 422 and lists nothing",
			query: "?page_size=501",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrInvalidInput)
				assert.Equal(t, http.StatusUnprocessableEntity, out.status)
				assertNoStore(t, out)
			},
		},
		{
			name:  "an offset above the service's maximum is 422",
			query: "?offset=10001",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrInvalidInput)
				assert.Equal(t, http.StatusUnprocessableEntity, out.status)
			},
		},
		{
			name:  "a cursor with an offset is 422",
			query: "?offset=5&cursor=abc",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrInvalidInput)
				assert.Equal(t, http.StatusUnprocessableEntity, out.status)
			},
		},
		{
			name:  "a cursor that does not decode is 422",
			query: "?cursor=%21%21not-a-cursor",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrInvalidInput)
				assert.Equal(t, http.StatusUnprocessableEntity, out.status)
			},
		},
		{
			name:  "a page size that is not a number is 422 naming it",
			query: "?page_size=ten",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminFieldRefused)
				assert.Equal(t, http.StatusUnprocessableEntity, out.status)
				assert.Contains(t, out.err.Error(), `"page_size"`)
				assert.NotContains(t, out.err.Error(), "ten", "the value is never named")
			},
		},
		{
			name:  "an offset beyond int is 422 naming it",
			query: "?offset=99999999999999999999999",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminFieldRefused)
				assert.Contains(t, out.err.Error(), `"offset"`)
			},
		},
		{
			name:  "a parameter sent twice is 422 naming it",
			query: "?search=a&search=b",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminFieldRefused)
				assert.Contains(t, out.err.Error(), `"search"`)
			},
		},
		{
			name:  "active other than true or false is 422 naming it",
			query: "?active=yes",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminFieldRefused)
				assert.Contains(t, out.err.Error(), `"active"`)
			},
		},
		{
			name:  "an attribute name without a value is 422 naming the value",
			query: "?attribute_name=team",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminFieldRefused)
				assert.Contains(t, out.err.Error(), `"attribute_value"`)
			},
		},
		{
			name:  "an attribute value without a name is 422 naming the name",
			query: "?attribute_value=engines",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminFieldRefused)
				assert.Contains(t, out.err.Error(), `"attribute_name"`)
			},
		},
		{
			name: "a spent budget is 429 with Retry-After the window, and lists nothing",
			setup: func(t *testing.T) adminUsersSetup {
				limiter, err := ratelimit.NewMemoryLimiter(1, time.Minute)
				require.NoError(t, err)

				return adminUsersSetup{admin: []httpsec.AdminOption{httpsec.WithAdminListLimiter(limiter, time.Minute)}}
			},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().ListUsers(gomock.Any(), gomock.Any()).Return(nil, nil).Times(1)
			},
			before: func(t *testing.T, w *adminUsersWorld) {
				out := w.send(t, adminUsersRequest{method: http.MethodGet, path: "/admin/users"})
				require.Equal(t, http.StatusOK, out.status)
			},
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminListThrottled)
				assert.Equal(t, http.StatusTooManyRequests, out.status)
				assert.Equal(t, "60", out.header.Get("Retry-After"))
				assertNoStore(t, out)
			},
		},
		{
			name: "a budget that cannot be decided is 503 and lists nothing",
			setup: func(t *testing.T) adminUsersSetup {
				limiter := NewMockLimiter(gomock.NewController(t))
				limiter.EXPECT().Charge(gomock.Any(), string(adminSelf)).
					Return(ratelimit.Receipt{}, true, errors.New("redis: connection refused"))

				return adminUsersSetup{admin: []httpsec.AdminOption{httpsec.WithAdminListLimiter(limiter, time.Minute)}}
			},
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminListUnavailable)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
			},
		},
		{
			name: "a page holding a user at version zero is an outage, and lists nothing",
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().ListUsers(gomock.Any(), gomock.Any()).Return([]admin.User{adminAdaAt(3, true), adminAdaAt(0, true)}, nil)
			},
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				adminVersionOutage(t, out)
			},
		},
		{
			name: "a store outage is 500",
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().ListUsers(gomock.Any(), gomock.Any()).Return(nil, adminStoreOutage)
			},
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.Error(t, out.err)
				assert.Equal(t, http.StatusInternalServerError, out.status)
				assert.Empty(t, out.body)
			},
		},
		{
			name: "a caller without a super role is refused with no-store and nothing listed",
			setup: func(*testing.T) adminUsersSetup {
				p := adminSuperPrincipal()
				p.ActiveRole = &identity.AssignedRole{ID: "g-ops", Name: "ops", Primary: true}
				p.Roles = []*identity.AssignedRole{p.ActiveRole}

				return adminUsersSetup{principal: p}
			},
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrEscalation)
				assert.Equal(t, http.StatusForbidden, out.status)
				assertNoStore(t, out)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var setup adminUsersSetup
			if tc.setup != nil {
				setup = tc.setup(t)
			}

			w := newAdminUsersWorld(t, setup)
			if tc.expect != nil {
				tc.expect(t, w)
			}

			if tc.before != nil {
				tc.before(t, w)
			}

			tc.assert(t, w, w.send(t, adminUsersRequest{method: http.MethodGet, path: "/admin/users" + tc.query}))
		})
	}
}

func TestAdminUsersCreate(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name        string
		body        string
		contentType string
		expect      func(t *testing.T, w *adminUsersWorld)
		assert      func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome)
	}

	refused := func(field string) func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
		return func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
			t.Helper()

			require.ErrorIs(t, out.err, httpsec.ErrAdminFieldRefused)
			assert.Equal(t, http.StatusUnprocessableEntity, out.status)
			assert.Contains(t, out.err.Error(), `"`+field+`"`)
			assert.Empty(t, out.header.Get("ETag"))
		}
	}

	cases := []testCase{
		{
			name: "every accepted field reaches the store, and the answer is 201 with the ETag",
			body: `{"username":"ada","name":"Ada Lovelace","email":"ada@example.com","organization":"o-1","attributes":{"team":"engines"}}`,
			expect: func(t *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().CreateUser(gomock.Any(), gomock.Any()).DoAndReturn(
					func(_ context.Context, nu admin.NewUser) (admin.User, error) {
						assert.NotEmpty(t, nu.ID)
						assert.Equal(t, "ada", nu.Username)
						assert.Equal(t, "Ada Lovelace", nu.Name)
						assert.Equal(t, "ada@example.com", nu.Email)
						assert.True(t, nu.EmailVerifiedAt.IsZero(), "a created email is never verified")
						require.NotNil(t, nu.Organization)
						assert.Equal(t, "o-1", nu.Organization.ID)
						assert.Equal(t, map[string]string{"team": "engines"}, nu.Attributes)

						u := adminAdaAt(1, true)
						u.EmailVerifiedAt = time.Time{}

						return u, nil
					})
			},
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				require.NoError(t, out.err)
				assert.Equal(t, http.StatusCreated, out.status)
				assert.Equal(t, `"1"`, out.header.Get("ETag"))
				assertNoStore(t, out)

				doc := out.userDoc(t)
				assert.Equal(t, "u-ada", doc.ID)
				assert.Equal(t, "ada", doc.Username)
				assert.Nil(t, doc.EmailVerifiedAt)
				assert.True(t, doc.Active)
				assert.Equal(t, int64(1), doc.Version)
				assert.Len(t, w.events.named(event.UserCreated), 1)
			},
		},
		{
			name:   "a verification time is refused, naming the field",
			body:   `{"username":"ada","email_verified_at":"2026-01-01T00:00:00Z"}`,
			assert: refused("email_verified_at"),
		},
		{
			name:   "a password is refused",
			body:   `{"username":"ada","password":"correct horse"}`,
			assert: refused("password"),
		},
		{
			name:   "the active flag is refused",
			body:   `{"username":"ada","active":false}`,
			assert: refused("active"),
		},
		{
			name:   "a version is refused",
			body:   `{"username":"ada","version":9}`,
			assert: refused("version"),
		},
		{
			name:   "an identifier is refused",
			body:   `{"username":"ada","id":"u-chosen"}`,
			assert: refused("id"),
		},
		{
			name:   "a field given twice is refused",
			body:   `{"username":"ada","username":"bob"}`,
			assert: refused("username"),
		},
		{
			name:   "a value of the wrong type is refused, naming the field and not the value",
			body:   `{"username":"ada","attributes":{"team":42}}`,
			assert: refused("attributes"),
		},
		{
			name: "a missing username is the service's 422, before the store",
			body: `{"name":"Ada"}`,
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrInvalidInput)
				assert.Equal(t, http.StatusUnprocessableEntity, out.status)
			},
		},
		{
			name:        "a form body is 415",
			body:        `username=ada`,
			contentType: "application/x-www-form-urlencoded",
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminMediaType)
				assert.Equal(t, http.StatusUnsupportedMediaType, out.status)
			},
		},
		{
			name: "trailing data is 400",
			body: `{"username":"ada"}{}`,
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminMalformed)
				assert.Equal(t, http.StatusBadRequest, out.status)
			},
		},
		{
			name: "a body over the limit is 413",
			body: `{"username":"ada","name":"` + strings.Repeat("a", 65*1024) + `"}`,
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, httpsec.ErrAdminBodyTooLarge)
				assert.Equal(t, http.StatusRequestEntityTooLarge, out.status)
			},
		},
		{
			name: "a username taken is 409",
			body: `{"username":"ada"}`,
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().CreateUser(gomock.Any(), gomock.Any()).
					Return(admin.User{}, admin.AlreadyExistsError{Field: admin.FieldUsername})
			},
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrAlreadyExists)
				assert.Equal(t, http.StatusConflict, out.status)
				assert.Empty(t, w.events.named(event.UserCreated))
			},
		},
		{
			name: "a caller the store no longer finds super is 403, with an access-denied event",
			body: `{"username":"ada"}`,
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().CreateUser(gomock.Any(), gomock.Any()).
					Return(admin.User{}, admin.EscalationError{Rule: admin.RuleSuperActor})
			},
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrEscalation)
				assert.Equal(t, http.StatusForbidden, out.status)
				adminDenied(t, w, "", httpsec.OperationAdminUsersCreate, admin.RuleSuperActor)
			},
		},
		{
			name: "a store outage is 500 with nothing written",
			body: `{"username":"ada"}`,
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().CreateUser(gomock.Any(), gomock.Any()).Return(admin.User{}, adminStoreOutage)
			},
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				require.Error(t, out.err)
				assert.Equal(t, http.StatusInternalServerError, out.status)
				assert.Empty(t, out.header.Get("ETag"))
				assert.Empty(t, w.events.all())
				assert.Empty(t, w.deniedEvents())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminUsersWorld(t, adminUsersSetup{})
			if tc.expect != nil {
				tc.expect(t, w)
			}

			tc.assert(t, w, w.send(t, adminUsersRequest{
				method: http.MethodPost, path: "/admin/users", body: tc.body, contentType: tc.contentType,
			}))
		})
	}
}

func TestAdminUsersGet(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		path   string
		expect func(w *adminUsersWorld)
		assert func(t *testing.T, out adminUsersOutcome)
	}

	cases := []testCase{
		{
			name: "a user is answered with its version as a strong ETag, never cached",
			path: adminAdaPath,
			expect: func(w *adminUsersWorld) {
				// A grant dated in another zone is answered in UTC.
				u := adminAdaAt(7, true)
				u.Roles[0].StartDate = u.Roles[0].StartDate.In(time.FixedZone("UTC+7", 7*60*60))
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(u, nil)
			},
			assert: func(t *testing.T, out adminUsersOutcome) {
				require.NoError(t, out.err)
				assert.Equal(t, http.StatusOK, out.status)
				assert.Equal(t, `"7"`, out.header.Get("ETag"))
				assertNoStore(t, out)

				doc := out.userDoc(t)
				ada := adminAdaAt(7, true)
				assert.Equal(t, string(ada.ID), doc.ID)
				assert.Equal(t, ada.Username, doc.Username)
				assert.Equal(t, ada.Name, doc.Name)
				assert.Equal(t, ada.Email, doc.Email)
				require.NotNil(t, doc.EmailVerifiedAt)
				assert.True(t, ada.EmailVerifiedAt.Equal(*doc.EmailVerifiedAt))
				assert.True(t, doc.Active)
				assert.Equal(t, ada.Attributes, doc.Attributes)
				require.NotNil(t, doc.Organization)
				assert.Equal(t, "o-1", doc.Organization.ID)
				assert.Equal(t, "Analytical", doc.Organization.Name)
				require.Len(t, doc.Roles, 1)
				assert.Equal(t, "g-ops", doc.Roles[0].ID)
				assert.Equal(t, "ops", doc.Roles[0].Role, "a grant names its role as role, as the assignment list does")
				assert.True(t, doc.Roles[0].Primary)
				assert.False(t, doc.Roles[0].SuperRole)
				require.NotNil(t, doc.Roles[0].Start)
				assert.True(t, ada.Roles[0].StartDate.Equal(*doc.Roles[0].Start))
				assert.Nil(t, doc.Roles[0].End)

				// One grant shape everywhere: the role under role, never name,
				// and an unbounded side left out rather than null.
				var raw struct {
					Roles []map[string]any `json:"roles"`
				}
				require.NoError(t, json.Unmarshal(out.body, &raw))
				require.Len(t, raw.Roles, 1)
				assert.Equal(t, "ops", raw.Roles[0]["role"])
				assert.NotContains(t, raw.Roles[0], "name")
				assert.NotContains(t, raw.Roles[0], "end", "an unbounded end is left out")
				assert.Equal(t, ada.Roles[0].StartDate.UTC().Format(time.RFC3339Nano), raw.Roles[0]["start"], "the start is in UTC")
				assert.Equal(t, int64(7), doc.Version)
				assert.True(t, ada.CreatedAt.Equal(doc.CreatedAt))
			},
		},
		{
			name: "a user with no organization, attributes or roles answers them empty, and nil grants are skipped",
			path: adminAdaPath,
			expect: func(w *adminUsersWorld) {
				u := adminAdaAt(2, false)
				u.Organization, u.Attributes, u.Roles = nil, nil, []*identity.AssignedRole{nil}
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(u, nil)
			},
			assert: func(t *testing.T, out adminUsersOutcome) {
				require.NoError(t, out.err)
				assert.Contains(t, string(out.body), `"organization":null`)
				assert.Contains(t, string(out.body), `"attributes":{}`)
				assert.Contains(t, string(out.body), `"roles":[]`)
			},
		},
		{
			name: "an unknown user is 404",
			path: adminAdaPath,
			expect: func(w *adminUsersWorld) {
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(admin.User{}, admin.ErrNotFound)
			},
			assert: func(t *testing.T, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrNotFound)
				assert.Equal(t, http.StatusNotFound, out.status)
				assert.Empty(t, out.header.Get("ETag"))
				assertNoStore(t, out)
			},
		},
		{
			name: "every time is answered in UTC, whatever zone the store holds it in",
			path: adminAdaPath,
			expect: func(w *adminUsersWorld) {
				bangkok := time.FixedZone("ICT", 7*60*60)
				u := adminAdaAt(2, true)
				u.CreatedAt = time.Date(2026, 3, 1, 9, 30, 0, 0, bangkok)
				u.UpdatedAt = time.Date(2026, 3, 2, 10, 45, 0, 0, bangkok)
				u.EmailVerifiedAt = time.Date(2026, 3, 1, 9, 31, 0, 0, bangkok)
				u.Roles[0].StartDate = time.Date(2026, 3, 1, 8, 0, 0, 0, bangkok)
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(u, nil)
			},
			assert: func(t *testing.T, out adminUsersOutcome) {
				require.NoError(t, out.err)

				var raw struct {
					CreatedAt       string `json:"created_at"`
					UpdatedAt       string `json:"updated_at"`
					EmailVerifiedAt string `json:"email_verified_at"`
					Roles           []struct {
						Start string `json:"start"`
					} `json:"roles"`
				}

				require.NoError(t, json.Unmarshal(out.body, &raw))
				assert.Equal(t, "2026-03-01T02:30:00Z", raw.CreatedAt)
				assert.Equal(t, "2026-03-02T03:45:00Z", raw.UpdatedAt)
				assert.Equal(t, "2026-03-01T02:31:00Z", raw.EmailVerifiedAt)
				require.Len(t, raw.Roles, 1)
				assert.Equal(t, "2026-03-01T01:00:00Z", raw.Roles[0].Start)
			},
		},
		{
			name: "a store that answers a version of zero is an outage, with no ETag",
			path: adminAdaPath,
			expect: func(w *adminUsersWorld) {
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(adminAdaAt(0, true), nil)
			},
			assert: func(t *testing.T, out adminUsersOutcome) { adminVersionOutage(t, out) },
		},
		{
			name: "a blank identifier is refused before the store",
			path: "/admin/users/%20",
			assert: func(t *testing.T, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrInvalidInput)
				assert.Equal(t, http.StatusUnprocessableEntity, out.status)
			},
		},
		{
			name: "a store outage is 500",
			path: adminAdaPath,
			expect: func(w *adminUsersWorld) {
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(admin.User{}, adminStoreOutage)
			},
			assert: func(t *testing.T, out adminUsersOutcome) {
				require.Error(t, out.err)
				assert.Equal(t, http.StatusInternalServerError, out.status)
				assert.Empty(t, out.body)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminUsersWorld(t, adminUsersSetup{})
			if tc.expect != nil {
				tc.expect(w)
			}

			tc.assert(t, w.send(t, adminUsersRequest{method: http.MethodGet, path: tc.path}))
		})
	}
}

func TestAdminUsersUpdate(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		path    string // adminAdaPath when empty
		body    string
		ctype   string
		ifMatch []string
		expect  func(t *testing.T, w *adminUsersWorld)
		assert  func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome)
	}

	updated := func(version int64) func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
		return func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
			t.Helper()

			require.NoError(t, out.err)
			assert.Equal(t, http.StatusOK, out.status)
			assert.Equal(t, fmt.Sprintf(`"%d"`, version), out.header.Get("ETag"))
			assertNoStore(t, out)
			assert.Equal(t, version, out.userDoc(t).Version)
			assert.Empty(t, w.deniedEvents())
		}
	}

	unchanged := func(status int, want error) func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
		return func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
			t.Helper()

			require.ErrorIs(t, out.err, want)
			assert.Equal(t, status, out.status)
			assert.Empty(t, out.header.Get("ETag"))
			assertNoStore(t, out)
			assert.Empty(t, w.events.named(event.UserUpdated), "nothing was written")
		}
	}

	expectUpdate := func(version int64, check func(t *testing.T, c admin.UserChange), result admin.User, err error) func(t *testing.T, w *adminUsersWorld) {
		return func(t *testing.T, w *adminUsersWorld) {
			w.store.EXPECT().UpdateUser(gomock.Any(), adminAda, version, gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ context.Context, _ identity.UserID, _ int64, c admin.UserChange, _ admin.UsernameRelease) (admin.User, bool, error) {
					if check != nil {
						check(t, c)
					}

					return result, false, err
				})
		}
	}

	cases := []testCase{
		{
			name:    "a named field is changed at the version If-Match names, and the answer carries the new ETag",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"3"`},
			expect: expectUpdate(3, func(t *testing.T, c admin.UserChange) {
				require.NotNil(t, c.Name)
				assert.Equal(t, "Ada King", *c.Name)
				assert.Nil(t, c.Username)
				assert.Nil(t, c.Email)
				assert.Nil(t, c.EmailVerifiedAt)
				assert.Nil(t, c.Attributes)
				assert.Nil(t, c.Organization)
			}, adminAdaAt(4, true), nil),
			assert: updated(4),
		},
		{
			name:    "an email change never names a verification time, so the store clears it",
			body:    `{"email":"ada@lovelace.example"}`,
			ifMatch: []string{`"3"`},
			expect: expectUpdate(3, func(t *testing.T, c admin.UserChange) {
				require.NotNil(t, c.Email)
				assert.Equal(t, "ada@lovelace.example", *c.Email)
				assert.Nil(t, c.EmailVerifiedAt, "the store's rule clears the verification")
			}, func() admin.User {
				u := adminAdaAt(4, true)
				u.Email, u.EmailVerifiedAt = "ada@lovelace.example", time.Time{}

				return u
			}(), nil),
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				updated(4)(t, w, out)
				assert.Nil(t, out.userDoc(t).EmailVerifiedAt, "the email is unverified")
			},
		},
		{
			name:    "an empty organization removes it, empty attributes remove them all",
			body:    `{"organization":"","attributes":{}}`,
			ifMatch: []string{`"3"`},
			expect: expectUpdate(3, func(t *testing.T, c admin.UserChange) {
				require.NotNil(t, c.Organization)
				assert.Nil(t, *c.Organization)
				require.NotNil(t, c.Attributes)
				assert.Empty(t, c.Attributes)
			}, adminAdaAt(4, true), nil),
			assert: updated(4),
		},
		{
			name:    "an organization identifier sets it",
			body:    `{"organization":"o-2"}`,
			ifMatch: []string{`"3"`},
			expect: expectUpdate(3, func(t *testing.T, c admin.UserChange) {
				require.NotNil(t, c.Organization)
				require.NotNil(t, *c.Organization)
				assert.Equal(t, "o-2", (*c.Organization).ID)
			}, adminAdaAt(4, true), nil),
			assert: updated(4),
		},
		{
			name:    "an empty object changes nothing and answers the current record and ETag",
			body:    `{}`,
			ifMatch: []string{`"3"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				gomock.InOrder(
					w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil),
					w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(adminAdaAt(3, true), nil),
				)
			},
			assert: updated(3),
		},
		{
			name:    "an object of nulls is an empty change too",
			body:    `{"name":null,"email":null}`,
			ifMatch: []string{`"3"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(adminAdaAt(3, true), nil)
			},
			assert: updated(3),
		},
		{
			name:    "an empty object at a stale version is 412",
			body:    `{}`,
			ifMatch: []string{`"2"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(adminAdaAt(3, true), nil)
			},
			assert: unchanged(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name:    "an empty object on the caller's own record is 403 before its version is read",
			path:    "/admin/users/u-admin",
			body:    `{}`,
			ifMatch: []string{`"1"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminSelf).Return(admin.EscalationError{Rule: admin.RuleSelf})
			},
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				unchanged(http.StatusForbidden, admin.ErrEscalation)(t, w, out)
				adminDenied(t, w, string(adminSelf), httpsec.OperationAdminUsersUpdate, admin.RuleSelf)
			},
		},
		{
			name: "a missing If-Match is 428 and the user is unchanged",
			body: `{"name":"Ada King"}`,
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				unchanged(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired)(t, w, out)
			},
		},
		{
			name:    "If-Match * is 428",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`*`},
			assert:  unchanged(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired),
		},
		{
			name:    "a malformed If-Match is 400",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"three"`},
			assert:  unchanged(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},
		{
			name:    "a weak tag is 412 once the store's rules have judged the target",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`W/"3"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
			},
			assert: unchanged(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name:    "a weak tag on the caller's own record is 403, the rules before the version",
			path:    "/admin/users/u-admin",
			body:    `{"name":"Me"}`,
			ifMatch: []string{`W/"3"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminSelf).Return(admin.EscalationError{Rule: admin.RuleSelf})
			},
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				unchanged(http.StatusForbidden, admin.ErrEscalation)(t, w, out)
				adminDenied(t, w, string(adminSelf), httpsec.OperationAdminUsersUpdate, admin.RuleSelf)
			},
		},
		{
			name:    "a version tag of zero can never match: 412 once the rules have judged",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"0"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
			},
			assert: unchanged(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name:    "a strong tag beside a weak one matches on the strong one",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"3", W/"3"`},
			expect:  expectUpdate(3, nil, adminAdaAt(4, true), nil),
			assert:  updated(4),
		},
		{
			name:    "a list of strong tags is written at the current version when one of them is it",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"2"`, `"3"`},
			expect: func(t *testing.T, w *adminUsersWorld) {
				gomock.InOrder(
					w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil),
					w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(adminAdaAt(3, true), nil),
				)
				expectUpdate(3, nil, adminAdaAt(4, true), nil)(t, w)
			},
			assert: updated(4),
		},
		{
			name:    "a list of strong tags none of which is current is 412",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"1", "2"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(adminAdaAt(3, true), nil)
			},
			assert: unchanged(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name:    "a stale tag is the store's 412 and nothing is written",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"2"`},
			expect:  expectUpdate(2, nil, admin.User{}, admin.ErrStaleUpdate),
			assert:  unchanged(http.StatusPreconditionFailed, admin.ErrStaleUpdate),
		},
		{
			name:    "an unknown user is 404",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"3"`},
			expect:  expectUpdate(3, nil, admin.User{}, admin.ErrNotFound),
			assert:  unchanged(http.StatusNotFound, admin.ErrNotFound),
		},
		{
			name:    "the caller's own record is the store's 403, with an access-denied event",
			path:    "/admin/users/u-admin",
			body:    `{"email":"me@example.com"}`,
			ifMatch: []string{`"1"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().UpdateUser(gomock.Any(), adminSelf, int64(1), gomock.Any(), gomock.Any()).
					Return(admin.User{}, false, admin.EscalationError{Rule: admin.RuleSelf})
			},
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				unchanged(http.StatusForbidden, admin.ErrEscalation)(t, w, out)
				adminDenied(t, w, string(adminSelf), httpsec.OperationAdminUsersUpdate, admin.RuleSelf)
			},
		},
		{
			name:    "a store's wrapped bare escalation sentinel is still 403, with one event of cause escalation",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"3"`},
			expect:  expectUpdate(3, nil, admin.User{}, fmt.Errorf("store: %w", admin.ErrEscalation)),
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				unchanged(http.StatusForbidden, admin.ErrEscalation)(t, w, out)
				adminDenied(t, w, string(adminAda), httpsec.OperationAdminUsersUpdate, "escalation")
			},
		},
		{
			name:    "a store's bare escalation sentinel is still 403, with one event of cause escalation",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"3"`},
			expect:  expectUpdate(3, nil, admin.User{}, admin.ErrEscalation),
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				unchanged(http.StatusForbidden, admin.ErrEscalation)(t, w, out)
				adminDenied(t, w, string(adminAda), httpsec.OperationAdminUsersUpdate, "escalation")
			},
		},
		{
			name:    "a store's pointer escalation error names its rule in the one event",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"3"`},
			expect:  expectUpdate(3, nil, admin.User{}, &admin.EscalationError{Rule: admin.RuleSelf}),
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				unchanged(http.StatusForbidden, admin.ErrEscalation)(t, w, out)
				adminDenied(t, w, string(adminAda), httpsec.OperationAdminUsersUpdate, admin.RuleSelf)
			},
		},
		{
			name:    "a store's escalation error with no rule is still one event of cause escalation",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"3"`},
			expect:  expectUpdate(3, nil, admin.User{}, admin.EscalationError{}),
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				unchanged(http.StatusForbidden, admin.ErrEscalation)(t, w, out)
				adminDenied(t, w, string(adminAda), httpsec.OperationAdminUsersUpdate, "escalation")
			},
		},
		{
			name:    "a store that answers a version of zero after an update is an outage, with no ETag",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"3"`},
			expect:  expectUpdate(3, nil, adminAdaAt(0, true), nil),
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				adminVersionOutage(t, out)
			},
		},
		{
			name:    "a store that answers a negative version after an update is an outage, with no ETag",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"3"`},
			expect:  expectUpdate(3, nil, adminAdaAt(-4, true), nil),
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				adminVersionOutage(t, out)
			},
		},
		{
			name:    "a verification time is refused, naming it, and nothing is written",
			body:    `{"email":"x@example.com","email_verified_at":"2026-01-01T00:00:00Z"}`,
			ifMatch: []string{`"3"`},
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				unchanged(http.StatusUnprocessableEntity, httpsec.ErrAdminFieldRefused)(t, w, out)
				assert.Contains(t, out.err.Error(), `"email_verified_at"`)
			},
		},
		{
			name:    "the body is judged before If-Match",
			body:    `{"active":true}`,
			assert:  unchanged(http.StatusUnprocessableEntity, httpsec.ErrAdminFieldRefused),
			ifMatch: nil,
		},
		{
			name:    "trailing data is 400",
			body:    `{"name":"Ada"}{}`,
			ifMatch: []string{`"3"`},
			assert:  unchanged(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},
		{
			name:    "a form body is 415",
			body:    `name=Ada`,
			ctype:   "application/x-www-form-urlencoded",
			ifMatch: []string{`"3"`},
			assert:  unchanged(http.StatusUnsupportedMediaType, httpsec.ErrAdminMediaType),
		},
		{
			name:    "a body of 65 KiB is 413",
			body:    `{"name":"` + strings.Repeat("a", 65*1024) + `"}`,
			ifMatch: []string{`"3"`},
			assert:  unchanged(http.StatusRequestEntityTooLarge, httpsec.ErrAdminBodyTooLarge),
		},
		{
			name:    "a rename whose session revocation fails is 500 naming sessions not revoked",
			body:    `{"username":"ada.king"}`,
			ifMatch: []string{`"3"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(adminAdaAt(3, true), nil)

				renamed := adminAdaAt(4, true)
				renamed.Username = "ada.king"
				w.store.EXPECT().UpdateUser(gomock.Any(), adminAda, int64(3), gomock.Any(), gomock.Any()).Return(renamed, true, nil)
				w.sessions.EXPECT().DeleteByUser(gomock.Any(), adminAda).Return(adminStoreOutage)
			},
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrSessionsNotRevoked)
				assert.Equal(t, http.StatusInternalServerError, out.status)
				assert.Equal(t, `"4"`, out.header.Get("ETag"), "the change committed: the 500 carries its new version")
			},
		},
		{
			name:    "a rename committed at a version below one whose revocation fails is 500 with no ETag",
			body:    `{"username":"ada.king"}`,
			ifMatch: []string{`"3"`},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(adminAdaAt(3, true), nil)

				renamed := adminAdaAt(0, true)
				renamed.Username = "ada.king"
				w.store.EXPECT().UpdateUser(gomock.Any(), adminAda, int64(3), gomock.Any(), gomock.Any()).Return(renamed, true, nil)
				w.sessions.EXPECT().DeleteByUser(gomock.Any(), adminAda).Return(adminStoreOutage)
			},
			assert: func(t *testing.T, _ *adminUsersWorld, out adminUsersOutcome) {
				require.ErrorIs(t, out.err, admin.ErrSessionsNotRevoked)
				assert.Equal(t, http.StatusInternalServerError, out.status)
				assert.Empty(t, out.header.Get("ETag"), "a version no client can echo is never sent as a tag")
			},
		},
		{
			name:    "a store outage is 500 with nothing written",
			body:    `{"name":"Ada King"}`,
			ifMatch: []string{`"3"`},
			expect:  expectUpdate(3, nil, admin.User{}, adminStoreOutage),
			assert: func(t *testing.T, w *adminUsersWorld, out adminUsersOutcome) {
				require.Error(t, out.err)
				assert.Equal(t, http.StatusInternalServerError, out.status)
				assert.Empty(t, out.header.Get("ETag"))
				assert.Empty(t, w.events.all())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminUsersWorld(t, adminUsersSetup{})
			if tc.expect != nil {
				tc.expect(t, w)
			}

			path := tc.path
			if path == "" {
				path = adminAdaPath
			}

			tc.assert(t, w, w.send(t, adminUsersRequest{
				method: http.MethodPatch, path: path, body: tc.body, contentType: tc.ctype, ifMatch: tc.ifMatch,
			}))
		})
	}
}

func TestAdminUsersLifecycle(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// requests run in order; assert judges every outcome.
		requests []adminUsersRequest
		expect   func(t *testing.T, w *adminUsersWorld)
		assert   func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome)
	}

	deactivate := func(path string, ifMatch ...string) adminUsersRequest {
		return adminUsersRequest{method: http.MethodPost, path: path + "/deactivate", ifMatch: ifMatch}
	}
	reactivate := func(ifMatch ...string) adminUsersRequest {
		return adminUsersRequest{method: http.MethodPost, path: adminAdaPath + "/reactivate", ifMatch: ifMatch}
	}
	deleteUser := func(path string, ifMatch ...string) adminUsersRequest {
		return adminUsersRequest{method: http.MethodDelete, path: path, ifMatch: ifMatch}
	}

	// setActive expects one SetActive of ada at version, answering ada at
	// stored, changed or not.
	setActive := func(w *adminUsersWorld, version int64, active bool, stored int64, changed bool) *gomock.Call {
		return w.store.EXPECT().SetActive(gomock.Any(), adminAda, version, active).
			Return(adminAdaAt(stored, active), changed, nil).Call
	}
	revoke := func(w *adminUsersWorld, err error) *gomock.Call {
		return w.sessions.EXPECT().DeleteByUser(gomock.Any(), adminAda).Return(err).Call
	}
	deleted := func(w *adminUsersWorld, version int64, err error) *gomock.Call {
		return w.store.EXPECT().DeleteUser(gomock.Any(), adminAda, version).Return(err).Call
	}

	ok := func(t *testing.T, out adminUsersOutcome, status int, etag string) {
		t.Helper()

		require.NoError(t, out.err)
		assert.Equal(t, status, out.status)
		assert.Equal(t, etag, out.header.Get("ETag"))
		assertNoStore(t, out)
	}

	events := func(t *testing.T, w *adminUsersWorld, archived, deletedEvents int) {
		t.Helper()

		assert.Len(t, w.events.named(event.UserArchived), archived)
		assert.Len(t, w.events.named(event.UserDeleted), deletedEvents)
	}

	cases := []testCase{
		{
			name:     "deactivating an active user ends her sessions and answers the inactive record",
			requests: []adminUsersRequest{deactivate(adminAdaPath, `"3"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				gomock.InOrder(setActive(w, 3, false, 4, true), revoke(w, nil))
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				ok(t, outs[0], http.StatusOK, `"4"`)
				assert.False(t, outs[0].userDoc(t).Active)
				events(t, w, 1, 0)
			},
		},
		{
			name:     "deactivation without If-Match is 428, even for an unknown user",
			requests: []adminUsersRequest{deactivate("/admin/users/u-nobody")},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, httpsec.ErrAdminPreconditionRequired)
				assert.Equal(t, http.StatusPreconditionRequired, outs[0].status)
				events(t, w, 0, 0)
			},
		},
		{
			name:     "deactivating oneself is the store's 403, with an access-denied event",
			requests: []adminUsersRequest{deactivate("/admin/users/u-admin", `"2"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().SetActive(gomock.Any(), adminSelf, int64(2), false).
					Return(admin.User{}, false, admin.EscalationError{Rule: admin.RuleSelf})
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, admin.ErrEscalation)
				assert.Equal(t, http.StatusForbidden, outs[0].status)
				adminDenied(t, w, string(adminSelf), httpsec.OperationAdminUsersDeactivate, admin.RuleSelf)
			},
		},
		{
			name:     "deactivating the last holder is 409",
			requests: []adminUsersRequest{deactivate(adminAdaPath, `"3"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().SetActive(gomock.Any(), adminAda, int64(3), false).
					Return(admin.User{}, false, fmt.Errorf("guard: %w", admin.ErrLastHolder))
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, admin.ErrLastHolder)
				assert.Equal(t, http.StatusConflict, outs[0].status)
				events(t, w, 0, 0)
			},
		},
		{
			name:     "a deactivation whose revocation failed is 500, and repeating it at the new version revokes",
			requests: []adminUsersRequest{deactivate(adminAdaPath, `"3"`), deactivate(adminAdaPath, `"4"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				gomock.InOrder(
					setActive(w, 3, false, 4, true), revoke(w, adminStoreOutage),
					setActive(w, 4, false, 4, false), revoke(w, nil),
				)
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, admin.ErrSessionsNotRevoked)
				assert.Equal(t, http.StatusInternalServerError, outs[0].status)
				assert.Equal(t, `"4"`, outs[0].header.Get("ETag"), "the deactivation committed: the repeat carries the new version")
				ok(t, outs[1], http.StatusOK, `"4"`)
				events(t, w, 1, 0)
			},
		},
		{
			name:     "a weak tag on deactivation is 412 after the rules, and nothing is written",
			requests: []adminUsersRequest{deactivate(adminAdaPath, `W/"3"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, admin.ErrStaleUpdate)
				assert.Equal(t, http.StatusPreconditionFailed, outs[0].status)
				events(t, w, 0, 0)
			},
		},
		{
			name:     "reactivation sets the flag and revokes nothing",
			requests: []adminUsersRequest{reactivate(`"4"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				setActive(w, 4, true, 5, true)
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				ok(t, outs[0], http.StatusOK, `"5"`)
				assert.True(t, outs[0].userDoc(t).Active)
				assert.Len(t, w.events.named(event.UserReactivated), 1)
			},
		},
		{
			name:     "reactivation without If-Match is 428",
			requests: []adminUsersRequest{reactivate()},
			assert: func(t *testing.T, _ *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, httpsec.ErrAdminPreconditionRequired)
			},
		},
		{
			name:     "deleting an active user deactivates her first, then deletes at the version that returned",
			requests: []adminUsersRequest{deleteUser(adminAdaPath, `"3"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				gomock.InOrder(
					setActive(w, 3, false, 4, true), revoke(w, nil),
					deleted(w, 4, nil), revoke(w, nil),
				)
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				ok(t, outs[0], http.StatusNoContent, "")
				assert.Empty(t, outs[0].body)
				events(t, w, 1, 1)
			},
		},
		{
			name:     "deleting an inactive user re-runs her revocations, then deletes: one deleted event, no archived one",
			requests: []adminUsersRequest{deleteUser(adminAdaPath, `"4"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				gomock.InOrder(
					setActive(w, 4, false, 4, false), revoke(w, nil),
					deleted(w, 4, nil), revoke(w, nil),
				)
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				ok(t, outs[0], http.StatusNoContent, "")
				events(t, w, 0, 1)
			},
		},
		{
			name:     "a deletion whose revocation failed deletes nothing, and repeating it after the revoker recovers deletes",
			requests: []adminUsersRequest{deleteUser(adminAdaPath, `"3"`), deleteUser(adminAdaPath, `"4"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				gomock.InOrder(
					setActive(w, 3, false, 4, true), revoke(w, adminStoreOutage),
					setActive(w, 4, false, 4, false), revoke(w, nil),
					deleted(w, 4, nil), revoke(w, nil),
				)
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, admin.ErrSessionsNotRevoked)
				assert.Equal(t, http.StatusInternalServerError, outs[0].status)
				assert.Equal(t, `"4"`, outs[0].header.Get("ETag"), "the deactivation committed, the deletion did not: repeat at its version")
				ok(t, outs[1], http.StatusNoContent, "")
				events(t, w, 1, 1)
			},
		},
		{
			name:     "a write between the deletion's two steps is 412, the user inactive and kept; the new ETag deletes",
			requests: []adminUsersRequest{deleteUser(adminAdaPath, `"3"`), deleteUser(adminAdaPath, `"5"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				gomock.InOrder(
					setActive(w, 3, false, 4, true), revoke(w, nil),
					deleted(w, 4, admin.ErrStaleUpdate),
					setActive(w, 5, false, 5, false), revoke(w, nil),
					deleted(w, 5, nil), revoke(w, nil),
				)
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, admin.ErrStaleUpdate)
				assert.Equal(t, http.StatusPreconditionFailed, outs[0].status)
				ok(t, outs[1], http.StatusNoContent, "")
				events(t, w, 1, 1)
			},
		},
		{
			name:     "a revocation failing after the deletion committed is 500",
			requests: []adminUsersRequest{deleteUser(adminAdaPath, `"3"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				gomock.InOrder(
					setActive(w, 3, false, 4, true), revoke(w, nil),
					deleted(w, 4, nil), revoke(w, adminStoreOutage),
				)
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, admin.ErrSessionsNotRevoked)
				assert.Equal(t, http.StatusInternalServerError, outs[0].status)
				assert.Empty(t, outs[0].header.Get("ETag"), "a deletion that committed has no record to tag and is not repeated")
				events(t, w, 1, 1)
			},
		},
		{
			name:     "deleting oneself is 403 at the deactivation step, and nothing is deleted",
			requests: []adminUsersRequest{deleteUser("/admin/users/u-admin", `"2"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().SetActive(gomock.Any(), adminSelf, int64(2), false).
					Return(admin.User{}, false, admin.EscalationError{Rule: admin.RuleSelf})
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, admin.ErrEscalation)
				adminDenied(t, w, string(adminSelf), httpsec.OperationAdminUsersDelete, admin.RuleSelf)
				events(t, w, 0, 0)
			},
		},
		{
			name:     "deletion without If-Match is 428",
			requests: []adminUsersRequest{deleteUser(adminAdaPath)},
			assert: func(t *testing.T, _ *adminUsersWorld, outs []adminUsersOutcome) {
				require.ErrorIs(t, outs[0].err, httpsec.ErrAdminPreconditionRequired)
				assert.Equal(t, http.StatusPreconditionRequired, outs[0].status)
			},
		},
		{
			name:     "a store outage at the deactivation step is 500, with nothing revoked or deleted",
			requests: []adminUsersRequest{deleteUser(adminAdaPath, `"3"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.store.EXPECT().SetActive(gomock.Any(), adminAda, int64(3), false).Return(admin.User{}, false, adminStoreOutage)
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.Error(t, outs[0].err)
				assert.Equal(t, http.StatusInternalServerError, outs[0].status)
				events(t, w, 0, 0)
			},
		},
		{
			name:     "a store answering a version below one from the deactivation step deletes nothing",
			requests: []adminUsersRequest{deleteUser(adminAdaPath, `"3"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				gomock.InOrder(setActive(w, 3, false, 0, true), revoke(w, nil))
			},
			assert: func(t *testing.T, w *adminUsersWorld, outs []adminUsersOutcome) {
				require.Error(t, outs[0].err)
				assert.NotErrorIs(t, outs[0].err, admin.ErrInvalidInput, "the store broke its contract; the client did nothing wrong")
				assert.Equal(t, http.StatusInternalServerError, outs[0].status)
				events(t, w, 1, 0)
			},
		},
		{
			name:     "an event sink that panics does not change the answer",
			requests: []adminUsersRequest{deactivate(adminAdaPath, `"3"`)},
			expect: func(_ *testing.T, w *adminUsersWorld) {
				w.events.before = func(_ context.Context, _ event.Event) { panic("sink down") }

				gomock.InOrder(setActive(w, 3, false, 4, true), revoke(w, nil))
			},
			assert: func(t *testing.T, _ *adminUsersWorld, outs []adminUsersOutcome) {
				ok(t, outs[0], http.StatusOK, `"4"`)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminUsersWorld(t, adminUsersSetup{})
			if tc.expect != nil {
				tc.expect(t, w)
			}

			outs := make([]adminUsersOutcome, 0, len(tc.requests))
			for _, r := range tc.requests {
				outs = append(outs, w.send(t, r))
			}

			tc.assert(t, w, outs)
		})
	}
}

// TestAdminUsersSessionsNotRevokedWrappingRefusal pins that a change that
// committed and whose sign-ins could not be ended answers 500 whatever the
// revoker's error wraps: a revoker error that wraps one of the store's own
// refusals must not read as that refusal (404, 412, 403), must not suppress
// or add an ETag the design does not give, and must never emit
// AdminAccessDenied, since the change took effect.
func TestAdminUsersSessionsNotRevokedWrappingRefusal(t *testing.T) {
	t.Parallel()

	type step func(w *adminUsersWorld, revokeErr error)

	type testCase struct {
		name     string
		request  adminUsersRequest
		expect   step
		etag     string // "" when the answer must carry none
		archived int
		deleted  int
	}

	setActive := func(w *adminUsersWorld, version int64, stored int64) *gomock.Call {
		return w.store.EXPECT().SetActive(gomock.Any(), adminAda, version, false).
			Return(adminAdaAt(stored, false), true, nil).Call
	}
	revoke := func(w *adminUsersWorld, err error) *gomock.Call {
		return w.sessions.EXPECT().DeleteByUser(gomock.Any(), adminAda).Return(err).Call
	}

	operations := []testCase{
		{
			name: "rename",
			request: adminUsersRequest{
				method: http.MethodPatch, path: adminAdaPath, body: `{"username":"ada.king"}`,
				contentType: "application/json", ifMatch: []string{`"3"`},
			},
			expect: func(w *adminUsersWorld, revokeErr error) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
				w.store.EXPECT().GetUser(gomock.Any(), adminAda).Return(adminAdaAt(3, true), nil)

				renamed := adminAdaAt(4, true)
				renamed.Username = "ada.king"
				w.store.EXPECT().UpdateUser(gomock.Any(), adminAda, int64(3), gomock.Any(), gomock.Any()).Return(renamed, true, nil)
				revoke(w, revokeErr)
			},
			etag: `"4"`,
		},
		{
			name:    "deactivation",
			request: adminUsersRequest{method: http.MethodPost, path: adminAdaPath + "/deactivate", ifMatch: []string{`"3"`}},
			expect: func(w *adminUsersWorld, revokeErr error) {
				gomock.InOrder(setActive(w, 3, 4), revoke(w, revokeErr))
			},
			etag:     `"4"`,
			archived: 1,
		},
		{
			name:    "deletion, first step",
			request: adminUsersRequest{method: http.MethodDelete, path: adminAdaPath, ifMatch: []string{`"3"`}},
			expect: func(w *adminUsersWorld, revokeErr error) {
				gomock.InOrder(setActive(w, 3, 4), revoke(w, revokeErr))
			},
			etag:     `"4"`,
			archived: 1,
		},
		{
			name:    "deletion, second step",
			request: adminUsersRequest{method: http.MethodDelete, path: adminAdaPath, ifMatch: []string{`"3"`}},
			expect: func(w *adminUsersWorld, revokeErr error) {
				gomock.InOrder(
					setActive(w, 3, 4), revoke(w, nil),
					w.store.EXPECT().DeleteUser(gomock.Any(), adminAda, int64(4)).Return(nil).Call,
					revoke(w, revokeErr),
				)
			},
			etag:     "",
			archived: 1,
			deleted:  1,
		},
	}

	sentinels := []struct {
		name string
		err  error
	}{
		{"not found", admin.ErrNotFound},
		{"stale update", admin.ErrStaleUpdate},
		{"escalation", admin.ErrEscalation},
		{"escalation naming a rule", admin.EscalationError{Rule: admin.RuleSelf}},
	}

	for _, op := range operations {
		for _, s := range sentinels {
			t.Run(op.name+" whose revoker error wraps "+s.name, func(t *testing.T) {
				t.Parallel()

				w := newAdminUsersWorld(t, adminUsersSetup{})
				op.expect(w, fmt.Errorf("session backend: %w", s.err))

				out := w.send(t, op.request)

				// Uniform invariant of every row: the change committed, so the
				// answer is the one 500 naming sessions not revoked, with the
				// row's ETag (none for a committed deletion), the events of the
				// writes that committed, and no AdminAccessDenied.
				require.ErrorIs(t, out.err, admin.ErrSessionsNotRevoked)
				assert.Equal(t, http.StatusInternalServerError, out.status)
				assert.Equal(t, op.etag, out.header.Get("ETag"))
				assert.Empty(t, w.deniedEvents(), "a change that committed is never an access denial")
				assert.Len(t, w.events.named(event.UserArchived), op.archived)
				assert.Len(t, w.events.named(event.UserDeleted), op.deleted)
			})
		}
	}
}
