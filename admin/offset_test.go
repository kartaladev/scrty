package admin_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

var errUserStore = errors.New("user store unavailable")

// noAdminReason asserts that err matches none of the administration reasons.
func noAdminReason(t *testing.T, err error) {
	t.Helper()

	for _, reason := range []error{
		admin.ErrNotFound, admin.ErrAlreadyExists, admin.ErrStaleUpdate, admin.ErrInvalidInput,
		admin.ErrNoActor, admin.ErrConfig, admin.ErrStillAssigned, admin.ErrUnknownPrivilege,
	} {
		assert.NotErrorIs(t, err, reason)
	}
}

func usersN(n int) []admin.User {
	out := make([]admin.User, n)
	for i := range out {
		out[i] = admin.User{ID: identity.UserID("u"), Username: "user"}
	}

	return out
}

func TestList_OffsetValidation(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []admin.UsersOption
		filter admin.UserFilter
		setup  func(s *MockUserStore)
		assert func(t *testing.T, page admin.UserPage, err error)
	}

	refused := func(t *testing.T, _ admin.UserPage, err error) {
		require.ErrorIs(t, err, admin.ErrInvalidInput)
		assert.NotErrorIs(t, err, admin.ErrConfig)
	}
	noCall := func(*MockUserStore) {}
	reaches := func(offset int) func(s *MockUserStore) {
		return func(s *MockUserStore) {
			s.EXPECT().ListUsers(gomock.Any(), admin.UserQuery{Limit: admin.DefaultPageSize, Offset: offset}).Return(nil, nil)
		}
	}
	ok := func(t *testing.T, _ admin.UserPage, err error) { assert.NoError(t, err) }

	cases := []testCase{
		{name: "negative offset", filter: admin.UserFilter{Offset: -1}, setup: noCall, assert: refused},
		{
			name:   "offset and cursor together",
			filter: admin.UserFilter{Offset: 10, Cursor: cursorOf(1, "ada", "u-1")}, setup: noCall, assert: refused,
		},
		{name: "offset beyond the maximum", filter: admin.UserFilter{Offset: 10_001}, setup: noCall, assert: refused},
		{name: "offset at the maximum", filter: admin.UserFilter{Offset: 10_000}, setup: reaches(10_000), assert: ok},
		{
			name: "consumer maximum", opts: []admin.UsersOption{admin.WithMaxListOffset(50_000)},
			filter: admin.UserFilter{Offset: 40_000}, setup: reaches(40_000), assert: ok,
		},
		{
			name: "consumer maximum refuses beyond it", opts: []admin.UsersOption{admin.WithMaxListOffset(50)},
			filter: admin.UserFilter{Offset: 51}, setup: noCall, assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := NewMockUserStore(gomock.NewController(t))
			tc.setup(s)

			page, err := newUsers(t, s, tc.opts...).List(t.Context(), tc.filter)
			tc.assert(t, page, err)
		})
	}
}

func TestNewUsers_MaxListOffset(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opt    admin.UsersOption
		assert func(t *testing.T, u *admin.Users, err error)
	}

	config := func(t *testing.T, u *admin.Users, err error) {
		require.ErrorIs(t, err, admin.ErrConfig)
		assert.Nil(t, u)
	}
	built := func(t *testing.T, u *admin.Users, err error) {
		require.NoError(t, err)
		assert.NotNil(t, u)
	}

	cases := []testCase{
		{name: "negative maximum", opt: admin.WithMaxListOffset(-1), assert: config},
		{name: "zero maximum allows only the first page", opt: admin.WithMaxListOffset(0), assert: built},
		{name: "a consumer maximum over any store", opt: admin.WithMaxListOffset(100), assert: built},
		{name: "the default needs no option", opt: nil, assert: built},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			u, err := admin.NewUsers(NewMockUserStore(gomock.NewController(t)), tc.opt)
			tc.assert(t, u, err)
		})
	}
}

func TestList_OffsetRouting(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		filter admin.UserFilter
		setup  func(s *MockUserStore)
		assert func(t *testing.T, page admin.UserPage, err error)
	}

	cases := []testCase{
		{
			name:   "jump to a page",
			filter: admin.UserFilter{Offset: 100, PageSize: 50, Search: "ada"},
			setup: func(s *MockUserStore) {
				// The offset reaches the one listing method, with no cursor fields.
				s.EXPECT().
					ListUsers(gomock.Any(), admin.UserQuery{Search: "ada", Limit: 50, Offset: 100}).
					Return(usersN(50), nil)
			},
			assert: func(t *testing.T, page admin.UserPage, err error) {
				require.NoError(t, err)
				assert.Len(t, page.Users, 50)
				assert.Empty(t, page.Next, "a page from an offset does not continue by cursor")
			},
		},
		{
			name:   "offset zero with a cursor continues the cursor listing",
			filter: admin.UserFilter{Cursor: cursorOf(1, "ada", "u-1"), PageSize: 2},
			setup: func(s *MockUserStore) {
				s.EXPECT().
					ListUsers(gomock.Any(), admin.UserQuery{AfterUsername: "ada", AfterID: "u-1", Limit: 2}).
					Return(usersN(1), nil)
			},
			assert: func(t *testing.T, page admin.UserPage, err error) {
				require.NoError(t, err)
				assert.Len(t, page.Users, 1)
			},
		},
		{
			name: "offset zero is the first cursor page", filter: admin.UserFilter{PageSize: 2},
			setup: func(s *MockUserStore) {
				s.EXPECT().ListUsers(gomock.Any(), admin.UserQuery{Limit: 2}).Return(usersN(2), nil)
			},
			assert: func(t *testing.T, page admin.UserPage, err error) {
				require.NoError(t, err)
				assert.NotEmpty(t, page.Next, "offset zero is the first page and carries Next")
			},
		},
		{
			name: "oversized result is truncated", filter: admin.UserFilter{Offset: 5, PageSize: 50},
			setup: func(s *MockUserStore) {
				s.EXPECT().ListUsers(gomock.Any(), admin.UserQuery{Limit: 50, Offset: 5}).Return(usersN(51), nil)
			},
			assert: func(t *testing.T, page admin.UserPage, err error) {
				require.NoError(t, err)
				assert.Len(t, page.Users, 50)
				assert.Empty(t, page.Next)
			},
		},
		{
			name: "store error matches no administration reason", filter: admin.UserFilter{Offset: 5},
			setup: func(s *MockUserStore) {
				s.EXPECT().ListUsers(gomock.Any(), admin.UserQuery{Limit: admin.DefaultPageSize, Offset: 5}).Return(nil, errUserStore)
			},
			assert: func(t *testing.T, page admin.UserPage, err error) {
				require.ErrorIs(t, err, errUserStore)
				noAdminReason(t, err)
				assert.Empty(t, page.Users)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := NewMockUserStore(gomock.NewController(t))
			tc.setup(s)

			page, err := newUsers(t, s).List(t.Context(), tc.filter)
			tc.assert(t, page, err)
		})
	}
}
