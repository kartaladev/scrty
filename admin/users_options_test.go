package admin_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/pkg/id"
)

// TestUsersOptionsStillCompile pins that widening the return type of
// WithPageSize and WithIDGenerator keeps existing code compiling: both still
// fit a []admin.UsersOption, and NewUsers still applies them.
func TestUsersOptionsStillCompile(t *testing.T) {
	t.Parallel()

	opts := []admin.UsersOption{
		admin.WithPageSize(10, 20),
		admin.WithIDGenerator(fixedIDs(t, id.MustParse(string(eventUser)))),
	}

	store := NewMockUserStore(gomock.NewController(t))
	store.EXPECT().ListUsers(gomock.Any(), admin.UserQuery{Limit: 10}).Return(nil, nil)

	u := newUsers(t, store, opts...)

	_, err := u.List(t.Context(), admin.UserFilter{})
	require.NoError(t, err)

	_, err = u.List(t.Context(), admin.UserFilter{PageSize: 21})
	assert.ErrorIs(t, err, admin.ErrInvalidInput)
}
