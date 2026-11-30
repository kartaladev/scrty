package httpsectest_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec/httpsectest"
	"github.com/kartaladev/scrty/identity"
)

// ExampleNewRealm declares users, a shared role and grants. The whole file is
// the example: declare is the test code it shows, and TestExample_declare runs
// it.
func ExampleNewRealm() {
	// declare(t) holds the realistic test code.
}

// declare builds a realm of a shared role, a user with inline grants, a user
// holding the shared role and a user that grants nothing, then reads the
// realm back the way the consumer's authorizer does.
func declare(t *testing.T) {
	realm := httpsectest.NewRealm(t,
		httpsectest.Role("auditor", httpsectest.Grants("master", "vessels", "read", "export")),
		httpsectest.User("reader", httpsectest.Grants("master", "vessels", "read")),
		httpsectest.User("audit", httpsectest.Roles("auditor")),
		httpsectest.User("nobody"),
	)
	require.NotNil(t, realm)

	// The realm is the role source the consumer's real authorizer loads through.
	_, err := authorize.NewPrivilegeAuthorizer(realm)
	require.NoError(t, err)

	got, err := realm.LoadPrivileges(t.Context(), "auditor")
	require.NoError(t, err)
	assert.Equal(t, []*identity.ResourcePrivileges{{
		Group:    "master",
		Resource: "vessels",
		Privileges: []identity.Privilege{
			{Name: "read", Granted: true},
			{Name: "export", Granted: true},
		},
	}}, got)

	// A role the realm does not know grants nothing, so the authorizer refuses.
	_, err = realm.LoadPrivileges(t.Context(), "ghost")
	assert.True(t, errors.Is(err, identity.ErrPrivilegesNotFound))
}
