package httpsectest_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec/httpsectest"
	"github.com/kartaladev/scrty/identity"
)

// ExampleRealm_Context signs a user in on a plain context, for testing a
// repository or use case with no HTTP request. The whole file is the example:
// repositoryContext is the test code it shows, and TestExample_repositoryContext
// runs it.
func ExampleRealm_Context() {
	// repositoryContext(t) holds the realistic test code.
}

// actorID is the repository-style code under test: it reads who the caller is
// from the context.
func actorID(ctx context.Context) (identity.UserID, bool) {
	p, ok := identity.PrincipalFromContext(ctx)
	if !ok {
		return "", false
	}

	return p.ID, true
}

// repositoryContext publishes the declared user "reader" on a context and
// checks the code under test sees that user as the actor, while a context with
// no sign-in has none.
func repositoryContext(t *testing.T) {
	realm := httpsectest.NewRealm(t,
		httpsectest.User("reader", httpsectest.Grants("master", "vessels", "read")),
		httpsectest.User("writer", httpsectest.Grants("master", "vessels", "write")),
	)
	require.NotNil(t, realm)

	got, ok := actorID(realm.Context(t, t.Context(), "reader"))
	require.True(t, ok)
	assert.Equal(t, identity.UserID("reader"), got)

	_, ok = actorID(t.Context())
	assert.False(t, ok, "a context nobody signed in on has no actor")
}
