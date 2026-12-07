package httpsec

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminHandlersCoverEveryOperation is the guard that every administration
// operation has a handler: the three resource maps together hold each id of
// adminOperations exactly once, none nil, and nothing else. operationHandlers
// has no runtime fallback, so a gap fails here.
func TestAdminHandlersCoverEveryOperation(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		assert func(t *testing.T, a *adminFeature)
	}

	cases := []testCase{
		{
			name: "each operation is handled by exactly one resource, non-nil",
			assert: func(t *testing.T, a *adminFeature) {
				owners := make(map[string]int, len(adminOperations))

				for _, m := range []map[string]adminHandler{a.userHandlers(), a.roleHandlers(), a.assignmentHandlers()} {
					for id, h := range m {
						owners[id]++

						assert.NotNil(t, h, "handler of %s", id)
					}
				}

				for _, op := range adminOperations {
					assert.Equal(t, 1, owners[op.id], "resource maps holding %s", op.id)
					delete(owners, op.id)
				}

				assert.Empty(t, owners, "handlers for ids that are no operation")
			},
		},
		{
			name: "operationHandlers holds every operation, non-nil",
			assert: func(t *testing.T, a *adminFeature) {
				got := a.operationHandlers()

				require.Len(t, got, len(adminOperations))

				for _, op := range adminOperations {
					assert.NotNil(t, got[op.id], "handler of %s", op.id)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, &adminFeature{cfg: newAdminConfig()})
		})
	}
}
