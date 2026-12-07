package passwordreset_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/expiry"
)

func TestExpiryTasks(t *testing.T) {
	t.Parallel()

	// taskFor returns the task named name.
	taskFor := func(t *testing.T, tasks []expiry.Task, name string) expiry.Task {
		t.Helper()

		for _, task := range tasks {
			if task.Name == name {
				return task
			}
		}

		require.Failf(t, "no such task", "no task named %q in %d tasks", name, len(tasks))

		return expiry.Task{}
	}

	type testCase struct {
		name   string
		assert func(t *testing.T, f *fixture, tasks []expiry.Task)
	}

	cases := []testCase{
		{
			name: "one task per purpose, named, with no interval",
			assert: func(t *testing.T, _ *fixture, tasks []expiry.Task) {
				require.Len(t, tasks, 3)
				assert.Equal(t, "password-reset-tokens", tasks[0].Name)
				assert.Equal(t, "password-invitation-tokens", tasks[1].Name)
				assert.Equal(t, "password-reset-admin-tokens", tasks[2].Name)

				for _, task := range tasks {
					assert.Zero(t, task.Interval)
					assert.NotNil(t, task.Run)
				}
			},
		},
		{
			name: "expired tokens of both purposes are removed once past the issuance window",
			assert: func(t *testing.T, f *fixture, tasks []expiry.Task) {
				f.issue(t, passwordreset.PurposeReset, adaID)
				f.issue(t, passwordreset.PurposeInvitation, adaID)
				require.Equal(t, 2, f.store.Len())

				f.clock.Advance(2 * time.Hour)

				for _, name := range []string{"password-reset-tokens", "password-invitation-tokens"} {
					removed, err := taskFor(t, tasks, name).Run(t.Context())
					require.NoError(t, err)
					assert.Equal(t, 1, removed, name)
				}

				assert.Zero(t, f.store.Len())
			},
		},
		{
			name: "a sweep inside the issuance window removes nothing and frees no quota",
			assert: func(t *testing.T, f *fixture, tasks []expiry.Task) {
				f.issue(t, passwordreset.PurposeReset, adaID)

				// Expired (30 minutes) but still inside the one-hour window.
				f.clock.Advance(45 * time.Minute)

				removed, err := taskFor(t, tasks, "password-reset-tokens").Run(t.Context())
				require.NoError(t, err)
				assert.Zero(t, removed)

				count, err := f.store.CountRecentBySubject(t.Context(), passwordreset.PurposeReset, string(adaID),
					f.clock.Now().Add(-time.Hour))
				require.NoError(t, err)
				assert.Equal(t, 1, count, "the in-window issuance count is unchanged")
			},
		},
		{
			name: "expired administrator-triggered tokens are removed by their own task",
			assert: func(t *testing.T, f *fixture, tasks []expiry.Task) {
				f.issue(t, passwordreset.PurposeAdminReset, adaID)
				f.issue(t, passwordreset.PurposeReset, adaID)
				f.clock.Advance(2 * time.Hour)

				removed, err := taskFor(t, tasks, "password-reset-admin-tokens").Run(t.Context())
				require.NoError(t, err)
				assert.Equal(t, 1, removed)
				assert.Equal(t, 1, f.store.Len(), "the self-service reset token is left for its own task")
			},
		},
		{
			name: "a sweep touches only its own purpose",
			assert: func(t *testing.T, f *fixture, tasks []expiry.Task) {
				f.issue(t, passwordreset.PurposeReset, adaID)
				f.issue(t, passwordreset.PurposeInvitation, adaID)
				f.clock.Advance(2 * time.Hour)

				_, err := taskFor(t, tasks, "password-reset-tokens").Run(t.Context())
				require.NoError(t, err)
				assert.Equal(t, 1, f.store.Len(), "the invitation token is left for its own task")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			tc.assert(t, f, passwordreset.ExpiryTasks(f.resets(t)))
		})
	}
}
