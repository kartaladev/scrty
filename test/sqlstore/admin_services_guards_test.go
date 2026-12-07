package sqlstore_test

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/event"
)

// servicesRecorder keeps what the services report: events and audit entries.
type servicesRecorder struct {
	mu     sync.Mutex
	events []event.Event
	audit  []admin.Change
}

func (r *servicesRecorder) event(_ context.Context, e event.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *servicesRecorder) record(_ context.Context, c admin.Change) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.audit = append(r.audit, c)

	return nil
}

func (r *servicesRecorder) count() (events, audit int) {
	r.mu.Lock()
	defer r.mu.Unlock()

	return len(r.events), len(r.audit)
}

// TestAdminServicesWithGuards runs the administration services, with an audit
// sink, over a real guarded identity store, so the services' pre-reads (the
// audit sink's before record, a rename's read, the password policy's history)
// meet the store's rules: the rule answers first, nothing is written and
// nothing is reported.
func TestAdminServicesWithGuards(t *testing.T) {
	t.Parallel()

	const rootPassword = "an old password nobody reuses"

	type testCase struct {
		name   string
		actor  [2]string // user, active role
		call   func(ctx context.Context, w *guardWorld, users *admin.Users) error
		assert func(t *testing.T, err error)
	}

	superActor := func(t *testing.T, err error) {
		t.Helper()
		requireEscalation(t, err, admin.RuleSuperActor)
	}
	self := func(t *testing.T, err error) {
		t.Helper()
		requireEscalation(t, err, admin.RuleSelf)
	}

	cases := []testCase{
		{
			// Scenario "Audited service call", first call.
			name: "audited deactivation of an identifier no user has, by a non-super actor", actor: [2]string{"alice", "help"},
			call: func(ctx context.Context, _ *guardWorld, users *admin.Users) error {
				_, err := users.Deactivate(ctx, "0190f2a4-0000-7000-8000-00000000dead", 1)
				return err
			},
			assert: superActor,
		},
		{
			// Scenario "Audited service call", second call.
			name: "audited deactivation of a user at a stale version, by a non-super actor", actor: [2]string{"alice", "help"},
			call: func(ctx context.Context, w *guardWorld, users *admin.Users) error {
				_, err := users.Deactivate(ctx, w.ref("carol"), w.userVersion(ctx, "carol")+1)
				return err
			},
			assert: superActor,
		},
		{
			name: "audited deletion of an identifier no user has, by a non-super actor", actor: [2]string{"alice", "help"},
			call: func(ctx context.Context, _ *guardWorld, users *admin.Users) error {
				return users.Delete(ctx, "0190f2a4-0000-7000-8000-00000000dead", 1)
			},
			assert: superActor,
		},
		{
			// Scenario "Own email".
			name: "a super actor updating his own email", actor: [2]string{"root", "ops"},
			call: func(ctx context.Context, w *guardWorld, users *admin.Users) error {
				email := "root@example.test"
				_, err := users.Update(ctx, w.ref("root"), w.userVersion(ctx, "root"), admin.UserChange{Email: &email})
				return err
			},
			assert: self,
		},
		{
			// Scenario "Own record with a stale version", through an audited service.
			name: "a super actor updating his own record at a stale version", actor: [2]string{"root", "ops"},
			call: func(ctx context.Context, w *guardWorld, users *admin.Users) error {
				email := "root@example.test"
				_, err := users.Update(ctx, w.ref("root"), w.userVersion(ctx, "root")+1, admin.UserChange{Email: &email})
				return err
			},
			assert: self,
		},
		{
			name: "a super actor renaming himself at a stale version", actor: [2]string{"root", "ops"},
			call: func(ctx context.Context, w *guardWorld, users *admin.Users) error {
				name := "boss"
				_, err := users.Update(ctx, w.ref("root"), w.userVersion(ctx, "root")+1, admin.UserChange{Username: &name})
				return err
			},
			assert: self,
		},
		{
			name: "a super actor deactivating himself at a stale version", actor: [2]string{"root", "ops"},
			call: func(ctx context.Context, w *guardWorld, users *admin.Users) error {
				_, err := users.Deactivate(ctx, w.ref("root"), w.userVersion(ctx, "root")+1)
				return err
			},
			assert: self,
		},
		{
			// Scenario "Own password": the password history is unchanged too
			// (the fingerprint covers scrty_password_history).
			name: "a super actor setting his own password", actor: [2]string{"root", "ops"},
			call: func(ctx context.Context, w *guardWorld, users *admin.Users) error {
				_, err := users.SetPassword(ctx, w.ref("root"), w.userVersion(ctx, "root"),
					[]byte("a brand new password for root"))
				return err
			},
			assert: self,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newGuardWorld(t, guardOptions{})

			// root has a real current hash, so a policy that ran would retire
			// it into his password history.
			enc, err := password.NewArgon2idEncoder()
			require.NoError(t, err)
			hash, err := enc.Encode(rootPassword)
			require.NoError(t, err)
			w.exec(`UPDATE scrty_users SET password = $1 WHERE id = $2::uuid`, hash, w.ref("root"))

			policy, err := password.NewPolicy(password.WithEncoder(enc), password.NoReuse(w.store, 3))
			require.NoError(t, err)

			rec := &servicesRecorder{}
			users, err := admin.NewUsers(w.store,
				admin.WithAudit(rec.record), admin.WithEventSink(rec.event), admin.WithPasswordPolicy(policy))
			require.NoError(t, err)
			require.True(t, users.Guards().Enabled)

			before := w.fingerprint()

			tc.assert(t, tc.call(w.as(t.Context(), tc.actor[0], tc.actor[1]), w, users))

			assert.Equal(t, before, w.fingerprint(), "a refused call changed something")
			events, audit := rec.count()
			assert.Zero(t, events, "a refused call emitted an event")
			assert.Zero(t, audit, "a refused call recorded an audit entry")
		})
	}
}
