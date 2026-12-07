package gormstore

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/store/seal"
)

// TestWithWriteGuardsOnlyOnIdentityStore pins that the write guards are an
// identity-store option: every other store refuses it at construction with
// the configuration error naming the option, never silently ignoring it.
func TestWithWriteGuardsOnlyOnIdentityStore(t *testing.T) {
	t.Parallel()

	// A zero *gorm.DB is never used: construction must not touch the database.
	base := new(gorm.DB)
	// A real cipher, so a sealed store's refusal is the option's and not a
	// missing cipher's.
	keyring, err := seal.NewKeyring(seal.WithKeyringEncryptionKey("k1", make([]byte, 32)))
	require.NoError(t, err)
	cipher, err := seal.NewAEADCipher(keyring)
	require.NoError(t, err)

	type testCase struct {
		name   string
		build  func(opts ...Option) error
		assert func(t *testing.T, err error)
	}

	refused := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, ErrConfig)
		assert.EqualError(t, err, "gormstore: invalid configuration: WithWriteGuards does not apply to this store")
	}
	build := func(f func(*gorm.DB, ...Option) error) func(opts ...Option) error {
		return func(opts ...Option) error { return f(base, opts...) }
	}

	cases := []testCase{
		{
			name: "the identity store honours it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewIdentityStore(db, opts...)
				return err
			}),
			assert: func(t *testing.T, err error) {
				t.Helper()
				require.NoError(t, err)
			},
		},
		{
			name: "the API key store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewAPIKeyStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the login attempt store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewAttemptStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the one-time token store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewOneTimeStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the OIDC flow store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewFlowStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the OIDC link store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewLinkStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the recovery record store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewRecoveryRecordStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the provider grant store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewGrantStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the OIDC handoff store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewHandoffStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the device authorization store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewDeviceAuthorizationStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the passkey handle store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewPasskeyHandleStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the recovery code store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewRecoveryCodeStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the pending request store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewPendingRequestStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the authorization code store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewCodeStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the consent store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewConsentStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the access token store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewAccessTokenStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the assertion identifier store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewAssertionIDStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the browser session store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewBrowserSessionStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the client store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewClientStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the session store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewSessionStore(db, cipher, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the MFA enrolment store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewEnrolmentStore(db, cipher, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the refresh token store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewRefreshTokenStore(db, cipher, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the signing key store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewSigningKeyStore(db, cipher, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the passkey credential store refuses it",
			build: build(func(db *gorm.DB, opts ...Option) error {
				_, err := NewPasskeyCredentialStore(db, cipher, opts...)
				return err
			}),
			assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.build(WithWriteGuards()))
		})
	}
}

// TestIdentityStoreReportsGuards pins the identity store's guard report: off
// by default, on with WithWriteGuards, the protected privileges as the store
// protects them (folded, collapsed, in key order) whether or not the guards
// are on, and a copy of the caller's own each time.
func TestIdentityStoreReportsGuards(t *testing.T) {
	t.Parallel()

	base := new(gorm.DB)
	settings := admin.ProtectedPrivilege{Group: "settings", Resource: "roles", Privilege: "update"}
	users := admin.ProtectedPrivilege{Group: "settings", Resource: "users", Privilege: "update"}

	type testCase struct {
		name   string
		opts   []Option
		assert func(t *testing.T, s *IdentityStore)
	}

	cases := []testCase{
		{
			name: "the default reports the guards off and nothing protected",
			assert: func(t *testing.T, s *IdentityStore) {
				t.Helper()
				assert.Equal(t, admin.GuardReport{}, s.WriteGuards())
			},
		},
		{
			name: "the option reports the guards on",
			opts: []Option{WithWriteGuards()},
			assert: func(t *testing.T, s *IdentityStore) {
				t.Helper()
				assert.Equal(t, admin.GuardReport{Enabled: true}, s.WriteGuards())
			},
		},
		{
			name: "protection without the guards reports the privileges and the guards off",
			opts: []Option{WithProtectedPrivileges(settings)},
			assert: func(t *testing.T, s *IdentityStore) {
				t.Helper()
				assert.Equal(t, admin.GuardReport{Protected: []admin.ProtectedPrivilege{settings}}, s.WriteGuards())
			},
		},
		{
			name: "the privileges are reported as protected: folded, collapsed and in key order",
			opts: []Option{
				WithWriteGuards(),
				WithProtectedPrivileges(users, admin.ProtectedPrivilege{
					Group: " Settings", Resource: "ROLES", Privilege: "Update\t",
				}, settings),
			},
			assert: func(t *testing.T, s *IdentityStore) {
				t.Helper()
				got := s.WriteGuards()
				assert.True(t, got.Enabled)
				assert.Equal(t, []admin.ProtectedPrivilege{settings, users}, got.Protected)
			},
		},
		{
			name: "the report is a copy the caller may change",
			opts: []Option{WithWriteGuards(), WithProtectedPrivileges(settings)},
			assert: func(t *testing.T, s *IdentityStore) {
				t.Helper()
				first := s.WriteGuards()
				require.Len(t, first.Protected, 1)
				first.Protected[0] = users
				assert.Equal(t, []admin.ProtectedPrivilege{settings}, s.WriteGuards().Protected)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s, err := NewIdentityStore(base, tc.opts...)
			require.NoError(t, err)
			tc.assert(t, s)
		})
	}
}

// TestJudgeActorRefusesRolesWithoutPresence pins the guard's own wiring
// check: a write naming role rows but no presence record could not learn
// which roles the ordered pass found absent, so the guard refuses it before
// any statement rather than let it lock a late role out of name order. A nil
// handle proves no statement runs: one would panic.
func TestJudgeActorRefusesRolesWithoutPresence(t *testing.T) {
	t.Parallel()

	actor := &identity.Principal{ID: "actor", ActiveRole: &identity.AssignedRole{Name: "ops"}}
	w := judgedWrite{op: "update role", administrative: true, roles: []lockedRole{{name: "ops", lock: roleUpdate}}}

	err := judgeActor(nil, w, actor)
	require.ErrorIs(t, err, errNoPresence)
	assert.NotErrorIs(t, err, admin.ErrEscalation)
}

// TestLockGuardedRoleRefusesUnknownMode pins that a lock mode the guard does
// not know is refused as an internal error before any statement, instead of
// being run as the weakest lock. A nil handle proves no statement runs: one
// would panic.
func TestLockGuardedRoleRefusesUnknownMode(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		mode   roleLock
		assert func(t *testing.T, found bool, err error)
	}

	refused := func(t *testing.T, found bool, err error) {
		t.Helper()
		require.Error(t, err)
		assert.False(t, found)
		assert.NotErrorIs(t, err, admin.ErrEscalation)
		assert.ErrorContains(t, err, "unknown role lock mode")
	}

	cases := []testCase{
		{name: "the zero mode", mode: 0, assert: refused},
		{name: "FOR SHARE, which no write locks a guarded role in", mode: roleShare, assert: refused},
		{name: "a mode past the last", mode: roleLock(99), assert: refused},
		{name: "a negative mode", mode: roleLock(-1), assert: refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			found, err := lockGuardedRole(nil, "update role", "ops", tc.mode)
			tc.assert(t, found, err)
		})
	}
}

// TestRolePresence pins what the write reads back from the ordered pass: a
// nil record and an empty one report nothing missing, and a marked name is
// missing alone or among others.
func TestRolePresence(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func() *rolePresence
		assert func(t *testing.T, p *rolePresence)
	}

	cases := []testCase{
		{
			name:  "a nil record reports nothing missing",
			build: func() *rolePresence { return nil },
			assert: func(t *testing.T, p *rolePresence) {
				t.Helper()
				assert.False(t, p.missing("ops"))
			},
		},
		{
			name:  "an empty record reports nothing missing",
			build: func() *rolePresence { return &rolePresence{} },
			assert: func(t *testing.T, p *rolePresence) {
				t.Helper()
				assert.False(t, p.missing("ops", "sec"))
			},
		},
		{
			name: "a marked role is missing, alone or among others",
			build: func() *rolePresence {
				p := &rolePresence{}
				p.markAbsent("late")

				return p
			},
			assert: func(t *testing.T, p *rolePresence) {
				t.Helper()
				assert.True(t, p.missing("late"))
				assert.True(t, p.missing("ops", "late"))
				assert.False(t, p.missing("ops"))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, tc.build())
		})
	}
}
