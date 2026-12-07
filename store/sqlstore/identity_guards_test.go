package sqlstore_test

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/store/seal"
	"github.com/kartaladev/scrty/store/sqlstore"
)

// TestWithWriteGuardsOnlyOnIdentityStore pins that the write guards are an
// identity-store option: every other store refuses it at construction with
// the configuration error naming the option, never silently ignoring it.
func TestWithWriteGuardsOnlyOnIdentityStore(t *testing.T) {
	t.Parallel()

	// A zero *sql.DB is never used: construction must not touch the database.
	base := new(sql.DB)
	// A real cipher, so a sealed store's refusal is the option's and not a
	// missing cipher's. NewLimiter and NewLimiterFactory take LimiterOption,
	// which WithWriteGuards is not: the compiler refuses it there.
	keyring, err := seal.NewKeyring(seal.WithKeyringEncryptionKey("k1", make([]byte, 32)))
	require.NoError(t, err)
	cipher, err := seal.NewAEADCipher(keyring)
	require.NoError(t, err)

	type testCase struct {
		name   string
		build  func(opts ...sqlstore.Option) error
		assert func(t *testing.T, err error)
	}

	refused := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, sqlstore.ErrConfig)
		assert.EqualError(t, err, "sqlstore: invalid configuration: WithWriteGuards does not apply to this store")
	}
	build := func(f func(*sql.DB, ...sqlstore.Option) error) func(opts ...sqlstore.Option) error {
		return func(opts ...sqlstore.Option) error { return f(base, opts...) }
	}

	cases := []testCase{
		{
			name: "the identity store honours it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewIdentityStore(db, opts...)
				return err
			}),
			assert: func(t *testing.T, err error) {
				t.Helper()
				require.NoError(t, err)
			},
		},
		{
			name: "the API key store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewAPIKeyStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the login attempt store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewAttemptStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the one-time token store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewOneTimeStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the OIDC flow store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewFlowStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the OIDC link store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewLinkStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the recovery record store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewRecoveryRecordStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the provider grant store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewGrantStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the OIDC handoff store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewHandoffStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the device authorization store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewDeviceAuthorizationStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the passkey handle store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewPasskeyHandleStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the recovery code store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewRecoveryCodeStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the pending request store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewPendingRequestStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the authorization code store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewCodeStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the consent store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewConsentStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the access token store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewAccessTokenStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the assertion identifier store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewAssertionIDStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the browser session store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewBrowserSessionStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the client store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewClientStore(db, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the session store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewSessionStore(db, cipher, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the MFA enrolment store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewEnrolmentStore(db, cipher, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the refresh token store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewRefreshTokenStore(db, cipher, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the signing key store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewSigningKeyStore(db, cipher, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the passkey credential store refuses it",
			build: build(func(db *sql.DB, opts ...sqlstore.Option) error {
				_, err := sqlstore.NewPasskeyCredentialStore(db, cipher, opts...)
				return err
			}),
			assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.build(sqlstore.WithWriteGuards()))
		})
	}
}

// TestIdentityStoreReportsGuards pins the identity store's guard report: off
// by default, on with WithWriteGuards, the protected privileges as the store
// protects them (folded, collapsed, in key order) whether or not the guards
// are on, and a defensive copy each time.
func TestIdentityStoreReportsGuards(t *testing.T) {
	t.Parallel()

	base := new(sql.DB)
	settings := admin.ProtectedPrivilege{Group: "settings", Resource: "roles", Privilege: "update"}
	users := admin.ProtectedPrivilege{Group: "settings", Resource: "users", Privilege: "update"}

	type testCase struct {
		name   string
		opts   []sqlstore.Option
		assert func(t *testing.T, s *sqlstore.IdentityStore)
	}

	cases := []testCase{
		{
			name: "the default reports the guards off and nothing protected",
			assert: func(t *testing.T, s *sqlstore.IdentityStore) {
				t.Helper()
				assert.Equal(t, admin.GuardReport{}, s.WriteGuards())
			},
		},
		{
			name: "the option reports the guards on",
			opts: []sqlstore.Option{sqlstore.WithWriteGuards()},
			assert: func(t *testing.T, s *sqlstore.IdentityStore) {
				t.Helper()
				assert.Equal(t, admin.GuardReport{Enabled: true}, s.WriteGuards())
			},
		},
		{
			name: "protection without the guards reports the privileges and the guards off",
			opts: []sqlstore.Option{sqlstore.WithProtectedPrivileges(settings)},
			assert: func(t *testing.T, s *sqlstore.IdentityStore) {
				t.Helper()
				assert.Equal(t, admin.GuardReport{Protected: []admin.ProtectedPrivilege{settings}}, s.WriteGuards())
			},
		},
		{
			name: "the privileges are reported as protected: folded, collapsed and in key order",
			opts: []sqlstore.Option{
				sqlstore.WithWriteGuards(),
				sqlstore.WithProtectedPrivileges(users, admin.ProtectedPrivilege{
					Group: " Settings", Resource: "ROLES", Privilege: "Update\t",
				}, settings),
			},
			assert: func(t *testing.T, s *sqlstore.IdentityStore) {
				t.Helper()
				got := s.WriteGuards()
				assert.True(t, got.Enabled)
				assert.ElementsMatch(t, []admin.ProtectedPrivilege{settings, users}, got.Protected)
				assert.Len(t, got.Protected, 2)
			},
		},
		{
			name: "the report is a copy the caller may change",
			opts: []sqlstore.Option{sqlstore.WithWriteGuards(), sqlstore.WithProtectedPrivileges(settings)},
			assert: func(t *testing.T, s *sqlstore.IdentityStore) {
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

			s, err := sqlstore.NewIdentityStore(base, tc.opts...)
			require.NoError(t, err)
			tc.assert(t, s)
		})
	}
}
