package pgxstore_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/store/pgxstore"
)

// noCipher is a non-nil seal.Cipher for the constructors that require one:
// construction never calls it.
type noCipher struct{}

func (noCipher) Seal(context.Context, []byte, []byte) ([]byte, error) {
	return nil, errors.New("unused")
}

func (noCipher) Open(context.Context, []byte, []byte) ([]byte, string, error) {
	return nil, "", errors.New("unused")
}

func (noCipher) ActiveKeyID(context.Context) (string, error) { return "", errors.New("unused") }

// TestWithWriteGuardsOnlyOnIdentityStore pins that the write guards are an
// identity-store option: every other store refuses it at construction with
// the configuration error naming the option, never silently ignoring it.
// Every exported New* constructor taking Option is listed; NewLimiter and
// NewLimiterFactory take LimiterOption, a type WithWriteGuards cannot satisfy.
func TestWithWriteGuardsOnlyOnIdentityStore(t *testing.T) {
	t.Parallel()

	// A zero *pgxpool.Pool is never used: construction must not touch the database.
	base := new(pgxpool.Pool)

	type testCase struct {
		name   string
		build  func(opts ...pgxstore.Option) error
		assert func(t *testing.T, err error)
	}

	refused := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, pgxstore.ErrConfig)
		assert.EqualError(t, err, "pgxstore: invalid configuration: WithWriteGuards does not apply to this store")
	}
	build := func(f func(*pgxpool.Pool, ...pgxstore.Option) error) func(opts ...pgxstore.Option) error {
		return func(opts ...pgxstore.Option) error { return f(base, opts...) }
	}

	cases := []testCase{
		{
			name: "the identity store honours it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewIdentityStore(pool, opts...)
				return err
			}),
			assert: func(t *testing.T, err error) {
				t.Helper()
				require.NoError(t, err)
			},
		},
		{
			name: "the API key store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewAPIKeyStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the login attempt store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewAttemptStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the handoff store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewHandoffStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the OIDC link store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewLinkStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the recovery code store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewRecoveryCodeStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the device authorization store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewDeviceAuthorizationStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the OIDC flow store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewFlowStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the provider grant store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewGrantStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the passkey handle store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewPasskeyHandleStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the one-time token store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewOneTimeStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the pending request store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewPendingRequestStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the authorization code store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewCodeStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the consent store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewConsentStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the access token store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewAccessTokenStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the assertion ID store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewAssertionIDStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the browser session store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewBrowserSessionStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the client store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewClientStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the recovery record store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewRecoveryRecordStore(pool, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the refresh token store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewRefreshTokenStore(pool, noCipher{}, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the MFA enrolment store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewEnrolmentStore(pool, noCipher{}, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the signing key store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewSigningKeyStore(pool, noCipher{}, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the passkey credential store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewPasskeyCredentialStore(pool, noCipher{}, opts...)
				return err
			}),
			assert: refused,
		},
		{
			name: "the session store refuses it",
			build: build(func(pool *pgxpool.Pool, opts ...pgxstore.Option) error {
				_, err := pgxstore.NewSessionStore(pool, noCipher{}, opts...)
				return err
			}),
			assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.build(pgxstore.WithWriteGuards()))
		})
	}
}

// TestIdentityStoreReportsGuards pins the identity store's guard report: off
// by default, on with WithWriteGuards, the protected privileges as the store
// protects them (folded, collapsed, in key order) whether or not the guards
// are on, and a defensive copy each time.
func TestIdentityStoreReportsGuards(t *testing.T) {
	t.Parallel()

	base := new(pgxpool.Pool)
	settings := admin.ProtectedPrivilege{Group: "settings", Resource: "roles", Privilege: "update"}
	users := admin.ProtectedPrivilege{Group: "settings", Resource: "users", Privilege: "update"}

	type testCase struct {
		name   string
		opts   []pgxstore.Option
		assert func(t *testing.T, s *pgxstore.IdentityStore)
	}

	cases := []testCase{
		{
			name: "the default reports the guards off and nothing protected",
			assert: func(t *testing.T, s *pgxstore.IdentityStore) {
				t.Helper()
				assert.Equal(t, admin.GuardReport{}, s.WriteGuards())
			},
		},
		{
			name: "the option reports the guards on",
			opts: []pgxstore.Option{pgxstore.WithWriteGuards()},
			assert: func(t *testing.T, s *pgxstore.IdentityStore) {
				t.Helper()
				assert.Equal(t, admin.GuardReport{Enabled: true}, s.WriteGuards())
			},
		},
		{
			name: "protection without the guards reports the privileges and the guards off",
			opts: []pgxstore.Option{pgxstore.WithProtectedPrivileges(settings)},
			assert: func(t *testing.T, s *pgxstore.IdentityStore) {
				t.Helper()
				assert.Equal(t, admin.GuardReport{Protected: []admin.ProtectedPrivilege{settings}}, s.WriteGuards())
			},
		},
		{
			name: "the privileges are reported as protected: folded, collapsed and in key order",
			opts: []pgxstore.Option{
				pgxstore.WithWriteGuards(),
				pgxstore.WithProtectedPrivileges(users, admin.ProtectedPrivilege{
					Group: " Settings", Resource: "ROLES", Privilege: "Update\t",
				}, settings),
			},
			assert: func(t *testing.T, s *pgxstore.IdentityStore) {
				t.Helper()
				got := s.WriteGuards()
				assert.True(t, got.Enabled)
				assert.ElementsMatch(t, []admin.ProtectedPrivilege{settings, users}, got.Protected)
				assert.Len(t, got.Protected, 2)
			},
		},
		{
			name: "the report is a copy the caller may change",
			opts: []pgxstore.Option{pgxstore.WithWriteGuards(), pgxstore.WithProtectedPrivileges(settings)},
			assert: func(t *testing.T, s *pgxstore.IdentityStore) {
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

			s, err := pgxstore.NewIdentityStore(base, tc.opts...)
			require.NoError(t, err)
			tc.assert(t, s)
		})
	}
}
