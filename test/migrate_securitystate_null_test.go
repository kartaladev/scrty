package test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	gormdb "gorm.io/gorm"

	"github.com/kartaladev/scrty/internal/storekit"
	"github.com/kartaladev/scrty/oidcprovider"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/store/gormstore"
	"github.com/kartaladev/scrty/store/migrate"
	"github.com/kartaladev/scrty/store/pgxstore"
	"github.com/kartaladev/scrty/store/sqlstore"
	"github.com/kartaladev/scrty/test/internal/storefix"
)

// TestSecurityStateBaseline_NullMarksAndProofs pins that the nullable mark and proof
// columns read as unset through every backend. The rows are written by SQL, as a
// consumer's own tooling could write them, leaving those columns NULL, and each store
// must load them with no persistent-cookie mark, no second-factor marker and no
// federated evidence, and no error.
func TestSecurityStateBaseline_NullMarksAndProofs(t *testing.T) {
	t.Parallel()

	const sessionID = "a-session-with-null-marks"
	var (
		family  = id.MustParse("0192f000-0000-7000-8000-0000000005a1")
		codeID  = id.MustParse("0192f000-0000-7000-8000-0000000005a3")
		signIn  = id.MustParse("0192f000-0000-7000-8000-0000000005a4")
		browser = []byte{0xc1}
		at      = time.Date(2030, 3, 1, 9, 0, 0, 0, time.UTC)
	)

	set := migrate.SecurityState()
	conn := RunTestPostgres(t)
	db := conn.DB
	p := provider(t, db, set.FS(), set.Dir, set.VersionTable)
	rollBackAtCleanup(t, db, p, set.VersionTable)
	ctx := t.Context()
	_, err := p.Up(ctx)
	require.NoError(t, err)

	// None of these statements names a mark or proof column, so each is left NULL.
	statements := []struct {
		query string
		args  []any
	}{
		{`INSERT INTO scrty_sessions (id, id_digest, user_id, created_at, last_accessed_at, idle_expires_at,
			absolute_expires_at) VALUES ('0192f000-0000-7000-8000-0000000005a2', $1, 'u-1', $2, $2, $3, $3)`,
			[]any{storekit.SessionDigest(sessionID), at, at.Add(1000 * time.Hour)}},
		{`INSERT INTO scrty_op_grants (family, user_ref, client_id, scopes, auth_time, amr, acr, sign_in_family,
			external_issuer, external_session_id, holds_lineage, created_at, expires_at)
			VALUES ($1, 'u-1', 'billing-web', '["openid"]', $2, '["pwd"]', 'loa1', $3,
			'https://idp.example.com', 'x-9', true, $2, $4)`,
			[]any{family.String(), at, signIn.String(), at.Add(24 * time.Hour)}},
		{`INSERT INTO scrty_op_authorization_codes (token_id, client_id, user_ref, sign_in_family, authenticated_at,
			amr, acr, sign_in_absolute_expires_at, external_issuer, external_session_id, grant_family, expires_at)
			VALUES ($1, 'billing-web', 'u-1', $2, $3, '["pwd"]', 'loa1', $4, 'https://idp.example.com', 'x-9', $5, $4)`,
			[]any{codeID.String(), signIn.String(), at, at.Add(12 * time.Hour), family.String()}},
		{`INSERT INTO scrty_op_browser_sessions (id, digest, user_ref, sign_in_family, authenticated_at, amr, acr,
			sign_in_absolute_expires_at, external_issuer, external_session_id, idle_expires_at, absolute_expires_at)
			VALUES ($1, $2, 'u-1', $3, $4, '["pwd"]', 'loa1', $5, 'https://idp.example.com', 'x-9', $5, $5)`,
			[]any{signIn.String(), browser, signIn.String(), at, at.Add(12 * time.Hour)}},
	}
	for _, s := range statements {
		_, err := db.ExecContext(ctx, s.query, s.args...)
		require.NoError(t, err, s.query)
	}
	assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM scrty_sessions WHERE persistent_cookie IS NULL`))
	for _, table := range proofTables {
		assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM `+table+` WHERE second_factor_verified IS NULL
			AND external_provider IS NULL AND external_amr IS NULL AND external_acr IS NULL`),
			"%s: the seeded row has every proof column NULL", table)
	}

	pool, err := pgxpool.New(ctx, conn.DSN)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	gdb, err := gormdb.Open(postgres.Open(conn.DSN), &gormdb.Config{DisableAutomaticPing: true})
	require.NoError(t, err)
	gsql, err := gdb.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = gsql.Close() })
	cipher := storefix.TestCipher(t)

	type backend struct {
		sessions session.Store
		grants   oidcprovider.GrantStore
		codes    oidcprovider.CodeStore
		browsers oidcprovider.BrowserSessionStore
	}
	must := func(s any, err error) any {
		t.Helper()
		require.NoError(t, err)
		return s
	}
	backends := map[string]backend{
		"sqlstore": {
			sessions: must(sqlstore.NewSessionStore(db, cipher)).(session.Store),
			grants:   must(sqlstore.NewGrantStore(db)).(oidcprovider.GrantStore),
			codes:    must(sqlstore.NewCodeStore(db)).(oidcprovider.CodeStore),
			browsers: must(sqlstore.NewBrowserSessionStore(db)).(oidcprovider.BrowserSessionStore),
		},
		"pgxstore": {
			sessions: must(pgxstore.NewSessionStore(pool, cipher)).(session.Store),
			grants:   must(pgxstore.NewGrantStore(pool)).(oidcprovider.GrantStore),
			codes:    must(pgxstore.NewCodeStore(pool)).(oidcprovider.CodeStore),
			browsers: must(pgxstore.NewBrowserSessionStore(pool)).(oidcprovider.BrowserSessionStore),
		},
		"gormstore": {
			sessions: must(gormstore.NewSessionStore(gdb, cipher)).(session.Store),
			grants:   must(gormstore.NewGrantStore(gdb)).(oidcprovider.GrantStore),
			codes:    must(gormstore.NewCodeStore(gdb)).(oidcprovider.CodeStore),
			browsers: must(gormstore.NewBrowserSessionStore(gdb)).(oidcprovider.BrowserSessionStore),
		},
	}

	assertUnproved := func(t *testing.T, got oidcprovider.SignIn) {
		t.Helper()
		assert.False(t, got.SecondFactorVerified, "no second-factor marker")
		assert.Empty(t, got.ExternalProvider, "no identity provider")
		assert.Empty(t, got.ExternalAMR, "no upstream amr")
		assert.Empty(t, got.ExternalACR, "no upstream acr")
		assert.Equal(t, []string{"pwd"}, got.AMR, "the amr is kept")
		assert.Equal(t, "https://idp.example.com", got.ExternalIssuer, "the upstream issuer is kept")
	}

	type testCase struct {
		name   string
		assert func(t *testing.T, b backend)
	}
	cases := []testCase{
		{
			name: "session with a NULL persistent-cookie mark",
			assert: func(t *testing.T, b backend) {
				loaded, err := b.sessions.Load(t.Context(), sessionID)
				require.NoError(t, err)
				assert.False(t, loaded.PersistentCookie, "a NULL mark reads as unset")
				assert.Equal(t, "u-1", string(loaded.UserID), "the row's other fields are kept")
			},
		},
		{
			name: "grant with NULL proof columns",
			assert: func(t *testing.T, b backend) {
				grant, err := b.grants.Load(t.Context(), family)
				require.NoError(t, err)
				assert.False(t, grant.SecondFactorVerified, "no second-factor marker")
				assert.Empty(t, grant.ExternalProvider, "no identity provider")
				assert.Empty(t, grant.ExternalAMR, "no upstream amr")
				assert.Empty(t, grant.ExternalACR, "no upstream acr")
				assert.Equal(t, "https://idp.example.com", grant.ExternalIssuer, "the upstream issuer is kept")
			},
		},
		{
			name: "authorization code with NULL proof columns",
			assert: func(t *testing.T, b backend) {
				code, err := b.codes.Load(t.Context(), codeID)
				require.NoError(t, err)
				assertUnproved(t, code.SignIn)
			},
		},
		{
			name: "browser session with NULL proof columns",
			assert: func(t *testing.T, b backend) {
				loaded, err := b.browsers.Load(t.Context(), browser, at)
				require.NoError(t, err)
				assertUnproved(t, loaded.SignIn)
			},
		},
	}

	for name, b := range backends {
		t.Run(name, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tc.assert(t, b)
				})
			}
		})
	}
}
