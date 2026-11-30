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
		family        = id.MustParse("0192f000-0000-7000-8000-0000000005a1")
		codeID        = id.MustParse("0192f000-0000-7000-8000-0000000005a3")
		signIn        = id.MustParse("0192f000-0000-7000-8000-0000000005a4")
		browser       = []byte{0xc1}
		at            = time.Date(2030, 3, 1, 9, 0, 0, 0, time.UTC)
		pendingID     = id.MustParse("0192f000-0000-7000-8000-0000000005a5")
		deviceID      = id.MustParse("0192f000-0000-7000-8000-0000000005a6")
		pendingHandle = []byte{0xc2}
		deviceCode    = []byte{0xc3}
		// document is a sign-in document holding none of the proof keys, as a document
		// written without them reads.
		document = `{"user":"u-1","family":"0192f000-0000-7000-8000-0000000005a4",
			"authenticated_at":"2030-03-01T08:00:00Z","amr":["pwd"],"acr":"loa1",
			"absolute_expires_at":"2030-03-01T21:00:00Z","external_issuer":"https://idp.example.com",
			"external_session_id":"x-9"}`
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
		{`INSERT INTO scrty_op_pending_requests (id, handle_digest, flow_digest, client_id, parked_at, expires_at,
			stage, sign_in) VALUES ($1, $2, '\x01', 'billing-web', $3, $4, 1, $5::jsonb)`,
			[]any{pendingID.String(), pendingHandle, at, at.Add(time.Hour), document}},
		{`INSERT INTO scrty_op_device_authorizations (id, device_code_digest, client_id, issued_at, expires_at, state,
			user_ref, granted_scopes, sign_in, sign_in_family, external_issuer, external_session_id, grant_family)
			VALUES ($1, $2, 'billing-tv', $3, $4, 2, 'u-1', '["openid"]', $5::jsonb, $6, 'https://idp.example.com',
			'x-9', $7)`,
			[]any{deviceID.String(), deviceCode, at, at.Add(time.Hour), document, signIn.String(), family.String()}},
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
		pending  oidcprovider.PendingRequestStore
		devices  oidcprovider.DeviceAuthorizationStore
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
			pending:  must(sqlstore.NewPendingRequestStore(db)).(oidcprovider.PendingRequestStore),
			devices:  must(sqlstore.NewDeviceAuthorizationStore(db)).(oidcprovider.DeviceAuthorizationStore),
		},
		"pgxstore": {
			sessions: must(pgxstore.NewSessionStore(pool, cipher)).(session.Store),
			grants:   must(pgxstore.NewGrantStore(pool)).(oidcprovider.GrantStore),
			codes:    must(pgxstore.NewCodeStore(pool)).(oidcprovider.CodeStore),
			browsers: must(pgxstore.NewBrowserSessionStore(pool)).(oidcprovider.BrowserSessionStore),
			pending:  must(pgxstore.NewPendingRequestStore(pool)).(oidcprovider.PendingRequestStore),
			devices:  must(pgxstore.NewDeviceAuthorizationStore(pool)).(oidcprovider.DeviceAuthorizationStore),
		},
		"gormstore": {
			sessions: must(gormstore.NewSessionStore(gdb, cipher)).(session.Store),
			grants:   must(gormstore.NewGrantStore(gdb)).(oidcprovider.GrantStore),
			codes:    must(gormstore.NewCodeStore(gdb)).(oidcprovider.CodeStore),
			browsers: must(gormstore.NewBrowserSessionStore(gdb)).(oidcprovider.BrowserSessionStore),
			pending:  must(gormstore.NewPendingRequestStore(gdb)).(oidcprovider.PendingRequestStore),
			devices:  must(gormstore.NewDeviceAuthorizationStore(gdb)).(oidcprovider.DeviceAuthorizationStore),
		},
	}

	assertUnproved := func(t *testing.T, got oidcprovider.SignIn) {
		t.Helper()
		assert.False(t, got.SecondFactorVerified, "no second-factor marker")
		assert.Empty(t, got.ExternalProvider, "no identity provider")
		assert.Nil(t, got.ExternalAMR, "no upstream amr")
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
				assert.Nil(t, grant.ExternalAMR, "no upstream amr")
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
		{
			name: "pending request whose sign-in document holds no proof keys",
			assert: func(t *testing.T, b backend) {
				loaded, err := b.pending.Load(t.Context(), pendingHandle)
				require.NoError(t, err)
				require.NotNil(t, loaded.SignIn)
				assertUnproved(t, *loaded.SignIn)
			},
		},
		{
			name: "device authorization whose sign-in document holds no proof keys",
			assert: func(t *testing.T, b backend) {
				loaded, err := b.devices.LoadByDeviceCode(t.Context(), deviceCode)
				require.NoError(t, err)
				require.NotNil(t, loaded.Approval)
				assertUnproved(t, loaded.Approval.SignIn)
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

// TestSecurityStateBaseline_SignInDocumentRoundTrip pins that a pending request and a
// device authorization, which keep their sign-in as one document with no column for the
// second-factor marker or the federated evidence, hand those values back unchanged
// through every backend.
func TestSecurityStateBaseline_SignInDocumentRoundTrip(t *testing.T) {
	t.Parallel()

	at := time.Date(2030, 3, 1, 9, 0, 0, 0, time.UTC)
	set := migrate.SecurityState()
	conn := RunTestPostgres(t)
	db := conn.DB
	p := provider(t, db, set.FS(), set.Dir, set.VersionTable)
	rollBackAtCleanup(t, db, p, set.VersionTable)
	ctx := t.Context()
	_, err := p.Up(ctx)
	require.NoError(t, err)

	pool, err := pgxpool.New(ctx, conn.DSN)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	gdb, err := gormdb.Open(postgres.Open(conn.DSN), &gormdb.Config{DisableAutomaticPing: true})
	require.NoError(t, err)
	gsql, err := gdb.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = gsql.Close() })

	must := func(s any, err error) any {
		t.Helper()
		require.NoError(t, err)
		return s
	}
	type backend struct {
		pending oidcprovider.PendingRequestStore
		devices oidcprovider.DeviceAuthorizationStore
	}
	backends := []struct {
		name string
		n    byte // tells this backend's records apart in the one database
		b    backend
	}{
		{"sqlstore", 1, backend{
			pending: must(sqlstore.NewPendingRequestStore(db)).(oidcprovider.PendingRequestStore),
			devices: must(sqlstore.NewDeviceAuthorizationStore(db)).(oidcprovider.DeviceAuthorizationStore),
		}},
		{"pgxstore", 2, backend{
			pending: must(pgxstore.NewPendingRequestStore(pool)).(oidcprovider.PendingRequestStore),
			devices: must(pgxstore.NewDeviceAuthorizationStore(pool)).(oidcprovider.DeviceAuthorizationStore),
		}},
		{"gormstore", 3, backend{
			pending: must(gormstore.NewPendingRequestStore(gdb)).(oidcprovider.PendingRequestStore),
			devices: must(gormstore.NewDeviceAuthorizationStore(gdb)).(oidcprovider.DeviceAuthorizationStore),
		}},
	}

	for _, tc := range backends {
		t.Run(tc.name, func(t *testing.T) {
			n := tc.n
			uid := func(last byte) id.ID {
				return id.MustParse("0192f000-0000-7000-8000-0000000006" + string("0123456789abcdef"[n]) + string("0123456789abcdef"[last]))
			}
			signIn := oidcprovider.SignIn{
				User: "u-1", Family: uid(0), AuthenticatedAt: at, AMR: []string{"pwd", "otp"}, ACR: "loa2",
				AbsoluteExpiresAt: at.Add(12 * time.Hour), ExternalIssuer: "https://idp.example.com",
				ExternalSessionID: "x-9", SecondFactorVerified: true, ExternalProvider: "corp",
				ExternalAMR: []string{"mfa", "hwk"}, ExternalACR: "urn:corp:loa:2",
			}
			assertProved := func(t *testing.T, got oidcprovider.SignIn, what string) {
				t.Helper()
				assert.True(t, got.SecondFactorVerified, "%s: the second-factor marker", what)
				assert.Equal(t, "corp", got.ExternalProvider, "%s: the identity provider", what)
				assert.Equal(t, []string{"mfa", "hwk"}, got.ExternalAMR, "%s: the upstream amr", what)
				assert.Equal(t, "urn:corp:loa:2", got.ExternalACR, "%s: the upstream acr", what)
				assert.Equal(t, []string{"pwd", "otp"}, got.AMR, "%s: the amr is kept", what)
				assert.Equal(t, "https://idp.example.com", got.ExternalIssuer, "%s: the upstream issuer is kept", what)
			}

			handle := []byte{0xd0, n}
			require.NoError(t, tc.b.pending.Create(ctx, &oidcprovider.PendingRequest{
				ID: uid(1), HandleDigest: handle, FlowDigest: []byte{0x01}, ClientID: "billing-web",
				ParkedAt: at, ExpiresAt: at.Add(time.Hour), Stage: oidcprovider.StageConsent, SignIn: &signIn,
			}))
			pending, err := tc.b.pending.Load(ctx, handle)
			require.NoError(t, err)
			require.NotNil(t, pending.SignIn)
			assertProved(t, *pending.SignIn, "pending request")

			deviceCode := []byte{0xd1, n}
			require.NoError(t, tc.b.devices.Create(ctx, &oidcprovider.DeviceAuthorization{
				ID: uid(2), DeviceCodeDigest: deviceCode, UserCodeDigest: []byte{0xd2, n}, ClientID: "billing-tv",
				IssuedAt: at, ExpiresAt: at.Add(time.Hour), Interval: 5 * time.Second,
				State: oidcprovider.DeviceApproved, ClaimFlowDigest: []byte{0x02},
				Approval: &oidcprovider.DeviceApproval{
					User: "u-1", GrantedScopes: []string{"openid"}, SignIn: signIn, GrantFamily: uid(3),
				},
			}, at))
			device, err := tc.b.devices.LoadByDeviceCode(ctx, deviceCode)
			require.NoError(t, err)
			require.NotNil(t, device.Approval)
			assertProved(t, device.Approval.SignIn, "device authorization")
		})
	}
}
