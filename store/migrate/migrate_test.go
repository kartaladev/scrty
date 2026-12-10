package migrate_test

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/store/migrate"
)

// TestIdentitySet pins the identity set's directory, its default version
// table, its baseline file followed by the migration that adds group and
// organization versions and the one that makes usernames unique ignoring case,
// what those migrations add and remove, and that no
// identity table declares a foreign key (the identity migration set is
// independent of security state).
func TestIdentitySet(t *testing.T) {
	t.Parallel()

	set := migrate.Identity()

	assert.Equal(t, "identity", set.Dir)
	assert.Equal(t, "scrty_identity_migrate", migrate.IdentityVersionTable)
	assert.Equal(t, "scrty_identity_migrate", set.VersionTable)

	sub, err := fs.Sub(set.FS(), set.Dir)
	require.NoError(t, err)

	entries, err := fs.ReadDir(sub, ".")
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.Equal(t, []string{
		"20261201000000_identity.sql",
		"20261202000000_group_organization_versions.sql",
		"20261203000000_username_case_insensitive.sql",
		"20261205000000_email_changed_at.sql",
	}, names, "the identity set is the baseline, the version migration, the case-insensitive username migration, "+
		"then the email change time")

	later, err := fs.ReadFile(sub, "20261202000000_group_organization_versions.sql")
	require.NoError(t, err)
	up, down, found := strings.Cut(string(later), "-- +goose Down")
	require.True(t, found, "the migration has a Down section")
	for _, want := range []string{
		"ALTER TABLE scrty_groups ADD COLUMN version bigint NOT NULL DEFAULT 1",
		"ALTER TABLE scrty_organizations ADD COLUMN version bigint NOT NULL DEFAULT 1",
		"CREATE INDEX scrty_organizations_group_id ON scrty_organizations (group_id)",
		"CREATE INDEX scrty_users_organization_live ON scrty_users (organization_id) WHERE deleted_at IS NULL",
	} {
		assert.Contains(t, up, want)
	}
	for _, want := range []string{
		"SET LOCAL lock_timeout = '5s'",
		"DROP INDEX IF EXISTS scrty_users_organization_live",
		"DROP INDEX IF EXISTS scrty_organizations_group_id",
		"ALTER TABLE scrty_organizations DROP COLUMN IF EXISTS version",
		"ALTER TABLE scrty_groups DROP COLUMN IF EXISTS version",
	} {
		assert.Contains(t, down, want)
	}

	folded, err := fs.ReadFile(sub, "20261203000000_username_case_insensitive.sql")
	require.NoError(t, err)
	up, down, found = strings.Cut(string(folded), "-- +goose Down")
	require.True(t, found, "the case-insensitive username migration has a Down section")
	assertInOrder(t, up,
		"SET LOCAL lock_timeout = '5s'",
		"LOCK TABLE scrty_users IN SHARE MODE",
		"-- +goose StatementBegin",
		"PARTITION BY lower(username)",
		"-- +goose StatementEnd",
		"CREATE INDEX scrty_username_reservations_folded ON scrty_username_reservations (lower(username))",
		"CREATE UNIQUE INDEX scrty_users_username_folded ON scrty_users (lower(username))",
	)
	assert.NotContains(t, up, "INDEX scrty_users_username_lower", "the baseline's list index is left alone")
	assertInOrder(t, down,
		"SET LOCAL lock_timeout = '5s'",
		"DROP INDEX IF EXISTS scrty_users_username_folded",
		"DROP INDEX IF EXISTS scrty_username_reservations_folded",
	)
	assert.NotContains(t, down, "scrty_users_username_lower", "the rollback leaves the baseline's list index alone")

	changed, err := fs.ReadFile(sub, "20261205000000_email_changed_at.sql")
	require.NoError(t, err)
	up, down, found = strings.Cut(string(changed), "-- +goose Down")
	require.True(t, found, "the email change time migration has a Down section")
	assertInOrder(t, up,
		"SET LOCAL lock_timeout = '5s'",
		// The statement ends at NULL: no default, so no row is rewritten.
		"ALTER TABLE scrty_users ADD COLUMN email_changed_at timestamptz NULL;",
	)
	assertInOrder(t, down,
		"SET LOCAL lock_timeout = '5s'",
		"ALTER TABLE scrty_users DROP COLUMN IF EXISTS email_changed_at;",
	)

	for _, name := range names {
		data, err := fs.ReadFile(sub, name)
		require.NoError(t, err)
		assert.Contains(t, string(data), "-- +goose Up", name)
		assert.Contains(t, string(data), "-- +goose Down", name)

		upper := strings.ToUpper(string(data))
		assert.NotContains(t, upper, "REFERENCES", "%s: no identity table declares a foreign key", name)
		assert.NotContains(t, upper, "FOREIGN KEY", "%s: no identity table declares a foreign key", name)
	}
}

// TestSecurityStateSet pins the security-state set's directory, its default
// version table and its single baseline file.
func TestSecurityStateSet(t *testing.T) {
	t.Parallel()

	set := migrate.SecurityState()

	assert.Equal(t, "securitystate", set.Dir)
	assert.Equal(t, "scrty_state_migrate", migrate.SecurityStateVersionTable)
	assert.Equal(t, "scrty_state_migrate", set.VersionTable)

	sub, err := fs.Sub(set.FS(), set.Dir)
	require.NoError(t, err)
	entries, err := fs.ReadDir(sub, ".")
	require.NoError(t, err)
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	assert.Equal(t, []string{
		"20261201000000_security_state.sql",
		"20261210000000_handoff_binding_attempt_retention.sql",
	}, names, "the security-state set is the baseline and the handoff-binding and attempt-retention migration")

	retention, err := fs.ReadFile(sub, "20261210000000_handoff_binding_attempt_retention.sql")
	require.NoError(t, err)
	up, down, found := strings.Cut(string(retention), "-- +goose Down")
	require.True(t, found, "the retention migration has a Down section")
	assertInOrder(t, up,
		"SET LOCAL lock_timeout = '5s'",
		"ALTER TABLE scrty_oidc_handoffs ADD COLUMN binding_kind text NULL, ADD COLUMN binding_digest bytea NULL;",
		"ALTER TABLE scrty_oidc_flows ADD COLUMN handoff_challenge text NULL;",
		"ALTER TABLE scrty_login_attempts ADD COLUMN retain_until timestamptz NULL;",
		"UPDATE scrty_login_attempts SET retain_until = attempted_at + interval '24 hours';",
		"ALTER TABLE scrty_login_attempts ALTER COLUMN retain_until SET DEFAULT now() + interval '24 hours', ALTER COLUMN retain_until SET NOT NULL;",
		"ALTER TABLE scrty_login_failure_streaks ADD COLUMN retain_until timestamptz NULL;",
		"UPDATE scrty_login_failure_streaks SET retain_until = newest_failure_at + interval '30 days';",
		"ALTER TABLE scrty_login_failure_streaks ALTER COLUMN retain_until SET DEFAULT now() + interval '30 days', ALTER COLUMN retain_until SET NOT NULL;",
		"CREATE INDEX scrty_login_attempts_retain_until_idx ON scrty_login_attempts (retain_until);",
		"CREATE INDEX scrty_login_failure_streaks_retain_until_idx ON scrty_login_failure_streaks (retain_until) WHERE held_at IS NULL;",
	)
	assertInOrder(t, down,
		"SET LOCAL lock_timeout = '5s'",
		"DROP INDEX IF EXISTS scrty_login_failure_streaks_retain_until_idx;",
		"DROP INDEX IF EXISTS scrty_login_attempts_retain_until_idx;",
		"ALTER TABLE IF EXISTS scrty_login_failure_streaks DROP COLUMN IF EXISTS retain_until;",
		"ALTER TABLE IF EXISTS scrty_login_attempts DROP COLUMN IF EXISTS retain_until;",
		"ALTER TABLE IF EXISTS scrty_oidc_flows DROP COLUMN IF EXISTS handoff_challenge;",
		"ALTER TABLE IF EXISTS scrty_oidc_handoffs DROP COLUMN IF EXISTS binding_digest, DROP COLUMN IF EXISTS binding_kind;",
	)

	for _, name := range names {
		data, err := fs.ReadFile(sub, name)
		require.NoError(t, err)
		assert.Contains(t, string(data), "-- +goose Up", name)
		assert.Contains(t, string(data), "-- +goose Down", name)
	}
}

// TestSecurityStateFilesAvoidNoTransactionAnnotation walks the embedded
// security-state set and fails when any file contains a line goose's
// migration parser would honour as its annotation for opting a migration out
// of its own transaction. Goose parses every comment line for annotations, so
// a failed migration in this set must never be able to leave partial changes
// behind — not even from a comment.
func TestSecurityStateFilesAvoidNoTransactionAnnotation(t *testing.T) {
	t.Parallel()

	for name, set := range map[string]migrate.Set{
		"security-state": migrate.SecurityState(),
		"identity":       migrate.Identity(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sub, err := fs.Sub(set.FS(), set.Dir)
			require.NoError(t, err)

			err = fs.WalkDir(sub, ".", func(path string, d fs.DirEntry, err error) error {
				require.NoError(t, err)
				if d.IsDir() {
					return nil
				}
				data, err := fs.ReadFile(sub, path)
				require.NoError(t, err)
				assert.False(t, containsNoTransactionAnnotation(string(data)), "file %s", path)
				return nil
			})
			require.NoError(t, err)
		})
	}
}

// containsNoTransactionAnnotation reports whether content has a line that
// goose v3's migration parser (internal/sqlparser, ParseSQLMigration and
// extractAnnotation, github.com/pressly/goose/v3@v3.28.0) would honour as
// goose's no-transaction annotation: the one that opts a migration out of its
// own transaction.
//
// It mirrors goose's own normalisation line by line, without importing goose
// (this module must not depend on it): a line is a candidate only when its
// trimmed form starts with "--" and the raw line contains "+goose". Goose
// then rejects any candidate whose raw line has leading whitespace before the
// "--" — that line fails to parse as any annotation at all, rather than being
// silently ignored. For the remaining candidates, goose strips every "--" and
// the first "+goose", trims what is left, and compares it case-insensitively
// (strings.EqualFold) against the annotation's keyword. Trailing or leading text
// beyond that — a longer comment sharing the line — makes goose reject the
// line as an unsupported annotation instead of honouring it, so this helper
// reports false for those too.
//
// The annotation's text is built by concatenation, and never written out in
// these comments, so this test file itself never contains it.
func containsNoTransactionAnnotation(content string) bool {
	marker := "+goose"
	target := "NO" + " " + "TRANSACTION"

	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "--") || !strings.Contains(line, marker) {
			continue
		}
		// Goose rejects a raw line with leading whitespace before the dash;
		// it never reaches annotation recognition, so it is not honoured.
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}

		cmd := strings.ReplaceAll(line, "--", "")
		cmd = strings.Replace(cmd, marker, "", 1)
		cmd = strings.TrimSpace(cmd)

		if strings.EqualFold(cmd, target) {
			return true
		}
	}
	return false
}

// TestContainsNoTransactionAnnotation pins containsNoTransactionAnnotation
// against goose's real parsing rule with the case, spacing and stray-text
// variations a migration author could plausibly write.
func TestContainsNoTransactionAnnotation(t *testing.T) {
	t.Parallel()

	dash, marker := "--", "+goose"
	noun := "NO" + " " + "TRANSACTION"

	type testCase struct {
		name    string
		content string
		assert  func(t *testing.T, got bool)
	}

	cases := []testCase{
		{
			name:    "exact uppercase annotation is honoured",
			content: dash + " " + marker + " " + noun + "\n",
			assert: func(t *testing.T, got bool) {
				assert.True(t, got)
			},
		},
		{
			name:    "lowercase annotation is honoured",
			content: dash + " " + marker + " " + strings.ToLower(noun) + "\n",
			assert: func(t *testing.T, got bool) {
				assert.True(t, got)
			},
		},
		{
			name:    "mixed case annotation is honoured",
			content: dash + " " + marker + " " + "No" + " " + "TransACTion" + "\n",
			assert: func(t *testing.T, got bool) {
				assert.True(t, got)
			},
		},
		{
			name:    "extra spaces around the marker are honoured",
			content: dash + "   " + marker + "   " + noun + "   " + "\n",
			assert: func(t *testing.T, got bool) {
				assert.True(t, got)
			},
		},
		{
			name:    "leading whitespace before the dash is not honoured",
			content: "  " + dash + " " + marker + " " + noun + "\n",
			assert: func(t *testing.T, got bool) {
				assert.False(t, got)
			},
		},
		{
			name:    "trailing text sharing the annotation line is not honoured",
			content: dash + " " + marker + " " + noun + " for the index build only" + "\n",
			assert: func(t *testing.T, got bool) {
				assert.False(t, got)
			},
		},
		{
			name:    "a CRLF-terminated annotation line is honoured",
			content: dash + " " + marker + " " + noun + "\r\n",
			assert: func(t *testing.T, got bool) {
				assert.True(t, got)
			},
		},
		{
			name:    "the marker directly after the dash is honoured",
			content: dash + marker + " " + noun + "\n",
			assert: func(t *testing.T, got bool) {
				assert.True(t, got)
			},
		},
		{
			name:    "a tab between the dash and the marker is honoured",
			content: dash + "\t" + marker + " " + noun + "\n",
			assert: func(t *testing.T, got bool) {
				assert.True(t, got)
			},
		},
		{
			name:    "a leading tab before the dash is not honoured",
			content: "\t" + dash + " " + marker + " " + noun + "\n",
			assert: func(t *testing.T, got bool) {
				assert.False(t, got)
			},
		},
		{
			name:    "plain SQL without the annotation",
			content: "CREATE TABLE example (id int);\n",
			assert: func(t *testing.T, got bool) {
				assert.False(t, got)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := containsNoTransactionAnnotation(tc.content)
			tc.assert(t, got)
		})
	}
}

// assertInOrder fails unless every one of want occurs in text, each after the
// one before it.
func assertInOrder(t *testing.T, text string, want ...string) {
	t.Helper()

	rest := text
	for _, w := range want {
		i := strings.Index(rest, w)
		if !assert.GreaterOrEqual(t, i, 0, "%q is missing, or out of order", w) {
			return
		}
		rest = rest[i+len(w):]
	}
}
