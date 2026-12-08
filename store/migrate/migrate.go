// Package migrate holds scrty's embedded SQL migration sets.
//
// A Set is plain SQL in goose's annotated format ("-- +goose Up", "-- +goose
// Down"), embedded so applying it needs no files on disk. This package
// depends on nothing beyond the standard library: it only exposes the files
// as an fs.FS. Applying them is the consumer's job, with goose or any other
// tool that reads the format — see the compiled example in the test module
// for the goose recipe.
package migrate

import (
	"embed"
	"io/fs"
)

//go:embed securitystate/*.sql
var securityStateFS embed.FS

//go:embed identity/*.sql
var identityFS embed.FS

// SecurityStateVersionTable is the version table name SecurityState uses by
// default: "scrty_state_migrate". A consumer may apply the set with any other
// name, passing it to their runner (goose.WithTableName, for one); the set
// never reads or changes another set's version table.
const SecurityStateVersionTable = "scrty_state_migrate"

// Set is one embedded migration set: goose-annotated plain SQL files under
// Dir inside FS(), named with a UTC timestamp version
// (YYYYMMDDHHMMSS_name.sql). Every migration in a set runs in its own
// transaction and rolls back completely.
//
// Every table, index and sequence a set creates is named with the fixed
// scrty_ prefix, and no option changes it. To keep them apart from a
// consumer's own tables, put them in a PostgreSQL schema of their own and give
// the connection a search_path that reaches it.
type Set struct {
	fsys fs.FS

	// Dir is the directory inside FS() holding this set's migration files.
	Dir string

	// VersionTable is the version table name this set records its applied
	// migrations in by default. A consumer applying the set with their own
	// tool may record versions under any other name instead.
	VersionTable string
}

// FS returns the file system holding this set's migration files, with Dir as
// one of its top-level entries.
func (s Set) FS() fs.FS { return s.fsys }

// SecurityState returns the security-state migration set, as one baseline
// migration: sessions, signing keys, login attempts and failure streaks, MFA
// enrolments, API keys, one-time tokens, recovery codes and account recoveries,
// passkey credentials and user handles, rate-limit buckets, the OIDC links, flows
// and handoffs tables, and the OIDC provider's tables (clients, pending requests,
// browser sessions, authorization codes, consents, grants, refresh and access
// tokens, client assertions and device authorizations). It creates no identity
// tables and no foreign key to one (see the schema-migrations spec).
//
// Its relations are named with the fixed scrty_ prefix (scrty_sessions,
// scrty_signing_keys and so on); a PostgreSQL schema plus a search_path is how
// a consumer isolates them.
//
// Its default version table is SecurityStateVersionTable.
func SecurityState() Set {
	return Set{fsys: securityStateFS, Dir: "securitystate", VersionTable: SecurityStateVersionTable}
}

// IdentityVersionTable is the version table name Identity uses by default:
// "scrty_identity_migrate". A consumer may apply the set with any other name,
// passing it to their runner (goose.WithTableName, for one); the set never
// reads or changes another set's version table.
const IdentityVersionTable = "scrty_identity_migrate"

// Identity returns the identity migration set: groups, organizations, roles,
// users, assigned roles, resource privileges, user attributes, password
// history and username reservations, in a baseline migration followed by the
// migrations added after it (the group and organization versions, the
// indexes the reference checks read, case-insensitive usernames, and the time
// a user's email last changed). It creates no security-state table and no
// foreign key to or from one (see the schema-migrations spec): the identity set
// can be applied, or rolled back, without touching security state.
//
// Its relations are named with the fixed scrty_ prefix (scrty_users,
// scrty_roles and so on); a PostgreSQL schema plus a search_path is how a
// consumer isolates them.
//
// The username_case_insensitive migration makes usernames unique
// ignoring letter case (a unique index on lower(username), deleted users
// included) and indexes reservations the same way. It refuses to run while
// two users have usernames that differ only in case. It renames, deletes and
// rewrites nothing: the error names at most the first 100 users by identifier
// and the total count, never a username, in ASCII text so that it is readable
// on any server encoding. Rename those users by hand so their usernames no
// longer collide, then apply the migration again. It takes a SHARE lock on
// scrty_users from before the check until it commits, so a writer cannot add a
// case variant meanwhile, and writes to scrty_users wait for the whole
// migration (its lock wait is bounded by a lock_timeout of 5 seconds): apply it
// in a maintenance window. Case is folded by the database's lower(), which
// follows its ctype: under C or POSIX only ASCII letters fold, and a database
// restored under another ctype can make a REINDEX of the index fail on a
// collision, which the operator resolves as for the migration. The down
// migration drops only the two indexes it added.
//
// The email_changed_at migration that follows adds one nullable column to
// scrty_users, with no default, so no row is rewritten and every existing user
// reads as having no recorded email change. Its down migration drops the column
// if it exists. Apply the identity migrations, this one included, before you
// deploy a build that reads the column: the identity stores select
// email_changed_at on every user load, so a build run against a schema that
// lacks it fails every load with a database error rather than reading the time
// as unknown. Its lock wait is bounded by a lock_timeout of 5 seconds, as the
// migration above.
//
// The catalogue tables (scrty_groups, scrty_organizations, scrty_roles,
// scrty_resource_privileges)
// are written only by the consumer's own tooling, which must supply
// created_at and updated_at: those columns have no database default.
//
// Apply it before deploying a release that wires the identity store — the
// core's sqlstore.IdentityStore, or an adapter's identity store — and keep it
// applied while that release runs. With a table missing, the store's
// operations fail with a database error, and its MFA-required lookup denies
// rather than reporting the requirement as absent, since the policy that
// calls it already denies on any lookup error.
//
// Its default version table is IdentityVersionTable.
func Identity() Set {
	return Set{fsys: identityFS, Dir: "identity", VersionTable: IdentityVersionTable}
}
