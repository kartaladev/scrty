package pgschema

import (
	"strconv"
	"strings"
)

// Administration statements: the user and import ports of package admin, over
// the identity tables. Every write that compares a version first locks the
// user's row with one of the Lock statements below, so writers to one user
// apply one after another; the identifier checks of identity.go
// (IdentifierLockKeys, LockIdentifierKey, EmailHeldByLiveUser,
// UsernameHeldByLiveUser) guard usernames and emails, as they do for
// provisioning.

// ImportLockClass is the first key of LockImportIdentifier's two-key advisory
// lock: the ASCII bytes "scrt" read as an int4. It marks the lock as scrty's
// import lock; the single-key locks the other statements take are in a
// different lock space and cannot collide with it.
const ImportLockClass int32 = 0x73637274

// importLockClassSQL is ImportLockClass as SQL text.
const importLockClassSQL = "1935897204::int4"

const (
	// adminUserColumns is the column list every administration read of a
	// user selects, in this order: id, username, name, email,
	// email_verified_at, active, organization_id, version, created_at,
	// updated_at.
	adminUserColumns = `id, username, name, email, email_verified_at, active, organization_id, version,
  created_at, updated_at`

	// AdminUserByID reads the live user with id $1, in the columns of
	// adminUserColumns. A soft-deleted user is no row.
	AdminUserByID = `SELECT ` + adminUserColumns + `
FROM scrty_users WHERE id = $1 AND deleted_at IS NULL`

	// LockAdminUser reads the version, email, password, active flag and
	// username of the live user with id $1 and locks the row until the
	// transaction ends. A soft-deleted user is no row. Every versioned write
	// takes it first, then compares the version.
	LockAdminUser = `SELECT version, email, password, active, username
FROM scrty_users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`

	// adminUserFilter is the WHERE clause every listing and count of users
	// applies, over scrty_users aliased u, so the listing (cursor or offset)
	// and the count match the same users:
	//   - only live users;
	//   - $1 is a LIKE pattern (LikePattern) matched with ILIKE against the
	//     username, the display name and the email; '' matches every user;
	//   - $2, when not NULL, keeps only users whose active flag equals it;
	//   - $3, when not '', keeps only users holding a grant of role $3;
	//   - $4, when not NULL, keeps only users with attribute $4 equal to $5;
	//   - $6, when not NULL, keeps only users whose organization is $6;
	//   - $7, when not NULL, keeps only users whose organization belongs to
	//     group $7. A user naming an organization that no longer exists
	//     belongs to no group.
	adminUserFilter = `WHERE u.deleted_at IS NULL
  AND ($1::text = '' OR u.username ILIKE $1 OR u.name ILIKE $1 OR u.email ILIKE $1)
  AND ($2::boolean IS NULL OR u.active = $2::boolean)
  AND ($3::text = '' OR EXISTS (SELECT 1 FROM scrty_assigned_roles r
       WHERE r.user_id = u.id AND r.role_name = $3::text))
  AND ($4::text IS NULL OR EXISTS (SELECT 1 FROM scrty_user_attributes a
       WHERE a.user_id = u.id AND a.name = $4::text AND a.value = $5::text))
  AND ($6::uuid IS NULL OR u.organization_id = $6::uuid)
  AND ($7::uuid IS NULL OR EXISTS (SELECT 1 FROM scrty_organizations o
       WHERE o.id = u.organization_id AND o.group_id = $7::uuid))`

	// adminUserOrder is the order of every user listing, (lower(username), id).
	adminUserOrder = `ORDER BY lower(u.username), u.id`

	// ListAdminUsers reads up to $10 live users matching adminUserFilter's
	// $1 to $7, ordered by (lower(username), id), in the columns of
	// adminUserColumns, after skipping the first $11 of them. $8, when not
	// '', keeps only users strictly after the pair (lower($8), $9) in the
	// list order. One statement serves both listings, so their order cannot
	// drift: a cursor listing binds $11 = 0, and an offset listing binds
	// $8 = '' and $9 = NULL. An offset past the last match reads no row. The
	// caller refuses a negative $11, and a non-zero $11 together with a
	// cursor, before running it.
	//
	// The order and the cursor comparison fold case with the same lower(), so
	// they agree for every script; the index scrty_users_username_lower serves
	// both.
	ListAdminUsers = `SELECT ` + adminUserColumns + `
FROM scrty_users u
` + adminUserFilter + `
  AND ($8::text = '' OR (lower(u.username), u.id) > (lower($8::text), $9::uuid))
` + adminUserOrder + `
LIMIT $10 OFFSET $11`

	// CountAdminUsers counts the live users matching adminUserFilter's $1 to
	// $7, the users ListAdminUsers lists.
	CountAdminUsers = `SELECT count(*) FROM scrty_users u
` + adminUserFilter

	// GrantsByUsers reads every role grant of the users whose ids are in the
	// uuid[] $1, in the columns of GrantsByUser preceded by user_id, each
	// user's primary grant first and otherwise in stored position order.
	GrantsByUsers = `SELECT user_id, id, role_name, position, is_primary, super_role, start_date, valid_until,
  created_at, updated_at
FROM scrty_assigned_roles WHERE user_id = ANY($1::uuid[]) ORDER BY user_id, is_primary DESC, position, id`

	// AttributesByUsers reads every profile attribute of the users whose ids
	// are in the uuid[] $1: user_id, name, value.
	AttributesByUsers = `SELECT user_id, name, value FROM scrty_user_attributes WHERE user_id = ANY($1::uuid[])`

	// InsertAdminUser stores a new user: $1 id, $2 username, $3 name,
	// $4 email (NULL for none), $5 email_verified_at (NULL for none),
	// $6 password, $7 active, $8 role (the primary role name),
	// $9 organization_id (NULL for none), $10 created_at, $11 updated_at. The
	// version starts at its default, 1. It has no conflict target: a taken id,
	// username or live email all make it insert nothing, and the caller reads
	// which one it was. Zero rows affected is that collision, never an error,
	// so the transaction stays usable for the reads that tell which.
	InsertAdminUser = `INSERT INTO scrty_users (id, username, name, email, email_verified_at, password, active,
  role, organization_id, mfa_required, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, false, $10, $11)
ON CONFLICT DO NOTHING`

	// UsernameTaken reports whether a user other than the one with id $2,
	// deleted or not, holds a username equal to $1 ignoring case, as lower()
	// compares them: the comparison of the unique index
	// scrty_users_username_folded, which serves it, and a deleted user keeps
	// its username. A NULL $2 excludes nobody. Run it holding the lock
	// IdentifierLockKeys gives $1, which folds case the same way, so a writer
	// of another case variant cannot slip between the check and the write.
	UsernameTaken = `SELECT EXISTS (SELECT 1 FROM scrty_users
WHERE lower(username) = lower($1) AND id IS DISTINCT FROM $2::uuid)`

	// UserIDTaken reports whether a user, deleted or not, has the id $1.
	UserIDTaken = `SELECT EXISTS (SELECT 1 FROM scrty_users WHERE id = $1)`

	// SetUserActive sets the active flag of user $1 to $2, its updated_at to
	// $3, and increases its version. Run it holding LockAdminUser.
	SetUserActive = `UPDATE scrty_users SET active = $2, updated_at = $3, version = version + 1 WHERE id = $1`

	// SoftDeleteUser marks user $1 deleted at $2: inactive, with no email and
	// no verification time, and its version increased. The row and its
	// username stay. Run it holding LockAdminUser, with
	// DeleteAttributesByUser and ForgetHistory in the same transaction.
	SoftDeleteUser = `UPDATE scrty_users SET deleted_at = $2, updated_at = $2, active = false, email = NULL,
  email_verified_at = NULL, version = version + 1 WHERE id = $1`

	// SetUserPassword stores $2 as the password of user $1, with
	// password_changed_at $3 and updated_at $4, and increases its version. Run
	// it holding LockAdminUser.
	//nolint:gosec // G101: SQL statement text naming the password column, no credential
	SetUserPassword = `UPDATE scrty_users SET password = $2, password_changed_at = $3, updated_at = $4,
  version = version + 1 WHERE id = $1`

	// CurrentPassword reads the stored password hash of the live user $1.
	CurrentPassword = `SELECT password FROM scrty_users WHERE id = $1 AND deleted_at IS NULL`

	// DeleteAttributesByUser removes every profile attribute of user $1.
	DeleteAttributesByUser = `DELETE FROM scrty_user_attributes WHERE user_id = $1`

	// InsertAttribute stores one profile attribute: $1 user_id, $2 name,
	// $3 value.
	InsertAttribute = `INSERT INTO scrty_user_attributes (user_id, name, value) VALUES ($1, $2, $3)`

	// LockImportIdentifier takes the transaction-scoped advisory lock of the
	// imported user identifier $1 (UUID text). Every import takes it first,
	// after only the protected-privilege locks (LockProtectedPrivilege) when
	// last-holder protection is configured, and before KnownRoles,
	// LockImportUser and any identifier lock, so two
	// imports of one identifier queue on it rather than each holding a lock
	// the other waits for. It is reentrant within the transaction.
	//
	// It uses the two-key form, with ImportLockClass as the first key and
	// hashtext of the identifier as the second. PostgreSQL keeps the
	// single-key (bigint) and two-key (int4, int4) locks in separate spaces,
	// so no username, email or other single-key lock can equal it, whatever
	// text a consumer picks for them.
	LockImportIdentifier = `SELECT pg_advisory_xact_lock(` + importLockClassSQL + `, hashtext($1::text))`

	// LockImportUser reads the user with id $1, deleted or not, and locks the
	// row: username, name, email, email_verified_at, password, active,
	// created_at, updated_at, deleted_at. An import compares every given
	// value with these before it writes.
	LockImportUser = `SELECT username, name, email, email_verified_at, password, active, created_at, updated_at,
  deleted_at
FROM scrty_users WHERE id = $1 FOR UPDATE`

	// SetImportedUsername writes username $2 to user $1, alone. An import
	// that changes the username runs it before UpdateImportedUser, so a
	// unique violation of either statement names the one value that
	// collided: the username here, the email there (the username is then
	// already written). Run it holding LockImportUser.
	SetImportedUsername = `UPDATE scrty_users SET username = $2 WHERE id = $1`

	// RenameAdminUser writes username $2 to user $1, alone, only where the
	// stored username differs from it byte for byte. One row affected means
	// the user was renamed; none means the username was already $2. An
	// administrative rename runs it holding LockAdminUser, after the
	// identifier checks and before UpdateAdminUserQuery writes the other
	// fields and the version, so a unique violation here is the username's
	// and one in the following statement the email's.
	RenameAdminUser = `UPDATE scrty_users SET username = $2 WHERE id = $1 AND username <> $2`

	// LockHistoryOwner reads whether the user with id $1 is soft-deleted and
	// locks the row FOR UPDATE until the transaction ends. A password-history
	// write takes it before it records an entry: a deletion locks the row FOR
	// UPDATE and removes the history in its transaction, so the two serialise
	// and no entry recorded for the user outlives a deletion (D13). It takes
	// the strength LockAdminUser takes, not a weaker shared lock: a password
	// change retires the replaced hash and then writes the new one, and a
	// caller's transaction keeps both locks, so two changes holding a shared
	// lock would each wait on the other's to upgrade it and deadlock. With
	// one strength the second change waits for the first to end. It is a
	// user-row lock, taken where the lock order of admin_roles.go puts user
	// rows: after any role lock, before any identifier advisory lock. No row is a reference to no user of
	// this table: the history tables declare no foreign key, so the write
	// goes ahead.
	LockHistoryOwner = `SELECT deleted_at IS NOT NULL FROM scrty_users WHERE id = $1 FOR UPDATE`

	// UpdateImportedUser writes an import's values to user $1: $2 username,
	// $3 name, $4 email (NULL for none), $5 email_verified_at (NULL for
	// none), $6 password, $7 active, $8 role (the primary role name),
	// $9 created_at and $10 updated_at, each NULL when the import did not give
	// it, which keeps the stored time, and increases the version. $11 is the
	// store clock's now, never NULL: email_changed_at takes it when the email
	// $4 differs from the stored one by more than ASCII letter case, as
	// emailChangedAtStamp says, and keeps its value otherwise. Run it holding
	// LockImportUser.
	UpdateImportedUser = `UPDATE scrty_users SET username = $2, name = $3, email = $4,
  email_changed_at = CASE WHEN COALESCE(translate(email, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'), '') <> COALESCE(translate($4::text, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'), '') THEN $11::timestamptz ELSE email_changed_at END,
  email_verified_at = $5,
  password = $6, active = $7, role = $8, created_at = COALESCE($9::timestamptz, created_at),
  updated_at = COALESCE($10::timestamptz, updated_at), version = version + 1
WHERE id = $1`

	// ShareOrganization reads the organization with id $1 and locks its row
	// FOR KEY SHARE until the transaction ends, so a user write that refers
	// to it cannot commit a reference to an organization deleted meanwhile.
	// No row is no such organization.
	ShareOrganization = `SELECT 1 FROM scrty_organizations WHERE id = $1 FOR KEY SHARE`

	// KnownRoles reads which of the role names in the text[] $1 the role
	// catalogue holds, with each one's super-role flag, and locks each row
	// FOR KEY SHARE, in name order, so a role being deleted cannot gain a
	// holder its deletion did not see (see ShareAdminRole). An import takes
	// it before the user's row lock.
	KnownRoles = `SELECT name, super_role FROM scrty_roles WHERE name = ANY($1::text[]) ORDER BY name FOR KEY SHARE`
)

// foldEmailASCII is the SQL that folds the text expression expr to lower case
// on the ASCII letters A-Z only, leaving every other character as it is. It is
// the comparison that decides whether an email changed: the email-change stamp
// (emailChangedAtStamp, UpdateImportedUser) and the verification kept across
// an edit (ColumnEmailVerifiedAtIfSameEmail) use it, never lower(). Under a
// UTF-8 ctype lower() folds Unicode letters too, so "alice@İcorp.example" and
// "alice@\u212Acorp.example" (the Kelvin sign) would compare equal to
// "alice@icorp.example" and "alice@kcorp.example", while IDNA maps them to
// other domains: such an edit would keep the old address's verification and
// record no change. translate() replaces characters one for one and does not
// read the locale. The live-email uniqueness index and the lookups by email
// keep lower(), which only makes them stricter. A NULL expr folds to NULL.
func foldEmailASCII(expr string) string {
	return "translate(" + expr + ", 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')"
}

// emailChangedAtStamp is the assignment that records when a user's email
// changed: email_changed_at takes now, a timestamptz expression, when the email
// the same statement writes (the text expression email) differs from the stored
// one by more than ASCII letter case, and keeps its value otherwise. A missing
// email compares as empty, so adding an address to a user with none, and
// removing one, are changes; re-sending the same address, in any ASCII case,
// and writing an empty one to a user with none, are not. The comparison folds
// with foldEmailASCII, never lower(). In an UPDATE, a column named on the
// right of an assignment reads the row as it was before the statement.
func emailChangedAtStamp(email, now string) string {
	return "email_changed_at = CASE WHEN COALESCE(" + foldEmailASCII("email") + ", '') <> COALESCE(" +
		foldEmailASCII(email+"::text") + ", '') THEN " + now + "::timestamptz ELSE email_changed_at END"
}

// UpdateAdminUserColumns is the columns an administrative user update may
// write, in the fixed order UpdateAdminUserQuery writes them. Only these
// names ever reach the statement's text.
const (
	ColumnName            = "name"
	ColumnEmail           = "email"
	ColumnEmailVerifiedAt = "email_verified_at"
	ColumnOrganization    = "organization_id"

	// ColumnEmailVerifiedAtIfSameEmail writes email_verified_at from the
	// email its value names (text, NULL for none): it keeps the stored
	// verification time when that email equals the stored one ignoring ASCII
	// letter case only (foldEmailASCII, never lower()), and sets NULL
	// otherwise, so a new or cleared address, or one equal to the stored one
	// only under Unicode case folding, never inherits the old one's
	// verification. The comparison reads the row being updated, so under the
	// row lock it sees the stored email, not an earlier read; an UPDATE's SET
	// expressions read the row as it was before the statement, whatever order
	// the columns are written in.
	ColumnEmailVerifiedAtIfSameEmail = "email_verified_at:if-same-email"
)

// UpdateAdminUserQuery is the UPDATE of user userArg that writes set, a list of
// (column, value) pairs whose columns are this file's Column constants, then
// updated_at = now and version = version + 1. A ColumnEmail pair also stamps
// email_changed_at with now when the email changes by more than ASCII letter case (see
// emailChangedAtStamp); no other pair touches it. A column not among those
// constants panics: it is a programming error, never input.
func UpdateAdminUserQuery(columns []string, values []any, now, userArg any) (string, []any) {
	var b strings.Builder
	b.WriteString("UPDATE scrty_users SET ")
	args := make([]any, 0, len(columns)+2)
	for i, c := range columns {
		args = append(args, values[i])
		n := strconv.Itoa(len(args))
		switch c {
		case ColumnEmail:
			// The stamp reads the stored email, as the verification column
			// below does, and the store clock's now, the argument written
			// after the columns.
			b.WriteString(c + " = $" + n + ", " + emailChangedAtStamp("$"+n, "$"+strconv.Itoa(len(columns)+1)))
		case ColumnName, ColumnEmailVerifiedAt, ColumnOrganization:
			b.WriteString(c + " = $" + n)
		case ColumnEmailVerifiedAtIfSameEmail:
			b.WriteString("email_verified_at = CASE WHEN " + foldEmailASCII("email") + " = " +
				foldEmailASCII("$"+n+"::text") + " THEN email_verified_at END")
		default:
			panic("pgschema: unknown administration column")
		}
		b.WriteString(", ")
	}
	args = append(args, now)
	b.WriteString("updated_at = $")
	b.WriteString(strconv.Itoa(len(args)))
	b.WriteString(", version = version + 1 WHERE id = $")
	args = append(args, userArg)
	b.WriteString(strconv.Itoa(len(args)))

	return b.String(), args
}

// LikePattern is search as an ILIKE pattern that matches it literally
// anywhere in the text: its %, _ and \ are escaped with \, PostgreSQL's
// default LIKE escape, which adminUserFilter relies on (it names no ESCAPE
// clause), and the result is wrapped in %. An empty search is
// the empty pattern, which adminUserFilter reads as "no search".
func LikePattern(search string) string {
	if search == "" {
		return ""
	}

	return "%" + likeEscaper.Replace(search) + "%"
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
