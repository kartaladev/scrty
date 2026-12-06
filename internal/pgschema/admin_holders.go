package pgschema

import (
	"cmp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/internal/ascii"
)

// Last-holder protection: the holder check and the serialisation point of a
// protected privilege (group, resource, privilege). An identity store
// configured to protect privileges runs every write that can remove a holder
// (a judged write) as:
//
//  1. LockProtectedPrivilege for every protected privilege, in ProtectedKey
//     order, as the first statement of its transaction or savepoint;
//  2. ProtectedHoldersExist for each, at the store clock's time;
//  3. the write, with its own locks in the order admin_roles.go states;
//  4. ProtectedHoldersExist again for each that had a holder;
//  5. a refusal, rolling the write back, when one went from a holder to none.
//
// Writes that cannot remove a holder take neither statement.

// lastHolderLockClass is the first key of LockProtectedPrivilege's two-key
// advisory lock: the ASCII bytes "scrh" read as an int4. It differs from
// ImportLockClass, so no import lock can equal a protected-privilege lock,
// and the single-key (bigint) identifier locks are in another lock space
// altogether.
const lastHolderLockClass int32 = 0x73637268

// lastHolderLockClassSQL is lastHolderLockClass as SQL text.
const lastHolderLockClassSQL = "1935897192::int4"

// unicodeSpace is the whitespace strings.TrimSpace trims, which the default
// authorizer uses to judge a role name blank: the ASCII whitespace, U+0085,
// U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and
// U+3000.
const unicodeSpace = `(` + asciiSpace + ` || E'\u0085\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005` +
	`\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000')`

const (
	// activeGrantsCTE is the CTE active_grants, which the holder statements
	// share so that "the user's active grant at $1" is defined once. It reads
	// the users of the CTE candidates (user_id), and yields for each of them
	// that is active and not soft-deleted the first of its primary grants in
	// force at $1 (start_date NULL or not after $1, valid_until NULL or
	// after $1), by (position, id): user_id, role_name and super_role, the
	// grant's own copy of the flag. A later primary grant is never taken in
	// its place, nor a non-primary one.
	activeGrantsCTE = `active_grants AS (
  SELECT DISTINCT ON (a.user_id) a.user_id, a.role_name, a.super_role
  FROM scrty_assigned_roles a JOIN scrty_users u ON u.id = a.user_id
  WHERE a.user_id IN (SELECT user_id FROM candidates)
    AND u.active AND u.deleted_at IS NULL
    AND a.is_primary
    AND (a.start_date IS NULL OR a.start_date <= $1::timestamptz)
    AND (a.valid_until IS NULL OR a.valid_until > $1::timestamptz)
  ORDER BY a.user_id, a.position, a.id
)`

	// roleNameNotBlank is true for a role_name that is not blank after
	// trimming Unicode whitespace (unicodeSpace), as the default authorizer
	// judges it.
	roleNameNotBlank = `btrim(role_name, ` + unicodeSpace + `) <> ''`

	asciiFoldPrivilege = `translate(btrim(privilege, ` + asciiSpace + `), ` + asciiUpper + `, ` + asciiLower + `)`
	asciiFoldArg4      = `translate(btrim($4::text, ` + asciiSpace + `), ` + asciiUpper + `, ` + asciiLower + `)`

	// LockProtectedPrivilege takes the transaction-scoped advisory lock of
	// the protected privilege whose ProtectedKey is $1. A judged write takes
	// it for every protected privilege, in ProtectedKey order, before any
	// other lock, so judged writes of one privilege are judged one after
	// another and never wait on each other in a cycle. It is reentrant within
	// the transaction, and held until the transaction ends: a savepoint
	// released or rolled back does not release it.
	//
	// It uses the two-key form, lastHolderLockClass and hashtext of the key.
	// Two keys hashing alike share one lock, which serialises their writes
	// further and changes no outcome.
	LockProtectedPrivilege = `SELECT pg_advisory_xact_lock(` + lastHolderLockClassSQL + `, hashtext($1::text))`

	// ProtectedHoldersExist reports whether at least one user holds the
	// privilege $4 on resource $3 of group $2 at the time $1, as the default
	// privilege authorizer, loading these stored roles, would judge a request
	// made at $1:
	//
	//   - the user is active and not soft-deleted;
	//   - of the user's primary grants in force at $1 (start_date NULL or not
	//     after $1, valid_until NULL or after $1), the first by (position, id)
	//     is the active grant; a later primary grant is never taken in its
	//     place, nor a non-primary one;
	//   - that grant's role name is not blank after trimming Unicode
	//     whitespace (unicodeSpace), even for a super role;
	//   - the grant is a super role (its own super_role copy, which the
	//     authorizer reads), or its role name, compared exactly, has a
	//     privilege row that is granted, has a scope of exactly '' or 'all',
	//     and whose group, resource and privilege equal $2, $3 and $4 with
	//     surrounding ASCII whitespace trimmed and ASCII letters folded,
	//     nothing wider (see asciiSpace).
	//
	// Granting roles are resolved first, so only users holding one of them,
	// or a super grant, are read.
	ProtectedHoldersExist = `WITH granting AS (
  SELECT DISTINCT role_name FROM scrty_resource_privileges
  WHERE granted AND scope IN ('', 'all')
    AND ` + asciiFoldResourceGroup + ` = ` + asciiFoldArg2 + `
    AND ` + asciiFoldResource + ` = ` + asciiFoldArg3 + `
    AND ` + asciiFoldPrivilege + ` = ` + asciiFoldArg4 + `
), candidates AS (
  SELECT DISTINCT user_id FROM scrty_assigned_roles
  WHERE is_primary AND (super_role OR role_name IN (SELECT role_name FROM granting))
), ` + activeGrantsCTE + `
SELECT EXISTS (SELECT 1 FROM active_grants
  WHERE ` + roleNameNotBlank + `
    AND (super_role OR role_name IN (SELECT role_name FROM granting)))`
)

// ProtectedKey is the protected privilege (group, resource, privilege) as
// LockProtectedPrivilege's key: each name with its surrounding ASCII
// whitespace trimmed and its ASCII letters folded to lower case, as the
// default authorizer compares names, joined by "/". It is also the order the
// locks are taken in. Names holding "/" can share a key with others; they
// then share a lock, which changes no outcome.
func ProtectedKey(group, resource, privilege string) string {
	return FoldName(group) + "/" + FoldName(resource) + "/" + FoldName(privilege)
}

// FoldName is name as the default authorizer compares it: surrounding ASCII
// whitespace trimmed, ASCII letters folded to lower case, nothing wider. It
// is the Go side of the translate(btrim(...)) expressions above.
func FoldName(name string) string {
	return ascii.ToLower(ascii.TrimSpace(name))
}

// Protected is one protected privilege as an identity store holds it: its
// names folded by FoldName, and its ProtectedKey.
type Protected struct {
	// Privilege is the protected privilege with folded names. It is what
	// the store binds to ProtectedHoldersExist and names in
	// admin.LastHolderError.
	Privilege admin.ProtectedPrivilege
	// Key is ProtectedKey of the names, bound to LockProtectedPrivilege.
	Key string
}

// ProtectedProblem is a refusal NormalizeProtected reports: fixed text, which
// a store records as its configuration error's text.
type ProtectedProblem string

// Error returns the problem's text.
func (p ProtectedProblem) Error() string { return string(p) }

// The refusals NormalizeProtected reports, each matched by errors.Is.
const (
	ErrProtectedNone     ProtectedProblem = "WithProtectedPrivileges names no privilege"
	ErrProtectedBlank    ProtectedProblem = "a protected privilege has a blank group, resource or privilege"
	ErrProtectedUnstored ProtectedProblem = "a protected privilege holds text that cannot be stored"
)

// NormalizeProtected is ps as an identity store protects them: each folded
// (FoldName), privileges equal after folding collapsed into one, sorted by
// Key, the order LockProtectedPrivilege is taken in. It refuses an empty ps
// (ErrProtectedNone), a group, resource or privilege that is blank after
// trimming Unicode whitespace, as the default authorizer judges a name blank
// (ErrProtectedBlank), and one PostgreSQL text cannot hold, invalid UTF-8 or
// a NUL byte (ErrProtectedUnstored), which would fail every judged write. It
// is idempotent: normalizing its result again returns it unchanged. Every
// error it returns is a ProtectedProblem.
func NormalizeProtected(ps []admin.ProtectedPrivilege) ([]Protected, error) {
	if len(ps) == 0 {
		return nil, ErrProtectedNone
	}

	out := make([]Protected, 0, len(ps))
	for _, p := range ps {
		for _, name := range []string{p.Group, p.Resource, p.Privilege} {
			if !utf8.ValidString(name) || strings.IndexByte(name, 0) >= 0 {
				return nil, ErrProtectedUnstored
			}
			if strings.TrimSpace(name) == "" {
				return nil, ErrProtectedBlank
			}
		}
		folded := admin.ProtectedPrivilege{
			Group: FoldName(p.Group), Resource: FoldName(p.Resource), Privilege: FoldName(p.Privilege),
		}
		out = append(out, Protected{
			Privilege: folded,
			Key:       ProtectedKey(folded.Group, folded.Resource, folded.Privilege),
		})
	}

	slices.SortFunc(out, func(a, b Protected) int {
		return cmp.Or(cmp.Compare(a.Key, b.Key),
			cmp.Compare(a.Privilege.Group, b.Privilege.Group),
			cmp.Compare(a.Privilege.Resource, b.Privilege.Resource),
			cmp.Compare(a.Privilege.Privilege, b.Privilege.Privilege))
	})

	return slices.CompactFunc(out, func(a, b Protected) bool { return a.Privilege == b.Privilege }), nil
}
