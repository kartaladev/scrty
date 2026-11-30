package pgschema

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/kartaladev/scrty/session"
)

// Session statements. A session is found by id_digest, the SHA-256 of its
// identifier, which is never stored; every lookup takes that digest as $1.
// Save is an update only, so a save racing a logout never re-creates the
// session, and Create is an insert that does nothing when the digest is
// already stored.
const (

	// SessionInsert creates a session: $1 id, $2 id_digest, $3 user_id,
	// $4 created_at, $5 last_accessed_at, $6 idle_expires_at,
	// $7 absolute_expires_at, $8 first_factor, $9 mfa_state,
	// $10 mfa_satisfied_at, $11 password_change_pending, $12 external_provider,
	// $13 external_issuer, $14 external_session_id, $15 external_id_token,
	// $16 data, $17 enrolment_origin_deadline (NULL when not marked),
	// $18 enrolment_generation (NULL for none), $19 recovered_at (NULL when
	// never recovered), $20 federated_amr (a JSON array of strings, '[]' for
	// none), $21 federated_acr ('' for none), $22 mfa_at_first_factor (a second
	// factor met at the first factor), $23 family_id (the all-zero UUID for
	// the nil family), $24 family_created_at, $25 superseded_at (NULL when not
	// superseded), $26 accept_until (NULL when not superseded),
	// $27 successor_digest (NULL for none), $28 first_presented_at (NULL when
	// never presented), $29 authenticated_at, $30 retain_until (NULL for no
	// retention deadline), and the sign-in columns SessionSignInArgs returns:
	// $31 client_ip, $32 user_agent, $33 binding_kind, $34 binding_thumbprint
	// and $35 csrf_token, each NULL for none, $36 persistent_cookie (the mark
	// that the sign-in's browser cookie persists), and $37 selected_role
	// (SessionSelectedRoleArg: NULL for none; always the last argument). Zero
	// rows affected means the digest is already stored.
	SessionInsert = `INSERT INTO scrty_sessions (id, id_digest, user_id, created_at, last_accessed_at,
  idle_expires_at, absolute_expires_at, first_factor, mfa_state, mfa_satisfied_at,
  password_change_pending, external_provider, external_issuer, external_session_id,
  external_id_token, data, enrolment_origin_deadline, enrolment_generation, recovered_at,
  federated_amr, federated_acr, mfa_at_first_factor, family_id, family_created_at,
  superseded_at, accept_until, successor_digest, first_presented_at, authenticated_at, retain_until,
  client_ip, user_agent, binding_kind, binding_thumbprint, csrf_token, persistent_cookie, selected_role)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22,
  $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36, $37)
ON CONFLICT (id_digest) DO NOTHING`

	// SessionUpdate replaces every field of the session with digest $1, in
	// SessionInsert's order from $2 user_id to $20 federated_acr. It leaves
	// mfa_at_first_factor, persistent_cookie, authenticated_at, the sign-in columns (client_ip,
	// user_agent, binding_kind, binding_thumbprint, csrf_token), selected_role
	// (written by the insert and SessionSelectRole only) and the
	// family, supersession (retain_until included) and presentation columns
	// out: only the insert,
	// the supersession and the first presentation write them, so no later save
	// can undo them. On a superseded row (superseded_at set) it also leaves
	// both of the row's own deadlines as they were when it was superseded, so a
	// copy loaded before the supersession can change neither. A row marked
	// rotated_strictly is not updated at all: Load reports it gone. Zero rows
	// affected means there is no longer a session to update.
	SessionUpdate = `UPDATE scrty_sessions SET user_id = $2, created_at = $3, last_accessed_at = $4,
  idle_expires_at = CASE WHEN superseded_at IS NULL THEN $5 ELSE idle_expires_at END,
  absolute_expires_at = CASE WHEN superseded_at IS NULL THEN $6 ELSE absolute_expires_at END,
  first_factor = $7, mfa_state = $8,
  mfa_satisfied_at = $9, password_change_pending = $10, external_provider = $11,
  external_issuer = $12, external_session_id = $13, external_id_token = $14, data = $15,
  enrolment_origin_deadline = $16, enrolment_generation = $17, recovered_at = $18,
  federated_amr = $19, federated_acr = $20
WHERE id_digest = $1 AND NOT rotated_strictly`

	// SessionSelect reads the session with digest $1, rotated_strictly (the
	// strict-rotation mark) after retain_until, then the sign-in columns, each
	// '' for none: client_ip, user_agent, binding_kind, binding_thumbprint
	// (ParseSessionBinding reads the two) and csrf_token, then selected_role,
	// '' for none. Expiry is judged by
	// the caller, with its clock, by the condition sessionLoadable states: a
	// stored row that is not loadable is an expired session, not a missing
	// one.
	SessionSelect = `SELECT ` + sessionReadHead + `external_id_token` + sessionReadMid + `COALESCE(csrf_token, '')` +
		sessionReadTail + `
FROM scrty_sessions WHERE id_digest = $1`

	// SessionListByUser reads the sessions of user $1, matched exactly, that
	// are not superseded and are before both of their own deadlines at $2,
	// the caller's time: the condition SessionCountActive counts by. It reads
	// SessionSelect's columns in SessionSelect's order, except the two sealed
	// ones, external_id_token and csrf_token, which it reads as '': a listing
	// needs neither, and opens neither. No row carries the session
	// identifier, which is never stored. It is answered through the
	// sessions_user index.
	SessionListByUser = `SELECT ` + sessionReadHead + `''` + sessionReadMid + `''` + sessionReadTail + `
FROM scrty_sessions
WHERE user_id = $1 AND superseded_at IS NULL AND idle_expires_at > $2 AND absolute_expires_at > $2`

	// SessionListByFamily is SessionListByUser narrowed to family $3, and built
	// from it, so the two cannot disagree on what counts as live. It reads the
	// same columns in the same order, and a row of another family is never read,
	// so one that will not decode cannot fail it. It is answered through the
	// sessions_family or the sessions_user index, whichever the planner prefers;
	// it needs no index of its own.
	SessionListByFamily = SessionListByUser + ` AND family_id = $3`

	// SessionSuccessorPresented reads, in one row, whether the current
	// successor of the session with digest $1 was used at $2: true when that
	// successor is loadable and was presented or has been superseded, false
	// when it is not loadable, is not stored, or the session has none (the
	// join then yields NULLs, and the expression false). Both are judged by
	// sessionLoadable. No row means the session itself is not loadable at $2,
	// which reads as a missing session. It writes nothing.
	SessionSuccessorPresented = `SELECT s.first_presented_at IS NOT NULL OR s.superseded_at IS NOT NULL
FROM scrty_sessions o
LEFT JOIN scrty_sessions s ON s.id_digest = o.successor_digest AND ` + sessionLoadableS + `
WHERE o.id_digest = $1 AND ` + sessionLoadableO

	// SessionExists reports whether a session with digest $1 is stored,
	// expired or not. A conditional write that changed no row runs it to tell
	// a missing session from one whose condition did not hold.
	SessionExists = `SELECT EXISTS (SELECT 1 FROM scrty_sessions WHERE id_digest = $1)`

	// SessionRecordActivity writes $2 last_accessed_at and $3 idle_expires_at,
	// the latter capped at the stored absolute deadline, and nothing else, to
	// the session with digest $1, provided its stored last access is before $4
	// and it is not superseded. Zero rows affected means it is fresher,
	// superseded or missing; SessionExists tells which.
	SessionRecordActivity = `UPDATE scrty_sessions SET last_accessed_at = $2, idle_expires_at = LEAST($3, absolute_expires_at)
WHERE id_digest = $1 AND last_accessed_at <= $4 AND superseded_at IS NULL`

	// SessionSelectRole writes $2 as the selected_role (NULL for none) of the
	// session with digest $1, and nothing else, provided it is not superseded
	// and is before both of its own deadlines at $3, the store's time. It never
	// inserts. Zero rows affected means it is missing, superseded or expired;
	// SessionPresentationRefusal, read through SelectRoleRefusal, tells which.
	SessionSelectRole = `UPDATE scrty_sessions SET selected_role = $2
WHERE id_digest = $1 AND superseded_at IS NULL AND idle_expires_at > $3 AND absolute_expires_at > $3`

	// SessionLockSupersession locks the rows a supersession writes before it
	// writes any of them: the old session with digest $1 and, when $2 is not
	// NULL, the observed previous successor with digest $2, in id order, and
	// returns nothing the caller reads. A first rotation passes NULL as $2 and
	// locks the old row alone. SessionDeleteFamily locks the whole family in
	// the same id order, and the other writers of a session lock that one row,
	// so a supersession and a family revocation, or two supersessions, wait
	// for each other instead of deadlocking, whichever row id sorts first. The
	// successor it then inserts is a new row no other writer can hold. The
	// deletes by user and the expiry sweep lock their rows in scan order, not
	// id order, and are not covered by this ordering.
	SessionLockSupersession = `SELECT id FROM scrty_sessions WHERE id_digest IN ($1, $2) ORDER BY id FOR UPDATE`

	// SessionSupersededRole reads the selected_role of the session with digest
	// $1, '' for none: the role a supersession's successor takes. It runs
	// inside the supersession, after SessionLockSupersession locked that row,
	// so it reads the selection as the row holds it at the supersession, not
	// as the caller's copy loaded it: a SessionSelectRole committed in between
	// is neither lost nor undone, and one that comes later waits on the lock
	// and then finds the row superseded. No row means the session is not
	// stored, which the supersession has already refused by then.
	SessionSupersededRole = `SELECT COALESCE(selected_role, '') FROM scrty_sessions WHERE id_digest = $1`

	// SessionSupersedeOld marks the session with digest $1 superseded at $3,
	// with its window ending at $4 and $5 as its successor's digest, and keeps
	// it for reuse detection until the later of its stored retention deadline
	// and $6 (NULL for none), never lowering it. It records $7 as the
	// strict-rotation mark, replacing any earlier one: the mark describes the
	// latest supersession of the row. It leaves both of the row's
	// own deadlines alone. It does so provided it is in a family, its stored
	// successor digest is still $2 (NULL for none), and, when $2 is NULL, it
	// is not superseded already: a superseded session is superseded again
	// only through its observed successor, and one with no successor was
	// knocked out of its chain, so renewing it as a fresh head would give the
	// family a second live head. Zero rows affected means it is missing, in no
	// family, or its successor is not the one observed; SessionSupersedeRefusal
	// tells which. This conditional update is what decides concurrent
	// supersessions: a second one waits on the row locks the first took, in
	// SessionLockSupersession, and then finds the successor changed.
	SessionSupersedeOld = `UPDATE scrty_sessions SET superseded_at = $3, accept_until = $4, successor_digest = $5,
  retain_until = GREATEST(COALESCE(retain_until, $6), $6), rotated_strictly = $7
WHERE id_digest = $1 AND successor_digest IS NOT DISTINCT FROM $2
  AND ($2::bytea IS NOT NULL OR superseded_at IS NULL)
  AND family_id <> '00000000-0000-0000-0000-000000000000'`

	// SessionSupersedeRefusal reads, for the session with digest $1, why a
	// SessionSupersedeOld that changed no row did: 0 when it is not stored, 2
	// when it is stored in no family (the all-zero family), and 1 otherwise,
	// when its successor or its supersession is the cause.
	SessionSupersedeRefusal = `SELECT COALESCE(MAX(CASE WHEN family_id = '00000000-0000-0000-0000-000000000000'
  THEN 2 ELSE 1 END), 0) FROM scrty_sessions WHERE id_digest = $1`

	// SessionSupersedePrevious marks the session with digest $1, the previous
	// successor of a session superseded again, superseded at $2 with a window
	// ending at $2, and keeps it for reuse detection until the later of its
	// stored retention deadline and $4 (NULL for none), never lowering it and
	// leaving both of its own deadlines alone, provided it is not superseded
	// already and, when $3 is true, has never been presented. Zero rows
	// affected means that successor has moved on: it is superseded, presented
	// when $3 requires it not to be, or no longer stored; the supersession is
	// refused and rolled back.
	//
	// It runs after SessionLockSupersession and SessionSupersedeOld. Under READ
	// COMMITTED a supersession that waited on the successor's row lock, in
	// SessionLockSupersession, runs this update on a snapshot taken after that lock
	// was released, so a presentation, a rotation or a removal of the
	// successor that held the lock first refuses the supersession, and one
	// that came after it waits for it.
	SessionSupersedePrevious = `UPDATE scrty_sessions SET superseded_at = $2, accept_until = $2,
  retain_until = GREATEST(COALESCE(retain_until, $4), $4)
WHERE id_digest = $1 AND superseded_at IS NULL AND (NOT $3::boolean OR first_presented_at IS NULL)`

	// SessionMarkPresented records $2 as the first presentation of the
	// session with digest $1, only when none is recorded and the session is
	// not superseded. Zero rows affected means the session is missing,
	// superseded, or presented already; SessionPresentationRefusal tells
	// which.
	SessionMarkPresented = `UPDATE scrty_sessions SET first_presented_at = $2
WHERE id_digest = $1 AND first_presented_at IS NULL AND superseded_at IS NULL`

	// SessionPresentationRefusal reports, in one row, whether a session with
	// digest $1 is stored, and whether it is superseded. A SessionMarkPresented
	// that changed no row runs it: not stored is a missing session, superseded
	// is a refused mark, and otherwise the first presentation is recorded
	// already.
	SessionPresentationRefusal = `SELECT EXISTS (SELECT 1 FROM scrty_sessions WHERE id_digest = $1),
  EXISTS (SELECT 1 FROM scrty_sessions WHERE id_digest = $1 AND superseded_at IS NOT NULL)`

	// SessionDeleteFamily removes every session of family $1, superseded or
	// not, expired or not, after locking them in id order, the order
	// SessionLockSupersession takes the rows it locks in. The caller refuses the nil family
	// before running it, and repeats it until it affects no row: under READ
	// COMMITTED a delete that waited on a row an uncommitted supersession
	// holds sees that row once the supersession commits, but not the
	// successor the supersession inserted, which only the next statement's
	// snapshot holds.
	SessionDeleteFamily = `WITH doomed AS MATERIALIZED (
  SELECT id FROM scrty_sessions WHERE family_id = $1 ORDER BY id FOR UPDATE
)
DELETE FROM scrty_sessions WHERE id IN (SELECT id FROM doomed)`

	// SessionDelete removes the session with digest $1.
	SessionDelete = `DELETE FROM scrty_sessions WHERE id_digest = $1`

	// SessionDeleteByUser removes every session of user $1, expired or not.
	// The caller repeats it until it affects no row, as it does
	// SessionDeleteFamily and for the same reason: a delete that waited on a
	// row an uncommitted supersession holds does not see the successor that
	// supersession inserted.
	SessionDeleteByUser = `DELETE FROM scrty_sessions WHERE user_id = $1`

	// SessionDeleteByUserExcept removes every session of user $1, expired or
	// not, except the one with digest $2 and, when user $1 holds it, its
	// family's current member, the one with no superseded_at. Every other
	// member of that family goes, superseded ones included.
	//
	// The kept family is read by a subquery that yields NULL when user $1
	// holds no session with digest $2. IS DISTINCT FROM reads that NULL as
	// "no family is kept", so every other session of the user goes; a
	// comparison with = would be NULL there, and NOT of it NULL too, which
	// would keep every current session of the user. The all-zero family,
	// which no supported write produces, is no family either: a session in
	// it keeps itself alone, not every other session of the user in it.
	//
	// It is one statement, so the family is read on the same snapshot the
	// delete runs on. A successor a supersession commits after that snapshot
	// was taken is not visible to it, so the caller repeats it until it
	// affects no row, as it does SessionDeleteFamily.
	SessionDeleteByUserExcept = `DELETE FROM scrty_sessions
WHERE user_id = $1
  AND id_digest <> $2
  AND (superseded_at IS NOT NULL
       OR family_id IS DISTINCT FROM (SELECT family_id FROM scrty_sessions
         WHERE id_digest = $2 AND user_id = $1
           AND family_id <> '00000000-0000-0000-0000-000000000000'))`

	// SessionCountActive counts user $1's sessions unexpired at $2: both
	// deadlines strictly after it, and not superseded.
	SessionCountActive = `SELECT count(*) FROM scrty_sessions
WHERE user_id = $1 AND idle_expires_at > $2 AND absolute_expires_at > $2
  AND superseded_at IS NULL`

	// SessionDeleteExpired removes every session no longer loadable at $1, the
	// complement of sessionLoadable: a superseded session with a retention
	// deadline once that deadline is not after $1, whatever its own deadlines
	// say, and any other session once either of its own deadlines is not.
	SessionDeleteExpired = `DELETE FROM scrty_sessions
WHERE CASE WHEN superseded_at IS NOT NULL AND retain_until IS NOT NULL
           THEN retain_until <= $1
           ELSE idle_expires_at <= $1 OR absolute_expires_at <= $1 END`

	// SessionDeleteByExternal removes the sessions of issuer $1 and provider
	// session $2. The issuer always leads, and an empty argument matches
	// nothing. The caller repeats it until it affects no row, as it does
	// SessionDeleteFamily.
	SessionDeleteByExternal = `DELETE FROM scrty_sessions
WHERE external_issuer = $1 AND external_session_id = $2 AND $1 <> '' AND $2 <> ''`

	// SessionDeleteByUserIssuer removes user $1's sessions from issuer $2. An
	// empty issuer matches nothing. The caller repeats it until it affects no
	// row, as it does SessionDeleteFamily.
	SessionDeleteByUserIssuer = `DELETE FROM scrty_sessions WHERE user_id = $1 AND external_issuer = $2 AND $2 <> ''`
)

// sessionReadHead, sessionReadMid and sessionReadTail are the columns SessionSelect,
// SessionListByUser and SessionListByFamily read around the two sealed ones: the head runs up to the
// provider ID token, and the mid from it to the CSRF token. The statements
// put the token column, or an empty string in its place, between them.
const (
	sessionReadHead = `user_id, created_at, last_accessed_at, idle_expires_at,
  absolute_expires_at, first_factor, mfa_state, mfa_satisfied_at, password_change_pending,
  external_provider, external_issuer, external_session_id, `
	sessionReadMid = `, data,
  enrolment_origin_deadline, enrolment_generation, recovered_at,
  mfa_at_first_factor, federated_amr, federated_acr, family_id, family_created_at,
  superseded_at, accept_until, successor_digest, first_presented_at, authenticated_at,
  retain_until, rotated_strictly, COALESCE(client_ip, ''), COALESCE(user_agent, ''),
  COALESCE(binding_kind, ''), COALESCE(binding_thumbprint, ''), `
	// sessionReadTail is the columns those statements read after the CSRF
	// token. The persistent_cookie column is nullable, and NULL (a row written
	// by SQL outside the library) reads as false.
	sessionReadTail = `, COALESCE(selected_role, ''), COALESCE(persistent_cookie, false)`
)

// The binding_kind values: a DPoP key thumbprint (the cnf "jkt" member) and a
// client certificate thumbprint (the cnf "x5t#S256" member).
const (
	SessionBindingJKT     = "jkt"
	SessionBindingX5TS256 = "x5t#S256"
)

// ErrSessionSignInUnstorable is wrapped by SessionSignInArgs's refusal of a
// session whose sign-in state would not read back as itself: a key binding
// naming both a DPoP key and a certificate, or text PostgreSQL cannot store
// (a NUL byte or invalid UTF-8). Its text names the field, never the value.
var ErrSessionSignInUnstorable = errors.New("the session's sign-in state cannot be stored")

// SessionSignInArgs is SessionInsert's $31 to $35 for s: client_ip,
// user_agent, binding_kind, binding_thumbprint and csrf_token, each nil (NULL)
// when s has none. The CSRF token is taken as it is, so the caller hands in
// the sealed value.
func SessionSignInArgs(s *session.Session) ([]any, error) {
	var kind, thumbprint string
	switch b := s.KeyBinding; {
	case b.JKT != "" && b.X5TS256 != "":
		return nil, fmt.Errorf("%w: the key binding names both a DPoP key and a certificate", ErrSessionSignInUnstorable)
	case b.JKT != "":
		kind, thumbprint = SessionBindingJKT, b.JKT
	case b.X5TS256 != "":
		kind, thumbprint = SessionBindingX5TS256, b.X5TS256
	}

	fields := []struct{ name, value string }{
		{"client address", s.ClientIP},
		{"user agent", s.UserAgent},
		{"key binding kind", kind},
		{"key binding thumbprint", thumbprint},
		{"CSRF token", s.CSRFToken},
	}
	args := make([]any, len(fields))
	for i, f := range fields {
		if strings.IndexByte(f.value, 0) >= 0 || !utf8.ValidString(f.value) {
			return nil, fmt.Errorf("%w: the %s is not text PostgreSQL can store", ErrSessionSignInUnstorable, f.name)
		}
		if f.value != "" {
			args[i] = f.value
		}
	}

	return args, nil
}

// ErrSessionRoleUnstorable is wrapped by SessionSelectedRoleArg's refusal of
// a selected role PostgreSQL text cannot hold unchanged: one holding a NUL
// byte or invalid UTF-8. Its text never carries the role.
var ErrSessionRoleUnstorable = errors.New("the session's selected role cannot be stored")

// SessionSelectedRoleArg is role as SessionInsert's $37 and SessionSelectRole's
// $2 bind it: nil (NULL) for none, so a session with no selection never holds
// the empty string, and the name itself otherwise. A role text PostgreSQL
// cannot hold unchanged is refused, wrapping ErrSessionRoleUnstorable.
func SessionSelectedRoleArg(role string) (any, error) {
	if role == "" {
		return nil, nil
	}
	if strings.IndexByte(role, 0) >= 0 || !utf8.ValidString(role) {
		return nil, fmt.Errorf("%w: the selected role is not text PostgreSQL can store", ErrSessionRoleUnstorable)
	}

	return role, nil
}

// SelectRoleRefusal is why a SessionSelectRole that changed no row did, from
// what SessionPresentationRefusal reads: a session not stored is
// session.ErrNotFound, a superseded one session.ErrSuperseded, and any other,
// which the statement refused for its deadlines, session.ErrExpired.
func SelectRoleRefusal(exists, superseded bool) error {
	switch {
	case !exists:
		return session.ErrNotFound
	case superseded:
		return session.ErrSuperseded
	default:
		return session.ErrExpired
	}
}

// ParseSessionBinding reads binding_kind and binding_thumbprint back, as
// SessionSelect reads them (empty for NULL): the zero binding when both are
// empty. Any other pair SessionSignInArgs does not write is an error that
// carries no stored value, never a binding read as unbound, since that would
// lift the binding off the session.
func ParseSessionBinding(kind, thumbprint string) (session.KeyBinding, error) {
	switch {
	case kind == "" && thumbprint == "":
		return session.KeyBinding{}, nil
	case thumbprint == "":
		return session.KeyBinding{}, errors.New("a stored key binding has no thumbprint")
	case kind == SessionBindingJKT:
		return session.KeyBinding{JKT: thumbprint}, nil
	case kind == SessionBindingX5TS256:
		return session.KeyBinding{X5TS256: thumbprint}, nil
	default:
		return session.KeyBinding{}, errors.New("a stored key binding is not of a known kind")
	}
}

// The values SessionSupersedeRefusal reads: the session is not stored, was
// refused for its successor or its supersession, or is stored in no family.
const (
	SupersedeRefusalMissing  = 0
	SupersedeRefusalOther    = 1
	SupersedeRefusalNoFamily = 2
)

// sessionLoadable is the condition, on a scrty_sessions row and the time $2, under
// which a store returns that row: a superseded row with a retention deadline
// while that deadline is after $2, whatever its own deadlines say, and any
// other row, a superseded one with no retention deadline included, while both
// of its own deadlines are. A row is not loadable at a deadline itself. It is
// spelled once per alias the statements use: s for a successor, o for the
// session asked about. SessionDeleteExpired removes exactly the rows it
// excludes.
const (
	sessionLoadableS = `CASE WHEN s.superseded_at IS NOT NULL AND s.retain_until IS NOT NULL
  THEN s.retain_until > $2
  ELSE s.idle_expires_at > $2 AND s.absolute_expires_at > $2 END`
	sessionLoadableO = `CASE WHEN o.superseded_at IS NOT NULL AND o.retain_until IS NOT NULL
  THEN o.retain_until > $2
  ELSE o.idle_expires_at > $2 AND o.absolute_expires_at > $2 END`
)
