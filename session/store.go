package session

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/pkg/id"
)

// ErrNotFound is what a store reports when there is no session to act
// on: none with that identifier, or — for Save — none still there to update.
//
// A caller distinguishes it from ErrExpired because the two mean
// different things to whoever is waiting: an expired session says "log in
// again", a missing one says there is nothing here at all.
var ErrNotFound = errors.New("session: session not found")

// ErrExpired is what a store reports for a session past either of its
// deadlines. Expiry is enforced on every load, so a stale session is never
// served, whether or not anything has got round to deleting it.
var ErrExpired = errors.New("session: session expired")

// ErrUnreadable is what a sealing store reports when a stored value
// will not open: a retired key, a corrupted envelope, or a value moved from
// another session.
//
// It is deliberately not ErrNotFound. A key that has been retired out
// from under live sessions is an operational mistake, and reporting it as a
// missing session would hide it behind a perfectly ordinary-looking login
// prompt. It is never reported for an outage of the cipher (see
// ErrCipherUnavailable).
var ErrUnreadable = errors.New("session: session cannot be read")

// ErrCipherUnavailable is the marker a Cipher wraps an outage with: a failure
// to reach its keys, such as a key management service's timeout, throttling
// or unavailable key, that says nothing about the value it was asked to open.
// A cipher marks one by wrapping its error with it, for example
// errors.Join(ErrCipherUnavailable, err).
//
// The sealing store reports an open failure matching it as a store failure
// wrapping it, never as ErrUnreadable, so an outage does not end the
// session the way a value that truly does not open does. It matches neither
// ErrUnreadable nor ErrNotFound.
var ErrCipherUnavailable = errors.New("session: cipher unavailable")

// ErrRenewalConflict is what a store reports when a supersession lost
// to another: the session's current successor is no longer the one the caller
// observed, because a concurrent renewal superseded it first. Nothing was
// written. The caller that sees it did not produce a successor, and another
// caller did.
//
// Sessions.Rotate and Sessions.RotateWithGrace return it too for a rotation
// that lost to a strict rotation of the same session, through any manager
// sharing the store: within the winner's in-flight window, the handle it
// finds marked as rotated without grace was rotated away, not revoked.
var ErrRenewalConflict = errors.New("session: the session was renewed concurrently")

// ErrSuccessorAdvanced is what a store reports when a supersession names a
// successor that has moved on, and nothing was written. Supersede returns it
// when op.ObservedSuccessor is set and that successor has itself been
// superseded or is no longer stored, or when op.RequireUnpresentedSuccessor
// is set and that successor has been presented (its FirstPresentedAt is
// recorded). It is judged in the same atomic step as the rest of the
// supersession, so a presentation or a rotation of the successor racing it
// either happens first and refuses it, or happens after it.
//
// The Sessions reads it as reuse: renewing an identifier whose successor has
// moved on would leave the family with two live heads.
var ErrSuccessorAdvanced = errors.New("session: the session's successor has moved on")

// ErrSuperseded is what a store reports when Store.MarkPresented is
// asked to record the first presentation of a session that has been
// superseded, and nothing was written. A superseded session is never marked
// presented: its presentation state is its successor's to record.
// Store.SelectRole reports it too, for a selection on a superseded session.
//
// The Sessions never returns it: it re-loads the session and judges it, which
// is how a recovery committed between a load and its mark is caught.
var ErrSuperseded = errors.New("session: the session has been superseded")

// ErrDeleteDidNotSettle is wrapped by the error a durable store's user-wide
// delete (DeleteByUser, DeleteByUserExcept, DeleteByExternalSession and
// DeleteByUserAndExternalIssuer) returns when each of its 64 passes removed
// sessions, because sessions it matches were being created as fast as it
// removed them. The sessions its passes removed stay removed. A caller that
// must see none left stops what creates them, then retries. Each backend's
// own name for it is an alias of this value, so errors.Is matches it
// whichever backend runs.
var ErrDeleteDidNotSettle = errors.New("session: the user-wide session delete did not settle")

// ErrStoreContract is what a Sessions reports when its store answered an
// operation in a way the Store contract rules out, so the result cannot be
// trusted and is not handed to the caller as a success. A rotation given
// WithSuccessorRole reports it when the store's Supersede succeeded but wrote
// back to the successor a selected role other than the one named
// (Supersession.SuccessorRole): a store that ignores the field. The store has
// written by then, so what it holds is whatever it wrote; the caller is handed
// no successor.
//
// Returned from a rotation, the store has already written: the old record is
// superseded with its grace window open, and a successor that no client holds
// is live. The caller's old identifier therefore becomes reuse once the
// window ends, and the family is revoked, unless WithUnusedSuccessorRecovery
// recovers it while the successor has not been presented.
//
// It is a dependency failure, not a verdict on the session: it
// matches none of ErrNotFound, ErrExpired, ErrReused, ErrRenewalConflict or
// ErrSuccessorAdvanced. The store-conformance suite catches such a store.
var ErrStoreContract = errors.New("session: the session store broke its contract")

// Supersession is one atomic supersession: Store.Supersede marks Old
// superseded by Successor and inserts Successor, provided Old's current
// successor is still the one the caller observed.
type Supersession struct {
	// Old is the identifier of the session being superseded.
	Old string

	// ObservedSuccessor is the SuccessorDigest the caller read on Old before
	// deciding to supersede it. It is nil for a first rotation, when Old has
	// no successor yet. The supersession happens only while Old's stored
	// successor digest still equals it, byte for byte.
	ObservedSuccessor []byte

	// AcceptUntil is the end of Old's grace window, which the store records
	// on Old unchanged.
	AcceptUntil time.Time

	// RetainUntil is the retention deadline: the latest time Old's family
	// could still be live, its FamilyCreatedAt plus the family maximum
	// (WithMaxFamilyLifetime), and never before AcceptUntil or Old's own
	// absolute deadline. The store sets the Session.RetainUntil of every
	// record the supersession supersedes, Old and Old's previous successor,
	// to the later of its stored value and this, never lowering it, and
	// changes neither record's own deadlines. A superseded identifier is so
	// kept, and judged as superseded rather than expired, for as long as any
	// member of its family could be.
	RetainUntil time.Time

	// Successor is the session inserted in Old's place. It is inserted as
	// given, as Create would insert it.
	Successor *Session

	// Now is the time of the supersession, read from the caller's clock. It
	// is Old's SupersededAt, and both the time a previous successor is
	// superseded at and the end of that previous successor's window.
	Now time.Time

	// RequireUnpresentedSuccessor, when set, makes the supersession also
	// conditional on the observed successor never having been presented: one
	// whose FirstPresentedAt is recorded refuses it with ErrSuccessorAdvanced.
	// The Sessions sets it when it recovers an identifier past its window
	// (WithUnusedSuccessorRecovery). It has no effect when ObservedSuccessor
	// is nil.
	RequireUnpresentedSuccessor bool

	// Strict reports that the supersession is a rotation without grace. The
	// store records it on Old as Session.RotatedStrictly, and returns it with
	// Old's other supersession state until Old's RetainUntil passes. It is
	// written on Old alone: neither Old's previous successor nor Successor is
	// marked.
	Strict bool

	// SuccessorRole, when not nil, is the selected role the successor is
	// inserted with, in place of Old's stored one: the store writes
	// *SuccessorRole as the successor's SelectedRole inside the same atomic
	// operation, and the empty role inserts it with none. Old's own stored
	// role is left as it is. When it is nil the successor takes Old's stored
	// role, as Store.Supersede describes. Either way the role the successor
	// was inserted with is written back to Successor.SelectedRole on success.
	// The Sessions sets it for a rotation given WithSuccessorRole.
	SuccessorRole *string
}

// Store persists sessions.
//
// With no store configured a Sessions value uses NewMemoryStore, which does not
// survive a restart: every session issued by the previous process is gone. A
// consumer replaces it with any implementation through WithStore, typically
// one backed by a table, and nothing else about a [Sessions] changes.
//
// Creating and saving are separate operations, and saving never inserts. That
// split is the contract's one demand on an implementation beyond doing what
// each method says: a save that could also insert turns the ordinary
// load-then-save of a live request into a way to bring back a session another
// request has just revoked, and it is the revocation that loses that race. In
// SQL, Create is an INSERT and Save is an UPDATE whose row count of zero is
// ErrNotFound.
//
// Every implementation enforces expiry in Load, so no caller can read a stale
// session.
//
// A Session's Data map belongs to the consumer: an implementation stores and
// returns it byte-for-byte and never reads its entries. Records handed over
// and handed back belong to the caller, so an implementation keeping its own
// copy copies in both directions.
//
// An implementation must be safe for concurrent use.
//
//go:generate mockgen -source=store.go -package=session_test -destination=store_mock_test.go -typed
type Store interface {
	// Create inserts sess. An identifier that is already stored is an error
	// rather than a replacement: overwriting would silently end the session
	// already holding it. It stores sess unmarked (RotatedStrictly false),
	// whatever sess says: only Supersede writes the mark.
	//
	// Every stored session belongs to a family. A session whose FamilyID is
	// the nil family, id.Nil, is refused with an error and nothing is
	// written: sessions with no family would all share it, so a family
	// revocation or a supersession naming it could reach unrelated users'
	// sessions. The Sessions always gives a session a family; a consumer
	// writing to a store directly must too.
	Create(ctx context.Context, sess *Session) error

	// Save updates the stored session with this identifier, whole except for
	// MFAAtFirstFactor and the family, supersession and presentation fields,
	// and reports ErrNotFound when there is no longer one to update. It
	// never inserts.
	//
	// A stored session that was superseded without grace (RotatedStrictly
	// set) is no longer one to update either: Save reports ErrNotFound and
	// writes nothing, whatever the copy handed to it says, because Load
	// reports that record gone. The condition is on the stored record, not
	// on the copy.
	//
	// The family, supersession and presentation fields (FamilyID,
	// FamilyCreatedAt, SupersededAt, AcceptUntil, RetainUntil,
	// RotatedStrictly, SuccessorDigest, FirstPresentedAt) are written by
	// Create, Supersede and MarkPresented only: Save keeps the stored values
	// whatever the session handed to it says, so saving a copy loaded before
	// a concurrent supersession cannot undo it.
	//
	// A stored session that is superseded (SupersededAt set) also keeps its
	// IdleExpiresAt and AbsoluteExpiresAt as stored: a superseded session
	// takes no activity, and a copy loaded before the supersession must
	// change neither its own deadlines nor its retention deadline. This holds
	// for a previous successor superseded by a re-rotation too.
	//
	// AuthenticatedAt is written by Create, as the sign-in's time, and by a
	// supersession's successor, which carries it over or takes the refreshed
	// value: Save keeps the stored value whatever the session handed to it
	// says.
	//
	// PersistentCookie is written by Create (and a rotation's successor) only:
	// Save keeps the stored value whatever the session handed to it says. A SQL
	// store leaves its column out of the UPDATE.
	//
	// MFAAtFirstFactor is written by Create only: Save keeps the stored value
	// whatever the session handed to it says, so no later save can set or
	// clear the marker. A SQL store leaves its column out of the UPDATE.
	//
	// The sign-in state fixed when the sign-in was built (KeyBinding,
	// CSRFToken, ClientIP and UserAgent) is written by Create and by a
	// supersession's successor only: Save keeps the stored values whatever the
	// session handed to it says, so a save can neither unbind a session nor
	// change its token or metadata. A SQL store leaves their columns out of
	// the UPDATE.
	//
	// SelectedRole is written by Create, by a supersession's successor (which
	// takes the superseded record's, see Supersede), and otherwise only by
	// SelectRole: Save keeps the stored
	// value whatever the session handed to it says, so saving a copy loaded
	// before a selection cannot undo it. A SQL store leaves its column out of
	// the UPDATE.
	Save(ctx context.Context, sess *Session) error

	// Load returns the session with this identifier, ErrNotFound when
	// there is none, and ErrExpired when a session that is not
	// superseded is past either deadline.
	//
	// A superseded session is returned with its supersession state
	// (SupersededAt, AcceptUntil, RetainUntil, RotatedStrictly,
	// SuccessorDigest) and its own deadlines as stored, whether or not its
	// grace window or its own deadlines have ended, until its RetainUntil
	// passes; then it is ErrExpired. One with a zero RetainUntil, written
	// before the field existed, is judged by its own deadlines. The Sessions
	// judges the window, and the record's own deadlines inside it, with its
	// own clock. A consumer calling Load directly therefore sees superseded
	// sessions, expired ones included, and must not treat one as live without
	// that judgement.
	Load(ctx context.Context, id string) (*Session, error)

	// RecordActivity writes lastAccessed and idleExpires to the session with
	// this identifier, and nothing else, provided its stored LastAccessedAt is
	// not later than olderThan and it is not superseded. The idle deadline written is
	// the lesser of idleExpires and the stored AbsoluteExpiresAt, so an
	// absolute deadline another request lowered after this one loaded its copy
	// is never outlasted by the idle deadline. A session that is fresher,
	// or superseded, is left unchanged, and that is not an error.
	//
	// It reports ErrNotFound only when there is no session with this
	// identifier, and it never inserts. It never touches any other field, so
	// a change another request saved to the same session in the meantime
	// survives it: a whole-record save in its place would write back the
	// copy this request loaded. In SQL it is one conditional UPDATE of those
	// two columns.
	//
	// Recording activity persists only the last-access time and the idle
	// deadline. A change to any other field is persisted by Save, never by
	// this write.
	RecordActivity(ctx context.Context, id string, lastAccessed, idleExpires, olderThan time.Time) error

	// Supersede performs op as one atomic operation. Three rules refuse it with
	// an error, before anything is written, whatever the observation: a nil
	// op.Successor; a successor with no family (the nil family), as Create
	// refuses such a session; and a RetainUntil before AcceptUntil, since a
	// record cannot be retained for less than its window. A supersession
	// never lowers a retention deadline: each record it supersedes takes the
	// later of its stored RetainUntil and op.RetainUntil. It never changes
	// either deadline, idle or absolute, of any record. Otherwise:
	//
	//   - it marks op.Old superseded at op.Now, with op.AcceptUntil as its
	//     window end, the digest of op.Successor's identifier as its
	//     successor, op.Strict as its RotatedStrictly, and its retention
	//     deadline as above;
	//   - it marks Old's previous successor, if it had one, superseded at
	//     op.Now with a window ending at op.Now, and its retention deadline
	//     as above;
	//   - it inserts op.Successor, unmarked whatever its RotatedStrictly
	//     says, as Create would, except for its SelectedRole: the successor
	//     takes Old's stored selected role as it stands when the supersession
	//     writes, read inside the same atomic operation, whatever
	//     op.Successor's copy says, and Supersede writes that value to
	//     op.Successor.SelectedRole when it succeeds. A selection recorded
	//     after the caller loaded Old is therefore neither lost nor undone by
	//     the renewal (a SQL store reads it from the row it locked). When
	//     op.SuccessorRole is not nil, the successor takes *op.SuccessorRole
	//     instead, the empty role inserting it with none, in the same atomic
	//     operation, and that value is written back to
	//     op.Successor.SelectedRole; Old's own stored role is left as it is.
	//     A store that inserts another role breaks the contract, and the
	//     Sessions fails the rotation with ErrStoreContract.
	//     op.Successor's other library-owned marks, MFAAtFirstFactor and
	//     PersistentCookie, are stored as the caller gives them: only
	//     SelectedRole is taken from the superseded row. Sessions fills
	//     MFAAtFirstFactor from the stored record, not the caller's copy.
	//
	// It writes those records and no other: no earlier superseded session of
	// the family, and no session of another family, so its cost does not
	// grow with the number of earlier renewals.
	//
	// The retention deadline is what lets a renewal that extends the family
	// (see WithSuccessorLifetime) keep detecting reuse: a superseded
	// identifier presented after its own original deadline, while the family
	// is still live, must load as superseded so a [Sessions] judges it as
	// reuse, not read as an ordinary expiry that leaves the family alive. No
	// renewal extends a family past it, so a record superseded earlier never
	// needs rewriting. A superseded session never authenticates past its
	// window, so keeping it grants nothing.
	//
	// It is conditional on op.ObservedSuccessor: it happens only while Old's
	// stored SuccessorDigest equals it byte for byte, nil meaning none. When
	// it does not, Supersede writes nothing and reports
	// ErrRenewalConflict, so concurrent renewals of one session produce
	// exactly one successor. An Old that is not stored, as after its family
	// was revoked, is ErrNotFound, and nothing is inserted.
	//
	// When the observation holds, a non-nil op.ObservedSuccessor must still
	// name a stored successor that is not superseded, and, with
	// op.RequireUnpresentedSuccessor, one never presented. Otherwise
	// Supersede writes nothing and reports ErrSuccessorAdvanced, so a family
	// never holds two live heads. The checks are made in this order: Old
	// missing, then Old's family, then the observation and the rule below
	// for a superseded Old, then the successor.
	//
	// Two rules refuse a supersession whatever it observed. An Old with no
	// family, the nil family, is refused with an error and nothing is written,
	// as DeleteFamily refuses it; Create stores no such session, so this
	// guards only a record written some other way. An Old that is superseded
	// already is superseded again only through its observed successor: with
	// none observed, as for a fresh head, it is ErrRenewalConflict,
	// because a superseded session with no successor was knocked out of its
	// chain by a later supersession, and renewing it would give the family a
	// second live head.
	//
	// The condition must hold across processes, not only within one: a lock
	// held by one instance does not stop another replica. In SQL it is one
	// transaction whose conditional UPDATE of Old decides the outcome, joining
	// a caller's transaction when one is attached.
	Supersede(ctx context.Context, op Supersession) error

	// DeleteFamily removes every session of this family, superseded or not,
	// expired or not, and reports how many went. Sessions of other families,
	// the same user's included, are untouched.
	//
	// The nil family, id.Nil, is refused with an error and nothing is
	// deleted: it names no family, and Create stores no session in it.
	//
	// A durable store repeats the delete until a pass removes nothing, with
	// no bound: a family gains a member only when its current member is
	// superseded, and the delete removes that member, so concurrent work
	// cannot keep refilling it.
	DeleteFamily(ctx context.Context, family id.ID) (int, error)

	// MarkPresented records at as the session's FirstPresentedAt, only when
	// none is recorded and the session is not superseded, in one atomic
	// conditional write: a later call leaves the first time unchanged and is
	// not an error. A session that is not stored is ErrNotFound. A
	// superseded one is ErrSuperseded, and nothing is written, so a
	// supersession racing the mark either happens first and refuses it, or
	// happens after it and sees it. It never inserts and never touches any
	// other field.
	MarkPresented(ctx context.Context, id string, at time.Time) error

	// SuccessorPresented reports whether the current successor of the
	// session with this identifier was used, and writes nothing. The current
	// successor is the session its SuccessorDigest names. It is used when
	// that successor is stored and was presented (FirstPresentedAt set) or
	// has been superseded (SupersededAt set). It is unused when it is stored
	// and neither, when it is no longer stored, and when the session has no
	// successor. A session that is not stored is ErrNotFound.
	//
	// Stored is judged as Load judges it: a record Load would not return is
	// not stored, whether or not it has been swept. That is a record past its
	// RetainUntil, and one with no RetainUntil that is past its own
	// deadlines. The session asked about is then ErrNotFound, and its
	// successor counts as no longer stored.
	//
	// A successor no longer stored counts as unused because an unused
	// successor's own deadlines end close to its predecessor's, so it is
	// usually swept by the time its predecessor has ended; reading that as
	// use would revoke the family of a client that only retried late.
	//
	// The Sessions asks it when, with WithUnusedSuccessorRecovery on, a
	// renewal presents a superseded session past its window and past one of
	// its own deadlines: true is reuse, false is ErrExpired. The read
	// need not be atomic with anything: nothing is written on the false
	// branch, so a presentation landing just after it loses only that one
	// detection.
	SuccessorPresented(ctx context.Context, id string) (bool, error)

	// Delete removes the session with this identifier. Deleting one that is
	// not there is not an error: the caller asked for it to be gone, and it
	// is.
	Delete(ctx context.Context, id string) error

	// DeleteByUser removes every session of this user, expired ones included.
	// The reference is matched exactly as the consumer supplied it.
	//
	// A durable store repeats the delete until a pass removes nothing, at
	// most 64 times; when every pass removed sessions, it stops with an error
	// wrapping ErrDeleteDidNotSettle rather than running until ctx ends.
	DeleteByUser(ctx context.Context, user identity.UserID) error

	// DeleteByUserExcept removes every session of this user except the one with
	// identifier keep and, when keep belongs to a family, that family's current
	// session (the member with no SupersededAt), expired ones included, and
	// reports how many it removed. Each pass decides what it keeps and deletes
	// atomically, and a durable store repeats it until a pass removes nothing,
	// so a successor a racing supersession inserts is judged by this rule
	// too. Every other member of keep's family goes, superseded ones included, so a keep inside its
	// renewal window keeps its live successor and a keep that is the current
	// session ends its predecessors. A supersession racing the call must either
	// be judged by this rule or written after it: a store that reads the
	// family first and deletes after loses a successor committed in between.
	// A keep that names another user's session, or none, is left untouched and
	// does not stop the user's sessions from being removed; an empty keep
	// removes them all.
	//
	// A durable store repeats the delete until a pass removes nothing, at
	// most 64 times; when every pass removed sessions, it stops with an error
	// wrapping ErrDeleteDidNotSettle rather than running until ctx ends.
	DeleteByUserExcept(ctx context.Context, user identity.UserID, keep string) (int, error)

	// CountActiveByUser counts this user's unexpired sessions. Expired ones
	// are excluded whether or not anything has swept them, because a session
	// that will never be served again is not one the user is holding. A
	// superseded session is excluded too, whether or not its grace window has
	// ended: the sign-in it belonged to is counted once, by its current head.
	CountActiveByUser(ctx context.Context, user identity.UserID) (int, error)

	// ListByUser returns this user's live sessions that are not superseded:
	// one per family that still has a live head, judged at now, the time the
	// caller passes, as CountActiveByUser judges liveness. A session past either
	// of its own deadlines at now is left out, and so is every superseded
	// session, whether or not its grace window has ended: a sign-in is listed
	// once, by its current head. The reference is matched exactly as the
	// consumer supplied it, so "Alice" and "alice" are two users, and no other
	// user's session is ever returned. No match is an empty result, not an
	// error.
	//
	// The order is unspecified. The sessions returned belong to the caller,
	// as Load's do. A durable store answers it with one query over its user
	// index, never one per family.
	//
	// A listing needs no sealed field, so a store, and the sealing decorator
	// over it, lists sign-ins without opening the sealed ID token or CSRF
	// token. A store that cannot read a row's listed fields fails the whole
	// call rather than skipping the row, and the manager then answers
	// ErrListUnavailable.
	//
	// A listed session's ID may be empty: a store that keeps only a digest of
	// the identifier cannot return it, and a sign-in is named by its FamilyID.
	//
	// ListByFamily is this contract narrowed to one family.
	ListByUser(ctx context.Context, user identity.UserID, now time.Time) ([]*Session, error)

	// ListByFamily is ListByUser's contract narrowed to one family: this
	// user's sessions of family that are not superseded and are before both of
	// their own deadlines at now, the time the caller passes. The reference is
	// matched exactly as the consumer supplied it, and no other user's session
	// is ever returned, even of the same family. No match is an empty result,
	// not an error, and so is the nil family, which names no family and which
	// the store need not ask anyone about.
	//
	// It is what Sessions.SignInState reads, so a read of one sign-in costs
	// one family's rows instead of all of the user's, and a row of another
	// family that the store cannot read cannot fail it. Apart from that, and
	// from the nil family, which a family read answers with nothing where a
	// listing may list a row stored in it, a family read at now answers the
	// sessions of that family that a listing at now answers, as a sign-in
	// renews, rotates and ends. The conformance suite holds a store to it.
	//
	// As with a listing, the order is unspecified, the sessions returned
	// belong to the caller, an ID may be empty, and no sealed field is opened,
	// so a sealing store answers with its key retired and its sessions carry
	// neither token. A store that cannot read one of the family's rows fails
	// the call rather than skipping the row. A row of another family does not
	// fail it.
	//
	// A store that embeds a concrete store, such as *MemoryStore, and
	// overrides ListByUser inherits the embedded store's ListByFamily, which
	// reads the embedded store and not the override, as for any embedding.
	// Such a store overrides ListByFamily too.
	ListByFamily(ctx context.Context, user identity.UserID, family id.ID, now time.Time) ([]*Session, error)

	// SelectRole writes role as the SelectedRole of the session with this
	// identifier, and nothing else: no deadline, no other field. The empty
	// role clears the selection. It never inserts, so a session that was
	// deleted is not brought back.
	//
	// It writes only to a session that is stored, not superseded and before
	// both of its deadlines, judged by the store's own clock, in one atomic
	// conditional write. Otherwise it writes nothing and reports why: a
	// session that is not stored is ErrNotFound; a superseded one, whether or
	// not its grace window is open, is ErrSuperseded, since its successor, not
	// it, carries the family on; and an expired one is ErrExpired.
	//
	// The store does not interpret role: it stores the name and returns it
	// unchanged. Whether the user holds a grant of that name is for the
	// caller to judge, before it records the choice and again whenever it
	// acts on it. A durable store may refuse text it cannot hold unchanged,
	// with an error that does not quote it.
	//
	// Save keeps the role SelectRole recorded, and a supersession's successor
	// takes it (see Save and Supersede), so a store that overrides one of
	// them overrides the others to match.
	//
	// A store that reports success without changing the role keeps the old
	// one while the caller reports the switch as done, so the session goes on
	// acting under the role it had. The role cases of RunSessionStoreSuite in
	// package storetest (for instance "SelectRole") fail on such a store.
	SelectRole(ctx context.Context, id string, role string) error

	// DeleteExpired removes every expired session and reports how many went:
	// one that is not superseded once either of its deadlines has passed, and
	// a superseded one once its RetainUntil has passed, whatever its own
	// deadlines say, or, with a zero RetainUntil, once one of its own
	// deadlines has.
	DeleteExpired(ctx context.Context) (int, error)

	// DeleteByExternalSession removes the sessions matching both issuer and
	// the provider's own session identifier, and reports how many went.
	//
	// An empty issuer, or an empty sessionID, matches nothing and is not an
	// error. An empty issuer that matched everything would let one provider's
	// logout end sessions established at another, and an empty session
	// identifier would match every session that provider issued without one.
	//
	// A durable store repeats the delete until a pass removes nothing, at
	// most 64 times; when every pass removed sessions, it stops with an error
	// wrapping ErrDeleteDidNotSettle rather than running until ctx ends.
	DeleteByExternalSession(ctx context.Context, issuer, sessionID string) (int, error)

	// DeleteByUserAndExternalIssuer removes this user's sessions from this
	// issuer, and reports how many went. An empty issuer matches nothing and
	// is not an error, so a caller with no issuer to hand cannot end that
	// user's password sessions by accident.
	//
	// A durable store repeats the delete until a pass removes nothing, at
	// most 64 times; when every pass removed sessions, it stops with an error
	// wrapping ErrDeleteDidNotSettle rather than running until ctx ends.
	DeleteByUserAndExternalIssuer(ctx context.Context, user identity.UserID, issuer string) (int, error)
}

// storeFailed returns a store's failure with fixed text in place of the
// store's own, which may quote values the library never handed it. The
// store's error stays reachable through errors.Is and errors.As, so a caller
// matching it, or a sentinel it wraps, still does.
//
// A sentinel of this package that the store returned bare — ErrNotFound,
// ErrExpired, ErrUnreadable, ErrRenewalConflict,
// ErrSuccessorAdvanced or ErrSuperseded — carries no store text and
// comes back as itself, so nothing that matches on it changes. The sentinels
// are not passed to diag.Wrap as kinds: a fault matches its kinds, and every other
// store failure would then read as a missing or expired session.
func storeFailed(err error, text string) error {
	//nolint:errorlint // identity: only a bare sentinel is known to carry no store text
	if err == ErrNotFound || err == ErrExpired || err == ErrUnreadable ||
		err == ErrRenewalConflict || err == ErrSuccessorAdvanced || err == ErrSuperseded {
		return err
	}

	return diag.Wrap(err, text)
}

// sessionDigest is the digest a store keeps of a session identifier in place
// of the identifier itself: its SHA-256. A superseded session's
// SuccessorDigest is this digest of its successor's identifier. It is the same
// digest the durable stores key their rows by, which a test pins, so a
// successor digest means the same thing whichever store wrote it.
func sessionDigest(id string) []byte {
	sum := sha256.Sum256([]byte(id))

	return sum[:]
}

// ExpiryTask returns the task that deletes the expired sessions held by store, through
// the store's own DeleteExpired.
//
// The task is named "sessions". It sets no Interval, because only the
// deployment knows its cadence, and it accepts no cutoff: what counts as
// expired is the store's own rule, judged by the store's own clock. It never
// deletes a session that is still live.
func ExpiryTask(store Store) expiry.Task {
	return expiry.Task{Name: "sessions", Run: store.DeleteExpired}
}
