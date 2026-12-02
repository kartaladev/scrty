package pgschema

// The username reservation statements, shared by sqlstore and pgxstore. A
// reservation keeps a username an administrative rename released from every
// user but the one who released it, while it is live: while its
// reserved_until is after the store's clock, which the store passes as a
// parameter. A reservation is checked and taken back ignoring case, as
// lower() compares usernames, the comparison of the users table's folded
// unique index; it is recorded under the username exactly as released, so
// rows for two case variants may coexist, and each still refuses every
// variant.
const (
	// UsernameReserved reports whether a live reservation keeps the username
	// $1 from user $3: a reservation of $1, compared ignoring case (served by
	// the index scrty_username_reservations_folded), whose
	// reserved_until is after $2 (the store's clock), and that user $3 did not
	// release. A NULL $3 excludes nobody, as provisioning a user who has no
	// id yet needs. Run it holding the lock IdentifierLockKeys gives $1, the
	// lock every rename takes for the username it releases, so the check and
	// the write that follows it cannot interleave with that rename.
	UsernameReserved = `SELECT EXISTS (SELECT 1 FROM scrty_username_reservations
WHERE lower(username) = lower($1) AND reserved_until > $2 AND released_by IS DISTINCT FROM $3::uuid)`

	// ReserveUsername records the username $1 as released by user $2 and
	// reserved until $3, in the rename's transaction. It replaces a
	// reservation of $1 that has ended by $4 (the store's clock), or that $2
	// itself released. A live reservation another user released is kept as
	// it is: it can exist only when stores judging liveness by different
	// clocks let $2 take the name, and it still keeps the name from everyone
	// but its own releaser.
	ReserveUsername = `INSERT INTO scrty_username_reservations (username, released_by, reserved_until)
VALUES ($1, $2, $3)
ON CONFLICT (username) DO UPDATE SET released_by = EXCLUDED.released_by, reserved_until = EXCLUDED.reserved_until
WHERE scrty_username_reservations.reserved_until <= $4
   OR scrty_username_reservations.released_by = EXCLUDED.released_by`

	// TakeBackUsername deletes every reservation of a username equal to $1
	// ignoring case that user $2 released, live or ended, in the transaction
	// of a rename that gives
	// $2 that username again: the releaser has taken it back, and the
	// reservation must not outlive that, or it would keep the name from
	// everyone once $2 renames away again without a release. A reservation
	// another user released is left as it is. Run it holding the lock
	// IdentifierLockKeys gives $1, as the rename does.
	TakeBackUsername = `DELETE FROM scrty_username_reservations WHERE lower(username) = lower($1) AND released_by = $2`

	// PurgeUsernameReservations deletes every reservation whose
	// reserved_until is at or before $1: the reservations that have ended by
	// then, which refuse nothing whether or not they are deleted.
	PurgeUsernameReservations = `DELETE FROM scrty_username_reservations WHERE reserved_until <= $1`
)
