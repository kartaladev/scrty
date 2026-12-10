package pgschema

// Consecutive-failure streak statements: one row per identifier in
// scrty_login_failure_streaks.
const (
	// StreakAdd adds one failure to username $2's streak: $1 id for a new
	// row, $2 username, $3 at, $4 since (the inactivity cutoff, inclusive),
	// $5 limit, $6 retain_until. It returns failures, newest_failure_at, held_at and set_hold,
	// one row, or no row when another writer created the streak after this
	// statement's snapshot was taken; the caller then runs it again.
	//
	// An existing streak is advanced by one UPDATE whose input is the row
	// locked FOR UPDATE in prev. The lock is taken before the UPDATE touches
	// the row and, under READ COMMITTED, on its newest committed version, so
	// prev.held_at is the hold exactly as it stood before this write, and
	// set_hold (the hold was NULL before and is set after) is true for exactly
	// one write, however many race. A plain RETURNING sees only the new row,
	// which cannot tell "this write set the hold" from "an earlier write did",
	// nor, when a cap was lowered, from the count alone.
	//
	// The UPDATE restarts a streak not held whose newest failure is at or
	// before $4 at {1, $3}; otherwise it adds one and keeps the later of the
	// stored newest failure and $3. It sets held_at to $3 when the streak was
	// not held and its new count is $5 or more, and never moves a set one.
	// It keeps the later of the stored retain_until and $6, so an add never
	// shortens the retention another policy gave the streak.
	//
	// When prev found no row, the INSERT creates the streak at one. It does
	// nothing on a conflict with a row inserted since the snapshot, and the
	// statement then returns no row.
	StreakAdd = `WITH prev AS (
    SELECT id, held_at FROM scrty_login_failure_streaks WHERE username = $2::text FOR UPDATE
), advanced AS (
    UPDATE scrty_login_failure_streaks AS s SET
        failures = CASE WHEN s.held_at IS NULL AND s.newest_failure_at <= $4::timestamptz
                        THEN 1 ELSE s.failures + 1 END,
        newest_failure_at = CASE WHEN s.held_at IS NULL AND s.newest_failure_at <= $4::timestamptz
                                 THEN $3::timestamptz
                                 ELSE GREATEST(s.newest_failure_at, $3::timestamptz) END,
        held_at = CASE
            WHEN s.held_at IS NOT NULL THEN s.held_at
            WHEN (CASE WHEN s.newest_failure_at <= $4::timestamptz THEN 1 ELSE s.failures + 1 END) >= $5::integer
                THEN $3::timestamptz
            END,
        retain_until = GREATEST(s.retain_until, $6::timestamptz)
    FROM prev
    WHERE s.id = prev.id
    RETURNING s.failures, s.newest_failure_at, s.held_at,
              prev.held_at IS NULL AND s.held_at IS NOT NULL AS set_hold
), created AS (
    INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at, held_at, retain_until)
    SELECT $1::uuid, $2::text, 1, $3::timestamptz,
           CASE WHEN 1 >= $5::integer THEN $3::timestamptz END, $6::timestamptz
    WHERE NOT EXISTS (SELECT 1 FROM prev)
    ON CONFLICT (username) DO NOTHING
    RETURNING failures, newest_failure_at, held_at, held_at IS NOT NULL AS set_hold
)
SELECT failures, newest_failure_at, held_at, set_hold FROM advanced
UNION ALL
SELECT failures, newest_failure_at, held_at, set_hold FROM created`

	// StreakRead reads username $1's streak as of cutoff $2: a streak not
	// held whose newest failure is at or before $2 is no row, as is no streak.
	StreakRead = `SELECT failures, newest_failure_at, held_at FROM scrty_login_failure_streaks
WHERE username = $1 AND (held_at IS NOT NULL OR newest_failure_at > $2)`

	// AttemptAndStreakDeleteByUsername clears username $1's failures and its
	// streak, hold included, in one statement, so no reader sees one cleared
	// without the other.
	AttemptAndStreakDeleteByUsername = `WITH attempts AS (DELETE FROM scrty_login_attempts WHERE username = $1)
DELETE FROM scrty_login_failure_streaks WHERE username = $1`

	// StreakDeleteExpired removes every streak not held whose retain_until is
	// at or before $1, the purge's now.
	StreakDeleteExpired = `DELETE FROM scrty_login_failure_streaks WHERE held_at IS NULL AND retain_until <= $1`

	// StreakAddMaxRuns is the safety bound on how many times a store runs
	// StreakAdd for one failure. A run that returns no row means another writer
	// committed a create or a delete of the streak since this run's snapshot, so
	// the loop only continues while the system advances; the bound exists to end
	// a pathological storm, not to ration retries. The caller's context ends the
	// loop sooner.
	StreakAddMaxRuns = 64
)

// Login-attempt statements: one row per failure, keyed by a generated id.
const (
	// AttemptInsert records one failure: $1 id, $2 username, $3 attempted_at,
	// $4 retain_until. It returns the row's id.
	AttemptInsert = `INSERT INTO scrty_login_attempts (id, username, attempted_at, retain_until)
VALUES ($1, $2, $3, $4) RETURNING id`

	// AttemptRecordPair records one failure under each of two attempt keys in
	// one statement, so both rows commit or neither does: $1 id of the key's
	// row, $2 id of the typed identifier's row, $3 key, $4 typed, $5
	// attempted_at, $6 retain_until. When $4 equals $3 byte for byte (compared
	// under the "C" collation, whatever the database's) only the key's row is
	// written. It touches no streak. It returns the ids of the rows written. A
	// store runs it only when PostgreSQL can hold both texts; when it cannot
	// hold $4, the store writes the key alone with AttemptInsert, since the key
	// the lockout judges is never dropped for the typed identifier's sake.
	AttemptRecordPair = `INSERT INTO scrty_login_attempts (id, username, attempted_at, retain_until)
SELECT $1::uuid, $3::text, $5::timestamptz, $6::timestamptz
UNION ALL
SELECT $2::uuid, $4::text, $5::timestamptz, $6::timestamptz WHERE $4::text COLLATE "C" <> $3::text COLLATE "C"
RETURNING id`

	// AttemptCountSince counts username $1's failures strictly after $2.
	AttemptCountSince = `SELECT count(*) FROM scrty_login_attempts WHERE username = $1 AND attempted_at > $2`

	// AttemptDeleteExpired removes every failure whose retain_until is at or
	// before $1, the purge's now.
	AttemptDeleteExpired = `DELETE FROM scrty_login_attempts WHERE retain_until <= $1`

	// AttemptChargeLock takes the per-key lock a charge holds for its
	// transaction: an advisory lock on key $1, in the class the 'scrty.attempt:'
	// prefix names, released when the transaction ends. Every charge of one key,
	// through any store instance on the database, waits for the one before it.
	AttemptChargeLock = `SELECT pg_advisory_xact_lock(hashtextextended('scrty.attempt:' || $1::text, 0))`

	// AttemptWindow reads username $1's failures strictly after $2: how many,
	// and the newest of them, NULL when there are none.
	AttemptWindow = `SELECT count(*), max(attempted_at) FROM scrty_login_attempts
WHERE username = $1 AND attempted_at > $2`

	// AttemptDeleteByIDs deletes the failures whose ids are in the
	// comma-separated list $1, the rows one charge wrote.
	AttemptDeleteByIDs = `DELETE FROM scrty_login_attempts WHERE id = ANY(string_to_array($1::text, ',')::uuid[])`
)
