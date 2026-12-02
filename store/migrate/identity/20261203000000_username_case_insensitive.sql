-- +goose Up
-- Makes usernames unique ignoring letter case, over every user, deleted users included, and
-- lets reservations be looked up ignoring case. The baseline's byte-exact UNIQUE (username)
-- and its scrty_users_username_lower list index stay as they are. Case is folded by lower(),
-- so it follows the database's ctype: under C or POSIX only ASCII letters fold.
--
-- Usernames already equal ignoring case stop the migration. It renames, deletes and rewrites
-- nothing: the refusal names at most the first 100 users involved, by identifier and in
-- identifier order, with the total count, and never a username. Rename those users so their
-- usernames no longer collide, then apply the migration again.
--
-- scrty_users is held in SHARE mode from before the collision check until the migration
-- commits, so no writer can add a case variant between the check and the unique index build;
-- writes to scrty_users wait for the whole migration. CREATE INDEX CONCURRENTLY cannot run in
-- a transaction block, so a large deployment applies the migration in a maintenance window.
--
-- lock_timeout bounds the wait for each lock the migration takes, so a long transaction on a
-- table fails the migration within the bound instead of queueing every query behind it.
SET LOCAL lock_timeout = '5s';

LOCK TABLE scrty_users IN SHARE MODE;

-- +goose StatementBegin
DO $$
DECLARE
    colliding bigint;
    named     text;
BEGIN
    SELECT count(*), string_agg(id::text, ', ' ORDER BY id) FILTER (WHERE ord <= 100)
      INTO colliding, named
      FROM (SELECT id, row_number() OVER (ORDER BY id) AS ord
              FROM (SELECT id, count(*) OVER (PARTITION BY lower(username)) AS sharing
                      FROM scrty_users) AS folded
             WHERE sharing > 1) AS involved;

    IF colliding > 0 THEN
        RAISE EXCEPTION USING
            ERRCODE = 'unique_violation',
            MESSAGE = format(
                'scrty: %s users have usernames that differ only in letter case; resolve them before this migration: users %s%s',
                colliding, named, CASE WHEN colliding > 100 THEN ', ... (first 100)' ELSE '' END);
    END IF;
END
$$;
-- +goose StatementEnd

-- Serves the reservation check, which compares lower(username). Not unique: reservation rows
-- written before this migration may hold case variants of one name, and the check is EXISTS.
CREATE INDEX scrty_username_reservations_folded ON scrty_username_reservations (lower(username));
-- No two users, deleted ones included, share a username ignoring case.
CREATE UNIQUE INDEX scrty_users_username_folded ON scrty_users (lower(username));

-- +goose Down
-- Removes the two indexes Up added, in reverse order. The baseline's indexes are never
-- touched. IF EXISTS, so a rollback still completes after an index was dropped by hand, and a
-- second rollback is a no-op. lock_timeout bounds the wait for the ACCESS EXCLUSIVE lock each
-- DROP INDEX takes. No row is deleted or changed.
SET LOCAL lock_timeout = '5s';

DROP INDEX IF EXISTS scrty_users_username_folded;
DROP INDEX IF EXISTS scrty_username_reservations_folded;
