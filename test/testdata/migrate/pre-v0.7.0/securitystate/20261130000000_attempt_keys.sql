-- +goose Up
-- Moves every key of the login-attempt window and the failure-streak table into the
-- identifier namespace: a key becomes 'name:' || key, and nothing else in a row changes,
-- so an unknown identifier keeps its counts and its hold under its new key. The lockout
-- keys the state of an existing account by its user identifier ('user:' || id) from now
-- on, so state recorded under an account's username is no longer applied to that account.
--
-- An identifier may itself begin with 'name:', so a streak 'x' can sit beside a streak
-- 'name:x', and one statement over the whole table could meet the unique streak key,
-- depending on row order. The streak table is therefore rewritten row by row, longest key
-- first: each key's new value is longer than every key still to come, so it is free when it
-- is written. The attempts table has no unique key and is rewritten in one statement.
--
-- lock_timeout bounds the wait for the ROW EXCLUSIVE lock each UPDATE takes, so a
-- long transaction holding a conflicting lock fails the migration within the bound
-- instead of queueing every query behind it. The migration runs in one transaction, so a
-- failure leaves both tables as they were.
SET LOCAL lock_timeout = '5s';

-- One statement per line, so each is a single statement for goose without StatementBegin.
UPDATE scrty_login_attempts SET username = 'name:' || username;
DO $$ DECLARE r record; BEGIN FOR r IN SELECT id FROM scrty_login_failure_streaks ORDER BY octet_length(username) DESC LOOP UPDATE scrty_login_failure_streaks SET username = 'name:' || username WHERE id = r.id; END LOOP; END $$;

-- +goose Down
-- Removes the rows keyed by an account ('user:' prefix), which the previous version cannot
-- read, then strips the prefix from the rest. An older version running beside this one during
-- a rollout may have written a streak under the bare key of a prefixed one; before the prefix
-- is stripped, each such pair is merged into the bare row (the larger failure count, the newer
-- failure, the later hold, a hold kept when only one row has it) and the prefixed row is
-- deleted. Only an unprefixed key is a twin: a key that is itself 'name:' prefixed belongs to
-- another identifier. The strip then runs row by row, shortest key first, so each stripped key
-- is free when it is written and the unique key is never met. The attempts table has no unique
-- key. lock_timeout bounds each statement's wait, as in Up. A table already gone is skipped, as the other Down sections skip a missing relation.
SET LOCAL lock_timeout = '5s';

-- One statement per line, so each is a single statement for goose without StatementBegin.
DO $$ BEGIN IF to_regclass('scrty_login_attempts') IS NOT NULL THEN DELETE FROM scrty_login_attempts WHERE left(username, 5) = 'user:'; UPDATE scrty_login_attempts SET username = substr(username, 6) WHERE left(username, 5) = 'name:'; END IF; END $$;
DO $$ DECLARE r record; BEGIN IF to_regclass('scrty_login_failure_streaks') IS NOT NULL THEN DELETE FROM scrty_login_failure_streaks WHERE left(username, 5) = 'user:'; UPDATE scrty_login_failure_streaks b SET failures = greatest(b.failures, n.failures), newest_failure_at = greatest(b.newest_failure_at, n.newest_failure_at), held_at = greatest(b.held_at, n.held_at) FROM scrty_login_failure_streaks n WHERE left(n.username, 5) = 'name:' AND b.username = substr(n.username, 6) AND left(b.username, 5) <> 'name:'; DELETE FROM scrty_login_failure_streaks n USING scrty_login_failure_streaks b WHERE left(n.username, 5) = 'name:' AND b.username = substr(n.username, 6) AND left(b.username, 5) <> 'name:'; FOR r IN SELECT id FROM scrty_login_failure_streaks WHERE left(username, 5) = 'name:' ORDER BY octet_length(username) ASC LOOP UPDATE scrty_login_failure_streaks SET username = substr(username, 6) WHERE id = r.id; END LOOP; END IF; END $$;
