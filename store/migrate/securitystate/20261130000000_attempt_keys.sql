-- +goose Up
-- Moves every key of the login-attempt window and the failure-streak table into the
-- identifier namespace: a key becomes 'name:' || key, and nothing else in a row changes,
-- so an unknown identifier keeps its counts and its hold under its new key. The lockout
-- keys the state of an existing account by its user identifier ('user:' || id) from now
-- on, so state recorded under an account's username is no longer applied to that account.
--
-- No key carries the prefix before this migration, so the rewrite cannot collide with the
-- unique streak key.
--
-- lock_timeout bounds the wait for the ROW EXCLUSIVE lock each UPDATE takes, so a
-- long transaction holding a conflicting lock fails the migration within the bound
-- instead of queueing every query behind it. The migration runs in one transaction, so a
-- failure leaves both tables as they were.
SET LOCAL lock_timeout = '5s';

UPDATE scrty_login_attempts SET username = 'name:' || username;
UPDATE scrty_login_failure_streaks SET username = 'name:' || username;

-- +goose Down
-- Removes the rows keyed by an account ('user:' prefix), which the previous version cannot
-- read, then strips the prefix from the rest. lock_timeout bounds each statement's wait, as
-- in Up. A table already gone is skipped, as the other Down sections skip a missing relation.
SET LOCAL lock_timeout = '5s';

-- One statement per line, so each is a single statement for goose without StatementBegin.
DO $$ BEGIN IF to_regclass('scrty_login_attempts') IS NOT NULL THEN DELETE FROM scrty_login_attempts WHERE left(username, 5) = 'user:'; UPDATE scrty_login_attempts SET username = substr(username, 6) WHERE left(username, 5) = 'name:'; END IF; END $$;
DO $$ BEGIN IF to_regclass('scrty_login_failure_streaks') IS NOT NULL THEN DELETE FROM scrty_login_failure_streaks WHERE left(username, 5) = 'user:'; UPDATE scrty_login_failure_streaks SET username = substr(username, 6) WHERE left(username, 5) = 'name:'; END IF; END $$;
