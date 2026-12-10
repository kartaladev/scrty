-- +goose Up
-- Adds the handoff binding and the per-row login-attempt retention.
--
-- scrty_oidc_handoffs.binding_kind and binding_digest are NULL for a row stored
-- before this migration: it is unbound and refused at redemption, and such a
-- code lives 60 s at most.
--
-- scrty_oidc_flows.handoff_challenge is the handoff challenge a login started
-- with, for a code bound to a verifier. It is NULL for a flow begun without one,
-- and for one begun before this migration, which completes cookie-bound.
--
-- retain_until on scrty_login_attempts and scrty_login_failure_streaks is the
-- instant a purge may delete the row. Existing rows are back-filled from the
-- longest default window (24 h): an attempt from its attempted_at, a streak from
-- its newest_failure_at. The column defaults to now() + 24 h for writers that predate
-- it (replicas of the previous release during a rolling deploy); this library's own
-- writers always set it.
--
-- lock_timeout bounds the wait for the ACCESS EXCLUSIVE lock each ALTER takes, so a
-- long transaction on a table fails the migration within the bound instead of
-- queueing every query behind it.
SET LOCAL lock_timeout = '5s';

ALTER TABLE scrty_oidc_handoffs ADD COLUMN binding_kind text NULL, ADD COLUMN binding_digest bytea NULL;
ALTER TABLE scrty_oidc_flows ADD COLUMN handoff_challenge text NULL;

ALTER TABLE scrty_login_attempts ADD COLUMN retain_until timestamptz NULL;
UPDATE scrty_login_attempts SET retain_until = attempted_at + interval '24 hours';
ALTER TABLE scrty_login_attempts ALTER COLUMN retain_until SET DEFAULT now() + interval '24 hours', ALTER COLUMN retain_until SET NOT NULL;

ALTER TABLE scrty_login_failure_streaks ADD COLUMN retain_until timestamptz NULL;
UPDATE scrty_login_failure_streaks SET retain_until = newest_failure_at + interval '24 hours';
ALTER TABLE scrty_login_failure_streaks ALTER COLUMN retain_until SET DEFAULT now() + interval '24 hours', ALTER COLUMN retain_until SET NOT NULL;

-- The purge deletes by retain_until alone.
CREATE INDEX scrty_login_attempts_retain_until_idx ON scrty_login_attempts (retain_until);

-- +goose Down
-- Drops exactly what Up added. IF EXISTS, so a rollback still completes after
-- one of them, or its table, was dropped by hand. Each statement is one line.
SET LOCAL lock_timeout = '5s';

DROP INDEX IF EXISTS scrty_login_attempts_retain_until_idx;
ALTER TABLE IF EXISTS scrty_login_failure_streaks DROP COLUMN IF EXISTS retain_until;
ALTER TABLE IF EXISTS scrty_login_attempts DROP COLUMN IF EXISTS retain_until;
ALTER TABLE IF EXISTS scrty_oidc_flows DROP COLUMN IF EXISTS handoff_challenge;
ALTER TABLE IF EXISTS scrty_oidc_handoffs DROP COLUMN IF EXISTS binding_digest, DROP COLUMN IF EXISTS binding_kind;
