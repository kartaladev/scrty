-- +goose Up
-- Adds the time a user's email last changed by more than letter case, which an
-- administrator-triggered password reset reads to hold back a recovery that
-- follows an email edit. The column is nullable with no default: NULL means no
-- change is recorded, which every existing user and every created user reads
-- as, so adding it is a metadata-only change on PostgreSQL and rewrites no row.
-- Like the baseline, it declares no constraint on another table.
--
-- lock_timeout bounds the wait for the ACCESS EXCLUSIVE lock the ALTER TABLE
-- takes: a long transaction on the table fails the migration within the bound
-- instead of queueing every query behind it.
SET LOCAL lock_timeout = '5s';

ALTER TABLE scrty_users ADD COLUMN email_changed_at timestamptz NULL;

-- +goose Down
-- Removes the column Up added, with every time it recorded. IF EXISTS, so a
-- rollback still completes after the column was dropped by hand, and a second
-- rollback is a no-op. lock_timeout bounds the wait for the ACCESS EXCLUSIVE
-- lock, so a long transaction on the table fails the rollback within the bound
-- instead of queueing every query behind it. No other column or row changes.
SET LOCAL lock_timeout = '5s';

ALTER TABLE scrty_users DROP COLUMN IF EXISTS email_changed_at;
