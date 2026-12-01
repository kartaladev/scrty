-- +goose Up
-- Adds the optimistic-concurrency version to groups and organizations, and the two indexes
-- the administrative reference checks read. Every existing row takes version 1; a constant
-- default is a metadata-only change on PostgreSQL 15 and later, so no row is rewritten.
-- Like the baseline, it declares no constraint on another table: tables name each other by value.
--
-- scrty_users_organization_live is built inside this migration's transaction, which blocks
-- writes to scrty_users while it builds: CREATE INDEX CONCURRENTLY cannot run in a
-- transaction block. A large deployment applies the migration in a maintenance window.
--
-- lock_timeout bounds the wait for the ACCESS EXCLUSIVE lock the ALTER TABLE statements
-- take, and for the lock each index build takes: a long transaction on a table fails the
-- migration within the bound instead of queueing every query behind it.
SET LOCAL lock_timeout = '5s';

ALTER TABLE scrty_groups ADD COLUMN version bigint NOT NULL DEFAULT 1;
ALTER TABLE scrty_organizations ADD COLUMN version bigint NOT NULL DEFAULT 1;

-- Serves the check that no organization still names a group before the group is deleted.
CREATE INDEX scrty_organizations_group_id ON scrty_organizations (group_id);
-- Serves the check that no live user still names an organization before it is deleted.
CREATE INDEX scrty_users_organization_live ON scrty_users (organization_id) WHERE deleted_at IS NULL;

-- +goose Down
-- Removes what Up added, in reverse order, with the version of every group and organization.
-- IF EXISTS, so a rollback still completes after an object was dropped by hand, and a second
-- rollback is a no-op. lock_timeout bounds the wait for the ACCESS EXCLUSIVE lock each
-- statement takes, so a long transaction on a table fails the rollback within the bound
-- instead of queueing every query behind it. No row is deleted or changed.
SET LOCAL lock_timeout = '5s';

DROP INDEX IF EXISTS scrty_users_organization_live;
DROP INDEX IF EXISTS scrty_organizations_group_id;
ALTER TABLE scrty_organizations DROP COLUMN IF EXISTS version;
ALTER TABLE scrty_groups DROP COLUMN IF EXISTS version;
