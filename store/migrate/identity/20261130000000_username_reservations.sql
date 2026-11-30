-- +goose Up
-- Usernames an administrative rename released and keeps from every other user until
-- reserved_until: one reservation per username, compared exactly, as usernames are.
-- released_by is the renamed user, who alone may take the name back. Like every identity
-- table it names users by value and declares no constraint on another table: a
-- reservation of a user since deleted stands until it ends.
--
-- A reservation is live while reserved_until is after the store's clock; an ended one
-- refuses nothing, whether or not it has been purged. The index on reserved_until serves
-- the purge of ended reservations.
--
-- A new, empty table: creating it rewrites and reads no other table. lock_timeout bounds
-- any lock wait, so a long transaction fails the migration within the bound instead of
-- queueing behind it. The migration runs in one transaction, so a failure leaves nothing.
SET LOCAL lock_timeout = '5s';

CREATE TABLE scrty_username_reservations (
    username       text PRIMARY KEY,
    released_by    uuid NOT NULL,
    reserved_until timestamptz NOT NULL
);
CREATE INDEX scrty_username_reservations_reserved_until ON scrty_username_reservations (reserved_until);

-- +goose Down
-- Drops exactly the table Up created, with every reservation in it, and nothing else.
-- IF EXISTS, so a rollback still completes after the table was dropped by hand.
-- lock_timeout bounds the wait for the ACCESS EXCLUSIVE lock the DROP takes, as in the
-- baseline.
SET LOCAL lock_timeout = '5s';

DROP TABLE IF EXISTS scrty_username_reservations;
