// Package sqlstore keeps scrty's security state in PostgreSQL through
// database/sql: sessions, one-time tokens, login attempts, signing keys, MFA
// enrolments, API keys, and OIDC links, flows and handoffs. It also keeps the
// OIDC provider's state: parked requests, codes, consents, grants, access
// tokens, assertion identifiers, browser sessions, clients and refresh-token
// lineages, the last in a table of their own that no session store reads.
// IdentityStore keeps the identity records beside them: users, their role
// grants, organizations, groups and role privileges. Each store implements the
// contract its owning package defines, and runs against the tables the
// migrate package creates: the security-state stores against
// migrate.SecurityState, the identity store against migrate.Identity.
//
// The package depends on the standard library and scrty's core packages only.
// It brings no driver: the consumer opens the *sql.DB with the PostgreSQL
// driver of their choice. A consumer who works with pgx or gorm directly uses
// those adapter modules instead, which store the same records in the same
// tables.
//
// # Construction
//
// Every constructor takes the *sql.DB and options, and returns the store or an
// error wrapping ErrConfig for a wiring mistake: a nil handle, a nil option, a
// nil option value, or an option the store does not honour. Every store
// honours WithTxResolver; WithIDGenerator, WithClock and WithResealOnRead each
// name the stores that honour them, and any other store refuses them rather
// than ignoring them. The error names the first mistake, never a value.
//
// A store whose table holds sealed columns (signing keys, MFA enrolments, and
// sessions, whose provider ID token is sealed) also requires a seal.Cipher and
// refuses a nil one; there is no unsealed mode. No constructor touches the
// database.
//
// # Transactions
//
// Each operation runs on one handle, resolved in this order:
//
//  1. with WithTxResolver configured, the transaction the resolver reports;
//  2. otherwise, the transaction attached to the context with WithTx;
//  3. otherwise, the *sql.DB the store was constructed with.
//
// A configured resolver replaces the context lookup: when it reports no
// transaction, the store uses its *sql.DB even if one was attached with
// WithTx. When it reports a transaction with a nil handle, the operation runs
// no statement and fails with ErrNilTransaction. A transaction attached
// through another backend's adapter is never seen here. The stores never
// commit or roll back a transaction they did not open; the identity store
// rolls back only to a savepoint of its own, as below.
//
// Isolation: every transaction a store begins for itself is begun at READ
// COMMITTED, the isolation carried in its BEGIN, and AddStreakFailure and the limiter's
// record each run in a READ COMMITTED transaction of their own, so
// the stores' guarantees hold whatever default_transaction_isolation the
// database or the role sets. Inside a caller's transaction,
// RecoveryCodeStore.ReplaceSet, AttemptStore.AddStreakFailure,
// OneTimeStore.InsertWithin, PasskeyCredentialStore.InsertWithin,
// IdentityStore.DeleteGroup and IdentityStore.DeleteOrganization refuse an
// isolation stronger than READ COMMITTED with ErrIsolationTooStrong, leaving
// the transaction usable; every other operation joins it at any isolation.
// The driver must implement driver.ConnBeginTx to begin at a chosen isolation,
// as the PostgreSQL drivers (pgx's stdlib, lib/pq) do; one that does not fails
// every transaction a store begins for itself.
//
// Refusals — an already-consumed token, a duplicate link, a replayed time step
// — are reported without a failed statement, so they leave a caller's
// transaction usable. The limit, for the security-state stores: any statement
// they run inside a caller's transaction that fails for an unexpected reason
// aborts that transaction, as PostgreSQL defines, a read (for example one
// cancelled by a statement timeout) as much as a write. Refusals never do.
//
// IdentityStore.InAuditedTx (admin.AuditInTx) runs a function in one READ
// COMMITTED transaction every store call made with its context joins: it
// commits when the function succeeds and rolls back when it fails or panics.
// Inside a caller's transaction it joins it under a savepoint instead, and with
// a TxResolver that reports none it refuses (ErrNoAuditTransaction) rather
// than run outside a transaction.
//
// The identity store's writes differ: inside a caller's transaction,
// IdentityStore.Provision, IdentityStore.Update and
// IdentityStore.RetirePassword run under a savepoint of their own, and roll
// back to it when they fail, so a failed provision, update or retire undoes
// only its own writes and leaves the caller's transaction usable, with the
// caller's earlier work intact. Outside one, each runs in a transaction of its
// own. The identity store's reads follow the
// limit above. GrantStore.EndSignIns, GrantStore.RevokeByUser and
// GrantStore.RevokeByUserAndClient behave the same way as those writes, and
// take the grants they write in one order, as GrantStore says, with the limit
// it states for a caller's transaction.
//
// # Errors
//
// Refusals return the owning package's sentinels. Database failures are
// returned wrapped with the name of the operation, and are never reported as a
// refusal or as absence. Error text never contains stored values, secrets or
// user references. The security-state stores keep the driver's error in the
// chain. The identity store does not: its tables hold usernames and password
// hashes, which a driver error's detail fields can carry, so it returns text of
// its own naming the operation and the SQLSTATE, with the context and
// database/sql sentinels the driver's error matched, and leaves the driver's
// error value and message out.
package sqlstore
