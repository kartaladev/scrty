// Package gormstore provides scrty's security-state stores, and its optional
// identity store (IdentityStore), over gorm (*gorm.DB) with its PostgreSQL
// driver. Each store joins a transaction attached with WithTx, or one
// supplied by WithTxResolver, and otherwise runs on the *gorm.DB it was built
// with.
//
// The stores implement the contracts their owning packages define, and keep
// the same records in the same tables as package sqlstore and the pgx
// adapter, so the three are interchangeable over one database. The tables
// are the ones the migrate package creates (migrate.SecurityState, and
// migrate.Identity for the identity store): nothing here creates or alters a
// table, and no store calls AutoMigrate.
//
// It also keeps the OIDC provider's state: parked requests, codes, consents,
// grants, access tokens, assertion identifiers, browser sessions, clients and
// refresh-token lineages, the last in a table of their own that no session
// store reads. These stores run pgschema's statements as they stand, on the
// handle's connection or transaction, not through gorm's SQL building, which
// would read an "@" in a statement as a named argument. GrantStore's
// many-grant writes run as one unit, in a transaction of their own or under a
// savepoint inside a caller's.
//
// # Construction
//
// Every constructor takes the *gorm.DB and options, and returns the store or
// an error wrapping ErrConfig for a wiring mistake: a nil handle, a handle
// that already carries an error, a nil option, a nil option value, or an
// option the store does not honour. Every store honours WithTxResolver;
// WithIDGenerator, WithClock and WithResealOnRead each name the stores that
// honour them, and any other store refuses them rather than ignoring them. The
// error names the first mistake, never a value; a handle's own error is the
// exception, wrapped so a consumer can match it. A store whose table holds
// sealed columns (sessions, whose provider ID token is sealed; signing keys,
// whose private material is; and MFA enrolments, whose secret is) also
// requires a seal.Cipher and refuses a nil one; there is no unsealed mode. No
// constructor touches the database.
//
// # Transactions
//
// Each operation runs on one handle, resolved in this order:
//
//  1. with WithTxResolver configured, the transaction the resolver reports;
//  2. otherwise, the transaction attached to the context with WithTx;
//  3. otherwise, the *gorm.DB the store was constructed with.
//
// A configured resolver replaces the context lookup: when it reports no
// transaction, the store uses its *gorm.DB even if one was attached with
// WithTx. When it reports a transaction with a nil handle, the operation runs
// no statement and fails with ErrNilTransaction. A transaction attached
// through another backend's adapter is never seen here. The stores never
// commit or roll back a transaction they did not open.
//
// Every operation is exactly one statement, run on a fresh session of the
// resolved handle with the operation's context: gorm's default transaction
// (a BEGIN and COMMIT around each write) and model hooks are turned off for
// it, and conditions chained on the handle do not carry into it. Refusals — an
// already-consumed token, a duplicate identifier, a save of a session that is
// gone — are the zero rows affected of that statement, never a failed
// statement, so they leave a caller's transaction usable. The limit: any
// statement a store runs inside a caller's transaction that fails for an
// unexpected reason aborts that transaction, as PostgreSQL defines, a read
// (for example one cancelled by a statement timeout) as much as a write.
//
// Isolation: every transaction a store begins for itself is begun at READ
// COMMITTED, the isolation carried in its BEGIN, and AddStreakFailure runs in a READ
// COMMITTED transaction of its own, so
// the stores' guarantees hold whatever default_transaction_isolation the
// database or the role sets. Inside a caller's transaction,
// RecoveryCodeStore.ReplaceSet, AttemptStore.AddStreakFailure,
// OneTimeStore.InsertWithin, PasskeyCredentialStore.InsertWithin,
// IdentityStore.DeleteGroup and IdentityStore.DeleteOrganization refuse an
// isolation stronger than READ COMMITTED with ErrIsolationTooStrong, leaving
// the transaction usable; every other operation joins it at any isolation.
//
// The identity store is the exception: provisioning, updating and retiring a
// password are several statements. Outside a caller's transaction each runs
// in a transaction the store begins and ends itself; inside one it runs under
// a savepoint, so a failure, an unexpected one included, undoes only the
// store's own statements and leaves the caller's transaction usable.
//
// IdentityStore.InAuditedTx, which implements admin.AuditInTx, runs a function
// and every store call it makes as one such unit: in a READ COMMITTED
// transaction it begins, or, inside a caller's transaction, under a savepoint.
// With a resolver that reports no transaction it refuses with
// ErrNoAuditTransaction.
//
// # Logging
//
// gorm's loggers print each statement with its bound values, which here are
// secrets, digests and user references. Every store operation therefore runs
// with gorm's logger discarded, whatever logger the *gorm.DB or the caller's
// transaction carries. That is not configurable: a store whose statements
// could be logged would put those values in the consumer's logs.
//
// Limit, stated: callbacks and plugins registered on the consumer's *gorm.DB
// (a tracing plugin, for example) still run on every store statement, and see
// its bound values. A consumer registering one owns what it records.
//
// # Time limits
//
// A *gorm.DB configured with gorm.Config.DefaultContextTimeout bounds each
// statement the stores run, the provider stores' included. The bound applies
// to one statement at a time, only when the operation's context carries no
// deadline of its own (a context with a deadline keeps it, as in gorm), and it
// is the bound of the handle the operation resolves to: the caller's
// transaction, or the handle a resolver reports, rather than the store's own
// *gorm.DB when they differ. A call of several statements, a many-grant call
// for one, bounds each statement separately and not the call as a whole.
//
// Limit, stated: DefaultContextTimeout covers statements, not a store's own
// transaction. When a store begins a transaction of its own, its BEGIN and its
// COMMIT are not bounded by it; a call waiting for a free connection in order
// to begin, or a commit held up by a deferred constraint check, waits for the
// context. gorm.Config.DefaultTransactionTimeout does reach them: when the
// operation's context carries no deadline, gorm's Begin gives the transaction
// that timeout, and it then bounds the whole transaction, BEGIN to COMMIT, not
// each statement. A consumer who needs those bounded and sets none gives the
// operation a context with a deadline.
//
// The stores have no time-limit option of their own; set none on the
// *gorm.DB and the context alone decides.
//
// # Read replicas
//
// Limit, stated: the stores read and write through whatever *gorm.DB they are
// given, and do not choose a connection themselves. A read/write-splitting
// plugin registered on that *gorm.DB (gorm's dbresolver, for example) can send
// a store's reads to a replica that lags the primary. A read served from a
// lagging replica can return state that has since changed: a session that was
// revoked, a one-time credential already consumed, an API key already
// disabled. A consumer using such a plugin must route the stores' statements to
// the primary, for instance by giving the stores a *gorm.DB that is not
// split, or by forcing the write connection for them. This module takes no
// dependency on any such plugin and does not detect one.
//
// # Rate limiting
//
// There is no gorm-native shared rate limiter. A gorm consumer builds the
// database/sql one, from package sqlstore, over the *sql.DB underneath the
// gorm connection:
//
//	sqlDB, err := gdb.DB()
//	if err != nil { ... }
//	factory, err := sqlstore.NewLimiterFactory(sqlDB)
//	if err != nil { ... }
//	if err := factory.Verify(ctx); err != nil { ... } // at startup
//	chain, err := httpsec.New(httpsec.WithRateLimiterFactory(factory), ...)
//	runner, err := expiry.NewRunner([]expiry.Task{ratelimit.ExpiryTask(factory), ...})
//
// Its limiters count across instances like any other PostgreSQL limiter, in
// the same table as the pgx adapter's. A gorm-native limiter would add
// nothing: the limiter deliberately ignores any transaction a caller has
// attached, since a failure recorded inside the request's transaction would
// roll back with the request, so it needs only the pool, never the stores'
// transaction resolution, and running it through gorm would only expose its
// bound keys to gorm's logger and callbacks.
//
// # Errors
//
// Refusals return the owning package's sentinels. Database failures are
// returned wrapped with the name of the operation, and are never reported as
// a refusal or as absence; gorm.ErrRecordNotFound is the only absence. Error
// text never contains stored values, secrets or user references. The identity
// store goes further, since its rows hold usernames and password hashes: its
// database failures carry fixed text naming the operation, plus the SQLSTATE
// the driver's error reports, and neither the driver's message nor its error
// value, whose detail fields can carry a failing row.
package gormstore
