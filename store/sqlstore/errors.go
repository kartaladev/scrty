package sqlstore

import "errors"

// ErrConfig is wrapped by every error a store constructor returns for a wiring
// mistake: a nil database handle, a nil option, a nil option value, an option
// the store does not honour, or, for a store with sealed columns, a nil
// cipher. It lets a consumer tell a configuration error from a database
// failure without matching on message text. Its text, and the text wrapped
// around it, names the problem and never a configured value.
var ErrConfig = errors.New("sqlstore: invalid configuration")

// ErrNilTransaction is wrapped by the error an operation returns when the
// configured TxResolver reports a transaction but returns a nil handle,
// including an interface holding a nil pointer. The operation runs no
// statement. It marks a defect in the consumer's resolver, not a database
// failure, and its text carries no values.
var ErrNilTransaction = errors.New("sqlstore: the transaction resolver reported a transaction with a nil handle")

// ErrNotATransaction is wrapped by the error an operation returns when the
// handle it resolved as the caller's transaction is not one: a *sql.DB or a
// *sql.Conn reported by the configured TxResolver, or a wrapper whose
// statements run outside any transaction block. It marks a wiring mistake in
// the consumer's resolver, not a database failure. The operation writes
// nothing, because on such a handle a lock taken inside the operation is
// released with its statement and the operation's atomicity would be lost.
var ErrNotATransaction = errors.New("sqlstore: the handle resolved as the caller's transaction is not a transaction")
