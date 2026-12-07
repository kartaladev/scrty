package admin

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/pkg/clock"
)

// Option configures what every service of this package shares: the clock,
// the event sink, the audit sink and the logger. Every constructor accepts it
// beside the options of its own service. A nil Option is ignored.
type Option func(*common) error

// common is the configuration every service shares.
type common struct {
	clock      clock.Clock
	events     eventsink.Own
	audit      AuditSink
	auditGiven int
	logger     *slog.Logger
	loggerSet  bool

	// auditRequired runs each write and its audit delivery in one
	// transaction (WithAuditRequired); auditTimeout bounds the delivery.
	auditRequired     bool
	auditTimeout      time.Duration
	auditTimeoutGiven int
}

func (o Option) apply(c *common) error {
	if o == nil {
		return nil
	}

	return o(c)
}

func (o Option) applyUsers(c *usersConfig) error       { return o.apply(&c.common) }
func (o Option) applyImporter(c *importerConfig) error { return o.apply(&c.common) }
func (o Option) applyRoles(c *common) error            { return o.apply(c) }
func (o Option) applyGrants(c *common) error           { return o.apply(c) }
func (o Option) applyAssignments(c *common) error      { return o.apply(c) }
func (o Option) applyGroups(c *recordsConfig) error    { return o.apply(&c.common) }
func (o Option) applyOrganizations(c *recordsConfig) error {
	return o.apply(&c.common)
}

// GroupsOption configures NewGroups. Every Option, such as WithEventSink, is
// one, and so are WithPageSize and WithIDGenerator.
type GroupsOption interface {
	applyGroups(c *recordsConfig) error
}

// OrganizationsOption configures NewOrganizations. Every Option, such as
// WithEventSink, is one, and so are WithPageSize and WithIDGenerator.
type OrganizationsOption interface {
	applyOrganizations(c *recordsConfig) error
}

// recordsConfig is the configuration of Groups and Organizations.
type recordsConfig struct {
	common
	listConfig
}

// WithClock sets the clock that stamps events and a password change. A nil
// clock fails the constructor with an error matching ErrConfig.
//
// Default: clock.System().
func WithClock(clk clock.Clock) Option {
	return func(cfg *common) error {
		if nilcheck.IsNil(clk) {
			return fmt.Errorf("%w: clock is nil", ErrConfig)
		}

		cfg.clock = clk

		return nil
	}
}

// WithEventSink sets the sink each committed change is reported to, under the
// names of package event (event.UserCreated, event.AuthzAdmin, ...), with the
// actor, the target and the names of the changed fields, never a value. A
// refused or failed call, and a call that wrote nothing, reports nothing; an
// update naming only the current username, or re-sending a group's or an
// organization's stored values, is still a write, reported with no changed
// field.
//
// The sink is called synchronously after the store call returned, with a
// context from which the caller's cancellation has been removed; a panic in it
// is recovered and logged without the event's contents. On a request whose
// chain reports security events (httpsec.EnableSecurityEvents), the service
// reports through the chain instead, so the outcome is reported once.
//
// A nil sink, or the option given twice, fails the constructor with an error
// matching ErrConfig.
//
// Default: no sink; nothing is reported outside a reporting chain.
func WithEventSink(sink event.Sink) Option {
	return func(c *common) error {
		c.events.Set(sink)

		return nil
	}
}

// WithAudit sets the audit sink each committed change is also delivered to,
// with the record before and after the change (see Change). A failing or
// panicking audit sink is logged with the action and the target only, and the
// call still succeeds: the change is already committed. WithAuditRequired
// makes Users, Roles and Assignments deliver inside the write's transaction
// instead, and fail the write when the delivery fails. With a sink set, the
// before record is read first, and one at a version other than the caller's is
// ErrStaleUpdate with nothing written.
//
// A nil sink, or the option given twice, fails the constructor with an error
// matching ErrConfig.
//
// Default: no audit sink; no before or after value leaves the service.
func WithAudit(sink AuditSink) Option {
	return func(c *common) error {
		c.audit = sink
		c.auditGiven++

		return nil
	}
}

// WithLogger sets the logger a failing audit sink, a panicking event sink and
// a failed audit read are logged to. A nil logger fails the constructor with an
// error matching ErrConfig: leaving the option out already routes the records.
//
// Default: the logger of the chain handling the request, else slog.Default()
// when the record is written.
func WithLogger(logger *slog.Logger) Option {
	return func(c *common) error {
		c.logger, c.loggerSet = logger, true

		return nil
	}
}

// finish checks the shared options and fills in the defaults.
func (c *common) finish() error {
	if err := c.events.Err("admin.WithEventSink"); err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}

	switch {
	case c.auditGiven > 1:
		return fmt.Errorf("%w: admin.WithAudit was given %d times; a service delivers to one audit sink", ErrConfig, c.auditGiven)
	case c.auditGiven == 1 && c.audit == nil:
		return fmt.Errorf("%w: admin.WithAudit was given no sink; leave the option out to deliver none", ErrConfig)
	}

	if err := c.finishRequiredAudit(); err != nil {
		return err
	}

	if c.loggerSet && c.logger == nil {
		return fmt.Errorf("%w: admin.WithLogger was given a nil logger; leave the option out to route to the chain's logger", ErrConfig)
	}

	if c.logger == nil {
		c.logger = ctxlog.Routing()
	}

	if c.clock == nil {
		c.clock = clock.System()
	}

	return nil
}

// The bounds of a required audit delivery (WithAuditTimeout).
const (
	// DefaultAuditTimeout is how long a required audit delivery may take
	// before it counts as failed.
	DefaultAuditTimeout = 5 * time.Second
	// MinAuditTimeout is the shortest audit timeout WithAuditTimeout accepts.
	MinAuditTimeout = time.Second
)

// RequiredAuditOption is the option WithAuditRequired and WithAuditTimeout
// return. NewUsers, NewRoles and NewAssignments accept it; the other services
// deliver their audit records fail-open only. A nil RequiredAuditOption is
// ignored.
type RequiredAuditOption func(*common) error

func (o RequiredAuditOption) apply(c *common) error {
	if o == nil {
		return nil
	}

	return o(c)
}

// RequiredAuditOption is accepted by each service that supports required
// audit.
var (
	_ UsersOption       = RequiredAuditOption(nil)
	_ RolesOption       = RequiredAuditOption(nil)
	_ AssignmentsOption = RequiredAuditOption(nil)
)

func (o RequiredAuditOption) applyUsers(c *usersConfig) error  { return o.apply(&c.common) }
func (o RequiredAuditOption) applyRoles(c *common) error       { return o.apply(c) }
func (o RequiredAuditOption) applyAssignments(c *common) error { return o.apply(c) }

// WithAuditRequired makes every write of the service deliver its audit record
// inside the write's own transaction, and fail when the delivery fails.
//
// The store must implement AuditInTx. Each write then runs its before-read,
// its store write, its after-read and the audit sink (WithAudit) inside one
// call to InAuditedTx, every store call with the context InAuditedTx gives,
// so the store's write guards and last-holder protection judge the write in
// that same transaction. The sink receives that context too, bounded by the
// audit timeout (WithAuditTimeout, DefaultAuditTimeout by default): a store
// call the sink makes with it joins the transaction.
//
// When the sink returns an error, panics, ends its goroutine without
// returning (runtime.Goexit), or has not returned when the timeout passes or
// the caller's context ends, the transaction is rolled back, no event is
// reported, and the call returns an error matching ErrAuditFailed with a
// fixed cause, never the sink's error or its text. A panic is recovered and
// logged at error level with the action and the target only, never the
// panic's value. When the caller's context has
// already ended, the sink is not called and the call fails the same way.
//
// The timeout is a hard bound. The sink runs on a goroutine of its own, and
// the call stops waiting for it when the timeout passes, even when the sink
// ignores its context, so the write's locks are released at the bound. The
// cost is one goroutine for each delivery abandoned that way, which lives
// until the sink returns, with its context cancelled: what the sink returns
// then is discarded, and a panic is still recovered and logged (a panic of
// the log handler itself, while logging it, is dropped). A sink that
// records the change after the bound may record one that was rolled back.
// Such a late sink that writes through the store with its context gets
// context.Canceled. One that detaches its context (context.WithoutCancel)
// and writes later is outside this guarantee: when the admin call runs in
// the caller's own transaction, the store rolls back only a savepoint and
// that transaction stays open, so the late record may commit with it though
// the change was undone.
//
// A sink that detaches the context it was given and then blocks on a lock
// through the store is outside the bound too: the call returns when that
// statement ends, not at the timeout (the store's rollback waits for a
// statement in flight, as database/sql's does; pgxstore cancels it on its own
// transaction but waits on a caller's). The result is still ErrAuditFailed
// with nothing written.
//
// Inside a caller's own transaction an audit failure undoes the write through
// a savepoint, and a sink abandoned at the bound that is still reading
// through that transaction can make the savepoint's rollback fail. A caller
// that receives ErrAuditFailed inside its own transaction must roll that
// transaction back, as after any error inside it; until it does, the change
// sits in it. The administration endpoints never run inside a caller's
// transaction.
//
// The whole service call is one transaction, so a connection is held for all
// of it, a password hashed by Users.SetPassword included: writes are slower
// under the option. An after-read of an Assignments write that fails, or
// answers a version other than the one written, fails the call with that
// error and rolls the write back before the sink is called, rather than
// deliver a record without its after-state (fail-open audit delivers it
// without one).
//
// The delivery precedes the commit, so that a failed delivery can undo the
// write. The converse is not covered: when the sink accepts the record and
// the commit then fails, the call fails and nothing is written, but the sink
// holds a record of a change that was not made, as it may for a late sink.
//
// The event of a committed write is reported after the commit, and the
// revocations of Users after that, as without the option.
//
// NewUsers, NewRoles and NewAssignments fail with an error matching
// ErrConfig when the option is given without WithAudit, or over a store that
// does not implement AuditInTx. Giving it twice is the same as once.
//
// Default: audit is fail-open. The sink is called after the store's write
// has committed and the event is reported, and its failure is logged and
// cannot undo the change (WithAudit).
func WithAuditRequired() RequiredAuditOption {
	return func(c *common) error {
		c.auditRequired = true

		return nil
	}
}

// WithAuditTimeout sets how long a required audit delivery may take
// (WithAuditRequired) before it counts as failed and the write is rolled
// back. The delivery runs while the write's row and advisory locks are held,
// so the bound also bounds how long those locks wait on the sink. A timeout
// below MinAuditTimeout, the option given twice, or the option given without
// WithAuditRequired, fails the constructor with an error matching ErrConfig.
//
// The bound is hard: the call stops waiting for a sink at the timeout, even
// one that ignores its context, so the write's locks are released then. A
// sink that detaches its context (context.WithoutCancel) and then blocks on a
// lock through the store is outside the bound; see WithAuditRequired. The
// administration endpoints rely on it: their 500 for a hung sink arrives at
// this timeout (httpsec.WithAdminAuditRequired).
//
// Default: DefaultAuditTimeout, 5 seconds; at least MinAuditTimeout, one
// second.
func WithAuditTimeout(timeout time.Duration) RequiredAuditOption {
	return func(c *common) error {
		if timeout < MinAuditTimeout {
			return fmt.Errorf("%w: the audit timeout must be at least %s", ErrConfig, MinAuditTimeout)
		}

		c.auditTimeout = timeout
		c.auditTimeoutGiven++

		return nil
	}
}

// finishRequiredAudit checks the required-audit options and fills in the
// timeout.
func (c *common) finishRequiredAudit() error {
	switch {
	case c.auditTimeoutGiven > 1:
		return fmt.Errorf("%w: admin.WithAuditTimeout was given %d times", ErrConfig, c.auditTimeoutGiven)
	case c.auditTimeoutGiven == 1 && !c.auditRequired:
		return fmt.Errorf("%w: admin.WithAuditTimeout bounds only a required delivery; give admin.WithAuditRequired too, "+
			"or leave the timeout out", ErrConfig)
	case c.auditRequired && c.audit == nil:
		return fmt.Errorf("%w: admin.WithAuditRequired needs an audit sink; give admin.WithAudit", ErrConfig)
	}

	if c.auditRequired && c.auditTimeout == 0 {
		c.auditTimeout = DefaultAuditTimeout
	}

	return nil
}

// auditTx returns the store's AuditInTx when audit is required, and nil
// otherwise. A store without the port fails with ErrConfig: the delivery
// could not run inside the write's transaction.
func (c *common) auditTx(store any) (AuditInTx, error) {
	if !c.auditRequired {
		return nil, nil //nolint:nilnil // audit not required: no port and no error
	}

	tx, ok := store.(AuditInTx)
	if !ok || nilcheck.IsNil(tx) {
		return nil, fmt.Errorf("%w: admin.WithAuditRequired needs a store that implements admin.AuditInTx", ErrConfig)
	}

	return tx, nil
}
