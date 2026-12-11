package timing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/magiclink"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/recovery"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/store/sqlstore"
	"github.com/kartaladev/scrty/token/onetime"
)

// The seeded population. Every user is active, has a verified email equal to
// its username (so recovery's default contact resolver and magic link's
// default username resolver reach the same address), and shares one real
// Argon2id hash of tplPassword.
const (
	totalUsers  = 100_000
	userDomain  = "@timing.example"
	tplPassword = "the timing harness password 42!"
	badPassword = "a wrong password for every login 0!"
	linkOrigin  = "https://app.example"
	// raisedLimit is what the harness raises each per-user issuance limit
	// to, so no known call reaches the limit-reached path. Each known user is
	// used once anyway; the raise is a second line, and the per-call path
	// check is the proof.
	raisedLimit = 1_000
	// pgLimiterMax is the largest limit sqlstore.NewLimiter accepts.
	pgLimiterMax = 400
)

// knownUser is one seeded user.
type knownUser struct {
	id       identity.UserID
	username string // also the email
}

// population hands out each seeded user once, across every flow and
// environment, so no user accumulates rows and drifts.
type population struct {
	mu    sync.Mutex
	users []knownUser
	next  int
}

func (p *population) take(n int) ([]knownUser, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.next+n > len(p.users) {
		return nil, fmt.Errorf("population exhausted: %d users asked for, %d left", n, len(p.users)-p.next)
	}

	out := p.users[p.next : p.next+n]
	p.next += n

	return out, nil
}

// unknownNames mints identifiers that resolve to nobody, fresh per call.
type unknownNames struct{ n atomic.Int64 }

func (u *unknownNames) next() string {
	return "nobody" + strconv.FormatInt(u.n.Add(1), 10) + userDomain
}

// sources mints distinct IPv4 client addresses in 198.18.0.0/15 (RFC 2544
// benchmarking), one per HTTP call, so no source guard sees one source twice.
type sources struct{ n atomic.Uint32 }

func (s *sources) next() string {
	n := s.n.Add(1)

	return fmt.Sprintf("198.%d.%d.%d", 18+(n>>16)&1, (n>>8)&0xff, n&0xff)
}

// seedPopulation creates one user through the admin service, which writes a
// real password hash, then copies it into totalUsers-1 further rows in one
// INSERT … SELECT, and loads every seeded user's reference.
func seedPopulation(ctx context.Context, t *testing.T, db *sql.DB) *population {
	t.Helper()

	identityStore, err := sqlstore.NewIdentityStore(db)
	require.NoError(t, err)

	users, err := admin.NewUsers(identityStore)
	require.NoError(t, err)

	actx := admin.WithSystemActor(ctx, "timing-harness")
	tplName := "u000000" + userDomain

	tpl, err := users.Create(actx, admin.NewUser{
		Username: tplName, Name: tplName, Email: tplName, EmailVerifiedAt: time.Now().Add(-time.Hour),
	})
	require.NoError(t, err)

	_, err = users.SetPassword(actx, tpl.ID, tpl.Version, []byte(tplPassword))
	require.NoError(t, err)

	start := time.Now()
	res, err := db.ExecContext(ctx, `
INSERT INTO scrty_users (id, name, username, password, active, created_at, updated_at, email, email_verified_at, version)
SELECT gen_random_uuid(), n, n, (SELECT password FROM scrty_users WHERE username = $1), true, now(), now(), n,
       now() - interval '1 hour', 1
  FROM (SELECT 'u' || lpad(g::text, 6, '0') || $2 AS n FROM generate_series(1, $3::int) AS g) AS s`,
		tplName, userDomain, totalUsers-1)
	require.NoError(t, err, "bulk insert of the user table")

	inserted, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, totalUsers-1, inserted)

	_, err = db.ExecContext(ctx, `ANALYZE scrty_users`)
	require.NoError(t, err)

	rows, err := db.QueryContext(ctx, `SELECT id::text, username FROM scrty_users ORDER BY username`)
	require.NoError(t, err)

	defer func() { _ = rows.Close() }()

	p := &population{users: make([]knownUser, 0, totalUsers)}
	for rows.Next() {
		var u knownUser
		require.NoError(t, rows.Scan(&u.id, &u.username))
		p.users = append(p.users, u)
	}
	require.NoError(t, rows.Err())
	require.Len(t, p.users, totalUsers)

	t.Logf("seeded %d users in %v", totalUsers, time.Since(start).Round(time.Millisecond))

	return p
}

// openDB opens a database/sql handle over pgx on dsn. A non-nil dial replaces
// pgx's dialer, which is how environment (b) adds latency to every round trip.
func openDB(t *testing.T, dsn string, dial pgconn.DialFunc) (*sql.DB, error) {
	t.Helper()

	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse dsn: %w", err)
	}
	if dial != nil {
		cfg.DialFunc = dial
	}

	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(32)
	db.SetMaxIdleConns(32)
	t.Cleanup(func() { _ = db.Close() })

	return db, nil
}

// delayingDial dials as pgx would, and wraps the connection so each Write
// (one store round trip's request) first sleeps delay ± jitter, uniform.
func delayingDial(delay, jitter time.Duration, seed uint64) pgconn.DialFunc {
	var d net.Dialer

	var n atomic.Uint64

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		//nolint:gosec // G404: jitter for a latency simulation, not a secret
		rng := rand.New(rand.NewPCG(seed, n.Add(1)))

		return &delayConn{Conn: c, delay: delay, jitter: jitter, rng: rng}, nil
	}
}

type delayConn struct {
	net.Conn

	delay, jitter time.Duration

	mu  sync.Mutex
	rng *rand.Rand
}

func (c *delayConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	d := c.delay - c.jitter + time.Duration(c.rng.Int64N(int64(2*c.jitter)+1))
	c.mu.Unlock()

	time.Sleep(d)

	return c.Conn.Write(b)
}

// outbox is the instant inner sender behind a notify.QueuedSender: it records
// each delivered message's recipient.
type outbox struct {
	mu   sync.Mutex
	sent []string
	want int // messages the path checks expect so far
	// wait bounds how long a known call's queued message is waited for; the
	// zero value waits defaultDeliveryWait.
	wait time.Duration
}

// defaultDeliveryWait is how long a known call's queued message is waited for.
const defaultDeliveryWait = 5 * time.Second

func (o *outbox) Send(_ context.Context, m notify.Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.sent = append(o.sent, m.To)

	return nil
}

func (o *outbox) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()

	return len(o.sent)
}

// expect is the message half of a per-call path check: a known call (to
// non-empty) must deliver exactly one message to to, an unknown call none.
// Delivery is queued, so a known call's message is waited for, bounded. A
// message from an unknown call that arrives late is caught by the next check,
// or by settled at the end of the flow.
func (o *outbox) expect(to string) error {
	if to != "" {
		o.mu.Lock()
		o.want++
		o.mu.Unlock()

		wait := o.wait
		if wait <= 0 {
			wait = defaultDeliveryWait
		}

		deadline := time.Now().Add(wait)
		for o.count() < o.want {
			if time.Now().After(deadline) {
				return fmt.Errorf("a known call sent no message within %v (want %d messages, have %d)",
					wait, o.want, o.count())
			}

			time.Sleep(50 * time.Microsecond)
		}
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	if len(o.sent) != o.want {
		return fmt.Errorf("messages: have %d, want %d (an unknown call sent one, or a known call sent two)", len(o.sent), o.want)
	}
	if to != "" && o.sent[len(o.sent)-1] != to {
		return fmt.Errorf("the message went to %q, want %q", o.sent[len(o.sent)-1], to)
	}

	return nil
}

// settled waits briefly for stray deliveries, then checks the count.
func (o *outbox) settled() error {
	time.Sleep(50 * time.Millisecond)

	return o.expect("")
}

// counts are a countingLimiter's tallies.
type counts struct {
	exceeded, exceededTrue, records, charges, chargesExceeded atomic.Int64
}

func (c *counts) snapshot() [5]int64 {
	return [5]int64{c.exceeded.Load(), c.exceededTrue.Load(), c.records.Load(), c.charges.Load(), c.chargesExceeded.Load()}
}

// countingLimiter is a PostgreSQL limiter that also counts what the flow asked
// of it, for the per-call path check. It changes no answer.
type countingLimiter struct {
	ratelimit.Limiter

	c *counts
}

func (l countingLimiter) Exceeded(ctx context.Context, key string) (bool, error) {
	ex, err := l.Limiter.Exceeded(ctx, key)
	l.c.exceeded.Add(1)
	if ex {
		l.c.exceededTrue.Add(1)
	}

	return ex, err
}

func (l countingLimiter) RecordFailure(ctx context.Context, key string) error {
	l.c.records.Add(1)

	return l.Limiter.RecordFailure(ctx, key)
}

func (l countingLimiter) Charge(ctx context.Context, key string) (ratelimit.Receipt, bool, error) {
	r, ex, err := l.Limiter.Charge(ctx, key)
	l.c.charges.Add(1)
	if ex {
		l.c.chargesExceeded.Add(1)
	}

	return r, ex, err
}

// countingFactory builds PostgreSQL limiters through inner with the flow's
// own window, and counts their use. With raise the limit is lifted to the
// PostgreSQL limiter's maximum (design D1 raises the recovery user limiter);
// without it the library's own limit stands.
type countingFactory struct {
	inner ratelimit.LimiterFactory
	c     *counts
	raise bool
}

func (f countingFactory) NewLimiter(namespace string, limit int, window time.Duration) (ratelimit.Limiter, error) {
	if f.raise {
		limit = pgLimiterMax
	}

	l, err := f.inner.NewLimiter(namespace, limit, window)
	if err != nil {
		return nil, err
	}

	return countingLimiter{Limiter: l, c: f.c}, nil
}

// countingAttempts is the PostgreSQL attempt store that also counts the keys a
// login's failure was recorded or charged under, for the login path check: a known
// subject records the account's key and the identifier as typed, an unknown one
// records the identifier alone. A key is counted only when the store accepted
// the call (returned nil): a refused or partly written record is not what a
// clean login records, so the path check fails the flow rather than measuring
// it. It forwards every other method, so the lockout policy sees the store it
// would see unwrapped; the policy sets no failure-streak limit, so the
// promoted streak methods are never called.
type countingAttempts struct {
	lockout.Store

	keys *atomic.Int64
}

func (a countingAttempts) RecordFailure(ctx context.Context, key string, at time.Time) error {
	if err := a.Store.RecordFailure(ctx, key, at); err != nil {
		return err
	}

	a.keys.Add(1)

	return nil
}

// RecordFailures counts one key when the two are the same text and two
// otherwise, which is what the store writes, and nothing on any error,
// ErrTypedRecordNotStored included.
func (a countingAttempts) RecordFailures(ctx context.Context, key, typed string, at time.Time) error {
	if err := a.Store.RecordFailures(ctx, key, typed, at); err != nil {
		return err
	}

	if key == typed {
		a.keys.Add(1)
	} else {
		a.keys.Add(2)
	}

	return nil
}

// RecordFailureUntil and RecordFailuresUntil count as RecordFailure and
// RecordFailures do: they are the writes the lockout policy makes.
func (a countingAttempts) RecordFailureUntil(ctx context.Context, key string, at, retainUntil time.Time) error {
	if err := a.Store.RecordFailureUntil(ctx, key, at, retainUntil); err != nil {
		return err
	}

	a.keys.Add(1)

	return nil
}

func (a countingAttempts) RecordFailuresUntil(ctx context.Context, key, typed string, at, retainUntil time.Time) error {
	if err := a.Store.RecordFailuresUntil(ctx, key, typed, at, retainUntil); err != nil {
		return err
	}

	if key == typed {
		a.keys.Add(1)
	} else {
		a.keys.Add(2)
	}

	return nil
}

// ChargeFailures counts as RecordFailures does, for a charge the store
// admitted cleanly: it is how a login records its failure, before the
// password check. A charge not admitted, or one whose typed record was
// dropped, counts nothing.
func (a countingAttempts) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	c, err := a.Store.ChargeFailures(ctx, key, typed, at, rule)
	if err != nil || !c.Admitted {
		return c, err
	}

	if key == typed {
		a.keys.Add(1)
	} else {
		a.keys.Add(2)
	}

	return c, nil
}

// maxErrorMessages bounds the messages an errorLog keeps between takes; the
// count goes on past it.
const maxErrorMessages = 8

// failureWarnings is the allowlist of Warn-level messages the library writes
// when a dependency fails but the flow still answers uniformly: the limiter
// or guard could not be consulted, a failure could not be counted, the
// limiter is full, a fallback ended, the password check was busy, a TOTP
// attempt could not be given back. Every other Warn record (a refusal, a
// throttle, a sampled summary) is the library working as designed and is not
// a failure. The texts are those the library writes (ratelimit/guard.go,
// internal/unavailable/wrap.go, recovery/recover.go, authenticate/mfa/totp.go);
// a message that changes there stops matching, and the flow's call then goes
// unflagged, so keep this list in step when those change.
var failureWarnings = map[string]struct{}{
	"ratelimit: refusing an attempt because the limiter could not be consulted":                        {},
	"ratelimit: refusing an attempt because the limiter is full":                                       {},
	"ratelimit: a failed attempt was not counted":                                                      {},
	"ratelimit: a failed attempt was not counted because the limiter is full":                          {},
	"ratelimit: the limiter could not say whether a source has recent failures; reporting that it has": {},
	"ratelimit: backend available again":                                                               {},
	"ratelimit: backend unavailable records suppressed":                                                {},
	"recovery: the password check reported busy after the codes were checked; answered as an outage":   {},
	"mfa: totp could not give back the verification attempt":                                           {},
}

// keptAttrs are the only attributes an errorLog keeps from a record: the
// library's type-only diagnostics. Any other attribute may carry a source, a
// subject or a dependency's detail.
var keptAttrs = map[string]struct{}{
	"flow": {}, "reason": {}, "error_type": {}, "cancelled": {}, "namespace": {},
}

// errorLog is the slog.Handler every wired component logs to. The flows log
// a store error and still answer uniformly, so an erroring call looks like a
// valid sample; measure takes the records after each call and fails the flow
// on any: an Error-level record, or a Warn-level one whose message is in
// failureWarnings. It keeps each record's message and its keptAttrs only,
// never another attribute. Other records are not kept. It is safe for
// concurrent use: the queued sender logs from its own workers.
type errorLog struct {
	mu   sync.Mutex
	n    int      // failure records since the last take
	msgs []string // the first maxErrorMessages of them, message and kept attributes
}

var _ slog.Handler = (*errorLog)(nil)

// Enabled admits Warn so the allowlisted records are built; Handle drops the
// others.
func (l *errorLog) Enabled(_ context.Context, level slog.Level) bool { return level >= slog.LevelWarn }

func (l *errorLog) Handle(_ context.Context, r slog.Record) error {
	if r.Level < slog.LevelError {
		if _, ok := failureWarnings[r.Message]; !ok {
			return nil
		}
	}

	text := r.Message

	r.Attrs(func(a slog.Attr) bool {
		if _, ok := keptAttrs[a.Key]; ok {
			text += fmt.Sprintf(" %s=%v", a.Key, a.Value.Resolve())
		}

		return true
	})

	l.mu.Lock()
	defer l.mu.Unlock()

	l.n++
	if len(l.msgs) < maxErrorMessages {
		l.msgs = append(l.msgs, text)
	}

	return nil
}

// WithAttrs and WithGroup return l itself: logger-level attributes are never
// read, and every derived logger must report to the same log.
func (l *errorLog) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *errorLog) WithGroup(string) slog.Handler      { return l }

// take returns the failure records' count and kept messages since the last
// take, and clears them.
func (l *errorLog) take() (int, []string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	n, msgs := l.n, l.msgs
	l.n, l.msgs = 0, nil

	return n, msgs
}

// eventLog records a chain's security events.
type eventLog struct {
	mu     sync.Mutex
	events []string
	seen   int
}

func (e *eventLog) sink(_ context.Context, ev event.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.events = append(e.events, ev.Name)
}

// since returns the events recorded after the previous call.
func (e *eventLog) since() []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	out := append([]string(nil), e.events[e.seen:]...)
	e.seen = len(e.events)

	return out
}

// env is one environment's wiring: every flow over one *sql.DB.
type env struct {
	name string
	db   *sql.DB

	box    *outbox
	queued *notify.QueuedSender
	// errs is the log every wired component writes to (design D1: a library
	// error answered uniformly is not a sample).
	errs *errorLog

	recoverer  *recovery.Recoverer
	codes      *recovery.Codes
	userCounts *counts
	codeCounts *counts

	resets *passwordreset.Resets
	links  *magiclink.Links

	login       http.Handler
	loginEvents *eventLog
	loginKeys   atomic.Int64 // attempt keys recorded by the login flow

	resetHTTP   *httptest.Server
	resetClient *http.Client
	resetEvents *eventLog
}

// newEnv wires every flow over db with the production stores and limiters.
//
//nolint:funlen // one place that shows every flow's wiring side by side
func newEnv(ctx context.Context, t *testing.T, name string, db *sql.DB, withHTTP bool) *env {
	t.Helper()

	e := &env{name: name, db: db, box: &outbox{}, userCounts: &counts{}, codeCounts: &counts{}, errs: &errorLog{}}

	// One logger for every component, so any Error-level record fails the
	// flow that caused it. The chains pass theirs to the components they
	// call, but each component is given it as well, so a call made outside a
	// chain is covered too.
	logger := slog.New(e.errs)

	queued, err := notify.NewQueuedSender(e.box, notify.WithQueueLogger(logger))
	require.NoError(t, err)

	e.queued = queued
	t.Cleanup(func() {
		// ctx has ended by cleanup time; keep its values, not its end.
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()

		if err := queued.Shutdown(sctx); err != nil {
			t.Errorf("%s: queued sender shutdown: %v", name, err)
		}
	})

	identityStore, err := sqlstore.NewIdentityStore(db, sqlstore.WithLogger(logger))
	require.NoError(t, err)

	oneTime, err := sqlstore.NewOneTimeStore(db)
	require.NoError(t, err)

	// The operation timeout is raised from its 250ms default: a limiter call
	// that is cut off counts as an outage, and a loaded measurement host must
	// not turn a slow query into one (a call that errors inside the library
	// is not a sample). 5s is far above any healthy call.
	pgFactory, err := sqlstore.NewLimiterFactory(db, sqlstore.WithLimiterLogger(logger),
		sqlstore.WithLimiterOperationTimeout(5*time.Second))
	require.NoError(t, err)

	memSessions, err := session.NewMemoryStore()
	require.NoError(t, err)

	sessions, err := session.New(session.WithStore(memSessions), session.WithLogger(logger))
	require.NoError(t, err)

	// Recovery: PostgreSQL saved-code, record and issued-code stores; the
	// per-user and saved-code limiters from PostgreSQL factories.
	codeStore, err := sqlstore.NewRecoveryCodeStore(db)
	require.NoError(t, err)

	e.codes, err = recovery.NewCodes(recovery.WithCodesStore(codeStore),
		recovery.WithCodesLimiterFactory(countingFactory{inner: pgFactory, c: e.codeCounts}),
		recovery.WithCodesLogger(logger))
	require.NoError(t, err)

	records, err := sqlstore.NewRecoveryRecordStore(db)
	require.NoError(t, err)

	totp, err := mfa.NewTOTP(mfa.NewMemoryEnrolmentStore(), "Timing", mfa.WithLogger(logger))
	require.NoError(t, err)

	kind, err := recovery.MFAEnrolments(totp)
	require.NoError(t, err)

	e.recoverer, err = recovery.NewRecoverer(recovery.Deps{
		Users: identityStore, Sessions: sessions, Records: records, Sender: queued, Codes: e.codes,
	},
		recovery.WithProofs(recovery.ProofSaved, recovery.ProofIssued),
		recovery.WithRepudiationContact("Contact support if this was not you."),
		recovery.WithAuthenticatorKinds(kind),
		recovery.WithIssuedCodeStore(oneTime),
		recovery.WithIssuedCodeLimit(raisedLimit),
		recovery.WithUserLimiterFactory(countingFactory{inner: pgFactory, c: e.userCounts, raise: true}),
		recovery.WithLogger(logger),
	)
	require.NoError(t, err)

	// Password reset.
	pwPolicy, err := password.NewPolicy(password.WithPolicyLogger(logger))
	require.NoError(t, err)

	e.resets, err = passwordreset.New(passwordreset.Deps{
		Users: identityStore, Policy: pwPolicy, Tokens: oneTime, Sender: queued,
		LinkOrigin: linkOrigin, Sessions: sessions,
	}, passwordreset.WithIssuanceLimit(raisedLimit), passwordreset.WithoutGrantRevocation(),
		passwordreset.WithLogger(logger))
	require.NoError(t, err)

	// Magic link.
	linkTokens, err := onetime.New("timing-magic-link", onetime.WithStore(oneTime), onetime.WithLogger(logger))
	require.NoError(t, err)

	e.links, err = magiclink.New(linkTokens, identityStore, queued, linkOrigin,
		magiclink.WithIssuanceLimit(raisedLimit), magiclink.WithLogger(logger))
	require.NoError(t, err)

	// Password login: the chain's form login over the password authenticator
	// (with its decoy hash for unknown usernames), the lockout policy over the
	// PostgreSQL attempt store, and the chain's source guard from the
	// PostgreSQL limiter factory at its default allowance.
	attempts, err := sqlstore.NewAttemptStore(db)
	require.NoError(t, err)

	lock, err := lockout.New(lockout.WithAttemptStore(countingAttempts{Store: attempts, keys: &e.loginKeys}),
		lockout.WithWaitThreshold(999_999), lockout.WithWindowFailureLimit(1_000_000), lockout.WithLogger(logger))
	require.NoError(t, err)

	engine, err := policy.NewEngine(lock)
	require.NoError(t, err)

	//nolint:contextcheck // a constructor that takes no context: it derives the decoy hash once
	authn, err := authenticate.NewUsernamePasswordAuthenticator(identityStore,
		authenticate.WithPasswordLogger(logger))
	require.NoError(t, err)

	e.loginEvents = &eventLog{}

	loginChain, err := httpsec.New(
		httpsec.WithLogger(logger),
		httpsec.WithPolicyEngine(engine),
		httpsec.WithRateLimiterFactory(pgFactory),
		httpsec.EnableSecurityEvents(e.loginEvents.sink),
		httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: sessions, Users: identityStore}),
		httpsec.EnableFormLogin(httpsec.FormLoginDeps{
			Authenticator: authn, Sessions: sessions, Attempts: lock.Attempts(),
		}),
	)
	require.NoError(t, err)

	e.login = loginChain.Middleware()(http.NotFoundHandler())

	if withHTTP {
		e.newResetHTTP(t, pgFactory, logger)
	}

	return e
}

// newResetHTTP serves the password-reset endpoint over loopback, behind a
// trusted-proxy configuration that believes X-Forwarded-For from 127.0.0.1, so
// each request can name its own client and the source guard (PostgreSQL, at
// its default allowance) never sees one source twice.
func (e *env) newResetHTTP(t *testing.T, pgFactory ratelimit.LimiterFactory, logger *slog.Logger) {
	t.Helper()

	e.resetEvents = &eventLog{}

	chain, err := httpsec.New(
		httpsec.WithLogger(logger),
		httpsec.WithRateLimiterFactory(pgFactory),
		httpsec.EnableSecurityEvents(e.resetEvents.sink),
		httpsec.EnableTrustedProxies(httpsec.TrustedProxies{
			Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Headers:  httpsec.XForwarded(httpsec.ForwardedFor),
		}),
		httpsec.EnablePasswordReset(e.resets),
	)
	require.NoError(t, err)

	e.resetHTTP = httptest.NewServer(chain.Middleware()(http.NotFoundHandler()))
	t.Cleanup(e.resetHTTP.Close)

	tr := &http.Transport{MaxIdleConnsPerHost: 4, DisableCompression: true}
	t.Cleanup(tr.CloseIdleConnections)

	e.resetClient = &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// subject is the identifier one call is made for.
type subject struct {
	known bool
	name  string // username, also the email
	// side is which side of an A/A pair the call is: aaNone on the A/B
	// pass. The library flows ignore it; the ungated tests' stub flows use
	// it to make one side slower.
	side aaSide
}

// class names s's class in errors: "known" or "unknown", and for the A/A
// pass the side as well.
func (s subject) class() string {
	switch {
	case s.side == aaSideA:
		return "known (A/A side A)"
	case s.side == aaSideB:
		return "known (A/A side B)"
	case s.known:
		return "known"
	default:
		return "unknown"
	}
}

// aaSide names a call's side in the A/A pass. Side A stands in the Known
// column of the A/A pair, side B in the Unknown column.
type aaSide int

const (
	aaNone aaSide = iota
	aaSideA
	aaSideB
)

// flow is one measured flow: call is timed, check is the per-call path
// check, run after the timer stops.
type flow struct {
	name string
	// prepare readies n known users for this flow, outside any timing.
	prepare func(ctx context.Context, users []knownUser) error
	call    func(ctx context.Context, s subject) error
	check   func(s subject, callErr error) error
	// finish runs after the last call, for checks that need the queue
	// drained.
	finish func() error
	// errs is the log every component the flow calls writes to; nil means
	// none is checked. measure fails the flow on any Error-level record.
	errs *errorLog
}

// messageFlow is a flow whose known call sends one message and whose unknown
// call sends none, and which returns no error.
func (e *env) messageFlow(name string, call func(ctx context.Context, s subject)) flow {
	return flow{
		name: name,
		call: func(ctx context.Context, s subject) error { call(ctx, s); return nil },
		check: func(s subject, _ error) error {
			to := ""
			if s.known {
				to = s.name
			}

			return e.box.expect(to)
		},
		finish: e.box.settled,
	}
}

func (e *env) recoveryStart() flow {
	return e.messageFlow("recovery start", func(ctx context.Context, s subject) { e.recoverer.Start(ctx, s.name) })
}

func (e *env) passwordReset() flow {
	return e.messageFlow("password reset", func(ctx context.Context, s subject) { e.resets.Request(ctx, s.name) })
}

func (e *env) magicLink() flow {
	return e.messageFlow("magic link", func(ctx context.Context, s subject) { _ = e.links.Request(ctx, s.name, "") })
}

// recoveryRecover presents a well-formed saved code that is not the user's
// and an issued code that is not theirs. The saved-code check refuses it
// first, which is the attacker's path: the known class goes through the
// per-user limiter, the saved-code limiter's charge and the saved-code
// lookup, then records the failure; the unknown class stops at the user
// lookup. Each known user is prepared with a saved-code set and an issued
// code, so those lookups run against real rows.
func (e *env) recoveryRecover(ctx context.Context) (flow, error) {
	other, err := recovery.NewCodes(recovery.WithCodesLogger(slog.New(e.errs)))
	if err != nil {
		return flow{}, err
	}

	wrong, err := other.Generate(ctx, "someone-else")
	if err != nil {
		return flow{}, err
	}

	wrongSaved, wrongIssued := wrong[0], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	// ErrRefused must mean a mismatch, not a parse failure: the code must be a
	// well-formed saved code, which the generating set accepts.
	if err := other.Confirm(ctx, "someone-else", wrongSaved); err != nil {
		return flow{}, fmt.Errorf("the wrong saved code is not a well-formed saved code: %w", err)
	}

	var before [2][5]int64

	return flow{
		name: "recovery recover (wrong code)",
		prepare: func(ctx context.Context, users []knownUser) error {
			for _, u := range users {
				// The issued code below is not what refuses the call (the
				// saved-code check does); it is enrolled so a known user holds
				// both proofs, as a real target would. The saved-code check
				// refuses first, so the issued-code lookup is not reached.
				if _, err := e.codes.Generate(ctx, u.id); err != nil {
					return fmt.Errorf("enrol saved codes: %w", err)
				}

				e.recoverer.Start(ctx, u.username)
				if err := e.box.expect(u.username); err != nil {
					return fmt.Errorf("issue a code: %w", err)
				}
			}

			before = [2][5]int64{e.userCounts.snapshot(), e.codeCounts.snapshot()}

			return e.box.settled()
		},
		call: func(ctx context.Context, s subject) error {
			_, err := e.recoverer.Recover(ctx, recovery.Request{Username: s.name, Saved: wrongSaved, Issued: wrongIssued})

			return err
		},
		check: func(s subject, callErr error) error {
			if callErr == nil {
				return errors.New("Recover accepted a wrong code")
			}

			if !errors.Is(callErr, recovery.ErrRefused) || errors.Is(callErr, recovery.ErrMalformed) {
				return fmt.Errorf("want a refusal (ErrRefused), got %w", callErr)
			}

			now := [2][5]int64{e.userCounts.snapshot(), e.codeCounts.snapshot()}
			var delta [2][5]int64
			for i := range 2 {
				for j := range 5 {
					delta[i][j] = now[i][j] - before[i][j]
				}
			}
			before = now

			// [user|code][exceeded, exceededTrue, records, charges, chargesExceeded]
			var want [2][5]int64
			if s.known {
				want = [2][5]int64{{1, 0, 1, 0, 0}, {0, 0, 0, 1, 0}}
			}

			if delta != want {
				return fmt.Errorf("limiter path: user %v code %v, want %v (a limit was reached or the branch changed)",
					delta[0], delta[1], want)
			}

			return nil
		},
		finish: e.box.settled,
	}, nil
}

// passwordLogin posts a wrong password to the form login, in process, from a
// fresh client address per call. Both classes must answer 401 and report
// exactly one authn_login_fail, and nothing else: no lock, no throttle.
func (e *env) passwordLogin(src *sources) flow {
	return flow{
		name: "password login (wrong password)",
		call: func(ctx context.Context, s subject) error {
			body := url.Values{
				httpsec.DefaultLoginUsernameParam: {s.name}, httpsec.DefaultLoginPasswordParam: {badPassword},
			}.Encode()
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, httpsec.DefaultLoginPath, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.RemoteAddr = src.next() + ":51000"

			rec := httptest.NewRecorder()
			e.login.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				return fmt.Errorf("status %d, want 401", rec.Code)
			}

			return nil
		},
		check: func(s subject, callErr error) error {
			if callErr != nil {
				return callErr
			}

			if evs := e.loginEvents.since(); len(evs) != 1 || evs[0] != event.AuthnLoginFail {
				return fmt.Errorf("events %v, want exactly [%s]", evs, event.AuthnLoginFail)
			}

			// A known subject is recorded under the account's key and the
			// identifier as typed; an unknown one under the identifier alone.
			// A known subject that failed to resolve would show one key.
			want := int64(1)
			if s.known {
				want = 2
			}

			got := e.loginKeys.Swap(0)
			if got != want {
				return fmt.Errorf("attempt keys recorded %d, want %d (a known subject records 2, an unknown one 1)", got, want)
			}

			return nil
		},
		finish: func() error { return nil },
	}
}

// passwordResetHTTP posts to the password-reset request endpoint over
// loopback, naming a fresh client per call. Both classes must answer 202 and
// report no throttle; the known class sends one message.
func (e *env) passwordResetHTTP(src *sources) flow {
	endpoint := e.resetHTTP.URL + httpsec.DefaultPasswordResetRequestPath

	return flow{
		name: "password reset (http)",
		call: func(ctx context.Context, s subject) error {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
				strings.NewReader(url.Values{"email": {s.name}}.Encode()))
			if err != nil {
				return err
			}

			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Forwarded-For", src.next())

			resp, err := e.resetClient.Do(req)
			if err != nil {
				return err
			}

			defer func() { _ = resp.Body.Close() }()

			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				return err
			}
			if resp.StatusCode != http.StatusAccepted {
				return fmt.Errorf("status %d, want 202", resp.StatusCode)
			}

			return nil
		},
		check: func(s subject, callErr error) error {
			if callErr != nil {
				return callErr
			}
			if evs := e.resetEvents.since(); slices.Contains(evs, event.ExcessRateLimitExceeded) {
				return fmt.Errorf("events %v: the source guard refused the request", evs)
			}

			to := ""
			if s.known {
				to = s.name
			}

			return e.box.expect(to)
		},
		finish: e.box.settled,
	}
}
