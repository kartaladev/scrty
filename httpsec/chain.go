package httpsec

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/guardauth"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/pkg/logsample"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/token/onetime"
)

// registration is one interceptor and the slot it was registered at, with the
// sequence it arrived in so a stable sort keeps two interceptors at one slot in
// the order the consumer registered them.
type registration struct {
	interceptor Interceptor
	order       Order
	seq         int
}

// Chain is the assembled security chain.
//
// It is built once by New and is then safe for concurrent use: assembling and
// running a request read the registrations and never write them, so one chain
// serves every request of a server rather than being rebuilt per request.
type Chain struct {
	// registrations is already sorted into the order the interceptors run in,
	// because the order is a property of the chain rather than of one request
	// and sorting it per request would repeat the same work on every one.
	registrations []registration

	// The settings the options resolved, frozen at construction. They are read
	// while serving and never written, which is what makes one chain safe to
	// share across every request.
	engine *policy.Engine
	logger *slog.Logger

	// loggerGiven is whether the consumer gave WithLogger. Only then does a
	// run answer ctxlog.Key with logger; otherwise logger routes, and a run
	// leaves the key to the context it began on (chainRun.Value).
	loggerGiven bool

	// enrolmentLifetime is how long a session marked for an enrolment
	// challenge may live, handed to every built-in that marks one.
	enrolmentLifetime time.Duration

	// enforced holds the challenge kinds something on this chain enforces,
	// handed to every built-in that marks a raised challenge, so a kind raised
	// at runtime that nothing enforces is refused rather than marked and served.
	enforced map[policy.ChallengeKind]bool

	// perRequest is the per-request phase every exchange run through this
	// chain carries, so EvaluatePerRequest reaches the chain's engine,
	// enforcer set, enrolment lifetime, session manager and clock. It is built
	// once, at construction.
	perRequest *perRequestPhase

	// csrfOptOut is whether the chain was built with WithoutCSRFProtection,
	// handed to every exchange it runs (CheckCSRFToken).
	csrfOptOut bool

	// privilegeMemo is whether every request run through the chain carries a
	// new privilege memo, which WithoutPrivilegeMemo turns off.
	privilegeMemo bool

	// mfa is the MFA interceptor EnableMFA registered, and nil without one.
	// Every second-factor challenge the chain returns carries the methods it
	// looks up (challengeMethods).
	mfa *mfaInterceptor

	// errorHandler is what a refusal is answered with, and nil means the
	// library's own default: the mapped status and no body.
	errorHandler func(w http.ResponseWriter, r *http.Request, err error)

	refusalInterval time.Duration
	refusalReporter func(key string, suppressed int)

	// reportRefusals is the reporter every sampler of the chain reports to:
	// refusalReporter, or else the default summary record. It is never nil.
	reportRefusals summaryReporter

	// sampler bounds the chain's own refusal records. It is built once, at
	// construction, so every request of every flow shares one set of windows.
	sampler *refusalSampler

	// clients resolves each request's client address, host and transport
	// security before the first interceptor runs (clientResolver.begin).
	clients *clientResolver

	// headers is the security-headers layer, and nil unless EnableSecurityHeaders
	// enabled it. The chain applies its header step to a refusal written outside
	// the layer's slot (see Assemble).
	headers *securityHeaders

	// refusalSteps are the steps features run on a refusal written outside
	// every interceptor's slot (see Assemble), after the security headers'.
	// A feature that marks its own responses registers one with the wiring
	// hook, so its refusals are marked too.
	refusalSteps []func(*Exchange)

	// endpoints is the inventory of the built-in operations the chain answers,
	// collected once at construction and never written after. Endpoints hands
	// out copies of it.
	endpoints []Endpoint

	// templates holds the resolved path of every template endpoint
	// (MatchTemplate) in endpoints, gathered with fold and never written
	// after, so the decoded-shape check at the entry reads them on every
	// encoded request without collecting them again (refuseTemplateLookalike).
	templates []string

	// events delivers the chain's security events, and is nil unless
	// EnableSecurityEvents gave it a sink. Every request carries it on its
	// context (eventsink), so whatever decides an outcome on the request
	// reports it there.
	events *eventEmitter

	// fold is the chain's interceptors composed once, outermost first: step i
	// calls interceptor i with step i+1, and the innermost step calls the
	// terminal of the run in progress on the exchange (runTerminal). It is
	// shared by every request, so it holds no terminal of its own; Assemble
	// records the terminal on the exchange instead.
	fold Next

	// firstGate is the position, in run order, of the first registration that
	// is one of the built-in gates (recovery, enrolment, second factor,
	// password change), and -1 when the chain has none.
	firstGate int

	// gates is the set of built-in gates the chain enables, built with fold
	// and never written after. A run of another chain inside this chain's
	// gates may publish a session only when its chain enables every gate in
	// it (gatesRunning).
	gates gateSet

	// switchRotates is whether a switch of the active role on this chain
	// rotates a cookie session: WithSwitchableRoles is on and the chain's
	// cookie session rotates at RotateOnRoleSwitch. Only a run of such a
	// chain gives its exchange the guard that orders a switch against the
	// handler's return (roleSwitchGuard). It is built with fold and never
	// written after.
	switchRotates bool

	// foldOnce builds fold and firstGate. New runs it once construction has
	// settled the registrations; Assemble runs it too, so a Chain that did not
	// come from New still gets its fold.
	foldOnce sync.Once
}

// refusalLogFlusher is implemented by an interceptor that holds a component
// keeping a refusal-log sampler of its own, so FlushRefusalLogs can reach it
// without knowing which built-in it is. It flushes everything it holds even
// when one flush fails, and returns the failures joined, or nil.
type refusalLogFlusher interface{ flushRefusalLogs() error }

// FlushRefusalLogs reports every suppressed refusal count the chain can reach,
// for example from a shutdown hook, so counts held for a window that will never
// close are not lost. Each component reports through its own reporter or
// logger, exactly as its own flush does.
//
// It reaches:
//
//  1. The chain's own sampler (WithRefusalLogInterval, WithRefusalLogReporter).
//  2. The enrolment path of EnableMFAEnrolment.
//  3. The verification throttle EnableMFA builds.
//  4. The per-source guards of EnableFormLogin and EnableBasicAuth (the
//     password-login guard they share), EnableAPIKey, EnableMagicLink, handoff
//     redemption under EnableOIDCLogin, the passwordless begin under
//     EnablePasskeys and EnableAccountRecovery, whether built over the default
//     limiter or over one the consumer supplied. Each keeps its own sampler.
//     It reports to the consumer's WithRefusalLogReporter when one was given;
//     otherwise it writes its own summary ("ratelimit: refusal records
//     suppressed", with a flow attribute), through the logger option when
//     there is one, else the chain the key's records went to, else the
//     default logger.
//  5. The authenticator given to EnableFormLogin or EnableBasicAuth, when it
//     implements logsample.Flusher.
//  6. The oidc.RelyingParty given to EnableOIDCLogin, which in turn flushes its
//     identity broker when that can flush, and the oidc.Handoff given
//     beside it, when there is one.
//  7. The passkey.Passkeys given to EnablePasskeys.
//  8. The policy engine given to WithPolicyEngine, which flushes every
//     registered policy implementing logsample.Flusher, including one
//     registered after the chain was built.
//
// The chain's own sampler is flushed first and the policy engine last; items 2
// to 7 are reached through the registered built-ins holding them, in the order
// the chain runs those built-ins.
//
// A component whose flush fails does not stop the others: everything above is
// flushed, and the errors are returned joined (errors.Join), the policy
// engine's own joined error included, or nil when none failed. The library's
// own components never fail to flush, so an error comes from a consumer's
// authenticator, identity broker or policy. It makes Chain a
// logsample.Flusher itself.
//
// A flush reports what is pending and forgets it, so calling this more than
// once, flushing a component directly as well, or flushing two chains that
// share a component reports each suppressed count once.
//
// It does not reach:
//
//   - A component the consumer holds but never gave the chain, such as an
//     authenticator used only outside it. The consumer flushes that itself.
//   - A signingkey.Keys, which is not a chain dependency and flushes its
//     own refusal logs when its background loops stop.
func (c *Chain) FlushRefusalLogs() error {
	c.sampler.Flush()

	var errs []error

	for _, r := range c.registrations {
		if f, ok := r.interceptor.(refusalLogFlusher); ok {
			if err := f.flushRefusalLogs(); err != nil {
				errs = append(errs, err)
			}
		}
	}

	if c.engine != nil {
		if err := c.engine.FlushRefusalLogs(); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

var _ logsample.Flusher = (*Chain)(nil)

// Assemble puts the chain around terminal and returns its outermost step.
//
// It is what an integration calls to put the chain in front of its own
// handler: terminal is that handler, adapted to Next, and the returned Next is
// the whole chain with the handler innermost.
//
// Interceptors run in ascending slot order with the lowest outermost. Two
// interceptors at one slot run in the order they were registered.
//
// The interceptors are composed once per chain, not per call: the returned
// step records terminal on the exchange it runs, for the length of that run,
// and the innermost step reaches it from there. A step reached on an exchange
// the chain is not running, such as one an interceptor built itself and passed
// on, or one kept and called after its run returned, reaches no terminal and
// returns an error wrapping ErrConfig.
//
// The returned step puts back, as it returns, a panic included, what it found
// on the exchange when it was entered: the context, Session, Authentication,
// and everything else the run resolved or the chain configured on it. A run's
// state is therefore read inside the run, in terminal; read after the step
// returns, the exchange holds what it held before the run. A chain assembled
// inside another on one exchange leaves the outer run's state as it found it.
// That holds for a nested chain with its own terminal. A chain composed around
// the rest of a run (inner.Assemble(next)) puts back, when its step returns,
// what the outer run's later interceptors set inside it, so an outer
// interceptor before that point reads, after next, the state from before the
// inner step. Read a run's state in the terminal.
// Request and Writer are never put back, and nor is the record that the
// request's refusal was reported, which is shared by the runs nested on one
// exchange, so a refusal is reported once, and is cleared when a run starts
// with no other run live on the exchange, so an exchange run again reports
// that run's refusal.
//
// Continuation needs no code here. An interceptor stops the request by not
// calling the next step, and an error travels back out through every enclosing
// frame unchanged, because no frame of the fold inspects it.
func (c *Chain) Assemble(terminal Next) Next {
	c.foldOnce.Do(c.buildFold)

	return func(ex *Exchange) error {
		// What this run may change on the exchange is put back as it returns,
		// a panic included, so the caller, an enclosing chain's interceptor
		// among them, reads after the step what it held before it, and an
		// exchange run many times does not carry every earlier run's context.
		// It is recorded before the re-entry check, so a pass-through is
		// covered too, where it changes nothing the terminal did not.
		//
		// The outermost run also keeps, just before that, the context its step
		// ends with (finalCtx), so the refusal it returns is answered with the
		// values the run resolved, the client, the CSP nonce and the logger,
		// rather than with the context put back. A nested run keeps nothing:
		// by the time the outermost step returns, the nested run's scope has
		// been put back, so what it set does not reach the answer.
		outermost := ex.terminalCount() == 0
		scope := ex.saveScope()

		defer func() {
			if outermost {
				ex.finalCtx = ex.Context()
			}

			ex.restoreScope(scope)
		}()

		// An outermost run, with no other run live on the exchange, reports
		// its own refusal, whatever an earlier run of the exchange reported.
		// Nested runs share the record, so one refusal is reported once.
		if outermost {
			ex.refusalReported = false
			ex.abortReported = false
			ex.runCtx = nil
			ex.finalCtx = nil

			// An exchange run again starts with its handler not yet
			// returned. Every run of its earlier pass has ended, each
			// after any switch in progress on it, so the mark is cleared
			// under the lock, never read outside it (roleSwitchGuard). Only
			// the exchange that made the guard reopens it: one that took it
			// from the request would reopen the request's (ownsRoleSwitch).
			if ex.roleSwitch != nil && ex.ownsRoleSwitch {
				ex.roleSwitch.mark(false)
			}
		}

		// A chain entered again on a request it is already running on, such
		// as one mounted both at an application and at one of its groups,
		// passes the request straight on: a second run would verify the
		// credentials and touch the counters again. Another chain, or this
		// one for another method or path (an in-process forward), runs in
		// full.
		method, path := ex.Request.Method(), ex.Request.EscapedPath()

		outer := nearestRun(ex.Context())
		if outer.ranOn(c, method, path) {
			return terminal(ex)
		}

		// The entry is removed however the run ends, a panic included, so the
		// exchange never holds the terminal of a run that is over.
		ex.pushTerminal(c, terminal)
		defer ex.popTerminal(c)

		// The run is marked on the context before anything else reads it, so
		// whatever the terminal hands that context to, an adapter's mount of
		// this chain further in included, sees the run in progress, and,
		// through its gatesBegun, whether this chain's gates are running
		// (gatesRunning). The gate mark itself is scoped to the first gate's
		// frame (buildFold), so neither a run of this exchange that has ended
		// nor an earlier pass of this run leaves it set.
		//
		// A chain that can switch roles with a cookie-session rotation gives
		// the exchange its guard, if no run has yet, before the run is marked
		// and so before anything on it can resolve a session or switch: the
		// only switch that takes the guard is one on a run of such a chain
		// (roleSource.holdRun), which carries the guard from its start, and
		// from then on every handler entered or returning on the exchange,
		// whichever chain's, finds the guard (runTerminal). A terminal
		// entered before the guard existed had nothing to clear: a new guard
		// starts with its handler not yet returned.
		//
		// An exchange of its own, which an adapter's mount builds over the
		// same request and writer, takes the guard of the nearest run it is
		// nested in that carries one, whatever its own chain: its handler's
		// return then waits for a switch that run's handler started, as one
		// on the same exchange does, rather than writing the response
		// alongside it. The copy a consumer's session delivery is handed
		// (detachedCopy) takes none, and neither does an exchange built over
		// its context or one derived from it (inheritedGuard): the delivery
		// is called inside a switch, under the guard's lock, which a run on
		// any of them would then wait for forever.
		if ex.roleSwitch == nil && !ex.detached {
			ex.roleSwitch = inheritedGuard(ex.Context(), outer)
			ex.ownsRoleSwitch = false
		}

		var guard *roleSwitchGuard
		if c.switchRotates {
			if ex.roleSwitch == nil {
				ex.roleSwitch = &roleSwitchGuard{lock: make(chan struct{}, 1)}
				ex.ownsRoleSwitch = true
			}

			guard = ex.roleSwitch
		}

		run := &chainRun{Context: ex.Context(), chain: c, method: method, path: path, parent: outer, guard: guard}
		ex.SetContext(run)

		// The outermost run's context outlives its step (runCtx is not put
		// back), so an adapter answering a refusal made before its route ran
		// classifies and reports it on this chain's lookup and logger. A run
		// nested on the exchange leaves it to the outermost one, the chain the
		// adapter mounted.
		if ex.runCtx == nil {
			ex.runCtx = run
		}

		// The run is marked over as it returns, a panic included. On a run
		// that carries the guard it is marked under the guard's lock, so a
		// role switch in progress on it, which a run whose handler never
		// returned (an interceptor answered first) has no other way to wait
		// for, finishes first, and one after is refused (chainRun.end).
		defer run.end()

		// The exchange is handed the chain's per-request phase before the
		// first interceptor runs, so a consumer interceptor's
		// EvaluatePerRequest judges it as the built-ins do.
		ex.perRequest = c.perRequest
		ex.csrfOptOut = c.csrfOptOut

		// The request carries the chain's event delivery before anything
		// decides an outcome on it, so every decision below reports through
		// it (emitEvent) and a request no sink watches carries nothing.
		if c.events != nil {
			ex.SetContext(eventsink.With(ex.Context(), c.events.emit))
		}

		// Every request carries a memo of its own, made here and so shared by
		// no other request, before any interceptor, guard or handler can make
		// a privilege check. It is made on each run, so a chain nested inside
		// another, or a request forwarded in-process, starts from a clean one.
		if c.privilegeMemo {
			ex.SetContext(authorize.WithRequestMemo(ex.Context()))
		}

		// Client resolution is not an interceptor: it runs once, here, before
		// the first interceptor, so every interceptor and the handler read the
		// one resolved answer, and a forwarded host on none of the allowed
		// hosts is refused before any of them runs.
		if err := c.clients.begin(ex); err != nil {
			c.refuseAtEntry(ex)

			return err
		}

		// A path with a dot segment or an empty segment ("//"), as sent or
		// decoded once, or one that does not decode, is refused before any
		// interceptor runs: a router may resolve it to a path
		// other than the one the rules, the guards and the cool-down judge.
		// It is refused after client resolution, which reads no path, so the
		// 400 carries the headers the resolved request earns, those sent only
		// on a secure response behind a trusted TLS-terminating proxy
		// included, and a host client resolution refuses gets that refusal
		// instead. Only the header-profile matchers and the refusal steps
		// still see the path, and only to choose the headers of the empty
		// 400. There is no opt-out (refuseDotSegments).
		if err := refuseDotSegments(path); err != nil {
			c.refuseAtEntry(ex)

			return err
		}

		// An encoded path that could be taken for a template endpoint's is
		// refused here too, before any interceptor, so it is answered as
		// malformed before its method or credentials are judged, and nothing
		// that reads the decoded path takes it for the built-in's operation.
		// RouteFolding is read from the resolved request, which forwards it.
		// What is refused, and how, is refuseTemplateLookalike's to say.
		if err := refuseTemplateLookalike(c.templates, path, routeFolding(ex.Request).Case); err != nil {
			c.refuseAtEntry(ex)

			return err
		}

		// The refusals that can arise anywhere in the chain, a cross-site
		// request or an invalid proof among them, are reported once, here,
		// as the request leaves it (emitRefusal).
		err := c.fold(ex)
		if err != nil {
			emitRefusal(ex, err)
		}

		return err
	}
}

// chainRunKey is the context key a chainRun answers to.
type chainRunKey struct{}

// chainRun marks a context as carrying a run of chain in progress for one
// method and escaped path. It is the context itself, rather than a value
// stored under a key, so marking a run costs one allocation.
//
// parent is the run marked on the context this run began on, nearest first,
// so a chain mounted inside another chain inside itself (A, B, then A again)
// still finds its own run past the other chain's.
type chainRun struct {
	context.Context //nolint:containedctx // the run marks the context it wraps, and is that context

	chain  *Chain
	method string
	path   string
	parent *chainRun

	// guard is the exchange's role-switch guard when the run's chain can
	// switch roles with a cookie-session rotation (Chain.switchRotates), and
	// nil otherwise. It is set as the run is made and never written after,
	// so a switch on another goroutine reads it without a race.
	// It sits before the two flags so the run stays in the allocation size
	// class it had without it.
	guard *roleSwitchGuard

	// done is set as the run returns. A context kept past its run, by a
	// goroutine the handler started or a value detached from the request,
	// then marks nothing, so a request sent on it later is judged in full.
	// It is atomic because such a goroutine may read it while the run ends.
	// It is set only by end.
	done atomic.Bool

	// gatesBegun is set while the first gate's frame of this run is running,
	// and put back as that frame returns, a panic included. A run of another
	// chain inside it, on this exchange or on a fresh one an adapter built,
	// finds it through the parent links and publishes no session unless its
	// chain enables every gate this run's chain enables (gatesRunning).
	// It is atomic for the same reason as done.
	gatesBegun atomic.Bool
}

// Value answers chainRunKey with the run, guardauth.LookupKey with the status
// lookup a guard behind the chain asks about its refusal (lookupAbort),
// ctxlog.Key with the chain's logger when the consumer gave one (WithLogger),
// and every other key from the context the run began on. Answering the lookup and the logger here, rather than
// storing them on the context, costs a request nothing.
//
// The logger is how a component with no logger of its own that the chain
// runs — the policy engine, policy.UsableMFAMethods — writes its records where
// the chain writes its own. It is answered here, the one place every request
// through the chain passes, rather than at each call into such a component,
// so no call site can forget it. It is the chain's configuration, not the
// request's: a context kept past its run answers it still, and carries no
// other request's data. A run of another chain nested inside this one answers
// first, with its own logger. A chain given no logger answers none here: its
// default is a routing logger, which names no destination of its own, so the
// key is left to the context the run began on, where an enclosing chain's
// logger is found. The innermost chain given a logger wins.
func (r *chainRun) Value(key any) any {
	switch key.(type) {
	case chainRunKey:
		return r
	case guardauth.LookupKey:
		return guardauth.Lookup(lookupAbort)
	case ctxlog.Key:
		if r.chain.loggerGiven {
			return r.chain.logger
		}
	}

	return r.Context.Value(key)
}

// end marks the run over: under its guard's lock when it carries one, so a
// role switch in progress on it finishes first and one after is refused.
func (r *chainRun) end() {
	if r.guard == nil {
		r.done.Store(true)

		return
	}

	r.guard.acquireAlways()
	defer r.guard.release()

	r.done.Store(true)
}

// roleSwitchGuard orders the role switches made on one request against the
// return of its handler, the innermost one, the consumer's own. It belongs to
// the exchange, not to a run, so that when chains nest on the exchange every
// chain's code after its handler, the inner chains' included, follows a
// switch in progress, and a switch is refused once the consumer's handler has
// returned to any of them.
//
// lock is held by a switch that rotates a cookie session
// (roleSource.holdRun) from its check of handled and of its run's end
// through its rotation and the cookie it sets on the response. The handler's
// entry and return (runTerminal) and a run's end (chainRun.end) take it too,
// so a switch in progress delays them: every interceptor's code after the
// handler sees what the switch wrote and races none of it, and a switch that
// takes the lock after the return is refused. It is a one-slot channel rather
// than a sync.Mutex so that a switch waiting for it gives up when its context
// ends (acquire); the chain's own steps always wait (acquireAlways). None of
// them takes any other lock while holding it, so they wait at most for the
// switch holding it.
type roleSwitchGuard struct {
	lock chan struct{}

	// handled is set, under lock, as a handler on any exchange sharing the
	// guard returns, and cleared, under lock, as a handler is entered on the
	// exchange that made the guard (Exchange.ownsRoleSwitch): by an
	// interceptor that passes the request on a second time, or by a chain
	// run again on the exchange. A handler entered on an exchange that took
	// the guard (inheritedGuard) never clears it; its entry only waits for a
	// switch in progress. A chain the request's handler left running on a
	// goroutine of its own, entering its handler after the request's handler
	// has returned, therefore leaves a switch from the request's code after
	// next refused. The accepted consequence, in the safe direction: on an
	// exchange that took the guard, a switch in the second pass of an
	// interceptor that runs next twice is refused once the first pass has
	// returned. It is read and written only under lock, by every holder
	// alike.
	//
	// Every handler's return sets it, whichever chain's, because the
	// consumer's handler is the innermost terminal: a chain nested as
	// another's handler returns only after it. A handler that itself runs
	// another chain on its exchange and then switches is therefore refused.
	//
	// The guard is shared beyond the goroutine running the request's chains.
	// A chain the handler runs on a goroutine of its own, on an exchange
	// built over the request's context, takes the guard too
	// (inheritedGuard). Its handler's entry and return wait for a switch in
	// progress on the request, and its return sets handled, so a switch on
	// the request after it is refused: the safe outcome, accepted rather
	// than told apart from the request's own handler. The one exchange that
	// never shares it is a session delivery's detached copy, with every
	// exchange built under it (detachedBoundary).
	handled bool
}

// acquire takes g's lock, waiting for it until ctx ends, in which case it
// returns ctx's error and holds nothing. A ctx already ended takes nothing,
// even when the lock is free.
func (g *roleSwitchGuard) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	select {
	case g.lock <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// acquireAlways takes g's lock, waiting for it however long the switch
// holding it takes.
func (g *roleSwitchGuard) acquireAlways() {
	g.lock <- struct{}{}
}

// release releases g's lock.
func (g *roleSwitchGuard) release() {
	<-g.lock
}

// mark records, under g's lock, whether the request's handler has returned:
// it waits for a role switch in progress on the request.
func (g *roleSwitchGuard) mark(handled bool) {
	g.acquireAlways()
	defer g.release()

	g.handled = handled
}

// inheritedGuard returns the role-switch guard an exchange whose context is
// ctx takes from the runs it is nested in: that of outer or of the nearest run
// outer began inside that carries one, and nil when none does. A guard carried
// by a run a session delivery's detached copy was made inside
// (detachedBoundary), or by a run that run began inside, is not taken: the
// delivery runs under that guard's lock. A guard carried by a run made under
// the copy, on the delivery's own chains, is.
//
// The boundary is looked up only once a guard is found, so a request whose
// runs carry none pays nothing for it.
func inheritedGuard(ctx context.Context, outer *chainRun) *roleSwitchGuard {
	for r := outer; r != nil; r = r.parent {
		if r.guard == nil {
			continue
		}

		if b, ok := ctx.Value(detachedBoundaryKey{}).(*detachedBoundary); ok && b.covers(r) {
			return nil
		}

		return r.guard
	}

	return nil
}

// nearestRun returns the run in progress marked nearest on ctx, or nil when
// none is. A finished run is skipped for the run it began inside, so a
// context kept past its run, or an exchange run again, links no new run to a
// finished one.
func nearestRun(ctx context.Context) *chainRun {
	r, _ := ctx.Value(chainRunKey{}).(*chainRun)
	for r != nil && r.done.Load() {
		r = r.parent
	}

	return r
}

// ranOn reports whether c is running, on r or a run r began inside, for
// method and path. A nil r reports false.
func (r *chainRun) ranOn(c *Chain, method, path string) bool {
	for ; r != nil; r = r.parent {
		if r.chain == c && r.method == method && r.path == path && !r.done.Load() {
			return true
		}
	}

	return false
}

// runOf returns the run of c in progress marked nearest on ctx, or nil when
// none is: a consumer interceptor may have replaced the context with one that
// does not derive from the run's.
func runOf(ctx context.Context, c *Chain) *chainRun {
	for r := nearestRun(ctx); r != nil; r = r.parent {
		if r.chain == c && !r.done.Load() {
			return r
		}
	}

	return nil
}

// gatesRunning reports whether a run in progress on ctx, the nearest or any
// run it began inside, is inside the gates of a chain that enables a gate c
// does not. Such a run's gates would not judge what c publishes, since c has
// no gate of their kind. A run of c itself never counts: c's own gates judge
// what it publishes, and a run of c inside its own gates is a request the
// handler forwarded through c, which runs in full. Skipping those runs by
// identity is only a short-circuit: covers already decides it, since a chain's
// gate set covers its own. A finished run counts for
// nothing, its gate mark included. A nil c enables no gate. The walk is as
// deep as the chains nested on one request, compares gate sets of fixed size
// and allocates nothing.
func gatesRunning(ctx context.Context, c *Chain) bool {
	var have gateSet
	if c != nil {
		have = c.gates
	}

	for r := nearestRun(ctx); r != nil; r = r.parent {
		if r.chain == c || !r.gatesBegun.Load() || r.done.Load() {
			continue
		}

		// A marked run always has a chain; one without is refused rather
		// than read as enabling no gate.
		if r.chain == nil || !have.covers(r.chain.gates) {
			return true
		}
	}

	return false
}

// gateSet is a set of the built-in gates, one bit per entry of gateOrder, so
// it has a fixed size and comparing two sets allocates nothing.
type gateSet uint8

// gateSetOf returns the set of the built-in gates among registrations, named
// by gateKind, the one helper that tells a gate from any other interceptor.
func gateSetOf(registrations []registration) gateSet {
	var s gateSet

	for _, r := range registrations {
		kind, ok := gateKind(r.interceptor)
		if !ok {
			continue
		}

		if i := slices.Index(gateOrder[:], kind); i >= 0 {
			s |= 1 << i
		}
	}

	return s
}

// covers reports whether s holds every gate in other.
func (s gateSet) covers(other gateSet) bool { return other&^s == 0 }

// refuseAtEntry prepares the response to a refusal decided at the chain's
// entry, before the first interceptor: a host client resolution does not
// allow, or, once client resolution has answered, a path with a dot segment or
// an empty segment.
// Either way the headers are chosen against the resolved request, so a
// request a trusted proxy made secure gets the secure-only headers. No
// interceptor runs for it, the
// security-headers one included, so the layer's headers are set here, on the
// exchange's writer and before a consumer's error handler sees the refusal,
// and the features' refusal steps are run.
func (c *Chain) refuseAtEntry(ex *Exchange) {
	if c.headers != nil {
		c.headers.applyHeaders(ex.Writer, ex.Request)
	}

	for _, step := range c.refusalSteps {
		step(ex)
	}
}

// buildFold composes the registrations into fold, finds firstGate and
// records the chain's gate set.
//
// The fold runs backwards: the innermost step is built first, and each
// interceptor outside it wraps what has been built so far.
func (c *Chain) buildFold() {
	c.firstGate = slices.IndexFunc(c.registrations, func(r registration) bool {
		_, ok := gateKind(r.interceptor)

		return ok
	})
	c.gates = gateSetOf(c.registrations)
	c.templates = templatePaths(c.endpoints)
	c.switchRotates = c.perRequest != nil && c.perRequest.roleSwitching &&
		slices.ContainsFunc(c.registrations, func(r registration) bool {
			cookie, ok := r.interceptor.(*sessionCookie)

			return ok && cookie.rotatesAt(RotateOnRoleSwitch)
		})

	next := c.runTerminal
	for i := len(c.registrations) - 1; i >= 0; i-- {
		// inner and interceptor are bound per iteration, so each closure keeps
		// the step and the interceptor belonging to its own frame.
		inner := next
		interceptor := c.registrations[i].interceptor

		if i == c.firstGate {
			// The first gate's frame marks this run's entry on the
			// exchange, and this run on its context, before the gate runs,
			// whatever the gate then decides, so nothing inside it, a later
			// gate's slot-mate, an interceptor between two gates or a chain
			// mounted further in included, can publish a session no gate
			// judged (PublishSession). The entry, not the exchange, carries
			// the mark, so a different chain nested on the same exchange
			// that enables every gate this chain enables still publishes.
			// Both marks are put back as the frame returns, a panic
			// included, so they hold exactly while the gates run: a second
			// pass through the fold, or a later run of the exchange,
			// publishes before the gates as the first did.
			next = func(ex *Exchange) error {
				// A step reached on an exchange this chain is not running
				// has no entry to mark, so its gates could not stop a
				// session published past them. It is refused before the
				// gate runs, as its innermost step would refuse it.
				at := ex.topTerminal(c)
				if at < 0 {
					return errNoRun
				}

				// The entry is marked and put back by position, as
				// runTerminal clears running: a run entered from inside the
				// gate can grow the stack and move spilled entries.
				entry := ex.terminalAt(at)
				before := entry.gatesBegun
				entry.gatesBegun = true

				run := runOf(ex.Context(), c)
				var runBefore bool
				if run != nil {
					runBefore = run.gatesBegun.Swap(true)
				}

				defer func() {
					if at < ex.terminalCount() {
						if e := ex.terminalAt(at); e.chain == c {
							e.gatesBegun = before
						}
					}

					if run != nil {
						run.gatesBegun.Store(runBefore)
					}
				}()

				return interceptor.Intercept(ex, inner)
			}

			continue
		}

		next = func(ex *Exchange) error { return interceptor.Intercept(ex, inner) }
	}

	c.fold = next
}

// errNoRun is what a step of the fold returns when it is reached on an
// exchange its chain is not running.
var errNoRun = fmt.Errorf("%w: an interceptor passed on an exchange this chain is not running", ErrConfig)

// runTerminal is the fold's innermost step: it calls the terminal of the run
// of c in progress on ex.
//
// While that terminal runs, its entry is marked running, so the same chain
// entered again from inside it starts a run of its own, and a step of the
// outer run reached from there finds the outer run's terminal, as it would
// were each run folded separately.
func (c *Chain) runTerminal(ex *Exchange) error {
	i := ex.topTerminal(c)
	if i < 0 {
		return errNoRun
	}

	// A handler entered again, by an interceptor that passes the request on
	// a second time, may switch roles again while it runs. Without a guard
	// on the exchange no switch can rotate, and nothing is locked. The mark
	// is cleared under the guard's lock and never read outside it: chains
	// on other goroutines may share the guard (roleSwitchGuard). Only the
	// exchange that made the guard clears it. On one that took it from the
	// request, the entry only waits for a switch in progress, so a chain left
	// running after the request's handler returned cannot reopen the request
	// to switches (ownsRoleSwitch).
	if g := ex.roleSwitch; g != nil {
		if ex.ownsRoleSwitch {
			g.mark(false)
		} else {
			g.acquireAlways()
			g.release()
		}
	}

	// The entry is marked running only once a switch in progress has
	// released the guard: a switch that delivers its cookie through a
	// consumer's SessionDelivery copies the exchange, this entry included
	// (detachedCopy), so no write to the exchange on the handler's goroutine
	// may overlap it.
	entry := ex.terminalAt(i)
	next := entry.next
	entry.running = true

	// The mark is cleared by position, not through entry: a run entered from
	// inside the terminal can grow the stack and move its spilled entries.
	//
	// The handler's return is marked on the exchange's guard, a panic or
	// Goexit included, before any interceptor's code after next runs, this
	// chain's or that of a chain this run is nested in: it waits for a role
	// switch in progress on the request, so that code sees the switch's
	// writes (the exchange's session and context, the response's cookie) and
	// races none of them, and every switch after it is refused. The guard is
	// read again here, since a chain run inside the terminal may have made
	// it. It is marked before the entry's running mark is cleared, so that
	// write, like every later one on this goroutine, follows the switch's
	// copy of the exchange (detachedCopy) rather than racing it.
	defer func() {
		if g := ex.roleSwitch; g != nil {
			g.mark(true)
		}

		if i < ex.terminalCount() {
			if e := ex.terminalAt(i); e.chain == c {
				e.running = false
			}
		}
	}()

	return next(ex)
}

// builtInEnforcer names the library's own gate for a challenge kind: the
// option that enables it, and what the challenge asks for.
type builtInEnforcer struct {
	option string

	// what says in words what the challenge asks for, so the error reads
	// without knowing the constant.
	what string
}

// builtInEnforcers maps every challenge kind the library raises to the
// built-in gate that enforces it.
//
// A kind counts as enforced only when that gate is enabled, never because
// something else occupies the gate's slot: a consumer interceptor placed with
// Before(OrderMFAChallenge) lands on OrderMFAEnrolment and would otherwise pass
// for the enrolment gate while confining nothing. The chain cannot tell what an
// arbitrary interceptor does, so it counts only the gates it knows.
var builtInEnforcers = map[policy.ChallengeKind]builtInEnforcer{
	policy.ChallengeMFA:            {option: "EnableMFA", what: "a second factor"},
	policy.ChallengePasswordChange: {option: "EnablePasswordChangeGate", what: "a password change"},
	policy.ChallengeMFAEnrolment:   {option: "EnableMFAEnrolment", what: "a second-factor enrolment"},

	// The account-recovery kind is listed so WithChallengeEnforcer refuses it
	// as a library kind rather than accepting it as the consumer's. It never
	// counts as enforced: no policy may raise it (see refuseGateOnly).
	policy.ChallengeAccountRecovery: {option: "EnableAccountRecovery", what: "an account recovery's binding"},
}

// refuseGateOnly refuses kind when it is one only a built-in gate raises,
// never a policy.
//
// The account-recovery kind is the one such kind. The recovery gate raises it
// directly, and only on a session an account recovery created; nothing would
// confine an ordinary session a policy challenged with it. Accepting such a
// declaration and letting the challenged request through would relax the
// policy silently, so assembly refuses a policy that declares it, and a policy
// added later that raises it refuses the request, whether or not the recovery
// gate is on.
func refuseGateOnly(kind policy.ChallengeKind, subject string) error {
	if kind != policy.ChallengeAccountRecovery {
		return nil
	}

	return newConfigError("%s %s, which only the recovery gate raises: it confines a session "+
		"an account recovery created, and nothing would confine an ordinary session a policy "+
		"challenged with it, so remove it from the policy", subject, kind)
}

// refuseUnenforcedChallenges refuses a chain whose policies can raise a
// challenge that nothing on it would enforce.
//
// A challenge raised per request is marked pending on the session and the
// request continues, because the gate for that kind is what enforces it and
// the endpoint that resolves it has to stay reachable. With no gate, every
// challenged session is marked and then served anyway: the caller goes on
// having satisfied nothing, and no error, no status and no record says so.
//
// That silence is why this is a construction error rather than a documented
// caution. A chain that does not build serves no traffic, whereas a chain that
// builds and quietly ignores a policy is indistinguishable, from the outside,
// from one enforcing it. There is no option to switch it off.
//
// Every kind a registered policy declares is checked against
// enforcedChallenges: a built-in kind needs its built-in gate enabled, and a
// kind the library does not know needs the consumer's WithChallengeEnforcer. A
// policy that does not declare its challenges is taken to raise none — see
// policy.Challenger, which says why, and what a consumer whose own policy
// challenges has to do so that this check can see it.
func (c *config) refuseUnenforcedChallenges() error {
	if c.engine == nil {
		return nil
	}

	enforced := c.enforcedChallenges()

	for _, kind := range c.engine.DeclaredChallenges() {
		if err := refuseGateOnly(kind, "a registered policy declares"); err != nil {
			return err
		}

		if enforced[kind] {
			continue
		}

		if b, ok := builtInEnforcers[kind]; ok {
			return newConfigError("a registered policy can raise %s, a challenge for %s, but "+
				"nothing on this chain enforces it: add %s, or remove the policy",
				kind, b.what, b.option)
		}

		return newConfigError("a registered policy can raise %s, but nothing on this chain "+
			"enforces it: register your gate for it and declare it with "+
			"WithChallengeEnforcer, or remove the policy", kind)
	}

	return nil
}

// enforcedChallenges is every challenge kind something on this chain
// enforces: a built-in kind whose built-in gate is enabled, and each kind the
// consumer declared with WithChallengeEnforcer.
//
// It is the one set both halves of the check read. The assembly check reads
// the policies registered when the chain is built; the chain checks a
// challenge raised at runtime against this same set, so a policy added to the
// engine afterwards, which the assembly check never saw, still cannot raise a
// challenge that is marked and then served.
func (c *config) enforcedChallenges() map[policy.ChallengeKind]bool {
	enforced := make(map[policy.ChallengeKind]bool, len(c.builtInGates)+len(c.consumerEnforced))

	for kind := range c.builtInGates {
		enforced[kind] = true
	}

	for kind := range c.consumerEnforced {
		enforced[kind] = true
	}

	return enforced
}

// ordered returns the registrations sorted into the order they run in: by slot
// ascending, and within one slot by the sequence they were registered in.
//
// The sort is stable and the sequence is compared explicitly, so neither the
// sort's own tie-breaking nor the order the options happened to be applied in
// can reorder two interceptors that share a slot.
func (c *config) ordered() []registration {
	regs := slices.Clone(c.registrations)
	slices.SortStableFunc(regs, func(a, b registration) int {
		if a.order != b.order {
			return cmp.Compare(a.order, b.order)
		}
		return cmp.Compare(a.seq, b.seq)
	})
	return regs
}

// Order is an interceptor's position in the chain. The lowest order is
// outermost, so an interceptor with a lower order wraps every one above it and
// the downstream handler is innermost.
//
// The named slots are spaced by at least twenty-five, and the slots either side
// of each are left free, so a consumer can register immediately before or
// after any built-in with Before and After without choosing a number that a
// later scrty release might want.
type Order int

// The slots the library's own interceptors occupy, and the ones reserved for
// the interceptors other capabilities add. They are ordered outermost first:
// a request is served the key set before anything tries to authenticate it, is
// authenticated before a gate or a challenge judges it, and is authorized last,
// when everything it is judged on has been resolved.
const (
	// OrderJWKS serves the public key set, which is answered for anyone.
	OrderJWKS Order = 100

	// OrderOIDC is federated login: the authorize redirect, the callback, the
	// handoff redemption and back-channel logout. See EnableOIDCLogin.
	OrderOIDC Order = 200

	// OrderFormLogin is the form and JSON login endpoint.
	OrderFormLogin Order = 300

	// OrderMagicLink is reserved for one-time link requests and redemptions.
	OrderMagicLink Order = 350

	// OrderPasswordReset is the password-reset request and redeem endpoints
	// (EnablePasswordReset), which answer callers who cannot log in: after the
	// one-time link slot, and outside every authenticator, so a stale
	// credential a client still sends cannot refuse a reset before it is
	// heard.
	OrderPasswordReset Order = 360

	// OrderAccountRecoveryEndpoints is the account-recovery endpoints, which
	// answer callers who cannot log in. They sit outside Basic, API key and
	// bearer authentication, so a stale credential a client still sends
	// cannot refuse a recovery before it is heard. See EnableAccountRecovery.
	OrderAccountRecoveryEndpoints Order = 375

	// OrderPasskeyLogin is passwordless passkey login, a first factor of its
	// own: after the one-time link slot and the account-recovery endpoints,
	// and before Basic authentication.
	OrderPasskeyLogin Order = 380

	// OrderBasicAuth is HTTP Basic authentication.
	OrderBasicAuth Order = 400

	// OrderResourceServer is the resource server: access tokens for the
	// chain's APIs (EnableResourceServer). It is after the provider's own
	// endpoints, which answer their own tokens, and before the session-token
	// bearer, so a recognised access token is claimed first. A consumer
	// interceptor meant to see access tokens before the resource server
	// registers before this slot.
	OrderResourceServer Order = 425

	// OrderAPIKey is reserved for API key authentication.
	OrderAPIKey Order = 450

	// OrderMTLS is reserved for client certificate authentication.
	OrderMTLS Order = 475

	// OrderBearerToken is bearer token authentication.
	OrderBearerToken Order = 500

	// OrderMFAChallenge is reserved for the second-factor verify endpoint and
	// the gate that holds a pending challenge.
	OrderMFAChallenge Order = 600

	// OrderPasswordChange is the gate a session owing a password change is
	// held at, and the endpoint that resolves it.
	OrderPasswordChange Order = 650

	// OrderReauthentication is the re-authentication endpoints, at which a
	// full session proves its user again. It is inside every gate, the
	// password-change gate included, so a session owing any challenge, or
	// confined to enrolment or recovery, is refused by that gate before it
	// can re-prove; and it is outside the passkey endpoints and session
	// renewal. See EnableReauthentication.
	OrderReauthentication Order = 655

	// OrderPasskeys is the passkey endpoints that need a session: registration
	// and its confirmations, and the listing, rename and remove endpoints. It
	// is inside every gate, the password-change gate included, so each gate
	// has already decided whether the session may reach them. See
	// EnablePasskeys.
	OrderPasskeys Order = 660

	// OrderSessionRenewal is the session renewal endpoint. It is inside bearer
	// authentication, which resolves the session it renews, and inside every
	// gate that confines a session (recovery, enrolment, second factor,
	// password change), so a confined session is refused by its gate before it
	// can renew its way out. It is outside logout and the session-touch step.
	// See EnableSessionRenewal.
	OrderSessionRenewal Order = 675

	// OrderLogout ends the session.
	OrderLogout Order = 700

	// OrderSessionTouch records activity, and runs after the handler has
	// returned so a refused request is recorded too.
	//
	// An endpoint in an earlier slot that answers a request itself never reaches
	// it, so such a request records nothing. The signal stream (OrderSessionSignals)
	// relies on that. A consumer's interceptor in an earlier slot that records activity
	// itself asks RecordsSessionActivity first.
	//
	// Recording activity persists only the session's last-access time and idle
	// deadline. A handler that changes any other field of the session, such as
	// its Data, must persist it with Sessions.Save (or the store's Save): this
	// step never saves it.
	OrderSessionTouch Order = 800

	// OrderAuthorizer is the authorization stage, innermost of the built-ins
	// because it judges everything the earlier slots resolved.
	OrderAuthorizer Order = 900
)

// OrderMFAEnrolment is the second-factor enrolment gate and its endpoints. It
// is Before(OrderMFAChallenge), immediately outside the second-factor gate, so
// a session confined to enrolment is refused before anything at the
// second-factor slot, the verify endpoint included, can answer it. It is the
// one named slot not spaced from its neighbour, so that no other named slot
// lies between the two gates.
//
// That does not mean nothing runs between them: a consumer interceptor
// registered at Before(OrderMFAChallenge) shares this slot, and slot-mates run
// in the order they were registered. Registered after EnableMFAEnrolment's
// option, it runs between the two gates, after an enrolment-only session has
// already been refused. Registered before it, it runs ahead of the enrolment
// gate and sees such a session, as every interceptor outside the gate does.
const OrderMFAEnrolment = OrderMFAChallenge - 1

// OrderAccountRecovery is the recovery gate, which confines a session an
// account recovery created to the endpoints that bind a new authenticator or
// change its password, and to logout. It is Before(OrderMFAEnrolment), after
// bearer authentication has resolved the session and outside every gate a
// recovery-pending session must not be judged by first: the enrolment gate,
// the second-factor gate and the password-change gate. Like OrderMFAEnrolment
// it is not spaced from its neighbour, so that no other named slot lies
// between the recovery gate and the enrolment gate.
//
// A consumer interceptor registered at Before(OrderMFAEnrolment) shares this
// slot, and slot-mates run in the order they were registered.
const OrderAccountRecovery = OrderMFAEnrolment - 1

// Before is the slot immediately outside order, which runs just before it.
func Before(order Order) Order { return order - 1 }

// After is the slot immediately inside order, which runs just after it and before
// the next named slot.
func After(order Order) Order { return order + 1 }

// RegisterInterceptor runs interceptor at slot at.
//
// There is no default: a chain registers only the built-ins its Enable options
// asked for, and this is how a consumer adds one of their own. Use Before and
// After to sit immediately outside or inside a named slot. Registering two
// interceptors at one slot is allowed, and they run in the order they were
// registered.
//
// A consumer interceptor registered at a built-in's exact slot is that
// built-in's slot-mate, and the two run in the order their options were
// given: registered after the Enable option, it runs inside the built-in;
// before, outside it.
//
// An interceptor that authenticates a request publishes what it resolved with
// WithCaller, which is what the built-in first factors use. Publishing with
// authenticate.WithAuthentication alone announces the event without the caller,
// and every guard behind the interceptor then refuses a caller it had just
// authenticated.
//
// One meant to see OAuth access tokens before the resource server judges
// them (EnableResourceServer) registers before OrderResourceServer: a token
// the resource server recognises is accepted or refused there, and never
// handed on.
//
// One that authenticates on a session, publishing it with
// Exchange.PublishSession, belongs at OrderBearerToken, no later, so the
// recovery cool-down and the recovery, enrolment, second-factor and
// password-change gates judge the session it publishes: an interceptor after
// OrderBearerToken judges a request by the session it carries when it runs. Once a request has entered the first of those gates
// the chain has enabled, PublishSession refuses a session with an error
// wrapping ErrConfig, answered with a 500: registered after a gate, between
// two gates, or at a gate's slot after its Enable option, such an
// interceptor fails every request it authenticates.
//
// A nil interceptor, including an interface holding a nil pointer, is refused
// when the chain is built: it can only ever panic on the first request.
func RegisterInterceptor(interceptor Interceptor, at Order) Option {
	return func(c *config) error {
		if nilcheck.IsNil(interceptor) {
			return newConfigError("RegisterInterceptor was given no interceptor for slot %d", at)
		}

		c.registrations = append(c.registrations, registration{interceptor: interceptor, order: at, seq: c.seq})
		c.seq++
		return nil
	}
}

// mfaChallengeTaskPrefix starts the name of each challenge method's expiry
// task; the method's name follows it.
const mfaChallengeTaskPrefix = "mfa-challenges:"

// ExpiryTasks returns the tasks that delete the expired one-time state of the
// components the chain builds itself, in this order:
//
//  1. "mfa-challenges:<method>" for each challenge method (an
//     mfa.ChallengeMethod, such as a passkey) given to EnableMFA, in the
//     order given. Its pending challenges are issued to a signed-in user who
//     still owes a second factor. A method with no challenge step, such as
//     TOTP, keeps no pending state and contributes no task.
//  2. "reauth-challenges:<method>" for each of those challenge methods when
//     EnableReauthentication is given, in the same order. Its re-proof
//     challenges are issued to a signed-in user proving themselves again,
//     under a purpose of their own, in the store given to
//     WithReauthenticationChallengeStore or a default in-memory one.
//  3. The tasks of the recovery.Recoverer that EnableAccountRecovery builds:
//     "recovery-issued-codes" when issued codes are enabled, and
//     "recovery-finish-tokens" and "recovery-cancel-tokens" when the core may
//     hold a recovery. See recovery.Recoverer.ExpiryTasks.
//
// A component that is not enabled contributes nothing, and a chain with none
// returns an empty, non-nil slice. Passing that alone to expiry.NewRunner
// fails with expiry.ErrNoTasks rather than building a runner that sweeps
// nothing.
//
// The tasks run over the very managers that serve the chain's requests, so a
// sweep reaches the state those requests issued, whether it lives in the
// default in-memory stores or in the stores given to WithMFAChallengeStore,
// WithReauthenticationChallengeStore, WithRecoveryCore's
// recovery.WithIssuedCodeStore or recovery.WithHoldTokenStore. Each purges through its own manager, which
// removes only tokens that are expired and older than that manager's issuance
// window, so a sweep never frees the challenge limit or the issued-code limit.
// The sweep EnableMFA's begin runs inline, at most once per issuance window per
// method, is unaffected; these tasks also cover a method nobody has begun
// lately.
//
// No task sets an Interval, because only the deployment knows its cadence, and
// none accepts a cutoff. They never delete sessions, MFA enrolments, passkeys,
// API keys, OIDC links or recovery records. A store that does not implement
// onetime.Reaper makes its task fail with an error matching both
// expiry.ErrPurgeUnsupported and onetime.ErrReapUnsupported.
//
// State of components the consumer builds and hands to the chain is theirs to
// sweep with those components' own tasks: session.ExpiryTask,
// magiclink.ExpiryTask, (*passkey.Passkeys).ExpiryTasks, oidc.FlowExpiryTask
// and oidc.HandoffExpiryTask. A consumer renames a returned task by setting its
// Name, or leaves one out.
func (c *Chain) ExpiryTasks() []expiry.Task {
	tasks := []expiry.Task{}

	for _, r := range c.registrations {
		if i, ok := r.interceptor.(*mfaInterceptor); ok {
			tasks = append(tasks, i.expiryTasks()...)
		}
	}

	for _, r := range c.registrations {
		if i, ok := r.interceptor.(*reauthInterceptor); ok {
			tasks = append(tasks, i.expiryTasks()...)
		}
	}

	for _, r := range c.registrations {
		if i, ok := r.interceptor.(*recoveryInterceptor); ok && i.recoverer != nil {
			tasks = append(tasks, i.recoverer.ExpiryTasks()...)
		}
	}

	return tasks
}

// expiryTasks returns a task per challenge method, over the manager its begin
// issues challenges with, in the methods' configured order.
func (i *mfaInterceptor) expiryTasks() []expiry.Task {
	var tasks []expiry.Task

	for _, m := range i.methods {
		if mgr, ok := i.challenges[m.Name()]; ok {
			tasks = append(tasks, onetime.ExpiryTaskNamed(mfaChallengeTaskPrefix+m.Name(), mgr))
		}
	}

	return tasks
}

// msgRefusalsSuppressed is the record the default reporter writes for a key
// whose counts are about to be discarded.
const msgRefusalsSuppressed = "httpsec: refusal logs suppressed"

// summaryReporter is what a sampler reports a key's held-back count to. sum
// is the sampler's own Summaries, which remembers where each key's records
// went; a reporter the consumer supplied has no use for it.
type summaryReporter func(sum *ctxlog.Summaries, key string, suppressed int)

// refusalSampler is a component's log sampler together with the Summaries
// that remembers where each of its keys was last written, so the summary of
// a key goes to the destination the key's own records went to and to no
// other chain's log. A nil refusalSampler writes every record.
type refusalSampler struct {
	inner     *logsample.Sampler
	summaries ctxlog.Summaries
}

// newRefusalSampler builds a sampler over interval whose held-back counts go
// to report, together with the sampler's own Summaries.
func newRefusalSampler(interval time.Duration, report summaryReporter) *refusalSampler {
	s := &refusalSampler{}
	s.inner = logsample.New(interval, logsample.WithReporter(func(key string, suppressed int) {
		report(&s.summaries, key, suppressed)
	}))

	return s
}

// Allow is logsample.Sampler.Allow; a nil s allows everything.
func (s *refusalSampler) Allow(key string, now time.Time) (bool, int) {
	if s == nil {
		return true, 0
	}

	return s.inner.Allow(key, now)
}

// Flush is logsample.Sampler.Flush; a nil s has nothing to report.
func (s *refusalSampler) Flush() {
	if s != nil {
		s.inner.Flush()
	}
}

// note remembers where the record for key, which the sampler just let through,
// is written. It is called only after the suppression gate: a record the
// sampler held back is written nowhere, so it must not move its key's summary.
func (s *refusalSampler) note(ctx context.Context, log *slog.Logger, key string) {
	if s != nil {
		s.summaries.Note(ctx, log, key)
	}
}

// logSampled writes at most one record per key per window, carrying the count
// it stood in for.
//
// A nil sampler, or one built with an interval of zero or less, writes every
// record: sampling is a defence against a flood filling a disk, and a consumer
// who would rather have every line says so through WithRefusalLogInterval.
func logSampled(
	ctx context.Context,
	s *refusalSampler,
	log *slog.Logger,
	level slog.Level,
	now time.Time,
	key, msg string,
	attrs ...slog.Attr,
) {
	write, suppressed := s.Allow(key, now)
	if !write {
		return
	}

	s.note(ctx, log, key)

	if suppressed > 0 {
		// Attached only when it says something. Padding every ordinary record
		// with suppressed=0 costs an operator a column that is almost always
		// noise, and hides the records where the count matters.
		attrs = append(attrs, slog.Int("suppressed", suppressed))
	}

	log.LogAttrs(ctx, level, msg, attrs...)
}

// refusalLogReporter is the reporter the chain's samplers report to: the
// consumer's (WithRefusalLogReporter), or else the default summary record
// through the chain's logger.
//
// It is resolved after every option has been applied, because which reporter
// and which logger that is is not settled until then.
func (c *config) refusalLogReporter() summaryReporter {
	if c.refusalReporter != nil {
		report := c.refusalReporter

		return func(_ *ctxlog.Summaries, key string, suppressed int) { report(key, suppressed) }
	}

	return c.reportSuppressedRefusals
}

// reportSuppressedRefusals is the default reporter before the chain exists:
// the same summary record, through the logger the options settled on.
func (c *config) reportSuppressedRefusals(sum *ctxlog.Summaries, key string, suppressed int) {
	summariseSuppressed(sum, c.logger, msgRefusalsSuppressed, key, suppressed)
}

// summariseSuppressed writes the summary record msg of a sampler's suppressed
// counts for key. The record has no request context, so it goes where sum
// remembers key's own records went (ctxlog.Summaries.For): log itself when
// the consumer gave one, else the chain whose record for key was written
// last, else slog.Default() as it is when the record is written. It is never
// another chain's logger, because a key can carry a user identifier.
func summariseSuppressed(sum *ctxlog.Summaries, log *slog.Logger, msg, key string, suppressed int) {
	sum.For(log, key).LogAttrs(context.Background(), slog.LevelWarn, msg,
		slog.String("key", key),
		slog.Int("suppressed", suppressed))
}

// now reads the chain's time source when it is called, not when the
// interceptor that holds it was built, so WithClock takes effect wherever it
// stands among the options.
func (c *config) now() time.Time { return c.clock.Now() }
