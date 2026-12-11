package ginsec

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/internal/ascii"
	"github.com/kartaladev/scrty/internal/guardauth"
)

// Middleware runs the chain in front of the gin handlers registered after it.
//
// gin's context carries both net/http types, so the chain's own net/http
// request and response implementations are reused rather than reimplemented:
// one abstraction, adapted once, behaves the same here as it does behind
// net/http.
//
// A gin route behind it reads everything the chain resolved — the caller, the
// session, the authorizer — through c.Request.Context() as usual, because the
// chain's context is written back onto the request immediately before the rest
// of the gin handlers run. It is derived from the incoming request's context
// and never replaces it, so a value gin middleware outside the chain set, and
// the client's own cancellation, both survive.
//
// A refusal is registered on gin's error channel and answered with the mapped
// status, set but not committed, so the consumer's own error middleware still
// owns the status, the headers and the body. A request the chain answered
// itself — a login, a logout, the key set — stops the gin handlers with no
// status of its own, so neither a matched route nor a no-route handler can
// overwrite what the chain wrote.
//
// One refusal is committed instead of left open: a 404 for a request gin
// matched no route for at all, such as a path a chain endpoint would own but
// that names an unregistered provider. gin's own no-route fallback writes its
// default "404 page not found" body there whenever nothing has been written,
// which the other adapters never send for the same refusal; committing an
// empty body keeps the three answering alike, at the cost that a consumer's
// own gin error middleware cannot re-render that one case, unless the
// consumer passes WithRefusalsRendered to declare that its error middleware
// renders every refusal. Every other refusal, and every 404 on a route gin did
// match, still leaves the status open for it.
//
// The chain's own WithErrorHandler is the net/http entrypoint's, and does not
// run here: on gin the refusal goes to gin's error channel instead, which is
// where a gin consumer already handles every other error. An error middleware
// that answers authenticate.ErrUnavailable with 503 reopens the oracles
// httpsec.StatusForError warns of.
//
// A stream goes through gin's writer, and through whatever a gin middleware outside
// this one replaced c.Writer with. A replacement that adds a FlushError is asked to
// flush before a status is named, so on a path with no route it can send a live stream
// under the 404 gin holds there. Otherwise the stream flushes with the replacement's
// Flush, or with gin's if that is what it unwraps to, and one that does nothing cannot
// be told from one that delivered.
//
// Handlers registered after this one do not run for a refused or self-answered
// request, so logging and metrics belong before it.
//
// Routes registered before this middleware is added are not guarded by the
// chain. Mounting one chain twice on a request, for example on the engine and again
// on a group, runs it once: the second mount lets the request through. Two
// different chains both run, each counting its own attempts.
//
// The second mount lets the request through as the first mount judged it, so a
// middleware between the two mounts that changes what a rule reads (the host, a
// header, the query) is not judged again, nor is a request HandleContext
// re-dispatches on the same path. Put such middleware before the first mount.
//
// The rules and the gin handlers read the request's host normalised (ASCII
// lower-cased, every trailing dot removed, port kept), on a copy of the
// request: see the package documentation's Hosts section.
//
// A nil chain is a wiring mistake and panics here, at wiring time, rather than
// on the first request a server takes.
//
// When the chain passes the request on, c.Request carries the chain's context
// afterwards, so a gin middleware registered before the chain reads that context
// after c.Next() returns. A refused request does too, so the consumer's error
// middleware reads what the run resolved, the client, the CSP nonce and the
// chain's logger, as the net/http adapter's error handler does: refused before
// the gin handlers ran, c.Request carries the context the chain's run ended
// with; refused after them (an interceptor that returns an error after next),
// the chain's context the gin handlers ran on. Either way the context has the
// run's values and none of its cancellation or deadline, so an error
// middleware rendering the refusal is not cut short by a client that went
// away.
func Middleware(chain *httpsec.Chain, opts ...Option) gin.HandlerFunc {
	if chain == nil {
		panic("ginsec: Middleware needs a chain; a nil one would serve every request unguarded")
	}

	cfg := newConfig(opts)

	return func(gc *gin.Context) {
		// The rules and the gin handlers behind the chain read one host, the
		// one a host router compares: on a copy, so the request the caller
		// handed gin is not written to.
		gc.Request = withNormalisedHost(gc.Request)

		// The raw transport peer and headers, never gin's ClientIP: gin trusts
		// every proxy until configured, and which proxies may name a client is
		// the chain's decision (httpsec.EnableTrustedProxies), made the same
		// way on every adapter.
		request := httpsec.NewHTTPRequest(gc.Request)

		// reached reports whether the chain ran the gin handlers behind it. It
		// separates a request the chain passed through from one an interceptor
		// answered itself, which are told apart by nothing else: both leave the
		// chain with no error.
		reached := false

		// The fold is built once per chain; only this request's terminal, the
		// step that runs the remaining gin handlers, is recorded per request,
		// because that step is the only place that still holds gin's own
		// context, and smuggling it through the exchange would let every
		// interceptor reach past the abstraction the chain exists to present.
		//nolint:contextcheck // ex.Context() derives from gc.Request.Context(), which is what is written back here
		run := chain.Assemble(func(ex *httpsec.Exchange) error {
			reached = true

			// Written back before the rest of the gin handlers run, so a route
			// reads the caller and the session through c.Request.Context() as
			// usual.
			gc.Request = gc.Request.WithContext(ex.Context())
			gc.Next()

			return nil
		})

		ex := httpsec.NewExchange(
			gc.Request.Context(), request, httpsec.NewHTTPResponseWriter(streamWriter{gc.Writer}))

		if err := run(ex); err != nil {
			// The refusal is answered on the run's values without its
			// cancellation, as the net/http adapter answers one: the
			// context the run's step ended with, which carries the client,
			// the CSP nonce, the chain's logger and its status lookup.
			// Before the route ran gc.Request is still on the context the
			// chain began on and answers none of them, so it is replaced;
			// once the route ran it already carries the chain's context, and
			// keeps its values with the cancellation taken off. Either way
			// the consumer's error middleware reads them on c.Request.
			gc.Request = gc.Request.WithContext(answerContext(gc.Request.Context(), ex, reached))

			cfg.refuse(gc.Request.Context(), gc, err)

			return
		}

		if !reached {
			// A request the chain answered itself. A bare abort, with no status
			// of its own: the chain has already written what it wanted, and
			// anything set here would be a second answer over the first.
			gc.Abort()
		}
	}
}

// withNormalisedHost returns r when its host is already normal, else a
// shallow copy whose Host, and URL.Host when non-empty, are normalised by
// ascii.NormaliseHost: ASCII letters lower-cased and every trailing dot
// removed, the port kept, a host holding a non-ASCII byte and an empty one
// left as they are. The copy gets a URL of its own, so the caller's request
// and URL are never written to. NormaliseHost is idempotent, so a request a
// chain mounted further out already normalised is handed on as it is.
func withNormalisedHost(r *http.Request) *http.Request {
	host := ascii.NormaliseHost(r.Host)

	urlHost := ""
	if r.URL != nil {
		urlHost = ascii.NormaliseHost(r.URL.Host)
	}

	if host == r.Host && (r.URL == nil || urlHost == r.URL.Host) {
		return r
	}

	cp := r.WithContext(r.Context())
	cp.Host = host

	if r.URL != nil {
		u := *r.URL
		u.Host = urlHost
		cp.URL = &u
	}

	return cp
}

// answerContext is the context a refusal of ex's run is answered on. Before
// the route ran (reached false) it is the run's final context, through
// guardauth.AnswerContext, which is what the net/http adapter hands its error
// handler; once the route ran it is current, the chain's context the route
// read, which already carries the run's values. Both are without their
// cancellation or deadline: the answer is written after the run, often because
// the client went away, and the consumer's error middleware must not find its
// context already done. AnswerContext never answers nil for an exchange
// NewExchange built; current, without its cancellation, is the fallback
// should it.
func answerContext(current context.Context, ex *httpsec.Exchange, reached bool) context.Context {
	if !reached {
		if ctx := guardauth.AnswerContext(ex); ctx != nil {
			return ctx
		}
	}

	return context.WithoutCancel(current)
}

// refuse answers a refusal the one way this adapter answers one.
//
// The error goes on gin's channel first, so a consumer's error middleware
// handles it the way it handles every other error of their application.
//
// The status is set with Status rather than AbortWithStatus: Status is lazy and
// Abort does not commit it, so error middleware further out can still choose
// the status, set its own headers and write its own body. AbortWithStatus
// writes the header block there and then, and would leave a consumer unable to
// render anything at all.
//
// The status is set, and not merely the error registered, because with no error
// middleware at all registering and aborting answers 200 with an empty body —
// a refusal served as a success. A response an interceptor already committed is
// left alone: it chose that status, and this is not the place to take it back.
//
// One case is committed here instead of left open: a 404 for a request gin
// matched no route for at all. gin's own no-route fallback writes its default
// "404 page not found" body whenever a 404 reaches it with nothing written —
// a body the net/http and fiber adapters never send for the same refusal, and
// the only way to keep the three answering alike. The cost is that a
// consumer's own gin error middleware cannot re-render this one case: by the
// time it runs, the empty body is already on the wire. With
// WithRefusalsRendered that case is left open too, because the consumer has
// declared an error middleware that renders it. Every other refusal, and every
// 404 on a route gin did match, is left exactly as above.
//
// ctx is the context the refusal is classified on, and an abort that
// classification meets reported on: one that answers the logger and status
// lookup of the chain handling the request.
func (cfg config) refuse(ctx context.Context, gc *gin.Context, err error) {
	_ = gc.Error(err)

	if !gc.Writer.Written() {
		status := statusFor(ctx, err)
		gc.Status(status)

		if status == http.StatusNotFound && gc.FullPath() == "" && !cfg.refusalsRendered {
			gc.Writer.WriteHeaderNow()
		}
	}

	gc.Abort()
}

// refuse answers a refusal with the default configuration. The guards answer
// through it, so they never see WithRefusalsRendered. On a route gin matched,
// which is where guards normally run, the option has no effect anyway. A guard
// used globally on a path gin has no route for still commits a 404 with an
// empty body, even when Middleware was given the option. To render guard
// refusals, use WithGuardErrorHandler.
func refuse(gc *gin.Context, err error) {
	config{}.refuse(gc.Request.Context(), gc, err)
}

// statusFor is the status the core classifies err with, for a request whose
// context is ctx. The core's lookup takes no context, so an abort it meets
// would be written to slog.Default(): the chain's own lookup is asked first,
// and an abort it meets is written to the logger of the chain handling the
// request and answered 500, as the core answers it, without asking again.
func statusFor(ctx context.Context, err error) int {
	if guardauth.ReportLookupAbort(ctx, err) {
		return http.StatusInternalServerError
	}

	return httpsec.StatusForError(err) //nolint:contextcheck // the core's lookup takes no context, and it reports no abort here
}
