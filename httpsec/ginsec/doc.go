// Package ginsec runs scrty's security chain in front of gin handlers.
//
// It is the gin half of the same chain a net/http consumer mounts: the chain is
// built once with httpsec.New and the options that deployment wants, and
// Middleware puts it in front of the gin engine. Nothing about the decisions
// changes — the same request, the same configuration and the same refusal —
// because gin's context carries both net/http types, so the chain's own
// net/http request and response implementations are reused here rather than
// reimplemented.
//
//	chain, err := httpsec.New(
//		httpsec.EnableFormLogin(deps),
//		httpsec.EnableBearerToken(bearer),
//	)
//	if err != nil {
//		return err
//	}
//
//	engine := gin.New()
//	engine.Use(logging(), metrics())     // before the chain: see below
//	engine.Use(ginsec.Middleware(chain))
//	engine.GET("/reports", handler)
//
// # Register logging and metrics before the chain
//
// gin middleware registered after this one does not run for a request the chain
// refused, or for one the chain answered itself — a login, a logout, the key
// set. Both stop the remaining gin handlers, which is what keeps a route from
// overwriting the answer. Anything that must see every request, such as access
// logging or metrics, therefore goes before the chain, where it still observes
// the response the chain wrote on the way back out.
//
// # Routes registered before the chain, and a chain mounted twice
//
// The chain guards what gin dispatches after Use adds it. A route registered
// before the middleware is added is not guarded by the chain, so mount the
// chain before registering the routes it must protect.
//
// Mounting one chain twice on a request, for example on the engine and again on
// a group, runs it once: the second mount lets the request through. Two
// different chains both run, each counting its own attempts.
//
// The second mount lets the request through as the first mount judged it. A
// middleware placed between the two mounts that changes what a rule reads (the
// host, a header, the query) is therefore not judged again, and neither is a
// request that HandleContext re-dispatches on the same path, which is judged as
// the first pass was: put such middleware before the first mount.
//
// # Refusals
//
// A refusal is registered on gin's error channel and answered with the status
// httpsec.StatusForError gives, set but not committed. So a consumer's own gin
// error middleware — registered before the chain, reading c.Errors after
// c.Next() — still owns the status, the headers and the body, and a deployment
// with no error middleware at all is still answered the mapped status with an
// empty body rather than 200.
//
// The chain's httpsec.WithErrorHandler is the net/http entrypoint's and does
// not run here. gin's error channel is this adapter's equivalent, and it is
// where a gin application already handles every other error.
//
// One refusal is committed instead of left open for that error middleware: a
// 404 for a request gin matched no route for at all, such as a federated
// login path naming an unregistered provider. Left open, gin's own no-route
// fallback would write its default "404 page not found" body there, which the
// net/http and fiber adapters never send for the same refusal. This adapter
// commits that one case with an empty body instead, so a consumer's own gin
// error middleware cannot re-render it — every other refusal, including a 404
// on a route gin did match, keeps the rule above.
//
// A consumer whose error middleware renders every refusal declares it with
// WithRefusalsRendered, and that 404 is then left open for it too:
//
//	engine.Use(errorMiddleware())                                   // first
//	engine.Use(ginsec.Middleware(chain, ginsec.WithRefusalsRendered()))
//
// The library cannot check the declaration. If it is broken (no error
// middleware, one registered after Middleware, or one that skips some errors),
// such a request is answered with gin's own "404 page not found" text, which carries no
// refusal text but differs from the other adapters' empty 404.
//
// To answer refusals as RFC 9457 problem documents, register prblm's gin
// middleware, ginprblm.Middleware, before the chain, with the prblmsec module's
// option (github.com/kartaladev/scrty/httpsec/prblmsec):
//
//	engine.Use(ginprblm.Middleware(prblm.WithNamespace("/probs"), problems.Option()))
//	engine.Use(ginsec.Middleware(chain))
//
// That needs no option here. ginprblm defers the response header, so it renders
// even the chain's own 404 for a request gin matched no route for, with or
// without WithRefusalsRendered. The option is for a consumer's own error
// middleware that writes the response immediately, as above; a gin deployment
// with no renderer at all answers that 404 with an empty body.
//
// # Client addresses
//
// The adapter hands the chain the raw transport peer, the Host header in its
// normalised form (see Hosts below), the connection's TLS state and the
// headers as received. A request is therefore
// attributed to its transport peer, the one address a client cannot choose for
// itself, unless the chain's own httpsec.EnableTrustedProxies trusts a proxy
// in front of it, which resolves the client, scheme and host the same way on
// every adapter.
//
// gin's own proxy settings have no effect on the chain: engine.SetTrustedProxies,
// c.ClientIP() and gin's forwarded-header options are never consulted. gin
// trusts every proxy until configured, so its client address is one a client
// can choose. A handler that wants the address the chain resolved reads
// httpsec.ClientFromContext(c.Request.Context()).
//
// A transport that is not a TCP connection, such as an in-memory test
// transport or a Unix socket, reports an unspecified peer: one that is not in
// host and port form, and the chain attributes such a request to no address.
// The chain's refusal of an empty, malformed or unspecified address applies to
// it, and a proxy on a Unix socket cannot be trusted by EnableTrustedProxies,
// which matches prefixes of addresses.
//
// # Hosts
//
// The chain hands its rules, and the gin handlers behind it, a request whose
// host is normalised as the net/http adapter normalises it: the ASCII letters
// lower-cased and every trailing dot removed, the port kept, so Host
// "DOCS.Example.:8443" reads "docs.example:8443". URL.Host is normalised the
// same way when it is set. A host holding a non-ASCII byte, and an empty one,
// are handed on as sent. A host rule (httpsec.RequestWithHost) therefore
// judges the host a gin handler that routes by c.Request.Host compares, even
// one that compares exactly. The chain works on a copy of the request, with a
// URL of its own: the *http.Request the caller handed gin is not modified, and
// c.Request is the copy from the chain onwards, including in a gin middleware
// registered before the chain once c.Next() returns. That guarantee assumes
// the chain runs before whatever routes by host.
//
// # Per-endpoint authorization
//
// NewGuards builds the guards a consumer puts on individual routes, mirroring
// httpsec.Guards and refusing the same way: the error on gin's channel, the
// mapped status, and the route never reached.
//
// Guards are built with an authorizer, with WithChainAuthorizer to rely on the
// one the chain publishes on each request, or with both. Building them with
// neither fails with an error wrapping httpsec.ErrConfig.
//
// When the chain passes the request on, c.Request carries the chain's context
// afterwards, so a gin middleware registered before the chain reads that context
// after c.Next() returns. A request refused before the chain reached the gin
// handlers keeps its c.Request; one refused after them (an interceptor that
// returns an error after next) keeps the chain's context.
package ginsec
