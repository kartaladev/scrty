// Package fibersec runs scrty's security chain in front of fiber handlers.
//
// It is the fiber half of the same chain a net/http consumer mounts: the chain
// is built once with httpsec.New and the options that deployment wants, and
// Middleware puts it in front of the fiber app. Nothing about the decisions
// changes — the same request, the same configuration and the same refusal —
// but nothing is converted either: the request and response abstractions the
// chain reads and writes through are implemented over fiber's own context, so
// a secured request never becomes a net/http request.
//
//	chain, err := httpsec.New(
//		httpsec.EnableFormLogin(deps),
//		httpsec.EnableBearerToken(bearer),
//	)
//	if err != nil {
//		return err
//	}
//
//	app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
//	app.Use(logging(), metrics())     // before the chain: see below
//	app.Use(fibersec.Middleware(chain))
//	app.Get("/reports", handler)
//
// # Register logging and metrics before the chain
//
// fiber middleware registered after this one does not run for a request the
// chain refused, or for one the chain answered itself — a login, a logout, the
// key set. Both stop the remaining handlers, which is what keeps a route from
// overwriting the answer. Anything that must see every request, such as access
// logging or metrics, therefore goes before the chain, where it still observes
// the response the chain wrote on the way back out.
//
// # Routes registered before the chain, and a chain mounted twice
//
// The chain guards what fiber dispatches after Use adds it. A route registered
// before the middleware is added is not guarded by the chain, so mount the
// chain before registering the routes it must protect.
//
// Mounting one chain twice on a request, for example on the application and
// again on a group, runs it once: the second mount lets the request through.
// Two different chains both run, each counting its own attempts.
//
// The second mount lets the request through as the first mount judged it. A
// middleware placed between the two mounts that changes what a rule reads (the
// host, a header, the query) is therefore not judged again, and neither is a
// request that RestartRouting sends back through the same path: put such
// middleware before the first mount.
//
// # Routing and path matching
//
// fiber routes several spellings of a path to one handler, and the chain's
// path matchers (httpsec.RequestWithPath, RequestWithPathPrefix and
// RequestWithPathPattern) select what fiber routes, so a deny rule for
// "/admin" cannot be passed by asking for "/ADMIN" (CWE-647). The request this
// package gives the chain declares fiber's folding (httpsec.RouteFolding), and
// the matchers apply it:
//
//   - with CaseSensitive false, fiber's default, the ASCII letters A to Z are
//     compared without regard to case, and only those: every other byte, a
//     non-ASCII letter included, must match exactly, as in fiber;
//   - with StrictRouting false, fiber's default, trailing slashes the client
//     wrote literally are ignored, and "/" stays "/". An encoded slash ("%2F")
//     is not: fiber trims the raw path and routes "/public%2F" to "/:doc", not
//     to "/public", so RequestWithPath("/public") does not select it either.
//     The encoded slash stays part of the last segment, so a pattern ending
//     in "*", which matches that segment whole, does select it:
//     RequestWithPathPattern("/admin/*") selects "/admin/x%2F", which fiber
//     routes to "/admin/:id" with the id "x%2F";
//   - with UnescapePath true, fiber decodes the path before it trims and
//     routes, so "/admin%2F" is routed to "/admin", and every trailing slash
//     of the decoded path is ignored, an encoded one included, so a deny for
//     "/admin" selects it.
//
// The declaration is read from the serving app's own Config once per request,
// when this package builds the request it gives the chain, so nothing outlives
// the request and one Middleware used on two apps follows each app.
// A sub-app attached with Mount is served under its parent's Config, and the
// matchers follow the parent. There is no fibersec option for it: an option
// that turned the fold off could only reopen the bypass.
//
// To match exactly, set CaseSensitive and StrictRouting to true on the app.
// Each fold is declared on its own, so setting one leaves the other in force.
//
// The path itself is never folded: Request.Path is as the client sent it, and
// a predicate of your own that compares it sees "/ADMIN". It applies the same
// folding by asking the request:
//
//	var fold httpsec.RouteFold
//	if rf, ok := r.(httpsec.RouteFolding); ok {
//		fold = rf.FoldsRoutes()
//	}
//
// A Request type of your own that wraps this one must forward FoldsRoutes: a
// wrapper that embeds httpsec.Request hides the method, and the matchers then
// compare exactly behind it, which on fiber with default settings leaves the
// bypass open.
//
// Folding has a limit in the permit direction. fiber folds case only to
// choose the route; the handler sees the case the client sent, in parameter
// and wildcard values and in c.Path(). A permit that names a resource below a
// ":param" or "*" route, such as RequestWithPath("/files/readme.txt") in front
// of app.Get("/files/*", serve), therefore also permits "/FILES/README.TXT",
// and the handler is given "README.TXT", which can be a different object on a
// case-sensitive store. Select such a resource with an exact predicate of your
// own, or set CaseSensitive to true. The same holds for a trailing slash:
// RequestWithPath("/readme.txt") in front of app.Get("/*", serve) also permits
// "/readme.txt/", and the handler is given "readme.txt/". Use an exact
// predicate there too, or set StrictRouting to true.
//
// An encoded slash is a separate difference: the chain decodes "%2F" to a
// separator while fiber keeps it encoded unless UnescapePath is set. Pair a
// permit on exact paths with a deny, or with httpsec.Not of a predicate on
// Request.EscapedPath containing "%2F". The chain itself refuses dot segments
// and empty segments before any rule runs.
//
// # Request cancellation
//
// The chain runs on a context derived from fiber's request context, which ends
// when Middleware's handler returns, as net/http's request context ends when
// ServeHTTP returns. On fiber a mid-request client disconnect is not detected:
// fasthttp's RequestCtx.Done() fires only at server shutdown, so the chain's
// context ends when the request's handling ends, not earlier. fiber's own
// request context is never cancelled for code outside the chain, and after the
// chain returns it keeps the values the chain published, so middleware mounted
// before the chain reads the caller and the session through c.Context() after
// c.Next(), with the deadline and cancellation it set itself.
// A route behind the chain reads the values the chain added through a context
// whose deadline and cancellation are fiber's own, as found on entry. The
// chain's end-of-request cancellation does not reach it, so a body it streams
// after the handlers return still sees a live request context, and a timeout
// that middleware outside the chain set keeps bounding the route.
//
// # Refusals
//
// A refused request returns a RefusalError from the chain's handler, so fiber's
// error handling answers it and the route never runs. The refusal is still
// matchable with errors.Is and errors.As — including a *httpsec.ChallengeError,
// with the session and the token a prompt needs — and it carries the mapped
// status as a *fiber.Error, which is what fiber itself reads.
//
// Its own text is only the standard status text. fiber's built-in
// DefaultErrorHandler writes the error's text into the response body, so a
// deployment that configures no handler at all still answers, for example, 500
// with the body "Internal Server Error" and never the cause behind it. Setting
// ErrorHandler as fiber.Config.ErrorHandler answers the bare status with an
// empty body instead, and MapError gives the status and a minimal body to a
// consumer's own handler.
//
// To answer refusals as RFC 9457 problem documents, set prblm's
// fiberprblm.ErrorHandler, with the prblmsec module's option
// (github.com/kartaladev/scrty/httpsec/prblmsec), as fiber.Config.ErrorHandler
// in place of ErrorHandler:
//
//	app := fiber.New(fiber.Config{
//		ErrorHandler: fiberprblm.ErrorHandler(prblm.WithNamespace("/probs"), problems.Option()),
//	})
//
// The chain's own httpsec.WithErrorHandler governs the net/http chain only. It
// does not run here: on fiber a refusal goes to fiber's error handler, which is
// where a fiber application already handles every other error.
//
// # Client addresses
//
// The adapter hands the chain the connection's own peer, the Host header, the
// connection's TLS state and the headers as received. A request is therefore
// attributed to its transport peer, the one address a client cannot choose
// for itself, unless the chain's own httpsec.EnableTrustedProxies trusts a
// proxy in front of it, which resolves the client, scheme and host the same
// way on every adapter:
//
//	chain, err := httpsec.New(
//		httpsec.EnableTrustedProxies(httpsec.TrustedProxies{
//			Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
//			Headers:  httpsec.XForwarded(httpsec.ForwardedFor, httpsec.ForwardedProto),
//		}),
//		// ...
//	)
//
// fiber's own proxy settings have no effect on the chain: TrustProxy,
// TrustProxyConfig and ProxyHeader change what c.IP(), c.Hostname(),
// c.Secure() and c.Scheme() return, and the adapter calls none of them. A
// handler that wants the values the chain resolved reads
// httpsec.ClientFromContext(c.Context()).
//
// A transport that is not a TCP connection reports a peer the chain cannot
// attribute. fiber's in-memory test transport (app.Test) and a Unix-socket
// listener both report an unspecified peer, and the chain's refusal of an
// empty, malformed or unspecified address applies to it. A proxy on a Unix
// socket therefore cannot be trusted by EnableTrustedProxies, which matches
// prefixes of addresses, and its forwarded headers are never read.
//
// # What fiber's context does not promise
//
// fiber's string and body accessors are zero-copy views into the buffer
// fasthttp reuses, and fiber recycles the context itself as soon as the request
// ends. Every string Request returns (Header, Query, QueryValues, Cookie, the
// path, the host) and Request's Body are copies, taken before they are
// returned, so nothing the chain reads or publishes, a session's recorded user
// agent included, changes when fasthttp reuses its buffers for the next request
// on the connection. The copy costs one allocation per read.
//
// That promise stops at the chain. A route handler or a fiber middleware that
// reads fiber's own accessors (c.Get, c.Query, c.Params, c.Body, ...) holds
// views, and one that keeps such a value past the request, in a queued job, a
// goroutine or a cache, copies it first, or sets fiber's own Config.Immutable.
//
// A cookie read leaves the request unchanged and answers as the net/http
// adapter does. fasthttp's own cookie read, which fiber's Cookies calls,
// rebuilds the Cookie header from its parse in place, so Request.Cookie never
// calls it: it takes the Cookie lines fasthttp holds, without parsing them, and
// answers with the standard library's reader, http.Request.Cookie, the one the
// net/http adapter runs. The handler after the chain reads the Cookie lines
// exactly as sent, and every answer is the standard library's: a cookie sent
// with an empty value is present, and a value it refuses, such as one with a
// non-ASCII byte, is absent. fiber's own c.Cookies runs fasthttp's parser
// instead, so on input the two parse differently the chain and a handler that
// calls c.Cookies can read different values: "a=é; a=2" reads "2" through the
// chain and "é" through c.Cookies. A cookie a fiber middleware ahead of the
// chain rewrote or added, as encryptcookie does, is read as that middleware
// left it, from the line fasthttp rebuilds once something has parsed the
// cookies. When no line is stored under the exact name Cookie, as with a line
// received as "cookie" under fiber's DisableHeaderNormalizing, the read
// collects the cookies on a copy of the header instead, so the cookie is still
// found and the request is still unchanged. One case is not read: under
// DisableHeaderNormalizing, a request that carries both a "cookie" line and a
// "Cookie" line is read from the "Cookie" line alone, so a cookie only the
// "cookie" line holds is absent, where net/http would find it.
//
// No header read changes the request either. fiber's Get walks every header,
// which has fasthttp rebuild the Cookie header the same way, whenever the app
// sets DisableHeaderNormalizing or the request holds a trailer section, and
// the chain reads a header, User-Agent among them, on every request. So on
// those requests Request.Header, and the Content-Type read behind FormValue,
// answer what Get answers from a pooled copy of the header, at the cost of one
// header copy per read; elsewhere they call Get, which parses nothing. fiber's
// router drops a request's trailer section, and that drop rebuilds the Cookie
// header, before any handler runs when the trailer names are announced or the
// body is buffered, so such a request reaches the chain, and every handler,
// already rebuilt. A streamed chunked body with unannounced trailers reaches
// the chain intact: fiber clears the section when the body is read to its end,
// so a chain stage that is first to read the body triggers the rebuild, as
// would any reader of it, the handler included.
//
// A body read does not change the headers, and returns the body as received:
// Request.Body reads fiber's raw body, with no Content-Encoding undone, as the
// net/http and gin adapters do, and so without the header walk fiber's decoding
// body accessor makes to find the coding. A body sent with a coding thus
// reaches the chain compressed, and an endpoint that parses it refuses it; a
// consumer who accepts compressed request bodies decodes them in a fiber
// middleware ahead of the chain. A streamed body is buffered once (see the
// trailer note above).
//
// When the app streams request bodies (StreamRequestBody), the stream is
// buffered on the first read with a bounded read under fiber's BodyLimit, at
// most one byte past it (up to BodyLimit itself when it is math.MaxInt). A
// body over BodyLimit is httpsec.ErrRequestTooLarge, and any other failure of
// the stream is an error, never the error text as a body. A refusal over
// BodyLimit is remembered, unlike the net/http adapter's, because no caller
// limit can read past BodyLimit, so a later call could only fail the same way;
// the failed stream also carries fasthttp's ErrBodyTooLarge, so a
// handler that reads the body after the chain gets fiber's own 413 handling.
// BodyLimit is never zero or less: fiber.New replaces such a value
// with its 4 MiB default. A field read (Request.FormValue) buffers the stream
// the same way before it parses a form: a stream over BodyLimit, or one that
// fails, gives no form, and Body is then refused as it would have been alone.
//
// Without streaming, the login body limit is a length check rather than a
// bounded read. fasthttp has read the whole request before a handler runs, so
// there is nothing left to bound: an oversized body is refused with
// httpsec.ErrRequestTooLarge, compared with the limit before any of it is
// copied, but the bytes were already read. The one exception is a multipart
// body fasthttp parsed on arrival, below: the first read rebuilds and keeps it
// whatever its limit, as any read would. Set fiber's own Config.BodyLimit to
// cap what the server reads at all.
//
// A multipart/form-data body with a declared length is the one body not read
// as received on fiber's default configuration: fasthttp's server parses it on
// arrival, keeps only the parsed form, and rebuilds the body from it, so the
// preamble, the epilogue and every part header but Content-Disposition are
// gone before the chain runs. The form values are intact. The first read
// that rebuilds the body keeps the rebuild as the request's body, so every
// later read, the chain's field reads and the handler's own c.Body() included,
// returns the same bytes. fasthttp's parsed form is kept as it is: a handler
// that asks for the form (c.FormValue, c.MultipartForm, c.FormFile), and a
// fiber middleware ahead of the chain that already took it, get that same form
// and its files, with no extra parse and the same values. Every
// multipart/form-data body a read accepts is kept the same way; for a body
// held as received the bytes do not change. An app that needs the bytes as
// sent sets DisablePreParseMultipartForm or StreamRequestBody.
//
// fasthttp cannot rebuild a form whose field value starts with the boundary
// delimiter or holds it after a line feed, though such a value parses. Every
// body read the chain makes of such a request is refused with fasthttp's error,
// wrapped, and returns no body, never the error's text. A field read answers
// from the form fasthttp parsed on arrival, which it hands back without parsing
// again: the posted value first, and the URL query only for a field the form
// does not carry, as the net/http adapter answers the same bytes. The 32 MiB
// cap on a multipart form is on the bytes as sent, in both directions: a form
// whose declared length is over it is read no further, whatever fasthttp parsed
// or rebuilt of it, and the field is answered from the query; a form within it
// is read though fasthttp's rebuild is shorter than the wire, or longer by up
// to 2 MiB. A held multipart body more than 2 MiB past the cap gives no form,
// whatever length was declared. A body with no declared length is measured as
// buffered, and a streamed form, URL-encoded or multipart, declaring more than
// its cap is not buffered by the field read. A handler's own read of the body
// is fiber's, as it would be without the chain: fiber answers it with the
// error's text.
//
// A fiber middleware ahead of the chain that replaces the request body, with
// SetBody to decode a compressed body for example, should update the
// Content-Length header to the new body's length as well. fasthttp leaves the
// declared length as it was, and the field read measures a form's cap on it.
//
// # Per-endpoint authorization
//
// NewGuards builds the guards a consumer puts on individual routes, mirroring
// httpsec.Guards and refusing the same way: the refusal returned, and the route
// never reached.
//
// Guards are built with an authorizer, with WithChainAuthorizer to rely on the
// one the chain publishes on each request, or with both. Building them with
// neither fails with an error wrapping httpsec.ErrConfig.
package fibersec
