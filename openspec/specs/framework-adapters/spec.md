# framework-adapters Specification

## Purpose

Lets a consumer on gin or fiber use the same security chain as a net/http consumer, with the same outcomes, the security state readable through the framework's own request context, and refusals delivered through the framework's own error channel.

## Requirements

### Requirement: Every adapter produces the same outcome
The net/http, gin and fiber integrations SHALL run the same chain built from the same options. For the same request and configuration they SHALL produce the same status, the same library-set headers, the same session and attempt side effects, and the same refusal error, except where the frameworks themselves route the request to different handlers: there, each integration's rules SHALL select what its own router routes. A shared conformance suite SHALL run every chain scenario through all three. The scenarios SHALL cover:
- login success and failure;
- lockout;
- bearer token verification;
- rule and guard allow and deny;
- a challenge;
- an endpoint answered by the chain;
- context propagation;
- an unattributable address.

#### Scenario: Same refusal on every framework
- **WHEN** the same request with a wrong password is sent to form login through net/http, gin and fiber, each with no error handling configured
- **THEN** all three answer 401 with no error text and record one failed attempt

#### Scenario: Same configuration mistakes
- **WHEN** a chain enabling form login without a session manager is built for gin or for fiber
- **THEN** construction fails with the same error as for net/http

### Requirement: The chain is framework-neutral and each framework adapts natively
The chain's interceptors SHALL read requests and write responses only through a framework-neutral request and response abstraction. The net/http integration SHALL be the default implementation, and gin SHALL reuse it. The fiber integration SHALL implement the abstraction directly over fiber's own request context, and SHALL NOT convert a secured request into a net/http request. A consumer SHALL be able to run the chain on another framework by implementing the abstraction, without changing any interceptor.

#### Scenario: fiber without conversion
- **WHEN** a secured request is served through the fiber integration
- **THEN** no net/http request is constructed for it

#### Scenario: Consumer adapter for another framework
- **WHEN** a consumer implements the request and response abstraction for their own framework and runs the chain through it
- **THEN** form login and bearer authentication produce the same outcomes as on net/http

### Requirement: Security state reaches the framework's request context
Each adapter SHALL start the chain from the framework's incoming request context. Before the downstream handler runs, each adapter SHALL make everything the chain added readable through that framework's standard way of reading the request context. That covers the principal, the authentication result, the session and the authorizer. Values and cancellation already on the incoming context SHALL be preserved.

#### Scenario: gin handler reads the principal
- **WHEN** a gin route handler behind the chain reads the principal from the request's context
- **THEN** it receives the authenticated principal

#### Scenario: fiber handler reads the principal
- **WHEN** a fiber route handler behind the chain reads the principal from the handler context's request context
- **THEN** it receives the authenticated principal

#### Scenario: Upstream value on fiber
- **WHEN** fiber middleware before the chain stores a trace identifier in the request context
- **THEN** the route handler behind the chain still reads it

### Requirement: gin refusals reach the error channel and fail closed
On gin, a refused request SHALL:
1. register the refusal error on gin's error channel;
2. stop the remaining gin handlers, so the route never runs;
3. set the mapped status without committing the response, when nothing has written it yet, so a request is never answered 200 when no error middleware handles it.

Setting that status SHALL leave the headers and body open to a later error middleware. When the response was already written, the adapter SHALL only stop the remaining handlers. gin guards SHALL follow the same rules.

One case is committed instead: a refusal mapped to 404 on a request gin matched no route for, such as a path owned by a chain endpoint. gin's own no-route fallback writes its default 404 body whenever a 404 reaches it with no body written, so leaving that status open would give gin a body the other adapters do not send. The adapter SHALL commit the 404 with an empty body in that case, and a consumer's gin error middleware that writes on gin's own response writer cannot re-render it, unless the consumer declares, through the adapter's rendered-refusals option, that an error middleware renders every refusal. With that declaration, the 404 SHALL be left open like every other refusal. If no error middleware writes it, gin's own default not-found text is sent, which carries no refusal text. Giving the declaration more than once SHALL have the effect of giving it once. Every other refusal, and every 404 on a matched route, keeps the rule above.

#### Scenario: No error middleware
- **WHEN** a gin request is refused as access denied and no error middleware is registered
- **THEN** the response is 403 with an empty body and the route handler did not run

#### Scenario: Consumer error middleware renders
- **WHEN** the consumer registers gin error middleware that reads the error channel and writes a JSON body with its own `Content-Type`
- **THEN** the response carries the consumer's body, its `Content-Type` and the status it chose

#### Scenario: gin guard without error middleware
- **WHEN** a gin guard refuses a principal without the required privilege and no error middleware is registered
- **THEN** the response is 403 and the route handler did not run

#### Scenario: Not-found refusal on an unrouted path
- **WHEN** a gin request to `/sso/login/nope`, which no gin route matches, is refused because `nope` names no registered provider
- **THEN** the response is 404 with an empty body, as on the other adapters, and not gin's default not-found text

#### Scenario: Error middleware renders an unrouted not-found refusal
- **WHEN** the gin adapter is given the rendered-refusals declaration, an error middleware registered before it writes a JSON body for every error, and a request to `/sso/login/nope`, which no gin route matches, is refused because `nope` names no registered provider
- **THEN** the response is 404 with the error middleware's JSON body and `Content-Type`

#### Scenario: Declaration without an error middleware
- **WHEN** the gin adapter is given the rendered-refusals declaration, no error middleware is registered, and a request to `/sso/login/nope` is refused
- **THEN** the response is 404 with gin's default not-found text, which contains no refusal text, and no route handler ran

### Requirement: gin endpoints answered by the chain stop the gin chain
When an interceptor answers a gin request itself without an error, the adapter SHALL stop the remaining gin handlers without committing a status of its own. A matched route or a consumer's no-route handler SHALL NOT run, and SHALL NOT overwrite the status or append to the body. Examples are login, logout and the key set endpoint. The adapter documentation SHALL state that gin middleware registered after the chain does not run for such requests.

#### Scenario: Status set by the chain survives
- **WHEN** a gin app registers the chain and a route that writes 201 on the logout path, and a client logs out
- **THEN** the response is 200 and the route did not run

#### Scenario: No-route handler does not append
- **WHEN** a gin app has a consumer no-route handler and a client requests the key set path
- **THEN** the response body is exactly the key set

### Requirement: fiber refusals are returned to fiber's error handler
On fiber, a refused request SHALL return an error from the chain's handler, and the route SHALL NOT run. That error SHALL be identifiable as the original refusal by error identity or type. It SHALL carry the mapped status in the form fiber's error handling reads. Its own text SHALL be only the standard status text for that status, so fiber's built-in error handler cannot place internal error text in a response. fiber guards SHALL return their refusals the same way. The fibersec module SHALL provide:
- an error handler that answers with the bare mapped status and an empty body;
- a mapping helper that returns the status and a minimal body holding only the standard status text.

#### Scenario: Consumer fiber error handler
- **WHEN** the consumer's fiber error handler extracts the challenge error from a refused login and renders its own prompt
- **THEN** the consumer's prompt is the response and the challenge kind and token were available to it

#### Scenario: fiber's built-in handler
- **WHEN** a fiber app with no error handler configured refuses a request whose cause is `connection refused to db-primary:5432`
- **THEN** the response carries status 500 and at most the text `Internal Server Error`, never the cause

#### Scenario: Bare-status handler
- **WHEN** the consumer sets fibersec's error handler as fiber's error handler and a request is refused as unauthenticated
- **THEN** the response is 401 with an empty body

#### Scenario: Mapping helper
- **WHEN** the consumer's fiber error handler logs the error and then uses the mapping helper for an access-denied refusal
- **THEN** the helper returns 403 and a body holding only `Forbidden`

### Requirement: Adapters take the client address from the framework's trusted configuration only
Every adapter SHALL attribute a request to its transport peer by default, and SHALL resolve the client address, scheme and host through the chain's own trusted-proxy configuration when the consumer configures it, reading the raw peer address and headers from the framework. No adapter SHALL take the client address, scheme or host from its framework's own proxy settings: gin's trusted proxies and client-IP opt-in, and fiber's proxy trust, SHALL have no effect on the chain. The documentation of each adapter SHALL say so, and SHALL state that an in-memory or Unix-socket transport reports an unspecified peer.

The chain's refusal of empty, malformed or unspecified addresses SHALL apply to whatever address is resolved.

#### Scenario: gin default ignores forwarded headers
- **WHEN** a gin app behind the chain receives `X-Forwarded-For: 203.0.113.9` from a peer at 198.51.100.7, with no trusted proxies configured on the chain
- **THEN** the request is attributed to 198.51.100.7

#### Scenario: gin's own trusted proxies do not change the chain
- **WHEN** the consumer sets gin's trusted proxies to every address, configures no trusted proxies on the chain, and a peer at 198.51.100.7 sends `X-Forwarded-For: 203.0.113.9`
- **THEN** the chain attributes the request to 198.51.100.7

#### Scenario: Same answer on every adapter
- **WHEN** the chain trusts 10.0.0.2 for `X-Forwarded-For` and that proxy forwards a client at 198.51.100.7 to a net/http, a gin and a fiber app
- **THEN** all three attribute the request to 198.51.100.7

#### Scenario: Opting into gin's client address
- **WHEN** the consumer configures the chain to trust 10.0.0.2 for `X-Forwarded-For`, and that proxy forwards a client at 198.51.100.7 to a gin app
- **THEN** the request is attributed to 198.51.100.7, with no gin-specific option involved

#### Scenario: fiber with a trusted proxy
- **WHEN** the consumer configures the chain to trust 10.0.0.2 for `X-Forwarded-For`, leaves fiber's own proxy trust off, and that proxy forwards a client at 198.51.100.7
- **THEN** the request is attributed to 198.51.100.7

#### Scenario: fiber in-memory transport
- **WHEN** a request to a throttled flow arrives through fiber's in-memory test transport with no trusted proxies configured
- **THEN** it is refused as an unspecified client address

### Requirement: Every adapter reads a form field with the same precedence
Reading a form field through the framework-neutral request abstraction SHALL look in the posted form first and fall back to the URL query, on every adapter the library provides. Only POST, PUT and PATCH requests carry a posted form; for any other method the field SHALL be read from the URL query alone. Reading a field SHALL NOT consume the body: reading the body before or after a form field SHALL return the same bytes. Reading a field SHALL NOT change the size limit a later body read applies, and each body read SHALL refuse a body longer than its own limit whatever an earlier read on the same request read or refused. The form read SHALL read at most 10 MiB of a URL-encoded body and 32 MiB of a multipart body; a larger body, an unparseable content type or an unparseable body SHALL be answered from the query. A consumer interceptor that reads a field SHALL therefore get the same value on net/http, gin and fiber. The abstraction's documentation SHALL state the precedence, and that the library's own credential reads never take the query, apart from the OIDC authorization response, whose `code` and `state` the protocol delivers in the query.

#### Scenario: Body and query both carry the field
- **WHEN** a consumer interceptor reads field `x` from a POST whose body carries `x=body` and whose query carries `x=query`
- **THEN** it reads `body` on net/http, gin and fiber

#### Scenario: Only the query carries the field
- **WHEN** a consumer interceptor reads field `x` from a POST whose body lacks it and whose query carries `x=query`
- **THEN** it reads `query` on every adapter

#### Scenario: Multipart body and query both carry the field
- **WHEN** a consumer interceptor reads field `x` from a POST whose multipart body carries `x=body` and whose query carries `x=query`
- **THEN** it reads `body` on net/http, gin and fiber

#### Scenario: A GET with a body reads the query
- **WHEN** a consumer interceptor reads field `x` from a GET whose body carries `x=body` and whose query carries `x=query`
- **THEN** it reads `query` on net/http, gin and fiber

#### Scenario: Reading a field leaves the body readable
- **WHEN** a consumer interceptor reads field `x` from a POST with a URL-encoded body and then reads the body
- **THEN** the body it reads is the full posted body on net/http, gin and fiber

#### Scenario: A field read does not widen a body limit
- **WHEN** a consumer interceptor reads a form field from a POST whose URL-encoded body is 8 KiB, and a library endpoint then reads the body with a 4 KiB limit
- **THEN** the endpoint's read is refused as too large on net/http, gin and fiber

#### Scenario: An oversized upload is left intact
- **WHEN** a consumer interceptor reads field `x` from a POST whose multipart body is larger than 32 MiB, and the handler then parses the upload
- **THEN** the interceptor reads the query's `x`, and the handler parses the whole upload

#### Scenario: An earlier, larger body read does not widen a later limit
- **WHEN** a consumer interceptor reads the body of an 8 KiB POST with a 64 KiB limit, and a library endpoint then reads it with a 4 KiB limit
- **THEN** the endpoint's read is refused as too large on net/http, gin and fiber

### Requirement: Every adapter reads a cookie the same way
Reading a cookie through the framework-neutral request abstraction SHALL return the same answer on every adapter the library provides, for the same `Cookie` header lines as the framework holds them when the chain runs: whether the cookie is present, and its value. The answer SHALL follow the standard library's cookie reader, which the net/http adapter uses. A cookie sent with an empty value SHALL be present.

#### Scenario: Quoted value
- **WHEN** a consumer interceptor reads cookie `a` from a request carrying `a="x y"`
- **THEN** it reads `x y` as present on net/http, gin and fiber

#### Scenario: Value the standard reader refuses
- **WHEN** a consumer interceptor reads cookie `a` from a request carrying `a=é`
- **THEN** it reads `a` as absent on net/http, gin and fiber

#### Scenario: Empty value
- **WHEN** a consumer interceptor reads cookie `a` from a request carrying `a=`
- **THEN** it reads `a` as present with an empty value on net/http, gin and fiber

#### Scenario: Same name twice
- **WHEN** a consumer interceptor reads cookie `a` from a request carrying `a=1` on one line and `a=2` on a later line
- **THEN** it reads `1` on net/http, gin and fiber

#### Scenario: Absent cookie
- **WHEN** a consumer interceptor reads cookie `a` from a request with no `Cookie` header
- **THEN** it reads `a` as absent on net/http, gin and fiber

#### Scenario: Cookie rewritten by a framework middleware ahead of the chain
- **GIVEN** a fiber application whose middleware ahead of the chain replaces the value of cookie `a`, as fiber's cookie-decryption middleware does
- **WHEN** a consumer interceptor reads cookie `a`
- **THEN** it reads the value the middleware wrote

### Requirement: Reading a cookie leaves the request unchanged
Reading a cookie through the framework-neutral request abstraction SHALL NOT change the request. Every header, the `Cookie` lines included, SHALL read the same before and after any number of cookie reads, to the chain and to the framework handler that runs after it.

#### Scenario: Handler reads the Cookie header after a stage read a cookie
- **GIVEN** a request that sends two `Cookie` lines, `a="x y"` and `b=2`
- **WHEN** a chain stage reads cookie `b` and the framework handler then reads the `Cookie` header
- **THEN** the handler reads the two lines exactly as sent, on net/http, gin and fiber

### Requirement: Reading a header leaves the request unchanged
Reading a header through the framework-neutral request abstraction SHALL NOT change the request, whatever the framework's header-name normalization setting and whether or not the request carries a trailer section. The value read SHALL be the one the framework's own header lookup returns for the same request.

#### Scenario: Header read on an application that keeps header names as received
- **GIVEN** a fiber application that disables header-name normalization, and a request that sends `User-Agent: t` and two `Cookie` lines, `a="x y"` and `b=2`
- **WHEN** a chain stage reads the `User-Agent` header and the framework handler then reads the `Cookie` header
- **THEN** the stage reads `t`
- **AND** the handler reads the two lines exactly as sent

#### Scenario: Header name in a different case
- **GIVEN** a fiber application that disables header-name normalization, and a request that sends `x-test: 1`
- **WHEN** a chain stage reads the header `X-Test`
- **THEN** it reads `1`, as the framework's own lookup does

### Requirement: Every adapter reads the body as received
Reading the body through the framework-neutral request abstraction SHALL return the bytes as received, without undoing any content coding, on every adapter the library provides, and SHALL NOT change the request's headers. Where the framework itself replaced the received bytes before the chain ran, as fiber does by parsing a multipart form on arrival, the read SHALL return what the framework holds, and the adapter's documentation SHALL name the setting that keeps the bytes as received.

#### Scenario: Body sent with a content coding
- **WHEN** a consumer interceptor reads the body of a request sent with `Content-Encoding: gzip` and a gzip-compressed body
- **THEN** it reads the compressed bytes as sent, on net/http, gin and fiber

#### Scenario: Body read leaves the Cookie header unchanged
- **GIVEN** a fiber application that disables header-name normalization, and a request that sends a body and two `Cookie` lines, `a="x y"` and `b=2`
- **WHEN** a chain stage reads the body and the framework handler then reads the `Cookie` header
- **THEN** the handler reads the two lines exactly as sent

#### Scenario: Repeated reads of a multipart body fiber parsed on arrival
- **GIVEN** a fiber application on its default configuration, and a multipart request with several fields
- **WHEN** a consumer interceptor reads the body twice and the framework handler then reads it
- **THEN** all three reads return the same bytes

#### Scenario: Multipart body on fiber with the form kept as received
- **GIVEN** a fiber application that disables parsing multipart forms on arrival
- **WHEN** a consumer interceptor reads the body of a `multipart/form-data` request that carries a preamble
- **THEN** it reads the bytes as sent, preamble included

### Requirement: A body read that cannot complete is refused
Reading the body through the framework-neutral request abstraction SHALL refuse, with an error and no body, a body longer than the limit the caller passes, one the framework could not buffer within its own limit, and one whose read failed. Error text SHALL never be returned as a body.

#### Scenario: Streamed body over the framework's limit
- **GIVEN** a fiber application that streams request bodies with a body limit
- **WHEN** a consumer interceptor reads a streamed body longer than that limit
- **THEN** the read fails with the request-too-large error, and returns no body

#### Scenario: Body longer than the caller's limit
- **WHEN** a consumer interceptor reads, with a limit of 4 KiB, a request body of 4 MiB, plain or multipart
- **THEN** the read fails with the request-too-large error and returns no body, on net/http, gin and fiber
- **AND** a later read of the same body within a larger limit returns the whole body as received

#### Scenario: Multipart form fiber cannot rebuild
- **GIVEN** a fiber application on its default configuration, which parses a multipart form on arrival
- **WHEN** a consumer interceptor reads the body of a multipart request whose field value contains the form's boundary
- **THEN** the read fails with an error and returns no body

#### Scenario: Client hangs up mid-body
- **GIVEN** a fiber application that streams request bodies
- **WHEN** the client closes the connection partway through a chunked body that a consumer interceptor is reading
- **THEN** the read fails with an error, and returns no body

### Requirement: A fiber route's own error keeps its meaning
On fiber, an error returned by the route or by middleware after the chain SHALL pass through the chain unchanged, and SHALL NOT become a refusal. fibersec's error handler SHALL answer an error carrying a fiber status with that status, and a refusal with its mapped status.

#### Scenario: Route returns a client error
- **WHEN** a route behind the chain returns a fiber error with status 422 and text `bad item`, on an app using fiber's built-in error handler
- **THEN** the response is 422 with `bad item`

#### Scenario: Unrouted path with the bare-status handler
- **WHEN** the consumer sets fibersec's error handler and a request reaches no route
- **THEN** the response is 404

### Requirement: fiber request cancellation reaches the chain
On fiber, the chain SHALL run with a context derived from fiber's request context that is cancelled when the request's handling ends, as net/http cancels a request's context when its handler returns, so work the chain started for a request that has ended stops. fiber gives a handler no signal when a client disconnects mid-request, so on fiber a disconnect does not cancel the chain's context before the handler returns; fibersec's documentation SHALL state this limit.

#### Scenario: Chain context ends with the request
- **WHEN** an interceptor keeps the chain's context and the fiber request's handling ends
- **THEN** that context is cancelled

### Requirement: Adapter ownership guards fail at wiring
Building a gin or fiber ownership guard with a nil ownership checker or a nil identifier extractor SHALL panic at wiring time with a message naming the missing dependency, as the core guard does.

#### Scenario: fiber guard with a nil checker
- **WHEN** the consumer builds a fiber ownership guard with a nil checker
- **THEN** building it panics before any request is served

### Requirement: Adapter guards are built with an authorizer or a declared reliance on the chain
Building gin or fiber guards SHALL follow the core guards' construction rule. They SHALL be built either with an authorizer, or with an explicit option declaring that they rely on the chain's authorizer alone. Building them with neither, including an interface holding a nil value, SHALL fail with a configuration error. On fiber, a guard's refusal SHALL still be rendered by fiber's error handler.

#### Scenario: fiber guards built with no authorizer
- **WHEN** the consumer builds fiber guards with a nil authorizer and without the option declaring reliance on the chain's authorizer
- **THEN** building them fails with a configuration error

#### Scenario: gin guards rely on the chain
- **WHEN** the consumer builds gin guards with the option declaring reliance on the chain's authorizer, and a guarded route is called through the gin chain with authorization enabled by a principal holding the privilege
- **THEN** the guard judges with the chain's authorizer and the route runs

#### Scenario: fiber guard refusal reaches the consumer's error handler
- **WHEN** fiber guards built with an authorizer refuse a principal without the required privilege, in an app whose error handler renders its own body
- **THEN** the consumer's error handler renders the refusal

### Requirement: Adapter recency guards match the core recency guard
The gin and fiber guards SHALL offer the recency guard with the same default window, the same guards-wide and per-route windows, the same time-source and authentication-time options, and the same construction and wiring failures as the core guards, and SHALL produce the same outcome for the same request. Their refusals SHALL reach the consumer as every other adapter guard refusal does.

#### Scenario: gin stale session
- **WHEN** a gin route under the default recency guard is called by a session that authenticated 16 minutes ago
- **THEN** the route handler is not called, the reauthentication-required refusal reaches gin's error channel, and the default response is 403

#### Scenario: fiber stale session
- **WHEN** a fiber route under the default recency guard is called by a session that authenticated 16 minutes ago
- **THEN** the route handler is not called, and fiber's error handler receives the reauthentication-required refusal carrying the 15-minute window

#### Scenario: Fresh session on every adapter
- **WHEN** a session that authenticated 5 minutes ago calls the same recency-guarded route on net/http, gin and fiber
- **THEN** the route is called on all three

#### Scenario: Per-route window on gin
- **WHEN** a gin route is guarded with a 5-minute window and a session that authenticated 6 minutes ago calls it
- **THEN** it is refused with the reauthentication-required refusal carrying the 5-minute window

#### Scenario: fiber guards with an absent time source
- **WHEN** fiber guards are built with a nil time source
- **THEN** construction fails with a configuration error

#### Scenario: gin per-route window of zero
- **WHEN** a gin route's recency guard is built with a window of zero
- **THEN** building it fails at wiring with a message naming the window

#### Scenario: One wiring mistake, one error on every adapter
- **WHEN** guards are built on net/http, gin and fiber with a recency window of zero and no authorizer
- **THEN** each adapter refuses construction naming the recency window, not the missing authorizer

#### Scenario: Stale access token on every adapter
- **WHEN** an access token whose authentication time is 20 minutes old calls a route under the default recency guard on net/http, gin and fiber
- **THEN** each refuses it with the insufficient-user-authentication refusal, and the default response on each is 401 with the same `insufficient_user_authentication` challenge

### Requirement: Every adapter supplies the request's host and transport security
The gin and fiber adapters SHALL supply the request's host from its `Host` header and whether it arrived over TLS from the transport, before any trusted-proxy resolution, so the chain resolves both identically on every adapter.

#### Scenario: fiber over TLS
- **WHEN** a fiber app serves a request over TLS for host `app.example.com` with no trusted proxies
- **THEN** the chain sees host `app.example.com` and a secure request, as the net/http adapter would

#### Scenario: gin's proxy settings do not make a request secure
- **WHEN** gin is configured to trust every proxy, no trusted proxies are configured on the chain, and a plain-HTTP request carries `X-Forwarded-Proto: https`
- **THEN** the chain sees an insecure request

#### Scenario: fiber's proxy header does not change the host
- **WHEN** fiber's own proxy header settings name `X-Forwarded-Host`, no trusted proxies are configured on the chain, and a request carries `X-Forwarded-Host: evil.example` with `Host: app.example.com`
- **THEN** the chain sees host `app.example.com`

### Requirement: Removing forwarded headers reaches the framework's request
When the chain removes consumed forwarded headers, every adapter SHALL remove them from the request its framework hands to the handlers after the chain, so a gin or fiber handler cannot read them either.

#### Scenario: gin handler after the chain
- **WHEN** trusted proxies are configured with default removal and a gin handler after the chain reads `X-Forwarded-For`
- **THEN** the header is absent

#### Scenario: fiber handler after the chain
- **WHEN** trusted proxies are configured with default removal and a fiber handler after the chain reads `X-Forwarded-Host`
- **THEN** the header is absent

### Requirement: Every adapter can stream a response
The framework-neutral response writer SHALL let an interceptor stream a response: each event it writes and flushes SHALL reach the client while the response stays open. The net/http, gin and fiber adapters SHALL each support it. A response writer of the consumer's own SHALL implement it, or report that it cannot stream, in which case the stream endpoint answers 501.

#### Scenario: Flushed event arrives before the response ends
- **WHEN** an interceptor writes one event, flushes, and keeps the response open, on any of the three adapters
- **THEN** the client receives the event while the response is still open

#### Scenario: Consumer adapter that cannot stream
- **WHEN** a consumer's own response writer reports that it cannot stream and a client requests the signal stream
- **THEN** the response is 501

### Requirement: A writer that cannot flush is reported as unable to stream
A response writer that cannot flush, such as a consumer's wrapper hiding the underlying writer, or a server timeout handler, SHALL be reported as unable to stream, not treated as a client that left.

#### Scenario: A wrapper that hides the writer
- **WHEN** a consumer's middleware wraps the response writer with no way to reach the one beneath, and a client requests the signal stream
- **THEN** the response is 501, nothing else is written, and no reconnection loop follows

### Requirement: Starting a stream sends the response head once
Starting a stream SHALL send the status and every header set before it, on every adapter. Starting a stream after the response has begun, or a second time, SHALL fail and write nothing. Once a stream has started successfully, its body SHALL run exactly once, so that what it holds is always released. On an adapter that runs the body after the chain has returned, a chain that refused SHALL get its refusal sent, and the body SHALL run on an already-ended context.

#### Scenario: Headers set before streaming are sent
- **WHEN** an interceptor sets `Cache-Control: no-store` and a CORS header, and then starts a stream, on any of the three adapters
- **THEN** the client receives both headers with the streamed response

#### Scenario: Refused after starting, where the body runs later
- **WHEN** an interceptor refuses the request after a stream was started, on fiber
- **THEN** the client receives the refusal and no stream, and the body runs once on an already-ended context

#### Scenario: Refused after starting, where the body runs inline
- **WHEN** an interceptor refuses the request after a stream was started, on net/http or gin
- **THEN** the body has already run once and its stream has been sent, and the refusal changes nothing the client received

#### Scenario: Stream after the response began
- **WHEN** an interceptor has already written a body and then starts a stream
- **THEN** starting the stream fails and nothing more is written

#### Scenario: The content type goes with the stream
- **WHEN** an interceptor starts a stream with a content type, on any of the three adapters
- **THEN** the client receives that type with the streamed response

#### Scenario: A refusal carries no stream type
- **WHEN** starting a stream is refused, or on fiber the chain refuses after starting one
- **THEN** the refusal does not carry the stream's content type, and a type the framework or the error handler sets is what the client receives

#### Scenario: A consumer's own type stays on a refusal
- **WHEN** a consumer sets `Content-Type` itself and starting a stream is then refused
- **THEN** the refusal carries the consumer's type, not the stream's

#### Scenario: A refusal after the head has gone carries the stream's type
- **WHEN** on net/http or gin a wrapper above the bottom of the writer chain refuses to flush only once the status has been named
- **THEN** the client has received status 200 and the stream's type, because the head was sent before the refusal could be known

### Requirement: A streamed response is not ended by the server's write deadline
While a response is streamed, each adapter SHALL keep a configured write deadline from ending it, by extending the deadline as each write is made. A response that is not streamed SHALL keep the deadline as configured.

#### Scenario: Stream outlives the write timeout
- **WHEN** a server on any of the three adapters has a 3-second write timeout and a stream sends a heartbeat every 5 seconds for 30 seconds
- **THEN** the stream stays open for the 30 seconds

#### Scenario: Ordinary response keeps the deadline
- **WHEN** the same server answers an ordinary request that takes longer than 3 seconds to write
- **THEN** the write deadline ends it as before

### Requirement: A streamed response learns when its client leaves
On every adapter, a streamed response SHALL learn promptly that its client has disconnected, and SHALL then stop writing and release what it holds.

#### Scenario: Client closes the tab
- **WHEN** a client with an open stream disconnects, on any of the three adapters
- **THEN** the stream stops within one heartbeat interval and its place under the stream caps is freed

#### Scenario: Server shuts down on fiber
- **WHEN** a fiber server with an open stream shuts down
- **THEN** the stream stops, and the shutdown is not held open by it

### Requirement: Every adapter refuses a path its router could resolve differently
The net/http, gin and fiber integrations SHALL refuse a request whose path holds a dot segment, sent as is or percent-encoded, before the chain decides anything about it, with the same 400 on all three. This SHALL hold whatever the framework's routing configuration, including fiber's escaped-path decoding. The shared conformance suite SHALL send such paths over a real connection, so no client or test transport cleans them first.

#### Scenario: fiber parent segment
- **WHEN** a fiber application's rules permit `/public` and deny `/admin`, and a client sends `GET /public/../admin/users` as written
- **THEN** the chain answers 400 and the `/admin/users` handler does not run

#### Scenario: fiber with escaped-path decoding
- **WHEN** fiber decodes escaped paths and a client sends `GET /public%2F..%2Fadmin/users`
- **THEN** the chain answers 400 and the `/admin/users` handler does not run

#### Scenario: Same answer on every framework
- **WHEN** the same request for `/x/%2e%2e/y` is sent through net/http, gin and fiber
- **THEN** all three answer 400 with no body by default

### Requirement: A chain mounted twice on one framework runs once
Each adapter SHALL hand on the request context the chain ran on, so that when one chain is mounted both at the application and at a route group of the same framework, it runs once per request.

#### Scenario: gin application and group
- **WHEN** one chain is used by a gin engine and by one of its route groups, and a request with valid Basic credentials reaches a route in that group
- **THEN** the credentials are verified once

#### Scenario: fiber application and group
- **WHEN** one chain is used by a fiber application and by one of its groups, and a request with valid Basic credentials reaches a route in that group
- **THEN** the credentials are verified once

### Requirement: Adapter guards accept any requirement
The gin and fiber guards SHALL offer a guard that takes any requirement, including any-of and all-of compositions across resources, and SHALL refuse, render and log its outcome exactly as the net/http guard does for the same requirement. An absent requirement SHALL fail when the guard is built.

#### Scenario: Composed requirement
- **WHEN** a gin route and a fiber route are guarded by "any of: `read` on `crm/lead`, `read` on `crm/deal`" and a principal granted only `read` on `crm/deal` calls them
- **THEN** both handlers run

#### Scenario: Same refusal everywhere
- **WHEN** an anonymous request reaches a route guarded by any requirement that needs a principal, in net/http, gin and fiber
- **THEN** each refuses with the authentication-required error and the same status

#### Scenario: Absent requirement
- **WHEN** a fiber guard is built from an absent requirement
- **THEN** building the guard fails, before any request

### Requirement: The fiber adapter declares fiber's routing fold
The fiber integration SHALL declare on every request the folding that the application serving it applies: case folding when `CaseSensitive` is false, trailing-slash folding when `StrictRouting` is false, read from that application's configuration for each request. The net/http and gin integrations SHALL declare none. The shared conformance suite SHALL check, over a real connection, that a deny rule for a fiber route selects every path fiber routes to it, with and without client resolution.

#### Scenario: fiber defaults
- **WHEN** a fiber application with default settings permits authenticated users, denies the prefix `/admin` to everyone without role `admin`, and a user without that role sends `GET /ADMIN/users`
- **THEN** the chain refuses the request and the `/admin/users` handler does not run

#### Scenario: fiber trailing slash
- **WHEN** the same application denies exactly `/admin/users` instead, and the user sends `GET /admin/users/`
- **THEN** the chain refuses the request and the handler does not run

#### Scenario: fiber behind the HTTPS deployment option
- **WHEN** the application of "fiber defaults" also uses the HTTPS deployment option, and the user sends `GET /ADMIN/users`
- **THEN** the chain refuses the request and the handler does not run

#### Scenario: Consumer chose exact routing
- **WHEN** the fiber application sets `CaseSensitive` and `StrictRouting` to true, and the user sends `GET /ADMIN/users`
- **THEN** the deny rule does not match, and fiber answers 404 because no route matches

#### Scenario: Mounted sub-application
- **WHEN** a sub-application with `CaseSensitive` set to true is mounted under a parent with default settings, and the user sends `GET /V1/ADMIN/users` for its `/v1/admin/users` route
- **THEN** fiber routes it under the parent's settings, and the deny rule selects it

#### Scenario: Other frameworks unchanged
- **WHEN** the same rules run on net/http and on gin, and the user sends `GET /ADMIN/users`
- **THEN** the deny rule does not match, and no `/admin/users` handler runs

### Requirement: A privilege guard naming no usable privilege fails at wiring
On every adapter, building a privilege guard that requires all or any of no privileges, of a blank privilege, or for a blank group or resource SHALL panic at wiring time with a message naming the mistake and matching the configuration error, as the ownership guards do. It SHALL NOT build a guard that fails each request.

#### Scenario: No privileges named
- **WHEN** a resource-privilege guard is built with `RequireAll` and no privileges
- **THEN** building it panics before any request is served

#### Scenario: Blank privilege
- **WHEN** a resource-privilege guard is built with `RequireAny` naming one empty privilege
- **THEN** building it panics before any request is served

### Requirement: Request values the chain keeps beyond the request are copies
On every adapter, a header, query, cookie, path or body value the chain or a library store keeps after the request returns SHALL be a copy. A later request on the same connection, which may reuse the adapter's buffers, SHALL never change it.

#### Scenario: Sign-in user agent on a reused connection
- **WHEN** on the fiber adapter's default configuration, with the in-memory session store and session metadata enabled, a client signs in with user agent `A…A`, then sends a request with user agent `B…B` of the same length on the same connection
- **THEN** the stored session's user agent is still `A…A`

#### Scenario: Post-login destination on a reused connection
- **WHEN** on the fiber adapter's default configuration a federated login starts with `next=/a…a`, and a request with a query of the same length follows on the same connection
- **THEN** the flow's stored destination is still `/a…a`
