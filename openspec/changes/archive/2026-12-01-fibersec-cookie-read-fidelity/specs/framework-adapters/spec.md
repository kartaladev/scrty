# Spec Delta

## ADDED Requirements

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
