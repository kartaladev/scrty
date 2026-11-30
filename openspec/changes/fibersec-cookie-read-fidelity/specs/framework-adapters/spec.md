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
