# Proposal

## Why

On fiber, a chain stage that reads a cookie changes the request the application's handler reads
afterwards. The fiber adapter answers a cookie read through fasthttp, which parses the `Cookie`
header and rebuilds it in place:
- quotes are stripped;
- repeated `Cookie` lines are merged;
- pairs fasthttp cannot keep are dropped.

Several stages read cookies through the chain: the OIDC flows and magic link. So on fiber the
handler can see different `Cookie` bytes from the ones it would see on net/http or gin, for the same
request. The adapter also parses cookie values differently from net/http, which breaks the
framework-adapters parity guarantee. For example, fiber returns a non-ASCII value that net/http
refuses. It also cannot tell an empty cookie from an absent one.

The same class of defect was fixed for header removal when the test realm landed (#185). This change
fixes the cookie read.

## What Changes

- **fiber reads cookies without changing the request.** The fiber adapter answers a cookie read
  from a copy of the request's header, so fasthttp's parse never touches the request. The copy
  still holds what a framework middleware ahead of the chain rewrote, such as fiber's
  `encryptcookie`, so the stages that read cookies keep working there.
- **fiber accepts only the values net/http accepts.** A value from the copy is checked against the
  standard library's cookie-value rules, the ones the net/http adapter applies.
- **Values change only where the adapters disagreed.** A value net/http refuses (bytes outside the
  cookie octet set, such as non-ASCII) now reads as absent on fiber too. Every other value is
  unchanged.
- **An empty cookie is present.** On fiber, an empty cookie (`a=`) is now reported as present with
  an empty value, as on net/http. Previously it was reported as absent, and the fiber package
  documented that as a limitation. That documented limitation is removed.
- **Documentation of the raw lines.** The fiber adapter's documentation states that
  `HeaderValues("Cookie")` returns the lines as received. It also states that these lines are not
  updated if a caller removes `Cookie` through `DelHeaders`. The chain never removes `Cookie`, so
  this is not reachable through the chain.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `framework-adapters`: adds two requirements. Every adapter reads a cookie the same way, and
  reading a cookie leaves the request unchanged. They sit beside the existing form-field precedence
  requirement.

## Impact

- **Code:** `httpsec/fibersec/exchange.go` (`request.Cookie`), and the fibersec package
  documentation (`doc.go`).
- **Tests:**
  - fibersec tests that reproduce the rebuild after a cookie read;
  - a cross-adapter fidelity table;
  - conformance scenarios in `test/httpsecconformance`, run through net/http, gin and fiber.
- **Behaviour on fiber:**
  - a non-ASCII or otherwise invalid cookie value is absent, as on net/http;
  - an empty cookie is present.

  No built-in stage keys a decision on an empty cookie. The cookie values the library issues are
  expected to be ASCII; a task verifies this before the change in parsing lands.
- **Performance:** measured. A typical cookie read costs about 0.2 µs more than today's read, which
  changes the request. The figures are in `design.md`.
- **Compatibility:** fiber's `encryptcookie` keeps working with the OIDC and magic-link stages, as it
  does today.
- No change to the root module's API, to stores, or to gin.
