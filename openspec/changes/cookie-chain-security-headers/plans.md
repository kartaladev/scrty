# Cookie Chain Security Headers Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** a chain with any `CookieAuthenticator` fails construction unless its security-headers layer forbids framing (`forbidsFraming()`), or it is given `WithoutSecurityHeaders()`.

**Architecture:**

- A `headersOptOut` config field in `httpsec/options.go`.
- A post-option check, `refuseCookiesWithoutFramingProtection`, in `httpsec/headers.go`, called from `config.validate()` after `refuseCookiesWithoutCSRF`, using the same `hasCookieAuthenticator` trigger and the OIDC provider's `forbidsFraming()` test.

**Tech Stack:** Go 1.27, testify, `table-test`.

**Spec:** `cookie-chain-security-headers/specs/security-headers/spec.md` and `design.md` D1–D2.

## Global Constraints

- **Trigger:** `hasCookieAuthenticator(c)` (`httpsec/csrf.go`). Do not trigger on `EnableSessionCookie` specifically.
- **The layer** is found with `findInterceptor[*securityHeaders](c)`; it passes only when `forbidsFraming()` is true. Do not write a second framing test.
- **Errors wrap `ErrConfig`:**
  - refused, the text names `frame-ancestors`, the framing-only form `EnableSecurityHeaders(WithHeader("Content-Security-Policy", "frame-ancestors 'none'"))` and `WithoutSecurityHeaders`;
  - both given, the text says "give one or the other".
- **Order:** option-level checks (including the OIDC provider's), then CSRF, then this check.
- The check runs after every option is applied, so option order doesn't matter.

## Review Focus

1. **`EnableSecurityHeaders` given twice.** Expected: the existing "was given twice" error, unchanged. Add a row to 1.1.
2. **A cookie chain that opted out of CSRF but forbids no framing.** Expected: still refused for framing. Add a row to 1.1.
3. **`frame-ancestors 'self' https://partner.example`.** Expected: builds, as `forbidsFraming()` accepts named https origins. Add a row to 1.1.
4. **`frame-ancestors http://partner.example`.** Expected: refused. Add a row to 1.1.
5. **The framing-only policy on an API profile route.** Expected: the route-matched API profile keeps its own CSP; the check reads only the document profile. Covered by the 1.1 route-profile row.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.2 | `httpsec/headers.go`, `httpsec/options.go`, the new `httpsec/headers_framing_decision_test.go`, and every file task 1.2 lists | Sonnet | construction validation reusing an existing check, plus a mechanical sweep |
| B (after A) | 2.1 | godoc, `httpsec/doc.go`, `README.md`, `CHANGELOG.md` | Sonnet | documentation |

The sweep in 1.2 touches many test files, so A owns all of them. Nothing runs in parallel.

**Review after each dispatch:** a fresh Sonnet reviewer checks each dispatch's diff against the spec and design. Before 3.2, one whole-branch review on Sonnet.

### Tasks 1.1–1.2

**Interfaces:**

- Produces: `httpsec.WithoutSecurityHeaders() Option`.
- Consumes: `(*securityHeaders).forbidsFraming() bool`, `findInterceptor`, `hasCookieAuthenticator`.

**Steps:**

- [ ] **Step 1:** Add `WithoutSecurityHeaders` as a stub that sets nothing, and the check returning nil. Write the 1.1 table plus Review Focus rows 1–4. Run `go test -run TestNew_CookieChainNeedsFramingProtection -count=1 ./httpsec/`. Expected: FAIL on the refusal rows.
- [ ] **Step 2:** Implement the field and the check. Run again. Expected: PASS.
- [ ] **Step 3:** Run the full scope. Fix each failing chain in the tree per 1.2. Expected: PASS everywhere. Commit: `feat(httpsec): a cookie chain's pages must forbid framing`.

### Task 2.1

- [ ] **Step 1:** Write the D2 docs. Check them with `go doc ./httpsec WithoutSecurityHeaders`, and run `go test -run Example ./httpsec/`. Commit.
- [ ] **Step 2 (3.1, 3.2):** The main session runs the scoped verification, the whole-branch review and the full gate.
