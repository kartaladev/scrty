# Cookie Chain Security Headers Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** a chain with any `CookieAuthenticator` fails construction unless it is given `EnableSecurityHeaders` or `WithoutSecurityHeaders()`.

**Architecture:**

- A `headersOptOut` config flag.
- A post-option check, `refuseCookiesWithoutHeaders`, beside `refuseCookiesWithoutCSRF`, using the same `hasCookieAuthenticator` trigger.

**Tech Stack:** Go 1.27, testify, `table-test`.

**Spec:** `cookie-chain-security-headers/specs/security-headers/spec.md` and `design.md` D1–D2.

## Global Constraints

- **Trigger:** `hasCookieAuthenticator(c)` (`httpsec/csrf.go`). Do not trigger on `EnableSessionCookie` specifically.
- **"Layer given":** the headers interceptor is found among the registrations, as the CSRF check finds its own layer.
- **Errors wrap `ErrConfig`:**
  - when neither option is given, the text names both `EnableSecurityHeaders` and `WithoutSecurityHeaders`;
  - when both are given, the text says "give one or the other".
- The check runs after every option is applied, so option order doesn't matter.

## Review Focus

1. **`EnableSecurityHeaders` given twice.** Expected: the existing "more than once" error, unchanged. Add a row to 1.1.
2. **A cookie chain that opted out of CSRF but gave no headers decision.** Expected: still refused for headers. Add a row to 1.1.
3. **The error order when both CSRF and headers are missing.** Expected: CSRF is reported first, so the error the consumer sees doesn't change. Add a row to 1.1.
4. **`WithoutSecurityHeaders` on a bearer-only chain.** Expected: it builds. The opt-out is harmless where there is nothing to protect. Add a row to 1.1.
5. **The OIDC provider chain with a session cookie.** Expected: the same rule. Covered by 1.2's sweep of existing chains.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.2 | `httpsec/headers.go`, `httpsec/csrf.go` (call site), `httpsec/chain.go`, the new `httpsec/headers_decision_test.go`, and every test, example and kit file that builds a cookie chain (`httpsec/**`, `httpsec/*sec/**`, `test/**`) | Sonnet | construction validation against a stated rule. The sweep is mechanical |
| B (after A) | 2.1 | godoc, `httpsec/doc.go`, `README.md`, `CHANGELOG.md` | Sonnet | documentation |

The sweep in 1.2 touches many test files, so A owns all of them. Nothing runs in parallel.

### Tasks 1.1–1.2

**Interfaces:**

- Produces: `httpsec.WithoutSecurityHeaders() Option`.

**Steps:**

- [ ] **Step 1:** Add `WithoutSecurityHeaders` as a stub that sets nothing. Write the 1.1 table plus Review Focus rows 1–4. Run `go test -run TestNew_CookieChainNeedsHeadersDecision -count=1 ./httpsec/`. Expected: FAIL on the refusal rows.
- [ ] **Step 2:** Implement the flag and the check. Run again. Expected: PASS.
- [ ] **Step 3:** Run the full scope. Fix each failing chain in the tree per 1.2. Expected: PASS everywhere. Commit: `feat(httpsec): a cookie chain needs a decision on security headers`.

### Task 2.1

- [ ] **Step 1:** Write the D2 docs. Check them with `go doc ./httpsec WithoutSecurityHeaders`, and run `go test -run Example ./httpsec/` if an example changed. Commit.
- [ ] **Step 2 (3.1):** The main session runs the scoped verification.
