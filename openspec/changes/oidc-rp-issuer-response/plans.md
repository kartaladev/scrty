# OIDC RP Issuer Response Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** apply RFC 9207 `iss` checking in `RelyingParty.Callback`, before the flow is spent, with a per-provider `IssuerResponse` setting.

**Architecture:**

- `Callback` takes `CallbackParams`, and its callers move in the same task.
- The check runs after the provider lookup and before `completeFlow`.
- `remote.go` parses the metadata flag. `httpsec` reads `iss` and refuses a repeat.

**Tech Stack:** Go 1.27, `golang.org/x/oauth2`, testify, `table-test`, the `test/oidc` provider kit.

**Spec:** `oidc-rp-issuer-response/specs/oidc-login/spec.md` and `design.md` D1–D5.

## Global Constraints

- `CallbackParams` has the fields `Provider, Code, State, Handle, Issuer string; IssuerPresent bool; Error string`.
- **Settings:**
  - `type IssuerResponsePolicy int`, with `IssuerResponseAuto` (the zero value), `IssuerResponseRequired` and `IssuerResponseIgnored`;
  - an unknown value is `ErrConfig` from `NewRegistry`.
- **Comparison:** exact string equality with `Provider.Issuer`. No normalisation.
- **A refusal** is the authentication-failure outcome joined with `ErrFlowUnspent`. The log reasons are `iss_mismatch` and `iss_missing`. The received value is never logged.
- **The error-response path** gets the same check, in `authenticate/oidc`, before the flow is ended.

## Review Focus

1. **`iss` that differs only by a trailing slash** (`https://a.example/` against `https://a.example`). Expected: refused, because the comparison is exact. Add a row to 1.2.
2. **`iss` percent-encoded in the query** (`iss=https%3A%2F%2Fa.example`). Expected: decoded once by query parsing, so it matches. Add a row to 2.1.
3. **A cached discovery document from before the flag was parsed.** Expected: it reads as false, so a missing `iss` is allowed until the cache refreshes. Add a row to 1.2, using a pre-seeded cache.
4. **A provider with `IssuerResponseIgnored` that is sent a repeated `iss`.** Expected: still refused at the handler. Repeats are refused before any policy applies. Add a row to 2.1.
5. **A parked-request (brokered) login refused on `iss`.** Expected: returned to the login page as a refused login, as for other callback refusals. Add a row to 1.2.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1 | `authenticate/oidc/login.go` (signature only), `registry.go` (field and validation), every `Callback` call site found by gopls: `httpsec/oidc_login.go`, `test/httpsecconformance/oidc_scenarios.go`, `oidc_assurance_scenarios.go`, and the `authenticate/oidc/*_test.go` callers | Sonnet | a mechanical signature move; the callers follow the call graph |
| B (after A) | 1.2–1.5 | `authenticate/oidc/login.go`, `remote.go`, the new `authenticate/oidc/callback_issuer_test.go` | Opus | security-critical verification logic, written for the first time, with the ordering of check and spend |
| C (after B) | 2.1–2.2 | `httpsec/oidc_login.go`, its tests, and `test/httpsecconformance` (new scenario) | Sonnet | it reads one query parameter, plus a conformance case |
| D (after C) | 3.1 | godoc, `httpsec/doc.go`, `CHANGELOG.md` | Sonnet | documentation |

### Task 1.1: Signature move

**Interfaces:**

- Produces:
  - `func (m *RelyingParty) Callback(ctx context.Context, p CallbackParams) (CallbackResult, error)`;
  - `Provider.IssuerResponse IssuerResponsePolicy`.

**Steps:**

- [ ] **Step 1:** Write `TestNewRegistry_RefusesUnknownIssuerResponse`. Expected: FAIL, because it builds without error.
- [ ] **Step 2:** Move the signature, and update every gopls-found caller (`gopls references` on `Callback`). Validate the field. Run the scoped verification. Expected: PASS, with no behaviour change. Commit.

### Tasks 1.2–1.5: The check

- [ ] **Step 1:** Write 1.2, 1.3 and 1.4, plus Review Focus rows 1, 3 and 5. Run `go test -run 'TestCallback_.*Issuer' -count=1 ./authenticate/oidc/`. Expected: FAIL. The mismatch completes, and the error response ends the flow.
- [ ] **Step 2:** Implement D2 and D3, and parse the flag in `remote.go`. Run again with `-race`. Expected: PASS. Commit: `feat(oidc): check the authorization response issuer (RFC 9207)`.

### Tasks 2.1–2.2: HTTP layer

- [ ] **Step 1:** Write 2.1 plus Review Focus rows 2 and 4. Expected: FAIL, because a repeated `iss` is accepted.
- [ ] **Step 2:** Add `"iss"` to `repeatedQuery`. Fill `IssuerPresent` from the query's key set. Expected: PASS.
- [ ] **Step 3:** Write 2.2 against the test provider kit sending a foreign `iss`. Run the test-module scope. Expected: PASS. Commit.

### Task 3.1

- [ ] **Step 1:** Write the D5 docs, with the CHANGELOG migration snippet. Commit.
- [ ] **Step 2 (4.1):** The main session runs the scoped verification.
