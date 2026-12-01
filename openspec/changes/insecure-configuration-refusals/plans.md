# Insecure Configuration Refusals Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** refuse, at construction, credentialed CORS and CSRF trust of non-loopback cleartext origins (with one opt-in), and HMAC ID-token keys shorter than their hash.

**Architecture:**

- A loopback predicate on the normalised origin host.
- Two construction checks in `httpsec`, sharing one chain option.
- One length check in the OIDC provider validation.

**Tech Stack:** Go 1.27, `net/netip`, testify, `table-test`.

**Spec:** `openspec/changes/insecure-configuration-refusals/specs/{cors,csrf-protection,oidc-login}/spec.md` and `design.md` D1–D2.

## Global Constraints

- Loopback is `localhost`, a name ending in `.localhost`, a `127.0.0.0/8` literal, or `::1`. The test is on the normalised host only, with no DNS.
- Opt-in: `func WithCleartextOrigins() Option` in `httpsec`. It applies to credentialed CORS and to CSRF trust.
- Errors wrap the package's `ErrConfig`, name the origin or provider, and never include a secret.
- HMAC minimums: HS256 needs 32 bytes, HS384 48 and HS512 64. The largest among those listed applies, and the length is counted in bytes.

## Review Focus

1. **The order of normalisation and the loopback check.** Expected: `HTTP://LocalHost:3000` is accepted, because the check runs after normalisation. Covered by a row in 1.1.
2. **An `http` pattern with a loopback suffix (`http://*.localhost:8080`).** Expected: already refused by the existing two-label rule, with that error unchanged. Covered by a row in 1.1 asserting the existing message.
3. **`WithCleartextOrigins` passed without CORS or CSRF enabled.** Expected: harmless, with no error (a meaningless but not contradictory option). Covered by a row in 1.1.
4. **A CSRF error when CORS itself was opted in.** Expected: none, because the same option covers both. Covered by a row in 1.2.
5. **A secret with surrounding whitespace.** Expected: counted as given, with no trimming (library-design rule 5). Covered by a row in 2.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.3 | `httpsec/cors.go`, `httpsec/csrf.go`, `httpsec/options.go`, `httpsec/cors_test.go`, `httpsec/csrf_test.go`, and existing tests needing loopback origins | Sonnet | construction validation against a stated rule |
| B (parallel with A) | 2.1 | `authenticate/oidc/registry.go`, `authenticate/oidc/registry_test.go` | Sonnet | a single-file length check |
| C (after A and B) | 3.1 | godoc in `httpsec`, `authenticate/oidc`, `oidcprovider`, and `CHANGELOG.md` | Sonnet | documentation |

A and B own disjoint packages and can run in one message.

### Tasks 1.1–1.3: Cleartext origins

**Interfaces:**

- Produces:
  - `httpsec.WithCleartextOrigins() Option`;
  - the unexported `isLoopbackHost(host string) bool`.

**Steps:**

- [ ] **Step 1:** Add a no-op `WithCleartextOrigins` so the tests compile, then write the 1.1 and 1.2 tables and Review Focus rows 1–4. Run `go test -run 'Cleartext' -count=1 ./httpsec/`. Expected: FAIL, because the refused rows build.
- [ ] **Step 2:** Implement D1. Use `netip.ParseAddr` on bracket-stripped hosts for the IP cases. The CSRF check runs on the final trusted set, after inheritance.
- [ ] **Step 3:** Run the root and nested scoped commands, and fix existing tests per 1.3. Expected: PASS.

### Task 2.1: HMAC key length

- [ ] **Step 1:** Write the 2.1 table and Review Focus row 5. Run `go test -run TestRegistry_RefusesShortHMACSecret -count=1 ./authenticate/oidc/`. Expected: FAIL on the short rows.
- [ ] **Step 2:** In provider validation, after the existing empty-secret check, compute the largest minimum over the listed `HS*` algorithms and compare it with `len(ClientSecret)`.
- [ ] **Step 3:** Run the test, then `go test -race -count=1 ./authenticate/...`. Expected: PASS.

### Task 3.1: Docs

- [ ] **Step 1:** Write the godoc and changelog lines listed in tasks.md 3.1. Run `go doc ./oidcprovider Client` and check the back-channel sentence.

### Task 4

- [ ] The main session runs the scoped commands, then `make check` and `make spec-check`, then a whole-branch review (Opus).
