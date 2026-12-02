package oidc_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/oidc"
)

// flagMarker is the mistyped issuer-response flag's value in the warning
// tests. No record may carry it.
const flagMarker = "FLAGMARKER-5d21"

// mistypedFlagWarnings decodes the JSON records in logs and returns the
// mistyped-flag warnings among them, asserting that no record carries the
// flag's value.
func mistypedFlagWarnings(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()

	out := logs.String()
	assert.NotContains(t, out, flagMarker, "no record carries the flag's value")

	var warnings []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		rec := map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		if rec["reason"] == "issuer-flag-mistyped" {
			warnings = append(warnings, rec)
		}
	}
	for _, rec := range warnings {
		assert.Equal(t, "WARN", rec["level"])
		assert.Equal(t, "corp", rec["provider"])
	}
	return warnings
}

// assertMistypedOutage asserts the outage a mistyped flag gives an Auto
// callback without "iss": ErrDiscoveryFailed, with the flow kept.
func assertMistypedOutage(t *testing.T, err error) {
	t.Helper()
	require.ErrorIs(t, err, oidc.ErrDiscoveryFailed, "a mistyped flag must not read as false")
	assert.ErrorIs(t, err, oidc.ErrFlowUnspent)
	assert.NotErrorIs(t, err, authenticate.ErrAuthenticationFailed, "a broken document is not a bad login")
}

// A discovery document whose issuer-response flag is not a boolean turns an
// Auto callback without "iss" into a discovery outage. The manager names the
// cause in one WARN record per provider per metadata load, never with the
// value: concurrent callbacks against one cached document write one record,
// and a reload of the document may write one more.
func TestCallback_MistypedIssuerFlagWarns(t *testing.T) {
	t.Parallel()

	const ttl = time.Minute

	type testCase struct {
		name   string
		act    func(t *testing.T, e *issuerEnv)
		assert func(t *testing.T, e *issuerEnv, warnings []map[string]any)
	}

	// concurrentRefusals sends a code response and an error response, both
	// without "iss", at once, and asserts each is the outage.
	concurrentRefusals := func(t *testing.T, e *issuerEnv) {
		t.Helper()
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Go(func() { _, errs[0] = e.m.Callback(t.Context(), e.absent()) })
		wg.Go(func() {
			var got oidc.AbortedFlow
			got, errs[1] = e.m.AbortFlowNext(t.Context(), errorResponse(e.absent()))
			assert.Equal(t, oidc.AbortedFlow{}, got, "nothing is ended")
		})
		wg.Wait()
		for _, err := range errs {
			assertMistypedOutage(t, err)
		}
	}

	cases := []testCase{
		{
			name: "concurrent callbacks against one cached document warn once",
			act:  concurrentRefusals,
			assert: func(t *testing.T, e *issuerEnv, warnings []map[string]any) {
				t.Helper()
				assert.Len(t, warnings, 1, "one record per provider per metadata load")
				assert.EqualValues(t, 1, e.p.discoveryCalls.Load(), "the document is fetched once, at Authorize")
			},
		},
		{
			name: "a reload of the document warns again, once",
			act: func(t *testing.T, e *issuerEnv) {
				t.Helper()
				concurrentRefusals(t, e)
				e.clk.Advance(2 * ttl)
				concurrentRefusals(t, e)
				_, err := e.m.Callback(t.Context(), e.absent())
				assertMistypedOutage(t, err)
			},
			assert: func(t *testing.T, e *issuerEnv, warnings []map[string]any) {
				t.Helper()
				assert.Len(t, warnings, 2, "one record for each metadata load")
				assert.EqualValues(t, 2, e.p.discoveryCalls.Load(), "the document is fetched at Authorize and on reload")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			logs := &bytes.Buffer{}
			e := newIssuerEnv(t, issuerSetup{flag: `"` + flagMarker + `"`, opts: []oidc.Option{
				oidc.WithDiscoveryTTL(ttl),
				oidc.WithLogger(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))),
			}})

			tc.act(t, e)

			// The flag fails only the check: Authorize works, and the flow
			// completes with a matching iss.
			_, err := e.m.Authorize(t.Context(), "corp", "/elsewhere")
			require.NoError(t, err)
			assertStillCompletable(t, e)

			tc.assert(t, e, mistypedFlagWarnings(t, logs))
		})
	}
}

// An error response without "iss" while the provider's metadata is not
// cached and discovery is unreachable is a discovery outage, not an
// authentication failure, and ends nothing. A second relying party sharing
// the flow store stands in for an instance with an empty cache, which the
// table of TestCallback_IssuerCheckDiscoveryOutage cannot set up.
func TestAbortFlowNext_DenialDuringMetadataOutage(t *testing.T) {
	t.Parallel()

	// The store's own clock stands still at the flows' start, as the relying
	// parties' clock does.
	flows, err := oidc.NewMemoryFlowStore(oidc.WithMemoryFlowStoreClock(clockwork.NewFakeClockAt(issuerNow)))
	require.NoError(t, err)
	e := newIssuerEnv(t, issuerSetup{flag: "true", opts: []oidc.Option{oidc.WithFlowStore(flows)}})

	reg, err := oidc.NewRegistry(issuerProvider(e.p, issuerSetup{}))
	require.NoError(t, err)
	cold, err := oidc.NewRelyingParty(reg, stubBroker{},
		oidc.WithOutboundClient(e.p.Outbound(t)),
		oidc.WithClock(e.clk),
		oidc.WithFlowStore(flows),
	)
	require.NoError(t, err)

	e.p.failDiscovery.Store(true)
	before := e.p.discoveryCalls.Load()

	got, err := cold.AbortFlowNext(t.Context(), errorResponse(e.absent()))

	require.ErrorIs(t, err, oidc.ErrDiscoveryFailed)
	assert.ErrorIs(t, err, oidc.ErrFlowUnspent)
	assert.NotErrorIs(t, err, authenticate.ErrAuthenticationFailed, "an outage is not a bad login")
	assert.Equal(t, oidc.AbortedFlow{}, got, "nothing is ended")
	assert.EqualValues(t, 1, e.p.discoveryCalls.Load()-before, "the cold cache tried discovery once")

	e.p.failDiscovery.Store(false)
	assertStillCompletable(t, e)
}
