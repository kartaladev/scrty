package prblmsec_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/prblmsec"
	"github.com/kartaladev/scrty/ratelimit"
)

// hiddenUserID stands for an identifier or value the refused request named. It
// appears in the text of every error below, and must never reach a problem.
const hiddenUserID = "9f1c-secret-user-id"

func TestAdminProblemTypes(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		err    error
		sub    string
		status int
		assert func(t *testing.T, ext map[string]any)
	}

	noMembers := func(t *testing.T, ext map[string]any) {
		t.Helper()
		assert.Empty(t, ext, "no extension member")
	}

	// named wraps err with text that carries hiddenUserID, as a store or handler
	// would while building its own message.
	named := func(err error) error { return fmt.Errorf("record %s: %w", hiddenUserID, err) }

	cases := []testCase{
		{name: "not found", err: named(admin.ErrNotFound), sub: "admin-not-found", status: http.StatusNotFound, assert: noMembers},
		{
			name: "escalation names the rule", err: named(admin.EscalationError{Rule: admin.RuleSelf}),
			sub: "admin-escalation", status: http.StatusForbidden,
			assert: func(t *testing.T, ext map[string]any) {
				t.Helper()
				assert.Equal(t, map[string]any{"rule": "self"}, ext)
			},
		},
		{
			name: "escalation of the super-actor rule", err: admin.EscalationError{Rule: admin.RuleSuperActor},
			sub: "admin-escalation", status: http.StatusForbidden,
			assert: func(t *testing.T, ext map[string]any) {
				t.Helper()
				assert.Equal(t, map[string]any{"rule": "super-actor"}, ext)
			},
		},
		{
			name: "pointer escalation names the rule", err: named(&admin.EscalationError{Rule: admin.RuleSelf}),
			sub: "admin-escalation", status: http.StatusForbidden,
			assert: func(t *testing.T, ext map[string]any) {
				t.Helper()
				assert.Equal(t, map[string]any{"rule": "self"}, ext)
			},
		},
		{
			name: "hostile rule is not echoed", err: named(admin.EscalationError{Rule: "user-9f1c"}),
			sub: "admin-escalation", status: http.StatusForbidden, assert: noMembers,
		},
		{
			name: "hostile rule on a pointer is not echoed", err: &admin.EscalationError{Rule: "user-9f1c"},
			sub: "admin-escalation", status: http.StatusForbidden, assert: noMembers,
		},
		{
			name: "empty rule has no member", err: admin.EscalationError{},
			sub: "admin-escalation", status: http.StatusForbidden, assert: noMembers,
		},
		{
			name: "bare escalation sentinel has no rule", err: admin.ErrEscalation,
			sub: "admin-escalation", status: http.StatusForbidden, assert: noMembers,
		},
		{name: "last holder", err: named(admin.LastSuperHolderError()), sub: "admin-last-holder", status: http.StatusConflict, assert: noMembers},
		{name: "still assigned", err: named(admin.ErrStillAssigned), sub: "admin-still-assigned", status: http.StatusConflict, assert: noMembers},
		{
			name: "already exists", err: named(admin.AlreadyExistsError{Field: "username"}),
			sub: "admin-conflict", status: http.StatusConflict, assert: noMembers,
		},
		{name: "stale update", err: named(admin.ErrStaleUpdate), sub: "admin-stale", status: http.StatusPreconditionFailed, assert: noMembers},
		{
			name: "precondition required", err: httpsec.ErrAdminPreconditionRequired,
			sub: "admin-precondition-required", status: http.StatusPreconditionRequired, assert: noMembers,
		},
		{name: "invalid input", err: named(admin.ErrInvalidInput), sub: "admin-invalid", status: http.StatusUnprocessableEntity, assert: noMembers},
		{
			name: "refused field", err: named(httpsec.ErrAdminFieldRefused),
			sub: "admin-invalid", status: http.StatusUnprocessableEntity, assert: noMembers,
		},
		{name: "malformed", err: named(httpsec.ErrAdminMalformed), sub: "admin-malformed", status: http.StatusBadRequest, assert: noMembers},
		{name: "no actor", err: admin.ErrNoActor, sub: "admin-no-actor", status: http.StatusUnauthorized, assert: noMembers},
		{
			name: "sessions not revoked", err: named(admin.ErrSessionsNotRevoked),
			sub: "admin-sessions-not-revoked", status: http.StatusInternalServerError, assert: noMembers,
		},
		{
			name: "sessions not revoked whose cause wraps not found",
			err:  named(fmt.Errorf("%w: %w", admin.ErrSessionsNotRevoked, fmt.Errorf("session backend: %w", admin.ErrNotFound))),
			sub:  "admin-sessions-not-revoked", status: http.StatusInternalServerError, assert: noMembers,
		},
		{
			name: "sessions not revoked whose cause wraps stale update",
			err:  named(fmt.Errorf("%w: %w", admin.ErrSessionsNotRevoked, fmt.Errorf("session backend: %w", admin.ErrStaleUpdate))),
			sub:  "admin-sessions-not-revoked", status: http.StatusInternalServerError, assert: noMembers,
		},
		{
			name: "sessions not revoked whose cause wraps escalation",
			err:  named(fmt.Errorf("%w: %w", admin.ErrSessionsNotRevoked, fmt.Errorf("session backend: %w", admin.ErrEscalation))),
			sub:  "admin-sessions-not-revoked", status: http.StatusInternalServerError, assert: noMembers,
		},
		{
			name: "sessions not revoked whose cause wraps escalation naming a rule",
			err:  named(fmt.Errorf("%w: %w", admin.ErrSessionsNotRevoked, fmt.Errorf("session backend: %w", admin.EscalationError{Rule: admin.RuleSelf}))),
			sub:  "admin-sessions-not-revoked", status: http.StatusInternalServerError, assert: noMembers,
		},
		{
			name: "body too large", err: httpsec.ErrAdminBodyTooLarge,
			sub: "admin-body-too-large", status: http.StatusRequestEntityTooLarge, assert: noMembers,
		},
		{
			name: "media type", err: httpsec.ErrAdminMediaType,
			sub: "admin-unsupported-media-type", status: http.StatusUnsupportedMediaType, assert: noMembers,
		},
		{
			name: "list budget", err: httpsec.ErrAdminListThrottled,
			sub: "admin-list-limited", status: http.StatusTooManyRequests, assert: noMembers,
		},
		{
			name: "list budget also matching the general throttle",
			err:  fmt.Errorf("list: %w", joinThrottles()),
			sub:  "admin-list-limited", status: http.StatusTooManyRequests, assert: noMembers,
		},
	}

	p := newProblems(t)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			prob := p.Mapper().MapError(t.Context(), tc.err)
			require.NotNil(t, prob)
			assert.Equal(t, prblmsec.DefaultTypePrefix+"/"+tc.sub, prob.Type)
			assert.Equal(t, tc.status, prob.Status)
			assert.Equal(t, httpsec.StatusForError(tc.err), prob.Status)
			assert.NotEmpty(t, prob.Title)
			assert.NotEmpty(t, prob.Detail)
			assert.ErrorIs(t, prob, tc.err, "the cause stays reachable")

			raw, doc := document(t, prob)
			assert.NotContains(t, raw, hiddenUserID, "no identifier or value reaches the problem")
			assert.NotContains(t, strings.ToLower(raw), "username", "no field value reaches the problem")
			tc.assert(t, extensions(doc))
		})
	}
}

// TestAdminSessionsNotRevokedDescription pins what the type tells a client: one
// problem type serves a committed update and a committed deletion alike, so
// the text sends the client back with the answer's ETag and says a deletion
// that was made is not repeated.
func TestAdminSessionsNotRevokedDescription(t *testing.T) {
	t.Parallel()

	p := newProblems(t)

	var found string

	for _, ty := range p.Types() {
		if strings.HasSuffix(ty.Subtype(), "/admin-sessions-not-revoked") {
			found = ty.Description()
		}
	}

	require.NotEmpty(t, found)
	assert.Contains(t, found, "ETag of this answer", "the repeat carries the answer's tag, not the old If-Match")
	assert.Contains(t, found, "a deletion that was made is not repeated")
	assert.Contains(t, found, "may still be live")
}

// joinThrottles is the list budget's error as the endpoint raises it: the
// budget's own reason joined with the general throttle it also matches.
func joinThrottles() error {
	return fmt.Errorf("%w: %w", httpsec.ErrAdminListThrottled, ratelimit.ErrThrottled)
}
