package eventsink_test

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/internal/eventsink"
)

func TestDeliver_LogsSinkPanicWithPanicAttrs(t *testing.T) {
	t.Parallel()

	const secret = "ada-secret-user-203.0.113.9"

	var buf bytes.Buffer

	log := slog.New(slog.NewTextHandler(&buf, nil))
	e := event.Event{Name: event.AuthzFail, User: "ada-id", ClientIP: "203.0.113.9", Session: secret}

	// The panic value is built from the event, as a careless sink might.
	sink := func(_ context.Context, e event.Event) { panic("boom " + e.Session) }

	require.NotPanics(t, func() { eventsink.Deliver(t.Context(), sink, e, log) })

	out := buf.String()
	assert.Contains(t, out, eventsink.MsgSinkPanicked)
	assert.Contains(t, out, "panic_type=string")
	assert.Contains(t, out, "frames=")
	assert.NotContains(t, out, "boom", "the panic value is never logged")

	for _, v := range []string{e.Name, string(e.User), e.ClientIP, e.Session} {
		assert.NotContains(t, out, v, "the record carries the event's contents")
	}
}
