package stdtransport_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/stdtransport"
)

func TestNew(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		assert func(t *testing.T, a, b *http.Transport)
	}{
		{name: "follows no proxy", assert: func(t *testing.T, a, _ *http.Transport) { assert.Nil(t, a.Proxy) }},
		{name: "has a dial function", assert: func(t *testing.T, a, _ *http.Transport) { assert.NotNil(t, a.DialContext) }},
		{name: "carries the documented timeouts and limits", assert: func(t *testing.T, a, _ *http.Transport) {
			assert.True(t, a.ForceAttemptHTTP2)
			assert.Equal(t, 100, a.MaxIdleConns)
			assert.Equal(t, 90*time.Second, a.IdleConnTimeout)
			assert.Equal(t, 10*time.Second, a.TLSHandshakeTimeout)
			assert.Equal(t, time.Second, a.ExpectContinueTimeout)
		}},
		{name: "returns a fresh transport each call", assert: func(t *testing.T, a, b *http.Transport) { assert.NotSame(t, a, b) }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := stdtransport.New(), stdtransport.New()
			require.NotNil(t, a)
			tc.assert(t, a, b)
		})
	}
}
