// Package stdtransport builds a transport with net/http's documented
// DefaultTransport values and no proxy, for callers that cannot clone
// http.DefaultTransport because an application replaced it.
package stdtransport

import (
	"net"
	"net/http"
	"time"
)

// New returns a fresh transport with the values net/http documents for
// http.DefaultTransport, except that it follows no proxy environment variable.
// Each call returns its own transport, so no idle connections are shared.
func New() *http.Transport {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}

	return &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}
