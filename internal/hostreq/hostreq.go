// Package hostreq hands a net/http request on with its host in the form the
// security chain's rules judge, so the net/http and gin adapters normalise the
// host with one function rather than two copies that could drift apart.
package hostreq

import (
	"net/http"

	"github.com/kartaladev/scrty/internal/ascii"
)

// Normalise returns r when its host is already normal, else a shallow copy
// whose Host, and URL.Host when non-empty, are normalised by
// ascii.NormaliseHost: ASCII letters lower-cased and every trailing dot
// removed, the port kept, a host holding a non-ASCII byte and an empty one
// left as they are. The copy gets a URL of its own, so the caller's request
// and URL are never written to. NormaliseHost is idempotent, so a request a
// chain mounted further out already normalised is handed on as it is.
func Normalise(r *http.Request) *http.Request {
	host := ascii.NormaliseHost(r.Host)

	urlHost := ""
	if r.URL != nil {
		urlHost = ascii.NormaliseHost(r.URL.Host)
	}

	if host == r.Host && (r.URL == nil || urlHost == r.URL.Host) {
		return r
	}

	cp := r.WithContext(r.Context())
	cp.Host = host

	if r.URL != nil {
		u := *r.URL
		u.Host = urlHost
		cp.URL = &u
	}

	return cp
}
