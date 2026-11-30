package httpsectest

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"testing"

	"github.com/kartaladev/scrty/httpsec"
)

// DefaultHeader is the header a realm carries its per-request selection in,
// unless WithHeader names another.
const DefaultHeader = "Scrty-Test-Identity"

// selectionBytes is how many random bytes a selection token carries: 128 bits,
// so a token cannot be guessed, and one realm's tokens never select in another.
const selectionBytes = 16

// tokenSource is where selection tokens' random bytes come from.
//
// It is a variable so the package's own tests can make two draws equal and
// exercise the collision refusal, which crypto/rand cannot be made to produce;
// nothing else reassigns it.
var tokenSource = rand.Reader

// selection is one token the realm issued: a user's, or the anonymous one when
// user is nil. Immutable once NewRealm returns.
type selection struct {
	token []byte
	user  *declaredUser
}

// WithHeader names the header the realm reads its selection from and removes
// before the route, in place of DefaultHeader. Use it when the application's
// own routing or proxy layer reserves the default name. The name is
// canonicalised (textproto.CanonicalMIMEHeaderKey), so "x-who" and "X-Who" are
// one header.
//
// The realm then reads and removes only that header: a request carrying
// DefaultHeader alone is unmarked, and DefaultHeader reaches the route as any
// other header does.
//
// Where the request adapter can remove headers, which every adapter the library
// provides can, the realm removes its header before the route on every request
// that reaches it, marked or not, so a name the application's own routes read
// must not be chosen. A closed realm refuses first, before anything is removed.
//
// An empty name or one that is not a valid header field name fails
// construction, and WithHeader may be given once.
//
// A reserved name fails construction too, naming the header and saying it is
// reserved, never a token. The refused names are Authorization,
// Proxy-Authorization, Cookie, DPoP and X-CSRF-Token
// (httpsec.DefaultCSRFTokenHeader), which are credentials the chain reads, and
// Host, Connection, Content-Length, Transfer-Encoding, Te, Trailer, Upgrade and
// Keep-Alive, which the transport owns: removing one before the route would
// break the request or erase a real credential, and a client or proxy may
// rewrite or drop one in transit. The comparison ignores case, so "cookie" is
// refused as "Cookie". A credential header the consumer configures, such as
// an API-key header name or a CSRF header name set with
// httpsec.WithCSRFTokenNames, is the consumer's to avoid, because the realm
// cannot know it. A real request carrying such a header fails with 500 and
// ErrUnknownSelection, as any value the realm did not issue does.
//
// The forwarded names are refused too: Forwarded and every X-Forwarded-*
// header, in any case. With httpsec.EnableTrustedProxies the chain hides and
// removes them before the realm reads the request, so a selection carried in
// one would read as unmarked and the request would run as the default user. A
// header the consumer configures as forwarded, such as a custom
// client-certificate header, is the consumer's to avoid, as an API-key header
// is.
func WithHeader(name string) Entry {
	return entryFunc(func(cfg *realmConfig) error {
		switch {
		case strings.TrimSpace(name) == "":
			return errors.New("header name is empty")
		case !validHeaderName(name):
			return fmt.Errorf("header name %q is not valid", name)
		case cfg.headerSet:
			return errors.New("header given twice")
		}

		canonical := textproto.CanonicalMIMEHeaderKey(name)
		if isReservedHeader(canonical) {
			return fmt.Errorf("header %q is reserved: a credential the chain reads, a name the transport owns or a forwarded header", canonical)
		}

		cfg.headerSet = true
		cfg.header = canonical

		return nil
	})
}

// reservedHeaders are the names WithHeader refuses: credentials the chain
// reads, names the transport owns, and the forwarded header the trusted-proxy
// stage hides and removes. The X-Forwarded-* family is refused by prefix, see
// forwardedPrefix.
var reservedHeaders = []string{
	"Authorization", "Proxy-Authorization", "Cookie",
	"Host", "Connection", "Content-Length", "Transfer-Encoding", "Te", "Trailer", "Upgrade", "Keep-Alive",
	"Forwarded",
	// Kept in canonical spelling, as the refusal names it. The CSRF name is
	// httpsec's own default; the DPoP proof header is the one the DPoP stage
	// reads (httpsec's unexported dpopHeader, "DPoP").
	textproto.CanonicalMIMEHeaderKey(httpsec.DefaultCSRFTokenHeader),
	// Must match the header name httpsec reads for DPoP proofs (dpopHeader in
	// httpsec/dpop.go); the two are not linked by code.
	textproto.CanonicalMIMEHeaderKey("DPoP"),
}

// forwardedPrefix starts every header the trusted-proxy stage treats as
// forwarded, besides Forwarded itself.
const forwardedPrefix = "X-Forwarded-"

// isReservedHeader reports whether name, compared without regard to case, is
// one WithHeader refuses.
func isReservedHeader(name string) bool {
	if len(name) >= len(forwardedPrefix) && strings.EqualFold(name[:len(forwardedPrefix)], forwardedPrefix) {
		return true
	}

	return slices.ContainsFunc(reservedHeaders, func(r string) bool { return strings.EqualFold(r, name) })
}

// validHeaderName reports whether name is an HTTP field name: one or more
// token characters (RFC 9110, section 5.1).
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}

	for i := range len(name) {
		c := name[i]

		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}

	return true
}

// issueSelections draws one token per declared user and one for anonymous.
// It runs once, in NewRealm; the tokens are read-only afterwards.
func (r *Realm) issueSelections() error {
	r.userTokens = make(map[string]string, len(r.userOrder))
	r.selections = make([]selection, 0, len(r.userOrder)+1)

	issue := func(u *declaredUser) (string, error) {
		raw := make([]byte, selectionBytes)

		// crypto/rand never fails since Go 1.24 (it crashes the process
		// instead); the check stays so a failure, or a short read from another
		// source, could never yield a zero token.
		if _, err := io.ReadFull(tokenSource, raw); err != nil {
			return "", fmt.Errorf("drawing a selection token: %w", err)
		}

		token := base64.RawURLEncoding.EncodeToString(raw)

		// Two selections sharing a value would make one user stand in for
		// another. 128 random bits never collide; a source that repeats is
		// broken, so refuse rather than continue. The error names no token.
		for _, issued := range r.selections {
			if subtle.ConstantTimeCompare(issued.token, []byte(token)) == 1 {
				return "", errors.New("selection token collision: the random source repeated a value")
			}
		}

		r.selections = append(r.selections, selection{token: []byte(token), user: u})

		return token, nil
	}

	anon, err := issue(nil)
	if err != nil {
		return err
	}

	r.anonToken = anon

	for _, key := range r.userOrder {
		token, err := issue(r.users[key])
		if err != nil {
			return err
		}

		r.userTokens[key] = token
	}

	return nil
}

// resolve returns the selection a header value names, and false when the
// realm did not issue it.
//
// It compares the value with every issued token in constant time and never
// stops early, rather than looking it up in a map keyed by token. A realm
// declares a handful of users, so the scan costs nothing at this size, and it
// keeps the lookup free of value-dependent timing: it takes the same time
// whichever token, if any, matches. Token length is public (22 characters), so
// ConstantTimeCompare's early answer on a length mismatch reveals nothing.
func (r *Realm) resolve(value string) (selection, bool) {
	var (
		found selection
		ok    bool
	)

	probe := []byte(value)

	for _, s := range r.selections {
		if subtle.ConstantTimeCompare(s.token, probe) == 1 {
			found, ok = s, true
		}
	}

	return found, ok
}

// As returns a copy of req selected to run as the declared user key, so a
// test picks the caller per request on one chain. The selection is the
// realm's header carrying the user's token; the chain removes it before the
// route runs. req itself is never changed, so a request reused across the
// cases of a table keeps no earlier case's selection. A selection already on
// req is replaced.
//
// An undeclared key, a nil realm, a realm whose test has ended or a nil req
// fails the calling test through t.Fatalf, naming the key, and As then returns
// req unchanged, even when the Fatalf did not stop the goroutine.
func (r *Realm) As(tb testing.TB, key string, req *http.Request) *http.Request {
	tb.Helper()

	if req == nil {
		tb.Fatalf("httpsectest: As was given a nil request for user %q", key)

		return nil
	}

	token, ok := r.userToken(tb, key)
	if !ok {
		return req
	}

	return mark(req, r.header, token)
}

// Anonymous returns a copy of req selected to run anonymous, even when the
// realm has a default user, so a one-user test can still assert 401. req itself
// is never changed.
//
// A nil realm, a realm whose test has ended or a nil req fails the calling test
// through t.Fatalf, and Anonymous then returns req unchanged, even when the
// Fatalf did not stop the goroutine.
func (r *Realm) Anonymous(tb testing.TB, req *http.Request) *http.Request {
	tb.Helper()

	if req == nil {
		tb.Fatalf("httpsectest: Anonymous was given a nil request")

		return nil
	}

	if !r.anonymousUsable(tb) {
		return req
	}

	return mark(req, r.header, r.anonToken)
}

// SelectionHeader returns the header name and value that select the declared
// user key, for a client that builds its own requests:
//
//	req.Header.Set(realm.SelectionHeader(t, "reader"))
//
// An undeclared key, a nil realm or a realm whose test has ended fails the
// calling test through t.Fatalf, naming the key, and SelectionHeader then
// returns "", "", even when the Fatalf did not stop the goroutine.
func (r *Realm) SelectionHeader(tb testing.TB, key string) (name, value string) {
	tb.Helper()

	token, ok := r.userToken(tb, key)
	if !ok {
		return "", ""
	}

	return r.header, token
}

// AnonymousHeader returns the header name and value that select an anonymous
// request, for a client that builds its own requests.
//
// A nil realm or a realm whose test has ended fails the calling test through
// t.Fatalf, and AnonymousHeader then returns "", "", even when the Fatalf did
// not stop the goroutine.
func (r *Realm) AnonymousHeader(tb testing.TB) (name, value string) {
	tb.Helper()

	if !r.anonymousUsable(tb) {
		return "", ""
	}

	return r.header, r.anonToken
}

// userToken returns the token selecting key, failing the calling test when the
// realm is nil or closed or key is undeclared. The message names the key, never
// the token.
func (r *Realm) userToken(t testing.TB, key string) (string, bool) {
	t.Helper()

	if r.lookup(t, key) == nil {
		return "", false
	}

	if r.closed.Load() {
		t.Fatalf("httpsectest: realm used after its test ended, so user %q cannot be selected", key)

		return "", false
	}

	return r.userTokens[key], true
}

// anonymousUsable fails the calling test when the realm is nil or closed.
func (r *Realm) anonymousUsable(t testing.TB) bool {
	t.Helper()

	switch {
	case r == nil:
		t.Fatalf("httpsectest: the realm is nil, so no request can be selected anonymous: building it failed")

		return false
	case r.closed.Load():
		t.Fatalf("httpsectest: realm used after its test ended, so no request can be selected anonymous")

		return false
	}

	return true
}

// mark returns a copy of req carrying the header name set to value alone.
func mark(req *http.Request, name, value string) *http.Request {
	marked := req.Clone(req.Context())
	if marked.Header == nil {
		marked.Header = make(http.Header, 1)
	}

	// A selection held under a non-canonical key is still a selection: drop
	// every spelling of the name so the one set below is the only one.
	for key := range marked.Header {
		if strings.EqualFold(key, name) {
			delete(marked.Header, key)
		}
	}

	marked.Header.Set(name, value)

	return marked
}
