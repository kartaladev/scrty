package httpsec

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/kartaladev/scrty/internal/ascii"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/pkg/clock"
)

// NewHTTPRequest adapts a net/http request.
//
// It is the implementation of Request a consumer gets without configuring
// anything, and an integration for a framework that still carries net/http's
// own request and response types reuses it rather than writing its own.
//
// It does not normalise the host: Request.Host reads r.Host as it is, case and
// trailing dots included. Middleware normalises the host before it adapts the
// request; an integration that calls NewHTTPRequest and Assemble itself, in
// front of a router that compares hosts exactly, normalises the host the same
// way first, or a host rule and the router may judge different hosts.
func NewHTTPRequest(r *http.Request) Request { return &httpRequest{r: r} }

type httpRequest struct {
	r *http.Request

	// body is the whole request body once a read has reached its end, and
	// complete says so. Until then nothing is kept here: a read that stopped
	// at its limit has put its bytes back in front of the rest of the body.
	body     []byte
	complete bool

	// err is the transport failure a read met, returned to every later read.
	// net/http reports an early end of body once and a clean end after it, so
	// reading again would take the partial body for the whole one.
	err error

	form       url.Values
	formParsed bool
}

func (h *httpRequest) Method() string         { return h.r.Method }
func (h *httpRequest) Path() string           { return h.r.URL.Path }
func (h *httpRequest) Header(n string) string { return h.r.Header.Get(n) }
func (h *httpRequest) Query(n string) string  { return h.r.URL.Query().Get(n) }

// EscapedPath is the path as the client sent it, taken from the request-target
// net/http keeps in RequestURI.
//
// URL.EscapedPath is not enough on its own: when the sent path is not a valid
// encoding of URL.Path (a raw quote or a raw non-ASCII byte), URL.EscapedPath
// ignores URL.RawPath and re-encodes the decoded path, turning x"%2Farchive
// into x%22/archive, an encoded slash into a real one.
//
// The sent path is used only while the URL is untouched: URL.RawPath is the
// sent path decoding to URL.Path, or is empty and the sent path is exactly the
// default encoding of URL.Path, which is what net/http leaves a parsed
// request-target with. A handler in front of the chain that changed either
// one, such as clearing URL.RawPath so an encoded slash routes as a separator,
// is obeyed rather than overruled by the request-target. When the URL was
// touched, the first of these that applies is used:
//
//   - URL.RawPath when it decodes to URL.Path, which http.StripPrefix trims
//     along with URL.Path, and which a handler that rewrites the URL must keep
//     in step with it;
//   - the suffix of the sent path that starts at a slash and decodes to
//     URL.Path, which recovers a prefix stripped from URL.Path alone;
//   - URL.EscapedPath, the re-encoded path the request now has.
//
// URL.EscapedPath is also used when there is no sent path to take: a request
// built by a client has no RequestURI, and an asterisk- or authority-form
// target has no path. Whichever is used decodes to URL.Path, or is
// URL.EscapedPath, so the chain judges the path the request now has.
func (h *httpRequest) EscapedPath() string {
	u := h.r.URL
	sent := requestTargetPath(h.r.RequestURI)

	if sent != "" && isUntouched(sent, u) {
		return sent
	}

	if u.RawPath != "" && decodesTo(u.RawPath, u.Path) {
		return u.RawPath
	}

	if suffix, ok := sentSuffix(sent, u.Path); ok {
		return suffix
	}

	return u.EscapedPath()
}

// isUntouched reports whether u still holds the request-target path sent, as
// net/http parsed it: RawPath is sent and decodes to Path, or is empty and
// sent is the default encoding of Path. It allocates nothing.
func isUntouched(sent string, u *url.URL) bool {
	if u.RawPath != "" {
		return u.RawPath == sent && decodesTo(sent, u.Path)
	}

	return isDefaultPathEncoding(sent, u.Path)
}

// isDefaultPathEncoding reports whether escaped is what net/url writes for
// path: every byte of path that url.URL.EscapedPath would escape as an
// uppercase %XX, every other byte as is. It allocates nothing.
func isDefaultPathEncoding(escaped, path string) bool {
	const upperHex = "0123456789ABCDEF"

	i := 0

	for j := 0; j < len(path); j++ {
		c := path[j]

		if pathByteEscaped(c) {
			if i+2 >= len(escaped) {
				return false
			}

			isEscapeOfC := escaped[i] == '%' && escaped[i+1] == upperHex[c>>4] && escaped[i+2] == upperHex[c&15]
			if !isEscapeOfC {
				return false
			}

			i += 3

			continue
		}

		if i >= len(escaped) || escaped[i] != c {
			return false
		}

		i++
	}

	return i == len(escaped)
}

// pathByteEscaped reports whether net/url escapes c when it writes a path:
// everything but letters, digits and the marks it keeps in a path.
func pathByteEscaped(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return false
	}

	switch c {
	case '-', '_', '.', '~', '$', '&', '+', ',', '/', ':', ';', '=', '@':
		return false
	}

	return true
}

// sentSuffix is the proper suffix of sent that starts at a slash and decodes
// byte for byte to path, and false when there is none. The whole of sent is not
// a suffix: a URL whose RawPath was cleared with nothing stripped is a rewrite
// to the decoded path, not a recovery.
//
// There is at most one: two suffixes that both start at a slash, outside any
// %XX, decode to paths of different lengths. So the walk counts decoded bytes
// back from the end of sent until it has len(path) of them, and checks only the
// suffix it stopped at. The work is linear in len(sent), never one comparison
// per slash; the server already bounds the request line. A malformed escape in
// sent can misplace the count, and the forward check then refuses the
// candidate, which falls back to URL.EscapedPath.
func sentSuffix(sent, path string) (string, bool) {
	if sent == "" || path == "" || path[0] != '/' {
		return "", false
	}

	i, n := len(sent), 0
	for i > 0 && n < len(path) {
		if i >= 3 && sent[i-3] == '%' {
			i -= 3
		} else {
			i--
		}

		n++
	}

	// The loop ran at least once, since path is not empty, so i < len(sent).
	countedWholePath := n == len(path)
	isProperSuffix := i > 0

	if !countedWholePath || !isProperSuffix {
		return "", false
	}

	if sent[i] != '/' || !decodesTo(sent[i:], path) {
		return "", false
	}

	return sent[i:], true
}

// requestTargetPath is the path of an origin-form (/path?query) or
// absolute-form (scheme://authority/path?query) request-target, as sent. It is
// empty for any other form, and for an absolute-form target with no path.
func requestTargetPath(target string) string {
	if !strings.HasPrefix(target, "/") {
		// Absolute-form: skip the scheme and authority. An authority ends at
		// the first slash, question mark or hash, which none of its parts may
		// hold unescaped.
		_, rest, ok := strings.Cut(target, "://")
		if !ok {
			return ""
		}

		i := strings.IndexAny(rest, "/?#")
		if i < 0 || rest[i] != '/' {
			return ""
		}

		target = rest[i:]
	}

	if i := strings.IndexByte(target, '?'); i >= 0 {
		target = target[:i]
	}

	return target
}

// decodesTo reports whether escaped, with each %XX sequence decoded, is exactly
// path. A malformed escape decodes to nothing and reports false. It allocates
// nothing.
func decodesTo(escaped, path string) bool {
	j := 0

	for i := 0; i < len(escaped); i++ {
		c := escaped[i]

		if c == '%' {
			if i+2 >= len(escaped) {
				return false
			}

			hi, okHi := unhex(escaped[i+1])
			lo, okLo := unhex(escaped[i+2])

			if !okHi || !okLo {
				return false
			}

			c = hi<<4 | lo
			i += 2
		}

		if j >= len(path) || path[j] != c {
			return false
		}

		j++
	}

	return j == len(path)
}

// unhex is the value of the hexadecimal digit c, and false when c is not one.
func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}

	return 0, false
}

// RawQuery is the query as sent: net/http keeps it undecoded in URL.RawQuery,
// including a pair URL.Query would drop.
func (h *httpRequest) RawQuery() string { return h.r.URL.RawQuery }

// QueryValues returns every value of the parameter, in the order sent.
func (h *httpRequest) QueryValues(n string) []string { return h.r.URL.Query()[n] }

// HeaderValues returns every line of the header, in the order received, so the
// chain's trusted-proxy resolution joins repeated forwarded headers rather
// than reading the first line alone. The slice is the caller's own copy.
func (h *httpRequest) HeaderValues(n string) []string { return slices.Clone(h.r.Header.Values(n)) }

// DelHeaders removes every header whose name match reports true from the
// request itself, so the handler behind the chain does not read it either.
// The chain calls it to remove the forwarded headers it consumed
// (EnableTrustedProxies).
func (h *httpRequest) DelHeaders(match func(name string) bool) {
	for name := range h.r.Header {
		if match(name) {
			delete(h.r.Header, name)
		}
	}
}

// Cookie reports absence separately from an empty value, so an interceptor can
// tell a cookie that was never sent from one deliberately cleared.
func (h *httpRequest) Cookie(n string) (string, bool) {
	c, err := h.r.Cookie(n)
	if err != nil {
		return "", false
	}
	return c.Value, true
}

// The caps a field read parses a posted form under: the standard library's
// own defaults for a URL-encoded body and for a multipart one. A body over
// its cap is not parsed at all, and the field is answered from the query.
const (
	formURLEncodedCap int64 = 10 << 20 // 10 MiB
	formMultipartCap  int64 = 32 << 20 // 32 MiB
)

// FormValue reads a submitted field with the precedence every adapter shares:
// the posted form first — URL-encoded or multipart — and the URL query only
// when the posted form does not carry the field at all. A field present in
// the posted form with an empty value still counts as present, so it is
// returned even when the query carries a non-empty value for the same name,
// and a field repeated in the posted form answers its first value. Only POST,
// PUT and PATCH carry a posted form; every other method reads the query
// alone, matching (*http.Request).ParseForm's own restriction.
//
// A body is a posted form only when its Content-Type parses, by
// mime.ParseMediaType, as "application/x-www-form-urlencoded" (in any case,
// with any parameters) or as "multipart/form-data" with a boundary. At most 10
// MiB of a URL-encoded body and 32 MiB of a multipart one is read; a larger
// body, a content type that does not parse, or a body that does not parse as a
// whole — url.ParseQuery rejecting any one pair, a ';' separator included, or
// a malformed multipart envelope — answers from the query, as if no form had
// been posted. A consumer that needs a field from a larger upload parses the
// body itself.
//
// A multipart read holds up to about twice its cap in memory while it parses,
// 64 MiB: the body, read so it can be put back, and the parts parsed from it.
// An application that cannot afford that per request bounds the body before
// the chain runs, with http.MaxBytesReader or its server's own limit.
//
// Reading a field never changes what Body answers. The posted form is read
// through the same buffer Body reads through, so the network is read once,
// and whatever was read stays readable: a later Body call applies its own
// limit to the whole body, and a handler behind the chain still reads it in
// full. The posted form is parsed once per request.
//
// It does not call (*http.Request).FormValue, which combines the query and
// the posted form into one list per field and answers the first entry: for a
// URL-encoded body that entry is the posted form's, but for a multipart body
// it is the query's, because net/http appends multipart values after the
// query's rather than before it. Nor does it call ParseForm or
// ParseMultipartForm, which parse straight from r.Body and leave it drained.
func (h *httpRequest) FormValue(n string) string {
	switch h.r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		if vs, ok := h.postedForm()[n]; ok && len(vs) > 0 {
			return vs[0]
		}
	}

	return h.r.URL.Query().Get(n)
}

// postedForm is the posted form, parsed on first use, and nil when the body is
// not a form FormValue reads.
func (h *httpRequest) postedForm() url.Values {
	if !h.formParsed {
		h.formParsed = true
		h.form = h.parsePostedForm()
	}

	return h.form
}

// parsePostedForm parses the body as the form its content type names, under
// that form's cap, and answers nil for anything FormValue does not read as a
// form.
func (h *httpRequest) parsePostedForm() url.Values {
	mediaType, params, err := mime.ParseMediaType(h.r.Header.Get("Content-Type"))
	if err != nil {
		return nil
	}

	switch mediaType {
	case "application/x-www-form-urlencoded":
		body, ok := h.formBody(formURLEncodedCap)
		if !ok {
			return nil
		}

		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil
		}

		return values

	case "multipart/form-data":
		boundary, ok := params["boundary"]
		if !ok {
			return nil
		}

		body, ok := h.formBody(formMultipartCap)
		if !ok {
			return nil
		}

		form, err := multipart.NewReader(bytes.NewReader(body), boundary).ReadForm(formMultipartCap)
		if err != nil {
			return nil
		}
		defer func() { _ = form.RemoveAll() }()

		return form.Value

	default:
		return nil
	}
}

// formBody is the whole body when it is no longer than limit, for FormValue
// to parse. It reads through the same buffer Body does, so whatever reads the
// body next — Body under its own limit, or the handler — sees all of it.
func (h *httpRequest) formBody(limit int64) ([]byte, bool) {
	b, err := h.buffer(limit)
	if err != nil || int64(len(b)) > limit {
		return nil, false
	}

	return b, true
}

// buffer answers the whole body when it is at most limit bytes long, and
// otherwise the limit+1 bytes that prove it is longer, with every byte read
// put back for the next reader.
//
// The network is read once: a body already read to its end is answered from
// memory, and a read that stopped at its limit is resumed by the next,
// larger one from the bytes it put back. Only a read that reaches the end is
// kept; the request body is then those bytes, still closing the original.
func (h *httpRequest) buffer(limit int64) ([]byte, error) {
	if h.complete {
		return h.body, nil
	}

	if h.err != nil {
		return nil, h.err
	}

	if h.r.Body == nil {
		h.complete = true
		return nil, nil
	}

	rest := h.r.Body

	b, err := h.readRestoring(limit)
	if err != nil {
		h.err = err
		h.r.Body = restoredBody{Reader: io.MultiReader(bytes.NewReader(b), failedReader{err: err}), Closer: rest}

		return nil, err
	}

	if int64(len(b)) > limit {
		return b, nil
	}

	h.body, h.complete = b, true
	h.r.Body = restoredBody{Reader: bytes.NewReader(b), Closer: rest}

	return b, nil
}

// readRestoring reads at most limit+1 bytes of the body and puts what it read
// back in front of the rest, so the read consumes nothing. limit+1 so a body
// exactly at the limit is told from one a byte over it without reading the
// rest; a limit at the largest integer, where limit+1 would overflow, reads
// the body to its end.
func (h *httpRequest) readRestoring(limit int64) ([]byte, error) {
	rest := h.r.Body

	var src io.Reader = rest
	if limit < math.MaxInt64 {
		src = io.LimitReader(rest, limit+1)
	}

	b, err := io.ReadAll(src)
	h.r.Body = restoredBody{Reader: io.MultiReader(bytes.NewReader(b), rest), Closer: rest}

	return b, err
}

// failedReader answers every read with the transport failure the body met, so
// a handler reading the restored body sees the failure rather than a clean
// end after the partial bytes.
type failedReader struct{ err error }

func (f failedReader) Read([]byte) (int, error) { return 0, f.err }

// restoredBody is a request body with bytes already read put back in front of
// it. Closing it closes the original body.
type restoredBody struct {
	io.Reader
	io.Closer
}

// Body returns the whole body when it is at most limit bytes long, and
// ErrRequestTooLarge, with nothing to parse, when it is longer.
//
// Each call applies its own limit, whatever an earlier call read or refused:
// a consumer's larger read made first does not widen a library endpoint's
// smaller one, and a refused read does not stop a later, larger one. The body
// is read from the network once. A read that reaches the end keeps the bytes,
// and later calls are judged against them; a refused read puts back what it
// read, so a later, larger read resumes from it, and the handler, or
// FormValue, still sees the whole body. Closing the request body afterwards
// closes the original.
//
// A transport failure, such as a body that ended before its declared length,
// is returned as it came, and is remembered: every later Body call, and
// FormValue, meets the same failure rather than reading again, and the
// handler reading the request body gets the bytes that arrived followed by
// the same failure. A refusal as too large is not remembered.
//
// A limit at the largest integer reads the whole body.
//
// The returned slice is a copy: changing it changes neither what a later call
// answers nor what the handler reads.
func (h *httpRequest) Body(limit int64) ([]byte, error) {
	b, err := h.buffer(limit)
	if err != nil {
		return nil, err
	}

	if int64(len(b)) > limit {
		return nil, ErrRequestTooLarge
	}

	return bytes.Clone(b), nil
}

// ClientIP is the host part of the transport peer, and "" when the peer
// address is not in host and port form.
//
// No forwarding header is read here: the request holds no trusted-proxy
// configuration to decide from, so honouring one would let a client choose the
// bucket its own failures are counted under. Forwarded-header resolution is the
// chain's: with EnableTrustedProxies it resolves the client address from the
// proxies the consumer names, and the chain reads the result from
// ClientFromContext.
func (h *httpRequest) ClientIP() string {
	host, _, err := net.SplitHostPort(h.r.RemoteAddr)
	if err != nil {
		return ""
	}
	return host
}

// Host is r.Host: the Host header, or the host of an absolute request target,
// as net/http resolved it. No forwarded header is read.
func (h *httpRequest) Host() string { return h.r.Host }

// Secure reports whether the request arrived over TLS, which net/http records
// as a non-nil r.TLS. No forwarded header is read.
func (h *httpRequest) Secure() bool { return h.r.TLS != nil }

// ClientCertificate is the leaf of r.TLS.PeerCertificates, the first
// certificate the client sent, and nil when the request did not arrive over
// TLS or the client sent none. No header is read.
func (h *httpRequest) ClientCertificate() *x509.Certificate {
	if h.r.TLS == nil || len(h.r.TLS.PeerCertificates) == 0 {
		return nil
	}

	return h.r.TLS.PeerCertificates[0]
}

// NewHTTPResponseWriter adapts a net/http response writer.
//
// It is the implementation of ResponseWriter a consumer gets without
// configuring anything.
func NewHTTPResponseWriter(w http.ResponseWriter) ResponseWriter {
	return &httpResponseWriter{w: w}
}

type httpResponseWriter struct {
	w     http.ResponseWriter
	wrote bool

	// streaming is whether Stream has started, after which Write writes nothing.
	streaming bool

	// streamWindow replaces StreamWriteWindow in a test, and is zero otherwise.
	streamWindow time.Duration
}

// SetHeader has no effect once a response has begun. net/http would ignore it by then, but gin
// holds the head until the first write, and so does a wrapper that buffers, either of which would
// send it: so one chain answers one way on every adapter. A trailer goes through the framework's
// own writer, which the handler behind the chain holds.
func (h *httpResponseWriter) SetHeader(n, v string) {
	if h.wrote {
		return
	}

	h.w.Header().Set(n, v)
}

// AddHeader has no effect once a response has begun, as SetHeader has none.
func (h *httpResponseWriter) AddHeader(n, v string) {
	if h.wrote {
		return
	}

	h.w.Header().Add(n, v)
}

// SetCookie has no effect once a response has begun, as SetHeader has none.
func (h *httpResponseWriter) SetCookie(c *Cookie) {
	if h.wrote {
		return
	}

	http.SetCookie(h.w, c)
}

// WriteHeader sends the status, and ignores a second call. An interceptor that
// answered the request itself keeps the status it chose: a later stage that
// also wants to write one would otherwise turn a deliberate 401 into whatever
// it happened to decide.
func (h *httpResponseWriter) WriteHeader(status int) {
	if h.wrote {
		return
	}
	h.wrote = true
	h.w.WriteHeader(status)
}

// Write writes nothing once a stream has started, so that only what its body
// writes reaches the client.
func (h *httpResponseWriter) Write(b []byte) (int, error) {
	if h.streaming {
		return 0, ErrStreamingStarted
	}

	h.wrote = true
	return h.w.Write(b)
}

// Stream runs body inline, once the head has been flushed with contentType on it, and
// returns nil when it has. ctx is what body's context derives from, and the chain's own
// is derived from the request's, so body's ends when the client leaves. See ResponseWriter.Stream for
// the contract.
//
// What body returned is dropped, as it is on fiber, where it has nowhere to go: an
// error from Stream means the body never ran, so a caller holding something for its
// body to free would free it twice.
//
// http.ResponseController reaches the connection through any wrapper that has an
// Unwrap method, which is how gin's writer is reached. A wrapper that can flush
// but neither moves a deadline nor unwraps still streams, under whatever deadline
// its server set: nothing can tell that from a server that set none.
func (h *httpResponseWriter) Stream(ctx context.Context, contentType string, body func(ctx context.Context, w EventWriter) error) error {
	if h.wrote {
		return ErrStreamingStarted
	}

	if !canFlush(h.w) {
		return ErrStreamingUnsupported
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	ew := &httpEventWriter{
		w:      h.w,
		rc:     http.NewResponseController(h.w),
		window: h.streamWindow,
		cancel: cancel,
		sanitize: func(err error) error {
			return porterr.SanitizeTo(ctx, ctxlog.From(ctx), err, porterr.ErrUnwalkable)
		},
	}
	if ew.window == 0 {
		ew.window = StreamWriteWindow
	}

	if err := h.sendHead(ew, contentType); err != nil {
		if errors.Is(err, http.ErrNotSupported) {
			return ErrStreamingUnsupported
		}

		// The connection has gone. The failure has ended ctx.
		ew.runBody(ctx, diag.NewEndedWriter(ctx), body)

		return nil
	}

	ew.runBody(ctx, ew, body)

	return nil
}

// sendHead moves the deadline and sends the status and headers, contentType among them,
// or returns an error that says http.ErrNotSupported, which leaves the type as it found it.
// The deadline comes first, because a chain may have taken longer than the server's write
// timeout to get here.
//
// The status is named before the flush, because wrappers have their say on the way (a
// session or metrics wrapper's WriteHeader, say), and because gin's writer holds 404 for
// a path no route matches, which is what a chain's own endpoint is. What the flush then
// does is up to the first wrapper with a Flush or a FlushError: one that compresses
// holds the head until its first write.
//
// A FlushError is asked first in one place: at the bottom of the Unwrap chain, on a
// writer with no SetWriteDeadline, which is a consumer's wrapper and not the connection.
// canFlush has already looked below anything with an Unwrap, so only there can "not
// supported" be real, and asking before a status is named leaves an ordinary answer
// possible. It costs what ErrStreamingUnsupported says. Below other wrappers the status
// is still named after it says yes, so that gin's writer does not hold 404, which is one
// line of net/http's superfluous WriteHeader log per stream.
//
// The type goes on after the deadline, which can fail with nothing sent, and before the first
// thing that can send the head: that FlushError can, and a real server copies the headers when
// a status is named. So the two answers of "not supported" that come after it take it back. The
// second comes from a wrapper above the bottom, and once the status has been named: a consumer's
// wrapper that holds the head sends what is left, and a server that has copied the headers has
// already answered 200, so the refusal cannot reach its client either way. Gin's writer holds
// no head here: its FlushError calls WriteHeaderNow before it asks.
func (h *httpResponseWriter) sendHead(ew *httpEventWriter, contentType string) error {
	if err := ew.extend(); err != nil {
		h.wrote, h.streaming = true, true

		return err
	}

	takeBackType := h.setStreamType(contentType)

	bottom, depth := bottomWriter(h.w)
	_, moves := bottom.(interface{ SetWriteDeadline(time.Time) error })

	if reporter, ok := bottom.(flushErrorer); ok && !moves {
		err := ew.sanitize(reporter.FlushError())
		if errors.Is(err, http.ErrNotSupported) {
			takeBackType()

			return err
		}

		if err != nil {
			ew.cancel()
		}

		if err != nil || depth == 0 {
			h.wrote, h.streaming = true, true

			return err
		}
	}

	h.wrote, h.streaming = true, true

	h.w.WriteHeader(http.StatusOK)

	err := ew.Flush()
	if errors.Is(err, http.ErrNotSupported) {
		h.streaming = false

		takeBackType()
	}

	return err
}

// setStreamType puts a stream's type on the response, and returns what puts back the type that was
// there, which may be a consumer's. An empty type sets none, so there is nothing to put back.
func (h *httpResponseWriter) setStreamType(contentType string) (takeBack func()) {
	if contentType == "" {
		return func() {}
	}

	const name = "Content-Type"

	header := h.w.Header()
	before, had := header[name]

	header.Set(name, contentType)

	return func() {
		if had {
			header[name] = before
		} else {
			delete(header, name)
		}
	}
}

// maxResponseWrappers is how many layers of a writer are looked at. A chain longer than
// this is taken for one that never ends, because a wrapper whose Unwrap returns itself
// would otherwise hold its request for ever, and it counts as unable to flush.
const maxResponseWrappers = 32

// responseUnwrapper is what http.ResponseController follows through a wrapper.
type responseUnwrapper interface {
	Unwrap() http.ResponseWriter
}

// flushErrorer is the flush that can say it failed.
type flushErrorer interface {
	FlushError() error
}

// bottomWriter follows Unwrap to the layer that has none, and says how many it crossed.
// It is nil for a chain longer than maxResponseWrappers.
func bottomWriter(w http.ResponseWriter) (bottom http.ResponseWriter, depth int) {
	for depth = range maxResponseWrappers {
		u, ok := w.(responseUnwrapper)
		if !ok {
			return w, depth
		}

		w = u.Unwrap()
	}

	return nil, 0
}

// canFlush reports whether flushing w reaches a connection, without doing it, which
// would send the head. It looks past a wrapper that has Unwrap before believing the
// wrapper's own Flush: gin's writer always has one, which does nothing and returns no
// error over a writer that cannot flush, so a stream over it would seem to work and
// deliver nothing. Below the last Unwrap, a Flush or a FlushError is believed.
func canFlush(w http.ResponseWriter) bool {
	bottom, _ := bottomWriter(w)

	switch bottom.(type) {
	case flushErrorer, http.Flusher:
		return true
	default:
		return false
	}
}

// httpEventWriter is what the body of a net/http stream writes through.
type httpEventWriter struct {
	w      http.ResponseWriter
	rc     *http.ResponseController
	window time.Duration
	cancel context.CancelFunc

	// sanitize is porterr.SanitizeTo on the stream's context, with its one
	// abort record on the logger that context carries (ctxlog). A writer below
	// the adapter may be a consumer middleware's, so an error read from its
	// FlushError or SetWriteDeadline is a port's error: one whose chain cannot
	// be walked becomes porterr's fault before any check reads it, which
	// matches neither http.ErrNotSupported nor anything else the stream tests,
	// and so is answered as any other failed flush or deadline is.
	sanitize func(error) error
}

// extend moves the write deadline. A writer with no deadline to move is not a
// failure: see Stream.
func (e *httpEventWriter) extend() error {
	// The system clock and never the chain's: this is a real socket's deadline,
	// which a controlled clock would set in the wrong place.
	err := e.sanitize(e.rc.SetWriteDeadline(clock.System().Now().Add(e.window)))
	if err == nil || errors.Is(err, http.ErrNotSupported) {
		return nil
	}

	e.cancel()

	return err
}

func (e *httpEventWriter) Write(b []byte) (int, error) {
	if err := e.extend(); err != nil {
		return 0, err
	}

	n, err := e.w.Write(b)
	if err != nil {
		e.cancel()
	}

	return n, err
}

// Flush delivers what was written, and ends the body's context when it cannot.
func (e *httpEventWriter) Flush() error {
	if err := e.extend(); err != nil {
		return err
	}

	err := e.sanitize(e.rc.Flush())
	if err != nil {
		e.cancel()
	}

	return err
}

// runBody runs body, cutting the connection if it does not return. A recovery
// middleware outside the adapter, such as gin.Recovery, would otherwise let the handler
// return as usual, and net/http would write the end of the response, so a panic would
// look like a complete stream. A deadline already passed is what cuts it: net/http's
// write of that end fails and it closes the connection, and over HTTP/2 the stream is
// reset at once.
//
// It recovers nothing. A panic goes on as it came, http.ErrAbortHandler and its stack
// included, and so does runtime.Goexit, which a recover would not see. The deadline is
// not one a wrapper that hides the connection lets through, so behind such a wrapper a
// panic a middleware recovers can still look complete: see ErrStreamingUnsupported.
func (e *httpEventWriter) runBody(
	ctx context.Context,
	w EventWriter,
	body func(ctx context.Context, w EventWriter) error,
) {
	returned := false

	defer func() {
		if !returned {
			_ = e.rc.SetWriteDeadline(time.Unix(1, 0))
		}
	}()

	// There is no one to tell: see Stream.
	_ = body(ctx, w)

	returned = true
}

// committed reports whether a status or body has already gone out, so the
// default error handling does not write a second status over an interceptor's.
func (h *httpResponseWriter) committed() bool { return h.wrote }

// Middleware runs the chain in front of an ordinary net/http handler.
//
// It is the entrypoint a consumer who wires nothing of their own gets: the
// request and the response writer are adapted with NewHTTPRequest and
// NewHTTPResponseWriter, every interceptor runs in slot order, and the handler
// is reached only when none of them refused.
//
// The handler reads everything the chain resolved — the caller, the session,
// the authorizer — through r.Context() as usual, because the chain's context is
// written back onto the request at the innermost point, immediately before the
// handler runs. It is derived from the incoming request's context and never
// replaces it, so a value an outer middleware set and the client's own
// cancellation both survive.
//
// A refusal is answered by the error handler: the mapped status and no body by
// default, and whatever WithErrorHandler was given instead. The request a
// consumer's handler is given carries the run's context as the run ended,
// without its cancellation: it reads the resolved client (ClientFromContext)
// and the CSP nonce (CSPNonce) as the route would have, and its context is not
// done because the client went away first.
//
// The chain reads the path as the client sent it, encoding included, while the
// request's URL is untouched. A handler in front of the chain that changes the
// URL must keep URL.RawPath in step with URL.Path: the chain then reads
// URL.RawPath, and a RawPath that does not decode to URL.Path is ignored in
// favour of URL.EscapedPath, which re-encodes a path that holds a raw quote or
// a raw non-ASCII byte. A prefix strip that drops RawPath, leaving the rest of
// the path as sent, is recovered from the request-target.
//
// The chain's rules and the handler see the request's host normalised: its
// letters A-Z lower-cased and every trailing dot removed, the port kept, so
// "DOCS.Example..:8443" reads "docs.example:8443" on r.Host and, when the
// request's URL carries a host, on r.URL.Host. A router behind the chain that
// compares hosts exactly, as ServeMux does, then routes the host the rules
// judged. Normalising is idempotent, so a chain mounted inside another sees
// the host the outer one judged. A host holding a non-ASCII byte, and a name
// made only of dots, are handed on as sent. The chain works on its own copy of
// the request: the *http.Request the caller passed in, and its URL, are not
// modified. NewHTTPRequest alone does not normalise.
func (c *Chain) Middleware() func(http.Handler) http.Handler {
	return func(downstream http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = withNormalisedHost(r)

			// Seeded from the incoming context, never replaced, so values and
			// cancellation set before the chain survive it.
			ex := NewExchange(r.Context(), NewHTTPRequest(r), NewHTTPResponseWriter(w))

			// The fold is built once per chain; only this request's terminal is
			// recorded per request, because the terminal is the only place that
			// still holds the framework's own writer and request, and smuggling
			// them through the exchange would make every interceptor able to
			// reach past the abstraction the chain exists to present.
			//nolint:contextcheck // ex.Context() is derived from r.Context(), which is what is written back here
			run := c.Assemble(func(ex *Exchange) error {
				downstream.ServeHTTP(w, r.WithContext(ex.Context()))

				return nil
			})

			if err := run(ex); err != nil {
				c.handleError(ex, w, r, err) //nolint:contextcheck // a record it writes goes on ex.Context(), derived from r.Context()
			}
		})
	}
}

// withNormalisedHost returns r when its host is already normal, else a
// shallow copy whose Host, and URL.Host when non-empty, are normalised by
// ascii.NormaliseHost. The copy gets its own URL, so the caller's request and
// URL are never written to.
func withNormalisedHost(r *http.Request) *http.Request {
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

// answerContext is the context a refusal the exchange's outermost run returned
// is answered on: the run's final context, else the exchange's own when no
// run has returned on it, without its cancellation either way. The answer is
// written after the run, often because the client went away or a deadline
// passed, and a handler rendering it must not find its context already done;
// it keeps every value, so it still reads the run's client, nonce and logger.
func (e *Exchange) answerContext() context.Context {
	ctx := e.finalCtx
	if ctx == nil {
		ctx = e.Context()
	}

	return context.WithoutCancel(ctx)
}

// handleError answers a refusal.
//
// The default is the mapped status and nothing else: a body would either leak
// what the refusal knew — a driver's error text, whether an account exists — or
// invent a format the consumer must then work around. Rendering is the
// consumer's, through WithErrorHandler; this library's job is to fail closed.
//
// The default writes through the exchange's own writer, which ignores a second
// status, so an interceptor that already answered the request keeps the status
// it chose. A consumer's handler is handed the framework's writer and owns the
// whole response, including that decision.
//
// Both are given the run's values without its cancellation (answerContext):
// the consumer's handler reads them on r.Context(), the client the chain
// resolved, the CSP nonce the response's policy carries and the chain's
// logger included, and is not cut short when the request's own context ended
// before the refusal is answered.
func (c *Chain) handleError(ex *Exchange, w http.ResponseWriter, r *http.Request, err error) {
	ctx := ex.answerContext()

	if c.errorHandler != nil {
		c.errorHandler(w, r.WithContext(ctx), err)

		return
	}

	status, _, abort := lookup(err)
	if abort != nil {
		c.logClassificationAborted(ctx, abort)
	}

	ex.Writer.WriteHeader(status)
}

// logClassificationAborted reports a classification of a refusal that gave
// up, through the chain's logger and sampler under the abort's per-reason key
// (classificationAbortedKey), so a hostile error that recurs on every request
// writes one record per reason per window. A Chain that did not come from New
// has no logger, sampler or clock of its own: it writes unsampled, at the
// system clock's time, through porterr.ReportAbort's routing (the logger ctx
// carries, else slog.Default() at record time).
func (c *Chain) logClassificationAborted(ctx context.Context, abort error) {
	now := clock.System().Now
	if c.perRequest != nil && c.perRequest.now != nil {
		now = c.perRequest.now
	}

	reportAbortSampled(ctx, c.sampler, c.logger, now(), abort)
}
