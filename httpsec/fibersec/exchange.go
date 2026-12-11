package fibersec

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/internal/ascii"
	"github.com/kartaladev/scrty/internal/diag"
)

// request implements httpsec.Request directly over fiber's own context.
//
// Nothing here builds a net/http request. Converting one would allocate and
// copy every header and the whole body on every secured request, which is the
// cost fiber exists to avoid, and the chain needs none of it: an interceptor
// reads through this abstraction and never reaches for a framework type.
//
// fold is the route folding of the app serving the request, read once by
// newRequest so that a matcher asking on every call copies no configuration.
// Build a request with newRequest: a literal leaves fold zero, which declares
// exact routing whatever the app does.
type request struct {
	c    fiber.Ctx
	fold httpsec.RouteFold
}

// newRequest returns the request adapter over c, with the route folding of the
// app serving it: fiber ignores case unless CaseSensitive is set, ignores
// trailing slashes unless StrictRouting is set, and decodes the path before it
// trims and routes when UnescapePath is set. It reads c.App(), which on a
// mounted sub-app is the parent whose config routed the request, so one
// handler registered on several apps answers for the app each request runs on.
func newRequest(c fiber.Ctx) request {
	cfg := c.App().Config()

	return request{c: c, fold: httpsec.RouteFold{
		Case:          !cfg.CaseSensitive,
		TrailingSlash: !cfg.StrictRouting,
		DecodedPath:   cfg.UnescapePath,
	}}
}

// Compile-time proof that the adapters satisfy the ports the chain runs on.
var (
	_ httpsec.Request        = request{}
	_ httpsec.RouteFolding   = request{}
	_ httpsec.ResponseWriter = (*responseWriter)(nil)
)

func (r request) Method() string           { return r.c.Method() }
func (r request) Query(name string) string { return strings.Clone(r.c.Query(name)) }

// FoldsRoutes reports the folding of the app serving this request, as
// newRequest read it when the request was built. By default only literal
// trailing slashes fold, and an encoded one ("%2F") stays, as fiber routes it;
// under UnescapePath fiber decodes first, and every trailing slash folds.
func (r request) FoldsRoutes() httpsec.RouteFold { return r.fold }

// Header answers what fiber's own Get answers for the request, and never
// changes the request: the first line under the name that holds a value, the
// name matched without regard to case, and a name the request holds in its
// trailer section absent.
//
// fiber's Get takes a keyed lookup, which parses nothing, only while the app
// normalizes header names and the request holds no trailer section. Otherwise
// it walks every header with fasthttp's iterator, which first parses the
// request's cookies and rebuilds its Cookie header in place: quotes stripped,
// lines merged, pairs fasthttp cannot keep dropped. So Header calls Get only
// on the keyed lookup. On the walk, an app built with DisableHeaderNormalizing
// or a request with a trailer section, it evaluates the same answer on a
// pooled copy of the header, whose parse the request never sees, and returns
// the value copied out of it; Cookie, read this way, is the line fasthttp
// rebuilds on the copy, as Get answers it. The copy costs one header copy per
// read on those requests only.
//
// fiber's router drops a request's trailer section, and in doing so has
// fasthttp rebuild the Cookie header, before any handler runs, when the
// trailer names are announced or the body is buffered, so such a request
// reaches the chain already rebuilt. A streamed chunked body with unannounced
// trailers reaches it intact: fiber clears the section when the body is read
// to its end, so a chain stage that is first to read the body triggers the
// rebuild, as would any reader of it. The walk over a trailer section here
// serves a context built outside the router.
func (r request) Header(name string) string {
	h := &r.c.Request().Header

	// Config returns fiber's whole Config by value; reading one field of it
	// is inlined to a single load, measured at the cost of the interface call
	// that reaches the app.
	if !r.c.App().Config().DisableHeaderNormalizing && len(h.PeekTrailerKeys()) == 0 {
		// fiber's Get is a view into the buffer fasthttp reuses for the next
		// request on the connection; the chain keeps what it reads (a
		// session's user agent), so it holds a copy.
		return strings.Clone(r.c.Get(name))
	}

	return walkedHeader(h, name)
}

// walkedHeader is fiber's walking lookup of name, evaluated on a scratch copy
// of h so that h itself is never parsed: absent when name is a field of h's
// trailer section, and otherwise the first value that is not empty under a key
// equal to name in ASCII case, as fiber matches it. The value is copied before
// the scratch header goes back to the pool.
func walkedHeader(h *fasthttp.RequestHeader, name string) string {
	scratch, _ := scratchHeaders.Get().(*fasthttp.RequestHeader)

	defer func() {
		scratch.Reset()
		scratchHeaders.Put(scratch)
	}()

	h.CopyTo(scratch)

	for _, key := range scratch.PeekTrailerKeys() {
		if asciiEqualFold(key, name) {
			return ""
		}
	}

	// All parses the copy's cookies and yields Cookie as the line rebuilt
	// from them, which is what fiber's own walk reads.
	for key, value := range scratch.All() {
		if len(value) > 0 && asciiEqualFold(key, name) {
			return string(value)
		}
	}

	return ""
}

// asciiEqualFold reports whether key and name are equal under ASCII case
// folding, the comparison fiber matches header names with. Unicode folding
// would not do: it equates the Kelvin sign with "k", so a received name fiber
// does not match would be read as one it does.
func asciiEqualFold(key []byte, name string) bool {
	if len(key) != len(name) {
		return false
	}

	for i := range len(key) {
		a, b := key[i], name[i]
		if a == b {
			continue
		}

		if 'A' <= a && a <= 'Z' {
			a += 'a' - 'A'
		}

		if 'A' <= b && b <= 'Z' {
			b += 'a' - 'A'
		}

		if a != b {
			return false
		}
	}

	return true
}

// Path returns the request path decoded exactly as net/http decodes URL.Path,
// so every adapter hands the chain the same path for the same request: "%2F"
// becomes "/", "%20" a space, and "+" stays "+".
//
// It reads fasthttp's original path rather than fiber's Path, which is the path
// still percent-encoded by default and form-decoded ("+" as a space) under
// fiber's UnescapePath. A rewrite through fiber's Path(override) is still seen,
// because fiber writes it back to the URI. A path with a malformed escape, which
// net/http would have refused before any handler ran, is returned as sent; it
// then names nothing the chain serves.
func (r request) Path() string {
	raw := string(r.c.Request().URI().PathOriginal())
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return raw
	}

	return decoded
}

// EscapedPath returns the path as the client sent it, percent-encoding intact:
// fasthttp's original path, read from the request line and never decoded.
func (r request) EscapedPath() string { return string(r.c.Request().URI().PathOriginal()) }

// RawQuery returns the query as sent: everything after the first "?" of the
// request line's target, never decoded and never split into arguments, so a
// pair fasthttp could not parse is still in it. It is read from the request
// line rather than fasthttp's parsed URI because fasthttp cuts the query at a
// raw "#", where net/http keeps it, and every adapter must hand on the same
// query. A target with no "?" has an empty query.
//
// The query is the one sent only while the request line is untouched. A
// middleware that runs before the chain and calls fasthttp's
// Request.RequestURI, Request.String or Request.Write makes fasthttp rebuild
// the line from its parsed URI, already cut at a raw "#", and the rest is
// lost. Register the chain ahead of such middleware.
func (r request) RawQuery() string {
	_, query, _ := strings.Cut(string(r.c.Request().Header.RequestURI()), "?")

	return query
}

// QueryValues returns every value of the parameter, in the order sent, and nil
// when it is absent. Each value is copied, because fasthttp's are views into a
// buffer it reuses for the next request on the connection.
func (r request) QueryValues(name string) []string {
	raw := r.c.Request().URI().QueryArgs().PeekMulti(name)
	if len(raw) == 0 {
		return nil
	}

	values := make([]string, len(raw))
	for i, v := range raw {
		values[i] = string(v)
	}

	return values
}

// The caps a field read parses a posted form under, the same as the net/http
// adapter's: the standard library's own defaults for a URL-encoded body and
// for a multipart one. A body over its cap is not parsed at all, and the
// field is answered from the query.
//
// formMultipartAllowance is how far past formMultipartCap a held multipart
// body may run when its declared length is within the cap. The cap is judged
// on the declared length, the bytes as sent, and fasthttp's rebuild of a form
// it parsed on arrival writes each part header out in full, about 128 bytes
// plus the field name per part, so a form at the cap as sent can be held
// longer. 2 MiB covers that for a form of over 10,000 parts. A body replaced
// behind a stale declared length is bounded by it too.
const (
	formURLEncodedCap      = 10 << 20 // 10 MiB
	formMultipartCap       = 32 << 20 // 32 MiB
	formMultipartAllowance = formMultipartCap / 16
)

// FormValue reads a submitted field with the precedence every adapter shares:
// the posted form first — URL-encoded or multipart — and the URL query only
// when the posted form does not carry the field at all. A field present in
// the posted form with an empty value still counts as present, and a field
// repeated in it answers its first value. It deliberately does not call
// fiber's own FormValue, which searches the query first.
//
// The posted form is read only for POST, PUT and PATCH, matching net/http:
// fasthttp's posted arguments and parsed multipart form read the body whatever
// the method, so without this check a GET or DELETE carrying a body would
// answer from it instead of from the query, unlike every other adapter.
//
// A body is a posted form only when its Content-Type parses, by
// mime.ParseMediaType, as "application/x-www-form-urlencoded" (in any case,
// with any parameters) or as "multipart/form-data" with a boundary. At most 10
// MiB of a URL-encoded body and 32 MiB of a multipart one is parsed, inside
// the app's own BodyLimit; a larger body, a content type that does not parse,
// or a body that does not parse as a whole — url.ParseQuery rejecting any one
// pair, a ';' separator included, or a malformed multipart envelope — answers
// from the query, as if no form had been posted. The body is judged as sent,
// not decoded from a Content-Encoding, as the net/http adapter judges it.
//
// The body parsed is the one Body reads, so on fiber's default configuration a
// multipart body is the one fasthttp rebuilt from the form it parsed on
// arrival. That rebuild is kept as the request's body (see Body), so the field
// read and every body read of the request see the same bytes. A form fasthttp
// parsed but cannot rebuild, one with a field value that starts with the
// boundary delimiter or holds it after a line feed, has no body to read, and
// Body refuses it; the field read then answers from the form fasthttp parsed,
// which fasthttp keeps and hands back without parsing again, with the same
// precedence: the posted value first, and the query only for a field the form
// does not carry. That is what the net/http adapter answers for the same
// bytes. Should that parsed form not be there, which only code that changes
// the request ahead of the chain could cause, there is no posted form to read
// and the field is answered from the query, as for any body that does not
// parse. The 32 MiB multipart cap is on the bytes as sent, in both directions:
// a form whose declared length is over it is read no further, and gives no
// form whatever fasthttp parsed or rebuilt of it, and one within it is read
// though fasthttp's rebuild is longer than the wire (it writes part headers out
// in full, by up to 2 MiB) or shorter (it drops the preamble). A held
// multipart body more than 2 MiB past the cap gives no form whatever length was
// declared. A body with no declared length (chunked) is measured as buffered.
// A streamed form, URL-encoded or multipart, declaring more than its cap is not
// buffered by the field read. A middleware ahead of the chain that replaces the
// body (SetBody, to decode it, say) should update Content-Length to match:
// fasthttp leaves the declared length as it was, and the cap is judged on it.
//
// Without streaming, fasthttp applies BodyLimit before any handler runs. An app
// that streams request bodies (StreamRequestBody) hands the chain an unread
// stream, and fiber applies no limit to it; the field read then buffers the
// stream through Body's own bounded read, under BodyLimit, before it parses
// anything. A stream over BodyLimit, or one that fails, such as a client
// hanging up mid-body, gives no form, so the field is answered from the query,
// and leaves the body a stream that fails the same way: a later Body is refused
// exactly as it would have been without the field read, and a field read after
// a refused Body finds no form either. The failure never becomes a body.
//
// This is the net/http adapter's rule, and it is why the body is parsed here
// with the standard library rather than through fasthttp's posted arguments,
// which match the media type by case-sensitive prefix and accept malformed
// pairs. Reading a field changes nothing Body later answers: Body checks each
// caller's own limit.
//
// The posted form is parsed once per request, on the first field read, and
// kept in the request's locals under a key only this package can name, so
// every adapter over the same request answers from the same parse. A multipart
// parse holds up to its 32 MiB cap of parts in memory on top of the body
// fasthttp has already buffered, so up to about 64 MiB in all; an app that
// cannot afford that per request lowers fiber's BodyLimit.
func (r request) FormValue(name string) string {
	switch r.c.Method() {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		form := r.postedForm()

		if vs, ok := form.values[name]; ok && len(vs) > 0 {
			return vs[0]
		}
	}

	return string(r.c.Request().URI().QueryArgs().Peek(name))
}

// postedFormKey is the locals key the parsed posted form is kept under. Its
// type is unexported, so no consumer's key can collide with it.
type postedFormKey struct{}

// parsedForm is a posted form already parsed, nil values included, so a body
// that is not a form is not parsed again either.
type parsedForm struct {
	values url.Values
}

// postedForm is the posted form, parsed on the request's first field read.
func (r request) postedForm() *parsedForm {
	if p, ok := r.c.Locals(postedFormKey{}).(*parsedForm); ok {
		return p
	}

	p := r.parsePostedForm()
	r.c.Locals(postedFormKey{}, p)

	return p
}

// parsePostedForm parses the body as the form its content type names, under
// that form's cap, and answers nil values for anything FormValue does not read
// as a form. A multipart form fasthttp parsed on arrival and cannot rebuild is
// read from that parsed form, and gives no form when it is not there. Every
// value is a copy, never a view into the buffer fasthttp reuses or a slice of
// fasthttp's own form.
func (r request) parsePostedForm() *parsedForm {
	mediaType, params, err := mime.ParseMediaType(r.Header(fiber.HeaderContentType))
	if err != nil {
		return &parsedForm{}
	}

	req := r.c.Request()

	// Only a urlencoded or multipart body is a form. Anything else gives no
	// posted form, and is judged before a stream is buffered so that a field
	// read leaves a stream that is not a form for a later Body to read.
	var formCap int64

	switch mediaType {
	case mimeFormURLEncoded:
		formCap = formURLEncodedCap
	case mimeMultipartForm:
		formCap = formMultipartCap
	default:
		return &parsedForm{}
	}

	// The cap is on the bytes as sent, and a declared length is those bytes.
	// It is judged before a stream is buffered, so a stream declaring more
	// than the cap is not read by the form read at all (a later Body still
	// reads it under BodyLimit), and before any rebuild, which fasthttp may
	// have made smaller or larger than the wire. A body with no declared
	// length (chunked, identity) is never parsed on arrival: its buffered
	// length is its length as sent, and the read below caps it.
	declared := req.Header.ContentLength() >= 0
	if declared && int64(req.Header.ContentLength()) > formCap {
		return &parsedForm{}
	}

	// A held body is read under the cap as well, refused before it is copied.
	// A declared length cannot vouch for a multipart body on its own: the
	// rebuild may be longer than the wire, and a middleware that replaces the
	// body with SetBody leaves the declared length as it was. So a held
	// multipart body with a declared length is read under the cap plus the
	// allowance, whatever that length says. A URL-encoded body is never
	// rebuilt, so its held length is its length as sent.
	readCap := formCap
	if mediaType == mimeMultipartForm && declared {
		readCap += formMultipartAllowance
	}

	// A streamed body goes through Body's bounded read, never fasthttp's own
	// Request.Body, which would read the stream with no limit and turn a failed
	// read into the error text. After a failure the body is still a stream,
	// one that fails again, so this also refuses a stream an earlier Body read
	// failed on, rather than draining it into text.
	if req.IsBodyStream() {
		if err := bufferBodyStream(req, r.c.App().Config().BodyLimit); err != nil {
			return &parsedForm{}
		}
	}

	// The body as Body reads it. A form fasthttp parsed on arrival and cannot
	// rebuild has no body, and is read from fasthttp's parsed form instead,
	// never from the error's text.
	body, err := readBody(r.c, readCap)
	if err != nil {
		if mediaType != mimeMultipartForm || errors.Is(err, httpsec.ErrRequestTooLarge) {
			return &parsedForm{}
		}

		values, ok := heldMultipartValues(req)
		if !ok {
			return &parsedForm{}
		}

		return &parsedForm{values: values}
	}

	return &parsedForm{values: parseFormBody(mediaType, params, body)}
}

// heldMultipartValues copies the field values of the multipart form fasthttp
// holds for req, and reports whether it held one.
//
// It is called only after readBody failed, within its cap, on a request with
// no stream. Copying a held body within the cap cannot fail, so the one write
// that can is the rebuild of a form fasthttp parsed on arrival and holds with
// no body bytes, and MultipartForm returns that held form as it is, without
// parsing anything. The values are copied: the form belongs to fasthttp, which removes it when
// the request ends or its body is replaced.
func heldMultipartValues(req *fasthttp.Request) (url.Values, bool) {
	form, err := req.MultipartForm()
	if err != nil || form == nil {
		return nil, false
	}

	values := make(url.Values, len(form.Value))
	for name, vs := range form.Value {
		values[name] = slices.Clone(vs)
	}

	return values, true
}

// The media types FormValue reads as a posted form.
const (
	mimeFormURLEncoded = "application/x-www-form-urlencoded"
	mimeMultipartForm  = "multipart/form-data"
)

// parseFormBody parses body as the form mediaType names, and answers nil when
// it does not parse as a whole. The caller has already held body to that
// form's cap.
func parseFormBody(mediaType string, params map[string]string, body []byte) url.Values {
	switch mediaType {
	case mimeFormURLEncoded:
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil
		}

		return values

	case mimeMultipartForm:
		boundary, ok := params["boundary"]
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

// Cookie reads a cookie as the net/http adapter does, and never changes the
// request.
//
// fasthttp's own cookie read, which fiber's Cookies calls, parses every Cookie
// line into its cookie list and rebuilds the header from that parse in place:
// quotes stripped, lines merged, pairs it cannot keep dropped. Cookie never
// calls it. It takes the lines with fasthttp's PeekAll, which parses nothing,
// copies them out at once, since the next PeekAll reuses the slice it returns,
// and answers with http.Request.Cookie over the copies: the standard library's
// reader, which the net/http adapter runs. Presence, value, unquoting, the
// first cookie of a name the standard reader accepts winning ("a=é; a=2" reads
// "2"), refusing a value outside the cookie octet set (one with a non-ASCII
// byte, say), malformed pairs and the standard reader's per-request cookie cap
// are all its answer. A cookie sent with an empty value is present, with an
// empty value. fiber's own c.Cookies answers with fasthttp's parser instead, so
// on input the two parse differently a handler calling it can read a different
// value from the chain's: "a=é; a=2" reads "é" there.
//
// PeekAll returns the lines as received while nothing has parsed the request's
// cookies. Once something has, such as a fiber middleware ahead of the chain
// that rewrites or adds a cookie (encryptcookie decrypts them this way), it
// returns the one line fasthttp rebuilds from its cookie list, so a stage reads
// the cookie as that middleware left it, within what fasthttp's parse kept.
//
// When PeekAll finds no line under the exact name Cookie, the read collects the
// cookies on a pooled copy of the header and reads the line fasthttp rebuilds
// there, so a line received under another spelling, as fiber's
// DisableHeaderNormalizing keeps it, is still found, and the request is still
// unchanged. The fallback runs only when no "Cookie" line is found, so under
// DisableHeaderNormalizing a request that carries both a "cookie" line and a
// "Cookie" line is read from the "Cookie" line alone: a cookie only the
// "cookie" line holds reads as absent, where net/http would find it.
func (r request) Cookie(name string) (string, bool) {
	h := &r.c.Request().Header

	lines := h.PeekAll(fiber.HeaderCookie)
	if len(lines) == 0 {
		return readCookie(collectedCookieLine(h), name)
	}

	// Copied before anything else touches the header: the slices PeekAll
	// returns are fasthttp's, valid only until its next Peek call.
	values := make([]string, len(lines))
	for i, line := range lines {
		values[i] = string(line)
	}

	return readCookie(values, name)
}

// collectedCookieLine is the Cookie line fasthttp rebuilds once it has
// collected the cookies of h, taken from a scratch copy of h so that h itself
// is never parsed, or nil when the copy holds no cookie.
//
// Cookie calls it only when PeekAll finds no line. PeekAll matches the header
// name exactly, so under fiber's DisableHeaderNormalizing it misses a line
// received as "cookie" or "COOKIE", while fasthttp's cookie collection matches
// the name in any case. The copy carries whether h's cookies were already
// collected, and the collected list, so a request whose cookies a middleware
// removed (DelAllCookies) still reads as having none: reading the received
// header block instead would bring them back.
func collectedCookieLine(h *fasthttp.RequestHeader) []string {
	scratch, _ := scratchHeaders.Get().(*fasthttp.RequestHeader)

	defer func() {
		scratch.Reset()
		scratchHeaders.Put(scratch)
	}()

	h.CopyTo(scratch)

	// fasthttp's Cookie collects the copy's cookies, under any spelling of the
	// name, before it looks one up; the value it returns is not used. Peek then
	// answers with the line rebuilt from the collected list.
	_ = scratch.Cookie(fiber.HeaderCookie)

	line := scratch.Peek(fiber.HeaderCookie)
	if len(line) == 0 {
		return nil
	}

	// Copied before the scratch header goes back to the pool.
	return []string{string(line)}
}

// readCookie answers a cookie read with the standard library's reader,
// http.Request.Cookie, over the Cookie lines given, so every answer is the one
// the net/http adapter gives for the same lines.
func readCookie(lines []string, name string) (string, bool) {
	if len(lines) == 0 {
		return "", false
	}

	c, err := (&http.Request{Header: http.Header{"Cookie": lines}}).Cookie(name)
	if err != nil {
		// http.ErrNoCookie is its only error: the cookie is absent.
		return "", false
	}

	return c.Value, true
}

// Body returns the body as received, bounded by limit.
//
// The bytes are fiber's raw body: no Content-Encoding is undone, as on the
// net/http and gin adapters. The headers are not changed; a streamed body is
// buffered once (see below). fiber's own Body decodes, and to find the coding
// it looks the Content-Encoding header up by walking every header when the app
// keeps names as sent or the request holds that field, which has fasthttp
// rebuild the Cookie header in place. A body sent with a coding therefore
// reaches the chain compressed, and an endpoint that parses it refuses it, as
// it does on the other adapters. A consumer who accepts compressed request
// bodies decodes them in a fiber middleware ahead of the chain.
//
// Each call applies its own limit, whatever an earlier call read or refused:
// an earlier, larger read does not widen a later, smaller one, and a refused
// read leaves the body as it was, so a later, larger read can succeed. fasthttp
// has read the body from the network once, before any handler ran.
//
// Without streaming it is a length check rather than a bounded read, because
// by the time a handler runs fasthttp has read the whole request: there is
// nothing left to bound. The length is compared with the limit before any of
// the body is copied, so a refused read copies nothing, except that the first
// read of a multipart form fasthttp parsed on arrival rebuilds and keeps it
// whatever the limit (see below). An app that must cap what it reads at all
// sets fiber's own BodyLimit, which is stated on the package.
//
// An app that streams request bodies (StreamRequestBody) hands the chain an
// unread stream. It is buffered here once, under fiber's BodyLimit, with a
// bounded read: at most one byte past BodyLimit is taken (BodyLimit itself
// when it is math.MaxInt), so a stream cannot grow memory beyond it. A body
// over BodyLimit is httpsec.ErrRequestTooLarge, and any other failure of the
// stream is returned wrapped. A refusal over BodyLimit is remembered, unlike
// the net/http adapter's, because no caller limit can read past BodyLimit, so
// a later call could only fail the same way.
// The failed stream also carries fasthttp's ErrBodyTooLarge, so a handler that
// reads the body after the chain gets fiber's own 413 handling. fiber's own
// accessors answer a failure with the error text as the body, so the stream is
// read here, and never trusted from what they return. BodyLimit is never zero
// or less here: fiber.New replaces such a value with its 4 MiB default.
//
// A multipart/form-data body with a declared length, on an app that neither
// streams nor sets DisablePreParseMultipartForm, is parsed by fasthttp's
// server on arrival, which keeps only the parsed form; the body read here is
// rebuilt from it, without the preamble, the epilogue or any part header but
// Content-Disposition. The form values are intact. The first rebuild is kept
// as the request's body, so every later read, a field read and the handler's
// own c.Body() included, returns the same bytes. fasthttp's parsed form is kept
// as it is: a handler that asks for the form (c.FormValue, c.MultipartForm,
// c.FormFile), and a fiber middleware ahead of the chain that already took it,
// get that same form and its files, with no extra parse. Any multipart/form-data
// body a read accepts is kept the same way, the bytes as sent included; a body
// held as received is measured first and kept only when the read is within its
// limit. An app that needs the bytes as sent sets
// DisablePreParseMultipartForm or StreamRequestBody. fasthttp cannot
// rebuild a form whose field value starts with the boundary delimiter or holds
// it after a line feed; such a body is refused with fasthttp's error, wrapped,
// and no body, never the error's text, on every read. A field read of that
// request answers from fasthttp's parsed form (see FormValue). A handler's own
// read of the body is fiber's, which answers the error's text, as without the
// chain.
//
// The result is copied. fiber's accessors are zero-copy views into the buffer
// fasthttp reuses for the next request on the connection, so a slice returned
// as it came would be rewritten under whoever kept it.
func (r request) Body(limit int64) ([]byte, error) {
	req := r.c.Request()
	if req.IsBodyStream() {
		if err := bufferBodyStream(req, r.c.App().Config().BodyLimit); err != nil {
			return nil, err
		}
	}

	return readBody(r.c, limit)
}

// readBody returns a copy of the body of the request in c, which holds no
// stream, as fiber's BodyRaw would answer it, except that a multipart form
// fasthttp parsed on arrival and cannot rebuild is an error rather than the
// error's text, and that a body longer than limit is
// httpsec.ErrRequestTooLarge, refused before any of it is copied.
//
// fasthttp's Request.Body rebuilds the body from the parsed form when the
// request holds one and no body bytes, and answers a failed rebuild with the
// error text as the body. Request.BodyWriteTo makes the same choice, from the
// same state, without parsing anything, and returns the rebuild's error. The
// two differ only when a body set with SetBodyRaw is parsed as a form
// afterwards, which only a consumer's own code can do: Body answers the raw
// body, BodyWriteTo the form rebuilt from it.
//
// A body held as bytes reaches the writer BodyWriteTo is given in one write of
// the request's own buffer, so the writer measures it against limit before it
// copies a byte. A multipart body not yet kept is measured the same way by
// heldBodyLen, and refused uncopied when it is held as bytes; otherwise it is
// made one held as bytes first, by keepMultipartBody, once per request.
func readBody(c fiber.Ctx, limit int64) ([]byte, error) {
	req := c.Request()

	if len(req.Header.MultipartFormBoundary()) > 0 {
		if kept, _ := c.Locals(keptBodyKey{}).(bool); !kept {
			// A body held as bytes is measured, without a copy, before it is
			// kept, so a refused read copies nothing here either. The measure
			// also sizes the buffer it is kept in.
			n, held := heldBodyLen(req)
			if held && int64(n) > limit {
				return nil, httpsec.ErrRequestTooLarge
			}

			if !held {
				n = unmeasuredBody
			}

			if err := keepMultipartBody(c, n); err != nil {
				return nil, err
			}
		}
	}

	w := limitedCopy{limit: limit}
	if err := req.BodyWriteTo(&w); err != nil {
		if errors.Is(err, errOverLimit) {
			return nil, httpsec.ErrRequestTooLarge
		}

		return nil, fmt.Errorf("fibersec: read body: %w", err)
	}

	// fasthttp writes a held body, an empty one included, in one write, and a
	// rebuild in several, so Write has judged every body that reaches here. A
	// BodyWriteTo that wrote nothing at all would reach no check in Write; this
	// keeps a limit below zero refusing even that.
	if int64(len(w.buf)) > limit {
		return nil, httpsec.ErrRequestTooLarge
	}

	return w.buf, nil
}

// heldBodyLen reports the length of the body req holds as bytes, and whether
// it holds one, without copying any of it. req must hold no stream.
//
// fasthttp's BodyWriteTo hands a body held as bytes to its writer in one write
// of the request's own buffer, and rebuilds a form it parsed on arrival in
// many: a part header, then the part, and so on. A probe that measures the
// first write and stops at a second therefore tells the two apart through the
// public API alone, and stops a rebuild after its first part header. Only the
// rebuild of a form with no part at all is one write, and that rebuild is
// always the same bytes, so measuring it as held cannot break one rebuild per
// request. A rebuild that fails, before or after its first write, is not
// reported as held, and the caller's keepMultipartBody returns its error.
func heldBodyLen(req *fasthttp.Request) (int, bool) {
	if req.IsBodyStream() {
		// BodyWriteTo would drain the stream into the probe.
		return 0, false
	}

	var p bodyLenProbe
	if err := req.BodyWriteTo(&p); err != nil || p.writes != 1 {
		return 0, false
	}

	return p.n, true
}

// errProbeStop is how bodyLenProbe stops BodyWriteTo at its second write.
var errProbeStop = errors.New("fibersec: body written in more than one write")

// bodyLenProbe records the length of the first write and the number of
// writes, copies nothing, and refuses a second write.
type bodyLenProbe struct {
	n      int
	writes int
}

func (p *bodyLenProbe) Write(b []byte) (int, error) {
	p.writes++
	if p.writes > 1 {
		return 0, errProbeStop
	}

	p.n = len(b)

	return len(b), nil
}

// keptBodyKey is the locals key that marks a multipart body already kept as
// the request's body bytes. Its type is unexported, so no consumer's key can
// collide with it.
type keptBodyKey struct{}

// rebuildPresizeCap bounds the buffer a rebuilt multipart body is written into
// before its first byte arrives. The declared length sizes it, and a length
// that only a consumer's code could have set is no reason to reserve more than
// this: a larger body still fits, by growing as it is written.
const rebuildPresizeCap = 2 * formMultipartCap

// unmeasuredBody is the length keepMultipartBody is given for a body that
// heldBodyLen did not measure: a rebuild of a form fasthttp parsed on arrival.
const unmeasuredBody = -1

// keepMultipartBody writes the body of the multipart request in c, rebuilt
// from the form fasthttp parsed on arrival when that is all it holds, into a
// buffer of its own and makes that buffer the request's body with SwapBody,
// then marks the request so later reads take those bytes as they are.
//
// A rebuild ranges over the form's value map, so two rebuilds of a form with
// more than one field name can order its parts differently, and every reader,
// the handler included, must take the same bytes. Unlike SetBody, SwapBody
// leaves the form fasthttp parsed alone: a handler's c.MultipartForm,
// c.FormValue or c.FormFile, and a middleware that already took the form, get
// that same form and its files, with no second parse. It is done for every
// request whose Content-Type names a multipart boundary (the header check
// fasthttp itself makes before it parses a form); for a body held as received
// it stores the same bytes. readBody measures a body held as received first
// (heldBodyLen) and keeps it only for a read within its limit; a rebuild is
// kept whatever limit the read that triggers it applies, so a refused read
// still keeps the one rebuild.
//
// The buffer is handed to SwapBody as it is: it becomes the request's body
// buffer, which fasthttp writes into and pools after the request, and no slice
// of it is ever returned to a caller, who gets a copy from readBody. The
// buffer SwapBody hands back is dropped. A rebuild that fails keeps nothing,
// so every later read fails the same way.
func keepMultipartBody(c fiber.Ctx, heldLen int) error {
	req := c.Request()

	var buf bytes.Buffer

	switch n := req.Header.ContentLength(); {
	case heldLen >= 0:
		buf.Grow(heldLen)
	case n > 0:
		n = min(n, rebuildPresizeCap)
		if limit := c.App().Config().BodyLimit; limit > 0 {
			n = min(n, limit)
		}

		buf.Grow(n)
	}

	if err := req.BodyWriteTo(&buf); err != nil {
		return fmt.Errorf("fibersec: read body: %w", err)
	}

	_ = req.SwapBody(buf.Bytes())
	c.Locals(keptBodyKey{}, true)

	return nil
}

// errOverLimit is how limitedCopy stops BodyWriteTo; readBody answers it as
// httpsec.ErrRequestTooLarge.
var errOverLimit = errors.New("fibersec: body over the read limit")

// limitedCopy copies what is written to it while the total stays within
// limit, and refuses a write that would take it past, before copying any of
// that write.
type limitedCopy struct {
	limit int64
	buf   []byte
}

func (w *limitedCopy) Write(p []byte) (int, error) {
	// What is copied never exceeds limit, so the room left cannot underflow,
	// and comparing with it rather than adding the lengths cannot overflow.
	if int64(len(p)) > w.limit-int64(len(w.buf)) {
		return 0, errOverLimit
	}

	if w.buf == nil {
		w.buf = make([]byte, 0, len(p))
	}

	w.buf = append(w.buf, p...)

	return len(p), nil
}

// bufferBodyStream reads the request's body stream to its end under bodyLimit
// and makes the bytes the request's body, as fiber does for a streamed body, so
// every later reader, the handler included, sees them. A bodyLimit of zero or
// less cannot come from fiber.New, which replaces it; it is read as fiber's
// default, so the read stays bounded whatever reaches here.
//
// A failed read leaves the request's body a stream that fails the same way
// again, so a later reader never takes the part already consumed for the body.
// Over the limit that failure carries fasthttp.ErrBodyTooLarge as well, which
// is what fiber's own body read answers 413 for.
func bufferBodyStream(req *fasthttp.Request, bodyLimit int) error {
	if bodyLimit <= 0 {
		bodyLimit = fiber.DefaultBodyLimit
	}

	// One byte past the limit tells a body over it from one that fills it,
	// except at the largest limit, where that byte would overflow the count
	// and read nothing.
	readLimit := int64(bodyLimit)
	if readLimit < math.MaxInt64 {
		readLimit++
	}

	body, err := io.ReadAll(io.LimitReader(req.BodyStream(), readLimit))
	if err == nil && len(body) > bodyLimit {
		err = errors.Join(httpsec.ErrRequestTooLarge, fasthttp.ErrBodyTooLarge)
	}

	if err != nil {
		req.SetBodyStream(failedBody{err: err}, req.Header.ContentLength())

		if errors.Is(err, httpsec.ErrRequestTooLarge) {
			return err
		}

		return fmt.Errorf("fibersec: read body: %w", err)
	}

	_ = req.CloseBodyStream() // already read to its end
	req.SwapBody(body)

	return nil
}

// failedBody is a body stream that fails every read with the error that ended
// the first one.
type failedBody struct{ err error }

func (f failedBody) Read([]byte) (int, error) { return 0, f.err }

// ClientIP is the connection's own peer address: the host part of a TCP
// peer, and "" for a peer that is not in host and port form.
//
// It never calls fiber's IP or IPs, which follow a forwarded header once
// fiber's proxy trust is enabled: which proxies may name a client is the
// chain's decision (httpsec.EnableTrustedProxies), made the same way on every
// adapter. fiber's in-memory test transport reports the unspecified address,
// which the chain refuses to attribute a request to.
func (r request) ClientIP() string {
	switch addr := r.c.RequestCtx().RemoteAddr().(type) {
	case *net.TCPAddr:
		return addr.IP.String()
	case nil:
		return ""
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return ""
		}

		return host
	}
}

// DelHeaders removes every header whose name match reports true from the
// request fiber hands to the handlers after the chain. The chain calls it to
// remove the forwarded headers it consumed (httpsec.EnableTrustedProxies). A
// match that selects Cookie removes every Cookie line.
//
// Only the selected headers are removed. Every other header's values are left
// exactly as received: no cookie is parsed, merged, unquoted or dropped. The
// order of repeated lines of another header is not promised, because
// fasthttp's removal deletes by swapping the match with the last entry, so
// removing a header that sits before repeated lines of another can reverse
// them.
//
// fasthttp lists a request's headers only by parsing its cookies and
// rebuilding the Cookie header from the parse: quotes stripped, lines merged,
// pairs it cannot keep dropped. So the names are listed from a scratch copy of
// the header, whose parse the request never sees, and only the names match
// selected are removed from the request itself. Removing a header by name
// parses no cookie. The names are collected before any is removed, because
// fasthttp's header iteration must not see the headers change under it.
func (r request) DelHeaders(match func(name string) bool) {
	h := &r.c.Request().Header

	scratch, _ := scratchHeaders.Get().(*fasthttp.RequestHeader)

	// The reset is defensive: CopyTo resets its destination too.
	defer func() {
		scratch.Reset()
		scratchHeaders.Put(scratch)
	}()

	h.CopyTo(scratch)

	var names []string

	for k := range scratch.All() {
		if name := string(k); match(name) {
			names = append(names, name)
		}
	}

	for _, name := range names {
		h.Del(name)
	}
}

// scratchHeaders holds the header copies DelHeaders lists names from, Cookie
// collects cookies on and Header walks, so that none of them allocates a header
// of its own each time. Every user resets a copy before putting it back, and
// copies out what it keeps first, so no copy is shared between two reads and no
// value read from one outlives it.
var scratchHeaders = sync.Pool{New: func() any { return new(fasthttp.RequestHeader) }}

// HeaderValues returns every line of the header, in the order received, so the
// chain's trusted-proxy resolution joins repeated forwarded headers rather
// than reading the first line alone. Each value is copied out of fasthttp's
// reused buffer.
//
// The Cookie lines are read from the header block exactly as the client sent
// it (fasthttp's RawHeaders), never from the parsed header. The first time
// fasthttp lists the headers or reads a cookie, it parses the cookies and
// rebuilds the header from the parse: quotes stripped, values it cannot keep
// dropped, lines merged. Which call came first is not the chain's to know, and
// a session cookie presented twice, or quoted, is a claim the chain refuses
// as sent, so it must never be read cleaned up. A request with no raw block (one
// built rather than read from a connection) has nothing to read it from, and
// is read as fasthttp holds it.
//
// A middleware that rewrites cookies in the parsed copy, fiber's encryptcookie,
// is therefore not seen: the chain reads the ciphertext the browser sent, finds
// no session under it and refuses the request. List the session cookie's name
// in encryptcookie's Config.Except. The cookie is an opaque random identifier,
// so encrypting it adds nothing.
//
// A DelHeaders that removes Cookie does not update the raw block, so
// HeaderValues("Cookie") still returns the removed lines afterwards.
func (r request) HeaderValues(name string) []string {
	h := &r.c.Request().Header

	if strings.EqualFold(name, fiber.HeaderCookie) && len(h.RawHeaders()) > 0 {
		return rawLines(h, name)
	}

	all := h.PeekAll(name)
	if len(all) == 0 {
		return nil
	}

	out := make([]string, len(all))
	for i, v := range all {
		out[i] = string(v)
	}

	return out
}

// rawLines is every line named name in the header block h received, as
// received, or nil when it has none. AllInOrder scans that block, so it parses
// no cookie.
func rawLines(h *fasthttp.RequestHeader, name string) []string {
	var out []string

	for k, v := range h.AllInOrder() {
		if strings.EqualFold(string(k), name) {
			out = append(out, string(v))
		}
	}

	return out
}

// Host is the host the client asked for: the request's Host header, or the
// host of an absolute request target, as fasthttp parsed it, normalised for the
// rules: its ASCII letters lower-cased and every trailing dot of the name
// removed, as fiber's Domain router compares it. Only the rules' view changes;
// fiber's own request keeps the host as fasthttp parsed it.
//
// It never calls fiber's Host, Hostname or Scheme, which follow a forwarded
// header once fiber's proxy trust is enabled: which proxies may name a host is
// the chain's decision (httpsec.EnableTrustedProxies), made the same way on
// every adapter. The result is copied out of fasthttp's reused buffer.
func (r request) Host() string { return ascii.NormaliseHost(string(r.c.Request().Host())) }

// Secure reports whether the connection the request arrived on is TLS.
//
// It never calls fiber's Secure or Scheme, which believe a forwarded scheme
// once fiber's proxy trust is enabled.
func (r request) Secure() bool { return r.c.RequestCtx().IsTLS() }

// ClientCertificate is the leaf certificate the client sent on the TLS connection
// the request arrived on, read from fasthttp's connection state, and nil when the
// connection is not TLS or the client sent none. No header is read.
func (r request) ClientCertificate() *x509.Certificate {
	state := r.c.RequestCtx().TLSConnectionState()
	if state == nil || len(state.PeerCertificates) == 0 {
		return nil
	}

	return state.PeerCertificates[0]
}

// responseWriter implements httpsec.ResponseWriter over fiber's context.
//
// It is a pointer because it remembers whether a status has been chosen: the
// net/http writer keeps the first status an interceptor sets and ignores a
// second, and an adapter that let the second win would answer one request
// differently on two frameworks.
type responseWriter struct {
	c fiber.Ctx

	wrote bool

	// streaming is whether Stream has started, after which nothing the writer is
	// asked to do reaches the response: its body writes through its EventWriter.
	streaming bool

	// inChain is whether Middleware built this writer, and gate what it opens once
	// the chain has returned, set by a Stream that started.
	inChain bool
	gate    *streamGate

	// streamType is the type a Stream that started was given, held for chainReturned
	// to set when the chain did not refuse. A writer with no chain sets it at once.
	streamType string

	// chainDone is whether the chain that built this writer has returned, after which
	// its fiber context is not this request's to touch. It is atomic because a Stream
	// made once the chain has returned, which refuses, may be called from another goroutine. Every
	// other call is made on the chain's own goroutine (see httpsec.ResponseWriter.Stream).
	chainDone atomic.Bool

	// streamWindow replaces httpsec.StreamWriteWindow in a test, and is zero
	// otherwise.
	streamWindow time.Duration
}

// SetHeader has no effect once a response has begun, a stream included, as net/http's
// has none once its head has gone, even though fiber would still send this. AddHeader and
// SetCookie have none either, for the same reason: one chain answers one way on both frameworks.
func (w *responseWriter) SetHeader(name, value string) {
	if w.wrote {
		return
	}

	w.c.Set(name, value)
}

// AddHeader appends a header line, keeping the lines already set. It does not
// use fiber's Append, which folds the value into one comma-joined line and
// drops a value already listed, so a list header would read differently from
// net/http's. It has no effect once a response has begun, as SetHeader has none.
func (w *responseWriter) AddHeader(name, value string) {
	if w.wrote {
		return
	}

	w.c.Response().Header.Add(name, value)
}

func (w *responseWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}

	w.wrote = true
	w.c.Status(status)
}

// Write writes nothing once a stream has started: fasthttp would drop the stream
// for the bytes.
func (w *responseWriter) Write(b []byte) (int, error) {
	if w.streaming {
		return 0, httpsec.ErrStreamingStarted
	}

	w.wrote = true

	return w.c.Write(b)
}

// Stream registers body with fiber and returns at once: see
// httpsec.ResponseWriter.Stream for the contract, and for what running after the
// handlers means for a body. A nil return means body runs, exactly once, because
// fasthttp starts the goroutine that runs it before this returns, and every path
// through that goroutine reaches body.
//
// Eight things here differ from what SendStreamWriter alone gives.
//
// A chain can still refuse once this has returned, so contentType waits until it has
// (chainReturned), and a refusal never carries it. A writer built outside a chain has
// nothing to wait for. fiber's error handler then labels the refusal as it would any other.
// An empty contentType sets none, and fasthttp fills in its default type on the response, as
// it does on any response no one named a type for.
//
// fasthttp starts the writer on a goroutine as soon as it is registered, while the
// handlers are still running, so the body waits at a gate the chain opens on its
// way out (chainReturned). A writer built outside a chain has no gate.
//
// A writer kept past its chain refuses, with httpsec.ErrStreamingStarted and without
// touching its fiber context, which fiber has released and may have given to another
// request: reading it on a later goroutine is a nil dereference at best. There would
// be no chain left to open a gate, and no safe way to send a head.
//
// fiber releases its context when the handlers return, and fasthttp pools its
// RequestCtx once the connection ends, which a body that has not yet returned can
// outlive. So the closure holds neither. It holds the connection and the shutdown
// channel, copied here while the handler still owns them.
//
// fasthttp tells nothing that the client has gone, and a write cannot: it reaches
// an in-memory pipe, so a failure comes back heartbeats late. So a goroutine reads
// the connection while the body runs (watchClient), and the response says
// Connection: close, because that goroutine discards whatever a client pipelined.
//
// The read deadline is cleared here, while the handler still holds the connection.
// The one fasthttp set for reading this request is still on it, and the goroutine
// would take its passing for the client leaving.
//
// The first write deadline is set here too, through RequestCtx rather than the
// connection. That tells fasthttp a handler owns this response's deadline. Unmarked,
// it sets its own write timeout once the handlers have returned, over whatever the
// body has set by then, and a first event a slow client takes longer than that to
// read is cut (TestFiber_StreamFirstDeadline).
//
// The stream reaches fasthttp through streamReader, which is how a body that panics
// or calls runtime.Goexit cuts the response without touching the connection
// (endStreamBody).
func (w *responseWriter) Stream(ctx context.Context, contentType string, body func(ctx context.Context, w httpsec.EventWriter) error) error {
	if w.chainDone.Load() || w.wrote {
		return httpsec.ErrStreamingStarted
	}

	window := w.streamWindow
	if window == 0 {
		window = httpsec.StreamWriteWindow
	}

	rctx := w.c.RequestCtx()
	if err := rctx.SetWriteDeadline(time.Now().Add(window)); err != nil {
		return err
	}

	if err := rctx.SetReadDeadline(time.Time{}); err != nil {
		return err
	}

	w.wrote, w.streaming = true, true

	var gate *streamGate
	if w.inChain {
		gate = &streamGate{returned: make(chan struct{})}
		w.gate = gate
		w.streamType = contentType
	} else {
		w.setStreamType(contentType)
	}

	w.c.Status(http.StatusOK)

	rctx.Response.SetConnectionClose()

	// fasthttp otherwise holds the head back until the body's first flush, and
	// every other adapter has sent it by the time body runs.
	rctx.Response.ImmediateHeaderFlush = true

	run := &streamRun{
		body:     body,
		ctx:      context.WithoutCancel(ctx),
		conn:     rctx.Conn(),
		shutdown: rctx.Done(),
		window:   window,
		gate:     gate,
		pipe:     make(chan io.Closer, 1),
	}

	stream := fasthttp.NewStreamReader(run.run)
	run.pipe <- stream

	rctx.Response.SetBodyStream(&streamReader{ReadCloser: stream, cut: &run.cut}, -1)

	return nil
}

// streamRun is one stream's body and what it runs with. It holds nothing that
// belongs to fiber's context, which has been released by the time the body runs.
type streamRun struct {
	body     func(ctx context.Context, w httpsec.EventWriter) error
	ctx      context.Context //nolint:containedctx // the values a goroutine fasthttp starts has no other way to get
	conn     net.Conn
	shutdown <-chan struct{}
	window   time.Duration
	gate     *streamGate

	// pipe hands the running goroutine the reader fasthttp is given, which exists only
	// after that goroutine has started. Closing it is the one way to end the response
	// from a goroutine that runtime.Goexit is ending (endStreamBody).
	pipe chan io.Closer

	// cut says the body panicked or exited, which streamReader tells fasthttp.
	cut atomic.Bool
}

// run is the goroutine fasthttp starts for the stream. It runs the body exactly once,
// on whichever path it finds: a live stream, or, when the chain refused or the
// connection has gone, a context already ended and a writer that goes nowhere.
func (r *streamRun) run(bw *bufio.Writer) {
	pipe := <-r.pipe
	refused := false

	if r.gate != nil {
		<-r.gate.returned
		refused = r.gate.refused
	}

	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()

	returned := false

	// Nothing here moves the deadline further or watches the connection on a refused
	// stream: the response on it is the refusal. Stream has already moved the deadline,
	// and that stands, so a refusal is written under the stream's window and not the
	// server's WriteTimeout, which fasthttp no longer sets once a handler has set one.
	if refused || r.conn.SetWriteDeadline(time.Now().Add(r.window)) != nil {
		cancel()

		defer endStreamBody(r.ctx, &returned, nil, bw, pipe)

		_ = r.body(ctx, diag.NewEndedWriter(ctx))
		returned = true

		return
	}

	defer endStreamBody(r.ctx, &returned, &r.cut, bw, pipe)

	// It exits when the body returns, at the latest, through the cancel above.
	go func() {
		select {
		case <-r.shutdown:
			cancel()
		case <-ctx.Done():
		}
	}()

	defer watchClient(r.conn, cancel)()

	// There is no caller left to give an error to.
	_ = r.body(ctx, &eventWriter{bw: bw, conn: r.conn, window: r.window, cancel: cancel})
	returned = true
}

// streamReader is what fasthttp reads a stream from. It is fasthttp's own reader,
// which ends cleanly when the body has returned, with one thing added: a body that
// panicked reads as a stream that broke, so fasthttp writes no end of the response
// and closes the connection, as it does for any stream that fails.
//
// The failure comes after everything the body wrote, so it arrives in order: head,
// events, end of connection. A pipe closed by endStreamBody still gives up what it holds
// before it reports its end, so a runtime.Goexit keeps that order too. Closing the connection from the
// body's goroutine instead could outrun fasthttp's write of the head, and a client would be left with
// nothing.
//
// io.ErrUnexpectedEOF says what happened, and is one fasthttp does not log as a
// server's failure: the panic has its own log line.
type streamReader struct {
	io.ReadCloser

	cut *atomic.Bool
}

func (s *streamReader) Read(p []byte) (int, error) {
	n, err := s.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) && s.cut.Load() {
		err = io.ErrUnexpectedEOF
	}

	return n, err
}

// watchClient reads conn until it ends, which is how a stream learns its client
// has gone, and then calls left. Whatever a client sends meanwhile is discarded.
// EOF counts, so a client that half-closes counts as having left, as it does on
// net/http.
//
// It runs beside fasthttp's writes on the same connection, as net.Conn and tls.Conn
// both allow. Nothing else reads the connection by now: fasthttp read the request
// before the handlers ran, and with Connection: close it reads no further one.
//
// The returned stop unblocks it with a read deadline already passed, because the
// connection can stay open after the body has returned, for as long as fasthttp is
// still writing what the body wrote. stop does not wait: a net.Conn of the
// consumer's that ignored the deadline must not hold the response open, and the
// connection's own close ends the read then. So does every path through a body that
// has ended.
func watchClient(conn net.Conn, left func()) (stop func()) {
	go func() {
		buf := make([]byte, watchClientBuffer)

		for {
			if _, err := conn.Read(buf); err != nil {
				left()

				return
			}
		}
	}()

	return func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) }
}

// watchClientBuffer is what one read of a stream's connection takes. It only has
// to be large enough that a client sending bytes costs few system calls.
const watchClientBuffer = 256

// endStreamBody is what a body that did not return ends in, deferred where the body
// runs. It does nothing for one that did, which returned says.
//
// A panic would take the process with it. On net/http a handler's panic ends one
// response, because the server recovers it. A stream's body runs on fasthttp's
// goroutine, where nothing does, so this does what net/http does: it logs the panic,
// and marks the stream cut so that the client cannot take the cut response for a
// complete one (streamReader). A nil cut is a stream with no response of its own to cut,
// whose client has gone or is being given a refusal, which a panic must leave whole.
//
// runtime.Goexit, which is what require or t.FailNow does in a body, is not a panic and
// recover does not see it. It also takes fasthttp's goroutine past the flush and the
// close that follow the writer, so the response would never end and the client would
// hang. So it does both here: what the body wrote goes on, and the pipe closes.
//
// What it logs is that a body panicked, and what diag.PanicAttrs records: the panic
// value's type, and the function, file and line of up to 32 frames. It logs nothing of
// the value, which is the body's and can be a secret, and not debug.Stack's text either,
// which quotes the arguments of the frames it lists. It writes to slog's default logger, because a
// writer has no way to reach the logger its chain was given (httpsec.WithLogger). It logs under
// ctx, which is the request's context without its cancellation (context.WithoutCancel), so a
// handler that reads the request's values sees them, and a request already ended does not drop
// the record.
func endStreamBody(ctx context.Context, returned *bool, cut *atomic.Bool, bw *bufio.Writer, pipe io.Closer) {
	r := recover()

	switch {
	case r != nil:
		slog.LogAttrs(ctx, slog.LevelError, "fibersec: the body of a stream panicked", diag.PanicAttrs(r)...)
	case *returned:
		return
	default:
		slog.LogAttrs(ctx, slog.LevelError, "fibersec: the body of a stream ended its goroutine without returning")
	}

	if cut != nil {
		cut.Store(true)
	}

	if r == nil {
		_ = bw.Flush()
		_ = pipe.Close()
	}
}

// streamGate holds a stream's body back until the chain that started it has
// returned. refused is written before returned is closed, and read after.
type streamGate struct {
	returned chan struct{}
	refused  bool
}

// chainReturned opens the gate of a stream started on this writer, if any. A
// refused chain answers through fiber's error handler, so the response is the
// refusal: the body still runs, because Stream returned nil, but on a context
// already ended and a writer that reaches nothing. The stream's type goes on only when the chain
// did not refuse, because a refusal is no event stream. The status and the other headers stay for
// fiber's error handler to answer over, as the Middleware godoc says.
func (w *responseWriter) chainReturned(refused bool) {
	w.chainDone.Store(true)

	if w.gate != nil {
		if !refused {
			w.setStreamType(w.streamType)
		}

		w.gate.refused = refused
		close(w.gate.returned)
	}
}

// setStreamType puts a stream's type on the response. An empty type sets none.
func (w *responseWriter) setStreamType(contentType string) {
	if contentType != "" {
		w.c.Set(fiber.HeaderContentType, contentType)
	}
}

// eventWriter is what the body of a live fiber stream writes through. It holds the
// connection and fasthttp's stream writer, and nothing that belongs to fiber's
// context, which has been released by the time the body runs.
type eventWriter struct {
	bw     *bufio.Writer
	conn   net.Conn
	window time.Duration
	cancel context.CancelFunc
}

// extend moves the connection's write deadline, which fails only on a connection
// the server has already closed.
func (e *eventWriter) extend() error {
	err := e.conn.SetWriteDeadline(time.Now().Add(e.window))
	if err != nil {
		e.cancel()
	}

	return err
}

func (e *eventWriter) Write(b []byte) (int, error) {
	if err := e.extend(); err != nil {
		return 0, err
	}

	n, err := e.bw.Write(b)
	if err != nil {
		e.cancel()
	}

	return n, err
}

func (e *eventWriter) Flush() error {
	if err := e.extend(); err != nil {
		return err
	}

	err := e.bw.Flush()
	if err != nil {
		e.cancel()
	}

	return err
}

// SetCookie carries a cookie over to fiber field by field.
//
// Two of fiber's own conventions are not net/http's, and neither is worked
// around here, because fiber owns the response: fiber substitutes "/" for an
// empty path, and it drops a cookie net/http would consider invalid instead of
// writing it. Both are stated on the package.
//
// A cookie with neither a maximum age nor an expiry is marked session-only,
// which is what net/http writes for the same cookie: no expiry attribute at
// all.
//
// It has no effect once a response has begun, as SetHeader has none.
func (w *responseWriter) SetCookie(c *httpsec.Cookie) {
	if c == nil || w.wrote {
		return
	}

	w.c.Cookie(&fiber.Cookie{
		Name:        c.Name,
		Value:       c.Value,
		Path:        c.Path,
		Domain:      c.Domain,
		Expires:     c.Expires,
		MaxAge:      c.MaxAge,
		Secure:      c.Secure,
		HTTPOnly:    c.HttpOnly,
		Partitioned: c.Partitioned,
		SameSite:    sameSite(c.SameSite),
		SessionOnly: c.MaxAge == 0 && c.Expires.IsZero(),
	})
}

// sameSite names the policy fiber spells as a string.
//
// A cookie that named no policy gets none written, which is what net/http does
// for the same cookie. fiber's own default is Lax, so leaving it unnamed would
// quietly change a cookie's cross-site behaviour between the two adapters.
func sameSite(mode http.SameSite) string {
	switch mode {
	case http.SameSiteLaxMode:
		return fiber.CookieSameSiteLaxMode
	case http.SameSiteStrictMode:
		return fiber.CookieSameSiteStrictMode
	case http.SameSiteNoneMode:
		return fiber.CookieSameSiteNoneMode
	case http.SameSiteDefaultMode:
		return fiber.CookieSameSiteDisabled
	default:
		return fiber.CookieSameSiteDisabled
	}
}
