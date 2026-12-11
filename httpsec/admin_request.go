package httpsec

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/internal/diag"
)

// The helpers in this file are what every administration handler shares for
// reading a request: the If-Match precondition, the JSON body, the listing
// budget and the force query parameter. They judge one request each, hold no
// state, and return the refusals of admin_errors.go (or the administration
// service's own reason) for the chain's status table to answer.

// adminBodyMaxDepth is how deeply an administration body may nest, the
// top-level object counting as the first level. The attribute maps a consumer
// stores are the only nesting the endpoints accept, so a body nested past this
// is hostile or broken, and is refused as malformed rather than handed to the
// decoder.
const adminBodyMaxDepth = 32

// adminFieldNameMax is how many bytes of a field name an error message
// carries. A name is client-supplied, so it is cut and quoted before it
// reaches a message, a log or a problem document.
const adminFieldNameMax = 64

// msgAdminListUndecided is the record for a listing budget the charger could
// not decide.
const msgAdminListUndecided = "httpsec: the administration list budget could not be decided; the listing is refused"

// adminListUndecidedKey is the sampling key of the undecided-budget record: one
// outage is one key, whatever administrator it hit.
const adminListUndecidedKey = "admin-list-undecided"

// msgAdminBodyUnread is the text of a body the transport could not read; the
// transport's own words are not the library's.
const msgAdminBodyUnread = "httpsec: the administration request body could not be read"

// utf8BOM is the UTF-8 byte-order mark, which an administration body may not
// start with. It is never written.
var utf8BOM = []byte("\xef\xbb\xbf")

// truncateUTF8 cuts v to at most limit bytes without splitting a character.
func truncateUTF8(v string, limit int) string {
	if len(v) <= limit {
		return v
	}

	cut := limit
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}

	return v[:cut]
}

// adminFieldRefused is ErrAdminFieldRefused naming field. The message carries
// the field's name, cut and quoted, and never any value.
func adminFieldRefused(field string) error {
	if len(field) > adminFieldNameMax {
		field = truncateUTF8(field, adminFieldNameMax) + "..."
	}

	return fmt.Errorf("%w: field %s", ErrAdminFieldRefused, strconv.Quote(field))
}

// adminIfMatch is the request's If-Match header as one list. A header sent on
// several lines is one list (RFC 9110 5.3), and so is read whole: the first
// line alone would let a request carry a stale tag after a matching one, or
// the reverse, differently from a proxy in front that folds them. It is empty
// when the request sends none.
func adminIfMatch(ex *Exchange) string {
	return strings.Join(ex.Request.HeaderValues("If-Match"), ",")
}

// parseIfMatch judges an If-Match header against current, the version of the
// record the request writes, by strong comparison (RFC 9110 13.1.1, 8.8.3.2).
// It returns nil when a strong tag of the list equals "<current>", and
//
//   - ErrAdminPreconditionRequired when the header is missing or is "*": a
//     star carries no version, so it cannot make the write safe (RFC 6585 3);
//   - ErrAdminMalformed when the header is not a list of entity tags, or a tag
//     (weak ones included) holds anything but a canonical non-negative decimal
//     that fits int64: no sign, no leading zero ("03" is refused, "0" is a
//     version), no space. The whole header is judged, so a malformed tag after
//     a matching one is still malformed;
//   - admin.ErrStaleUpdate when no strong tag matches. A weak tag (W/"3")
//     never matches, and a list holding one beside a strong "3" matches on the
//     strong one.
//
// Empty list elements are ignored, as RFC 9110 5.6.1 has recipients do. A
// comma inside the quotes belongs to the tag, which then is not a decimal.
func parseIfMatch(header string, current int64) error {
	s := strings.Trim(header, " \t")
	if s == "*" {
		return ErrAdminPreconditionRequired
	}

	var seen, matched bool

	for i := 0; ; {
		for i < len(s) && isListSeparator(s[i]) {
			i++
		}

		if i == len(s) {
			break
		}

		weak := strings.HasPrefix(s[i:], "W/")
		if weak {
			i += 2
		}

		if i >= len(s) || s[i] != '"' {
			return ErrAdminMalformed
		}

		i++
		start := i

		for i < len(s) && s[i] != '"' {
			if !isETagChar(s[i]) {
				return ErrAdminMalformed
			}

			i++
		}

		if i == len(s) {
			return ErrAdminMalformed
		}

		version, ok := parseETagVersion(s[start:i])
		if !ok {
			return ErrAdminMalformed
		}

		i++
		seen = true
		matched = matched || (!weak && version == current)

		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}

		if i < len(s) && s[i] != ',' {
			return ErrAdminMalformed
		}
	}

	switch {
	case !seen:
		return ErrAdminPreconditionRequired
	case matched:
		return nil
	default:
		return admin.ErrStaleUpdate
	}
}

// isListSeparator reports whether b separates the elements of an If-Match
// list: optional whitespace or the comma.
func isListSeparator(b byte) bool {
	return b == ' ' || b == '\t' || b == ','
}

// isETagChar reports whether b may stand inside an entity tag's quotes
// (RFC 9110 8.8.3: etagc): any visible byte but the quote, and the
// non-ASCII bytes.
func isETagChar(b byte) bool {
	return b == 0x21 || (b >= 0x23 && b <= 0x7e) || b >= 0x80
}

// parseETagVersion reads a tag's content as a version: canonical decimal only,
// within int64.
func parseETagVersion(s string) (int64, bool) {
	const maxDigits = 19 // len("9223372036854775807")

	tooLong := len(s) > maxDigits
	leadingZero := len(s) > 1 && s[0] == '0'
	if s == "" || tooLong || leadingZero {
		return 0, false
	}

	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}

	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}

	return v, true
}

// decodeAdminBody reads the request's JSON body into dst, a non-nil pointer to
// a struct whose JSON tags are the field names, and accepts only the fields
// named in allowed. Names are compared exactly: encoding/json matches
// "Name" to a field tagged "name", and this does not, so {"name":1,"Name":2}
// refuses "Name" as unknown. It returns:
//
//   - ErrAdminMediaType when Content-Type is not application/json (the type
//     compared without regard to case, its parameters, charset included,
//     ignored), is missing, is repeated, or does not parse. It is judged before
//     the body is read;
//   - ErrAdminBodyTooLarge when the body is longer than limit bytes (read at
//     most that, and one more to know), for a limit below one, which
//     refuses rather than reads, and for a Request that returns more than the
//     limit it was given;
//   - ErrAdminMalformed for an empty body, a leading byte-order mark, a body
//     that is not one JSON object (an array, a scalar, null), data after the
//     object, invalid JSON, invalid UTF-8 anywhere, nesting deeper than
//     adminBodyMaxDepth, or a body that could not be read;
//   - ErrAdminFieldRefused, naming the field and never its value, for a
//     top-level field that is not in allowed (unknown, or forbidden), a
//     top-level key given twice, a value of the wrong type or out of range
//     (a number beyond float range included), a value its field's own type
//     refuses, or an allowed name dst has no field for. The first such field in
//     the body's order is named, and only the top-level name: never the value,
//     the error of the type that refused it, or a key nested in it.
//
// Only the top-level keys are judged by name. Nested objects, such as a user's
// attributes, are the consumer's data: they come back as given, a repeated key
// in them keeping the last. A lone surrogate escape ("\ud800") decodes to
// U+FFFD, as encoding/json does. A null value leaves its field as it was.
// dst is unspecified when an error is returned.
//
// A name in allowed is the exact JSON tag of one of dst's exported fields (the
// part of the tag before a comma; an untagged field is named as its Go name),
// so "IN" does not reach a field tagged "in" the way encoding/json would have
// it. Fields of embedded structs are not looked into: name them on dst itself.
// dst is a pointer to a plain struct: one that implements json.Unmarshaler or
// encoding.TextUnmarshaler would be called once for each field with a body of
// that one key, so it is refused.
//
// A dst that is nil or not a pointer to a struct, one that implements either
// unmarshaler, and an allowed name that no field of dst carries are mistakes of
// the caller's wiring. They return an error matching ErrConfig and none of the
// sentinels above, which answers 500, and are judged before the request is
// read.
func decodeAdminBody(ex *Exchange, limit int64, dst any, allowed []string) error {
	if err := checkAdminDst(dst, allowed); err != nil {
		return err
	}

	if !isJSONContentType(ex.Request.HeaderValues("Content-Type")) {
		return ErrAdminMediaType
	}

	if limit < 1 {
		return ErrAdminBodyTooLarge
	}

	// The body's error is the consumer's port's: it is sanitized where it
	// enters (readBody), so a chain that cannot be walked never reaches the
	// check below, and its text never rides in the returned error.
	body, err := readBody(ex.Context(), ex.Request, limit)
	if errors.Is(err, ErrRequestTooLarge) {
		return ErrAdminBodyTooLarge
	}

	if err != nil {
		return refusedAs(ErrAdminMalformed, msgAdminBodyUnread, err)
	}

	// A Request that returns more than the limit it was asked for breaks its
	// own contract; the check is repeated here so that a broken port cannot
	// get a larger body past the limit.
	if int64(len(body)) > limit {
		return ErrAdminBodyTooLarge
	}

	if bytes.HasPrefix(body, utf8BOM) || !utf8.Valid(body) {
		return ErrAdminMalformed
	}

	if first := bytes.TrimLeft(body, " \t\r\n"); len(first) == 0 || first[0] != '{' {
		return ErrAdminMalformed
	}

	if !json.Valid(body) {
		return ErrAdminMalformed
	}

	if err := checkAdminKeys(body, allowed); err != nil {
		return err
	}

	return decodeAdminFields(body, dst)
}

// adminTagsOf caches, per struct type, the set of names its exported fields
// carry as JSON tags.
var adminTagsOf sync.Map // reflect.Type -> map[string]struct{}

// adminTags is the exact JSON names of the exported fields of struct type t.
func adminTags(t reflect.Type) map[string]struct{} {
	if cached, ok := adminTagsOf.Load(t); ok {
		return cached.(map[string]struct{}) //nolint:forcetypeassert // only this function stores, and stores this type
	}

	names := make(map[string]struct{}, t.NumField())

	for f := range t.Fields() {
		if !f.IsExported() || f.Anonymous {
			continue
		}

		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" && f.Tag.Get("json") == "-" {
			continue
		}

		if name == "" {
			name = f.Name
		}

		names[name] = struct{}{}
	}

	actual, _ := adminTagsOf.LoadOrStore(t, names)

	return actual.(map[string]struct{}) //nolint:forcetypeassert // names, or one stored here: same type
}

// checkAdminDst refuses a dst or an allowed list the decoding cannot honour:
// the caller's wiring mistakes, ErrConfig.
func checkAdminDst(dst any, allowed []string) error {
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("%w: decodeAdminBody needs a non-nil pointer to a struct", ErrConfig)
	}

	switch dst.(type) {
	case json.Unmarshaler, encoding.TextUnmarshaler:
		return fmt.Errorf("%w: decodeAdminBody needs a plain struct, not one that decodes itself", ErrConfig)
	}

	tags := adminTags(rv.Elem().Type())

	for _, name := range allowed {
		if _, ok := tags[name]; !ok {
			return fmt.Errorf("%w: decodeAdminBody has no field tagged %s", ErrConfig, strconv.Quote(name))
		}
	}

	return nil
}

// decodeAdminFields decodes body, a valid JSON object whose top-level keys
// checkAdminKeys has judged, into dst one top-level field at a time. A value
// that cannot be decoded, for whatever reason, refuses the top-level key it
// stands under and nothing else: not the error's own text, which may carry the
// value, and not a nested path, whose keys are the consumer's data. That holds
// for a type error, a number out of range, an allowed name dst has no field
// for, and a value refused by its type's own UnmarshalJSON alike.
func decodeAdminFields(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))

	// The decoder's errors are replaced, never wrapped: their text may quote
	// the body, and body was validated already, so they cannot occur.
	if _, err := dec.Token(); err != nil {
		return ErrAdminMalformed
	}

	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return ErrAdminMalformed // replaced: see above
		}

		// Invariant: in an object the token before each value is its name, a
		// string, so the assertion cannot fail.
		key, _ := keyToken.(string)

		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return ErrAdminMalformed // replaced: see above
		}

		if err := decodeAdminField(key, raw, dst); err != nil {
			// Replaced on purpose: the field's own error may carry the value,
			// and the refusal names only the top-level key.
			return adminFieldRefused(key)
		}
	}

	return nil
}

// decodeAdminField decodes the value raw as the field key of dst, refusing
// any name dst has no field for.
func decodeAdminField(key string, raw json.RawMessage, dst any) error {
	name, err := json.Marshal(key)
	if err != nil {
		return err
	}

	var one bytes.Buffer

	one.Grow(len(name) + len(raw) + 3)
	one.WriteByte('{')
	one.Write(name)
	one.WriteByte(':')
	one.Write(raw)
	one.WriteByte('}')

	dec := json.NewDecoder(&one)
	dec.DisallowUnknownFields()

	return dec.Decode(dst)
}

// isJSONContentType reports whether the Content-Type lines name
// application/json: exactly one line, whose media type parses and equals it.
func isJSONContentType(lines []string) bool {
	if len(lines) != 1 {
		return false
	}

	mediaType, _, err := mime.ParseMediaType(lines[0])

	return err == nil && mediaType == "application/json"
}

// checkAdminKeys walks the tokens of body, a valid JSON object, and refuses
// nesting past adminBodyMaxDepth (ErrAdminMalformed), then every top-level key
// that is not exactly one of allowed or that appeared before
// (ErrAdminFieldRefused). A key repeated inside any nested object, at any
// depth and inside arrays too, is refused the same way and names the top-level
// field that holds it, never the nested key. Each object has its own set of
// names, so sibling objects may reuse one. A key is compared as decoded and
// case-sensitively, so "\u006eame" is "name" and "Tier" is not "tier". The
// sets hold only names already inside the body, which the caller has bounded
// by the body limit. Numbers are scanned as text, so one out of float range is judged
// later, by the field that cannot hold it.
func checkAdminKeys(body []byte, allowed []string) error {
	type frame struct {
		object bool
		// key is set while the next string token of an object is a name.
		key bool
		// names holds the decoded names this object has had, for a nested
		// object (the top-level object uses seen), allocated on its first name.
		names map[string]struct{}
	}

	var (
		dec   = json.NewDecoder(bytes.NewReader(body))
		stack = make([]frame, 0, 4)
		seen  = make(map[string]struct{})
		// field is the top-level field whose value the walk is inside.
		field string
	)

	// UseNumber keeps a number as its text. Without it the scan converts every
	// number to a float64, and a valid number out of range ("1e400", four
	// hundred digits) fails here as malformed instead of reaching the field
	// that cannot hold it.
	dec.UseNumber()

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}

		if err != nil {
			// Replaced, not wrapped: the decoder's text may quote the body.
			return ErrAdminMalformed
		}

		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				if len(stack) >= adminBodyMaxDepth {
					return ErrAdminMalformed
				}

				stack = append(stack, frame{object: delim == '{', key: delim == '{'})
			default:
				// Invariant: body is valid JSON, so a closing delimiter
				// always has its opening frame on the stack.
				stack = stack[:len(stack)-1]
				if n := len(stack); n > 0 && stack[n-1].object {
					stack[n-1].key = true
				}
			}

			continue
		}

		// Invariant: body is one JSON object, so every token that is not a
		// delimiter stands inside at least one frame.
		top := &stack[len(stack)-1]
		if !top.object {
			continue
		}

		if !top.key {
			top.key = true

			continue
		}

		top.key = false

		// Invariant: a token in a name position is a string, so the
		// assertion cannot fail.
		name, _ := tok.(string)

		if len(stack) != 1 {
			if top.names == nil {
				top.names = make(map[string]struct{})
			}

			if _, dup := top.names[name]; dup {
				return adminFieldRefused(field)
			}

			top.names[name] = struct{}{}

			continue
		}

		field = name
		if _, dup := seen[name]; dup || !slices.Contains(allowed, name) {
			return adminFieldRefused(name)
		}

		seen[name] = struct{}{}
	}
}

// chargeList charges one listing to actorID's budget, the first step of a list
// route once the caller is judged. It returns nil when the budget is off
// (WithoutAdminListLimit) or has room. A spent budget returns the error that
// carries the window (newAdminListThrottled), so the 429 states Retry-After as
// the window. A charger that cannot decide fails closed: the listing is
// refused with ErrAdminListUnavailable, which answers 503, and the charger's
// error is logged (sampled), never returned. An empty actorID is
// admin.ErrNoActor: the budget is per administrator, and charging every caller
// of no identity to one key would throttle them together.
//
// It only charges. A charge is never refunded, so a burst cannot overshoot,
// whatever the listing later answers. A charger that panics is not recovered
// here; the chain's own panic handling answers it.
func (a *adminFeature) chargeList(ex *Exchange, actorID string) error {
	if a.list == nil {
		return nil
	}

	if actorID == "" {
		return admin.ErrNoActor
	}

	_, exceeded, err := a.list.Charge(ex.Context(), actorID)
	if err != nil {
		logAdminListUndecided(ex, err)

		return ErrAdminListUnavailable
	}

	if exceeded {
		return newAdminListThrottled(a.cfg.listWindow)
	}

	return nil
}

// logAdminListUndecided records, through the chain running the request, that
// the listing budget could not be decided. The record names the failure's
// type and no administrator, and is sampled with the chain's refusal samplers
// (WithRefusalLogInterval): an outage fails every listing, and would otherwise
// write one record for each. A record that follows held-back ones carries
// their count. An exchange no chain is running writes nothing.
func logAdminListUndecided(ex *Exchange, err error) {
	n := ex.terminalCount()
	if n == 0 {
		return
	}

	ex.terminalAt(n-1).chain.logSampledError(ex.Context(), adminListUndecidedKey, msgAdminListUndecided,
		diag.Failure("list-limiter", err)...)
}

// parseForce reads the force query parameter from its values (the request's
// QueryValues): absent is false, exactly "true" or "false" is that value, and
// anything else, "1", "TRUE", an empty value or a parameter sent more than
// once, is ErrAdminFieldRefused naming force. A refused value is never read as
// true.
func parseForce(values []string) (bool, error) {
	switch {
	case len(values) == 0:
		return false, nil
	case len(values) > 1:
		return false, adminFieldRefused("force")
	case values[0] == "true":
		return true, nil
	case values[0] == "false":
		return false, nil
	default:
		return false, adminFieldRefused("force")
	}
}
