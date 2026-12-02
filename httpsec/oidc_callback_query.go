package httpsec

import (
	"errors"
	"net/url"
	"strings"
)

// errMalformedCallbackQuery reports a callback query holding a pair that does
// not decode, that uses ";" as a separator, or that holds a raw "#". Its text is fixed: it never
// carries the query, which holds the code and state.
var errMalformedCallbackQuery = errors.New("httpsec: malformed oidc callback query")

// parseCallbackQuery reads the callback's query from the query exactly as the
// client sent it (Request.RawQuery), so every adapter's callback reads the same
// values whatever its framework's own parsing keeps or drops.
//
// It reads as url.ParseQuery does, with one difference: where url.ParseQuery
// skips a malformed pair and goes on, this refuses the whole query. Pairs are
// split on "&" only, and empty pairs are skipped. A pair holding a literal ";"
// is malformed, as is one holding a raw "#" (a fragment delimiter, which some
// servers cut the query at and others keep in it), and a key or value that
// url.QueryUnescape refuses (an invalid or truncated percent-escape). Each pair splits at its first "=", and a bare
// key is present with an empty value. Keys and values are both decoded, "+" as
// a space, and a repeated key keeps every value in the order sent.
//
// On error it returns nil values, so no caller reads past the refusal. The work
// is linear in the query's length; the query is bounded by the server's own
// request-line limit, as the chain sets no cap of its own.
func parseCallbackQuery(raw string) (url.Values, error) {
	values := make(url.Values)

	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}

		if strings.ContainsAny(pair, ";#") {
			return nil, errMalformedCallbackQuery
		}

		rawKey, rawValue, _ := strings.Cut(pair, "=")

		// The unescape error is replaced, not wrapped: its text quotes the
		// offending escape, a piece of a query that holds the code and state.
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			return nil, errMalformedCallbackQuery
		}

		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return nil, errMalformedCallbackQuery
		}

		values[key] = append(values[key], value)
	}

	return values, nil
}
