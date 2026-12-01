package admin

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/kartaladev/scrty/identity"
)

// The cursor is base64url (no padding) of: one lead byte, then the key as
// stored and the identifier of the last record of the page, each with a
// two-byte big-endian length. The lead byte tells the lists apart: a user
// cursor leads with its version (1) and keys on the username; a group cursor
// leads with 'g' and an organization cursor with 'o', both keyed on the name,
// so each list refuses another's cursor. It is not signed (design D16): a
// changed cursor only moves the start of a list the caller may already read
// in full.
//
// A cursor is opaque, not signed. A caller that edits one only moves where a list starts, in a
// list it may already read in full, so it grants nothing and needs no protection; it is not an
// access token.
const (
	cursorVersion    = 1
	cursorGroup      = 'g'
	cursorOrg        = 'o'
	cursorFieldMax   = 1024
	cursorTextMax    = 4 * (1 + 2 + cursorFieldMax + 2 + cursorFieldMax + 2) / 3
	cursorHeaderSize = 2
)

var errCursor = errors.New("cursor does not decode")

// encodeCursor builds the cursor that continues a list after last.
func encodeCursor(last User) (string, error) {
	return encodeKeyed(cursorVersion, last.Username, string(last.ID), false)
}

// decodeCursor reads a user cursor strictly: any deviation from the layout is
// errCursor.
func decodeCursor(text string) (username string, id identity.UserID, err error) {
	username, uid, err := decodeKeyed(cursorVersion, text, false)

	return username, identity.UserID(uid), err
}

// encodeKeyed builds a cursor led by lead, holding key and id. A key may be
// empty only when emptyKey is set: a group or organization name written
// outside the services may be, while a username never is.
func encodeKeyed(lead byte, key, id string, emptyKey bool) (string, error) {
	if !cursorField(key, emptyKey) || !cursorField(id, false) {
		return "", errors.New("admin: the last record of the page does not fit a cursor")
	}

	b := make([]byte, 0, 1+2*cursorHeaderSize+len(key)+len(id))
	b = append(b, lead)
	b = binary.BigEndian.AppendUint16(b, uint16(len(key))) //nolint:gosec // cursorField bounds it to 1024
	b = append(b, key...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(id))) //nolint:gosec // cursorField bounds it to 1024
	b = append(b, id...)

	return base64.RawURLEncoding.EncodeToString(b), nil
}

// decodeKeyed reads a cursor led by lead strictly: another lead byte, and any
// deviation from the layout, is errCursor.
func decodeKeyed(lead byte, text string, emptyKey bool) (key, id string, err error) {
	if len(text) > cursorTextMax {
		return "", "", errCursor
	}

	b, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || len(b) == 0 || b[0] != lead {
		return "", "", errCursor
	}

	b = b[1:]

	key, b, ok := cursorTake(b, emptyKey)
	if !ok {
		return "", "", errCursor
	}

	id, b, ok = cursorTake(b, false)
	if !ok || len(b) != 0 {
		return "", "", errCursor
	}

	return key, id, nil
}

// cursorTake reads one length-prefixed field, which may be empty only when
// empty is set.
func cursorTake(b []byte, empty bool) (field string, rest []byte, ok bool) {
	if len(b) < cursorHeaderSize {
		return "", nil, false
	}

	n := int(binary.BigEndian.Uint16(b))
	b = b[cursorHeaderSize:]

	if n > cursorFieldMax || n > len(b) {
		return "", nil, false
	}

	field = string(b[:n])
	if !cursorField(field, empty) {
		return "", nil, false
	}

	return field, b[n:], true
}

// cursorField reports whether s can be a cursor field: not empty unless empty
// is set, within the bound, valid UTF-8 and free of NUL.
func cursorField(s string, empty bool) bool {
	return (empty || s != "") && len(s) <= cursorFieldMax && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}
