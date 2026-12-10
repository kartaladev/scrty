// Package password hashes passwords and checks them against a stored hash.
//
// Argon2id is the default algorithm. Every parameter is replaceable, and the
// encoded form carries the parameters it was produced with, so a hash written
// years ago still verifies after the defaults have moved on.
//
// Matching performs the full key derivation the stored hash specifies whether or
// not the password matches, and whatever the password's length. That is what
// lets a caller equalise the cost of a login for an unknown user: encode a decoy
// hash once at construction and match the presented password against it whenever
// the user lookup misses, and the two paths take the same time. Without it, a
// fast rejection tells an attacker the username does not exist.
//
// The length half of that holds for the Argon2id and scrypt encoders. bcrypt is
// the stated exception: it refuses an input over 72 bytes before deriving
// anything, because the alternative is matching by truncation, so above that
// length it returns in nanoseconds. What this reveals is the length of the
// password the caller just supplied, which the caller already knows, so the
// exception costs nothing an attacker can use — but the equal-cost claim is
// Argon2id's and scrypt's, not bcrypt's. See [ErrTooLong].
//
// Passwords are hashed exactly as given — no trimming, case folding or Unicode
// normalization — because any of those would silently let a different string
// through. "café" written as one code point and as "e" plus a combining accent
// are two different passwords, as are "hunter2" and " hunter2". A consumer who
// wants Unicode Normalization Form C opts in with [WithNFC], at twice the cost
// of a match.
//
// Every encoder's parameters have a floor, taken from the OWASP password-storage
// minimums; see [ErrWeakParameters]. They also have a ceiling, far above any
// plausible deployment, because the same limits bound what a stored record may
// ask Match to do on the login path; see [ErrInvalidParameters]. Between the two
// anything is accepted, including parameters far stronger than the defaults.
// The ceilings are not options: a bound the consumer could raise would reopen
// the process-killing allocation they exist to prevent. A stored record above a
// ceiling is not recognised and never matches. A stored Argon2id or scrypt
// record also has floors, a derived key of at least 16 bytes and a salt of at
// least 8, because a shorter key is a lottery rather than a verifier; a record
// below a floor is not recognised and never matches either.
//
// Memory is the parameter worth planning for, because verification costs as much
// of it as encoding does and concurrent logins multiply it; see
// [NewArgon2idEncoder] for the sizing.
package password

//go:generate mockgen -source=encoder.go -destination=encoder_mock_test.go -package=password_test -typed

import (
	"encoding/base64"
	"errors"
	"io"
	"reflect"
)

// ErrWeakParameters is returned by an encoder's constructor when a parameter is
// below the floor for its algorithm. The message names the parameter.
//
// The floors are the OWASP password-storage minimums. They are checked at
// construction rather than at first use, so a deployment configured too low
// fails while someone is watching, instead of quietly storing weak hashes.
var ErrWeakParameters = errors.New("password: parameters below the supported floor")

// ErrInvalidParameters is returned by an encoder's constructor when a parameter
// is not weak but meaningless — a value the algorithm itself will refuse.
//
// It is distinct from ErrWeakParameters because the operator's response differs:
// a weak parameter is a policy decision to raise, while an invalid one is a
// wiring mistake to correct. Both are refused at construction rather than at the
// first Encode, which for a password encoder is the first registration or
// password change — late enough that a deployment can look healthy until someone
// signs up.
var ErrInvalidParameters = errors.New("password: parameters the algorithm will refuse")

// ErrNoRandomSource is returned by an encoder's constructor when the salt source
// it was given is nil.
//
// That is meaningless configuration rather than a weak parameter — a nil source
// produces no salt at all — so it is refused at construction. Left to be
// discovered later, it would panic inside the first Encode, which is to say at
// the first login after deployment.
var ErrNoRandomSource = errors.New("password: salt source is nil")

// ErrTooLong is returned when a password exceeds what its algorithm can
// hash. Of the encoders in this package only bcrypt has such a limit: 72
// bytes. A consumer's encoder may return it too, and should state its limit
// through [InputLimiter] so the policy refuses an over-long candidate at its
// check; [Policy.Change] answers the error as a too-long rejection
// ([RuleTooLong]) and retires nothing.
//
// It is an error rather than a silent truncation because truncating is a
// authentication bypass in disguise — two passwords sharing a 72-byte prefix
// would become the same credential.
var ErrTooLong = errors.New("password: password exceeds the algorithm's maximum length")

// Encoder hashes passwords and checks them against a stored hash.
//
// It also says whether it recognises a stored hash ([Recognizer]) and whether
// one needs replacing ([Upgrader]). An encoder written for scrty answers both,
// and the provider relies on the answers: a hash the encoder does not
// recognise costs a login one verification against a reference hash and
// fails, like an unknown user's. An encoder whose NeedsUpgrade is always true
// has every successful login re-encode the password, when the caller asks for
// the upgrade.
//
// An encoder that embeds another Encoder and overrides Match or Encode
// inherits the embedded Recognizes and NeedsUpgrade, which judge a hash by the
// embedded encoder's format and parameters, not the override's: the login path
// then treats a hash the override verifies as unrecognised and spends a
// reference verification instead, or never upgrades a hash the override
// considers weak. Such an encoder overrides Recognizes and NeedsUpgrade too.
//
// Match costs what the hash's own parameters say, and the reference
// verification an unknown user costs uses the encoder's current ones. While
// stored hashes carry older parameters, a user with such a hash and an unknown
// user therefore take different times, and a client can tell them apart. Keep
// that window short: have the caller upgrade hashes at login ([Upgrader]).
type Encoder interface {
	// Encode hashes input with a freshly read random salt.
	Encode(input string) ([]byte, error)

	// Match reports whether input produces encoded.
	//
	// It derives the key with the parameters recorded in encoded rather than the
	// encoder's current ones, so raising a cost does not invalidate stored
	// hashes. A malformed hash, or one belonging to another algorithm, reports no
	// match rather than an error: a caller checking a password has nothing useful
	// to do with the difference, and treating it as an error invites a branch
	// that accidentally admits the user.
	Match(input string, encoded []byte) bool

	Recognizer
	Upgrader
}

// Recognizer tells whether a stored hash is one an encoder's Match would
// actually verify: in its own format, well formed, and within the limits on the
// work a record may demand. A record whose parameters are above an encoder's
// ceilings is not recognised.
//
// [Encoder] embeds it, so every encoder answers. Its consumer is a login path
// that must spend the same work whether or not a user's stored hash is usable:
// Match reports no match for a hash it does not recognise without deriving
// anything, so a caller that learns in advance the hash is unusable can spend a
// full verification against a hash of its own instead, and keep the two
// refusals equally slow. It stays a named interface for the callers that need
// only this question, such as the importer.
type Recognizer interface {
	// Recognizes reports whether Match would derive a key from encoded, rather
	// than refuse it unread. It derives nothing itself and never reports on any
	// password.
	Recognizes(encoded []byte) bool
}

// InputLimiter is implemented by an encoder that can state the longest input,
// in bytes, its Encode accepts. The built-in bcrypt encoder implements it, with
// bcrypt's 72 bytes.
//
// It is optional and checked by type assertion, once, when a [Policy] is built.
// A policy whose encoder states a limit refuses a longer candidate as too long
// ([RuleTooLong]) in [Policy.Check], so a check and a change agree and the
// answer is the same before any hashing. An encoder that does not implement it,
// or states zero or a negative number, is treated as having no limit below the
// policy's maximum length: the check accepts such a candidate, and
// [Policy.Change] still answers an [ErrTooLong] from that encoder's Encode as a
// too-long rejection, not as a failure.
type InputLimiter interface {
	// MaxInputBytes returns the most bytes of input Encode accepts. Zero or a
	// negative number means no limit.
	MaxInputBytes() int
}

// isNilReader reports whether r is nil, or a non-nil interface holding a nil
// pointer, map, slice, channel or function.
//
// == nil alone is not enough: the shape a wiring mistake actually produces is a
// typed nil — `var r *bytes.Reader; WithArgon2idRandom(r)`, or a helper that
// returns a typed nil on error — and such an interface is not equal to nil. It
// passes construction and then panics inside the first Encode, which is the
// failure ErrNoRandomSource exists to prevent.
func isNilReader(r io.Reader) bool {
	if r == nil {
		return true
	}

	rv := reflect.ValueOf(r)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func, reflect.Interface:
		return rv.IsNil()
	default:
		return false
	}
}

// b64 encodes the salt and derived key. Unpadded, so the encoded form has no '='
// to confuse the '$' field split.
var b64 = base64.RawStdEncoding

// Upgrader tells whether a stored hash was produced with weaker parameters
// than the encoder's own, so a login that has just verified the password can
// replace it with a fresh hash.
//
// [Encoder] embeds it, so every encoder answers.
//
// NeedsUpgrade reports true only for a hash the encoder recognises and whose
// recorded parameters are below its own current ones, or that belongs to
// another algorithm the caller still accepts. It reports false for a hash with
// stronger parameters, for one it cannot parse, and for one at the current
// parameters. It derives nothing and reports on no password given to it; an
// encoder wrapping another, such as [WithNFC], may also remember what an
// earlier Match learned about a hash.
//
// Until a user's hash is upgraded, that user costs the hash's older
// parameters while an unknown user costs the encoder's current ones, a timing
// difference visible during a parameter migration. The login-time upgrade
// closes the window one user at a time; keep it enabled and the migration short.
type Upgrader interface {
	NeedsUpgrade(encoded []byte) bool
}
