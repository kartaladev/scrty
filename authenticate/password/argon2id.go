package password

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// The Argon2id defaults. Memory is in KiB, so 65536 is 64 MiB.
const (
	defaultArgon2idMemory     uint32 = 64 * 1024
	defaultArgon2idIterations uint32 = 1
	defaultArgon2idThreads    uint8  = 4
	defaultArgon2idSaltLength int    = 16
	defaultArgon2idKeyLength  uint32 = 32
)

// argon2idFields is the number of '$'-separated fields in an encoded hash:
// the algorithm name, memory, iterations, threads, salt and derived key.
const argon2idFields = 6

// Argon2idEncoder is the Argon2id Encoder.
//
// Build it with NewArgon2idEncoder; the zero value is not usable, because its
// parameters are set and validated only by the constructor.
type Argon2idEncoder struct {
	memory     uint32
	iterations uint32
	threads    uint8
	saltLength int
	keyLength  uint32
	random     io.Reader
}

// Argon2idOption configures the Argon2id encoder.
type Argon2idOption func(*Argon2idEncoder)

// WithArgon2idMemory sets the memory cost in KiB. Default: 65536, which is
// 64 MiB.
//
// Memory is the parameter that makes parallel cracking expensive, so it is the
// one worth raising first.
//
// The ceiling is 1 GiB (1048576 KiB). Construction refuses a value over it with
// [ErrInvalidParameters], a stored record over it never matches, and there is no
// override: a configurable ceiling would reopen the process-kill, a fatal
// allocation failure, that it exists to prevent.
func WithArgon2idMemory(kib uint32) Argon2idOption {
	return func(e *Argon2idEncoder) { e.memory = kib }
}

// WithArgon2idIterations sets the number of passes. Default: 1.
//
// Iterations buy strength when memory cannot be raised — on a host that cannot
// spare 46 MiB per concurrent verification, two iterations at 19 MiB is the
// accepted trade.
//
// The ceiling is 16. Construction refuses a value over it with
// [ErrInvalidParameters], a stored record over it never matches, and there is no
// override: a configurable ceiling would reopen the unbounded login-path work it
// exists to prevent.
func WithArgon2idIterations(iterations uint32) Argon2idOption {
	return func(e *Argon2idEncoder) { e.iterations = iterations }
}

// WithArgon2idThreads sets the parallelism. Default: 4.
//
// The ceiling is 16. Construction refuses a value over it with
// [ErrInvalidParameters], a stored record over it never matches, and there is no
// override: a configurable ceiling would reopen the unbounded login-path work it
// exists to prevent.
func WithArgon2idThreads(threads uint8) Argon2idOption {
	return func(e *Argon2idEncoder) { e.threads = threads }
}

// WithArgon2idSaltLength sets the salt length in bytes. Default: 16.
//
// The ceiling is 64 bytes. Construction refuses a value over it with
// [ErrInvalidParameters], a stored record over it never matches, and there is no
// override.
func WithArgon2idSaltLength(saltLength int) Argon2idOption {
	return func(e *Argon2idEncoder) { e.saltLength = saltLength }
}

// WithArgon2idKeyLength sets the derived key length in bytes. Default: 32.
//
// The ceiling is 64 bytes. Construction refuses a value over it with
// [ErrInvalidParameters], a stored record over it never matches, and there is no
// override.
func WithArgon2idKeyLength(keyLength uint32) Argon2idOption {
	return func(e *Argon2idEncoder) { e.keyLength = keyLength }
}

// WithArgon2idRandom sets the source every salt is read from.
// Default: crypto/rand.Reader.
//
// Replace it to read salts from a hardware module or a seeded source under test.
// A source that cannot deliver is reported by [Encoder.Encode] rather than
// worked around, so this option cannot weaken the guarantee that every stored
// hash carries an unpredictable salt.
func WithArgon2idRandom(src io.Reader) Argon2idOption {
	return func(e *Argon2idEncoder) { e.random = src }
}

// The ceilings on what a STORED RECORD may demand. They are not configuration:
// the parameters in a record are data this package did not write, and Match runs
// on the login path, so the work one record can ask for has to be bounded.
//
// The fields are 32 bits wide, so without a ceiling a single row can demand
// 4 TiB of memory — a fatal, unrecoverable allocation failure rather than a
// panic a server can recover — or roughly 190 days of derivation per attempt.
// Both are reachable by anyone who can influence a stored hash: a migration, an
// import, a sync job.
//
// These are the stated line on flexibility rather than an option, because a
// bound the caller can raise is not a bound. They sit far above any plausible
// deployment: OWASP suggests 64 MiB at 1 to 3 iterations, and these allow 1 GiB
// at 16. A record beyond them reports no match, exactly as a malformed one does.
const (
	maxRecordMemory     uint64 = 1024 * 1024 // 1 GiB, expressed in KiB
	maxRecordIterations uint64 = 16
	maxRecordThreads    uint64 = 16
	maxRecordSaltLen           = 64 // bytes
	maxRecordKeyLen            = 64 // bytes

	// minRecordKeyLen and minRecordSaltLen are the floors on a stored record.
	// A record with a 1-byte derived key is a lottery, not a verifier: about one
	// wrong password in 256 would match it. A record below a floor is not
	// recognised and never matches, whatever wrote it.
	minRecordKeyLen  = 16 // bytes
	minRecordSaltLen = 8  // bytes
)

// The OWASP floors for Argon2id. Memory and iterations trade against each other,
// so neither has a single minimum.
const (
	floorMemoryAtOneIteration   uint32 = 46 * 1024 // 46 MiB, when iterations is 1
	floorMemoryAtTwoIterations  uint32 = 19 * 1024 // 19 MiB, when iterations is 2 or more
	floorArgon2idThreads        uint8  = 1
	floorArgon2idSaltLength     int    = 16
	floorArgon2idKeyLength      uint32 = 32
	iterationsForTheLowerMemory uint32 = 2
)

// validate refuses a configuration below the floor.
//
// The memory message names iterations too: the two trade against each other, so
// an operator told only that memory is too low might raise the wrong dial.
func (e *Argon2idEncoder) validate() error {
	if isNilReader(e.random) {
		return ErrNoRandomSource
	}

	switch {
	case e.iterations >= iterationsForTheLowerMemory && e.memory >= floorMemoryAtTwoIterations:
	case e.iterations >= 1 && e.memory >= floorMemoryAtOneIteration:
	default:
		return fmt.Errorf(
			"%w: memory %d KiB at %d iterations; need at least %d KiB at 1 iteration, "+
				"or %d KiB at %d iterations or more",
			ErrWeakParameters, e.memory, e.iterations,
			floorMemoryAtOneIteration, floorMemoryAtTwoIterations, iterationsForTheLowerMemory)
	}

	if e.threads < floorArgon2idThreads {
		return fmt.Errorf("%w: threads %d; need at least %d",
			ErrWeakParameters, e.threads, floorArgon2idThreads)
	}

	if e.saltLength < floorArgon2idSaltLength {
		return fmt.Errorf("%w: salt length %d bytes; need at least %d",
			ErrWeakParameters, e.saltLength, floorArgon2idSaltLength)
	}

	if e.keyLength < floorArgon2idKeyLength {
		return fmt.Errorf("%w: derived key length %d bytes; need at least %d",
			ErrWeakParameters, e.keyLength, floorArgon2idKeyLength)
	}

	return e.validateCeilings()
}

// validateCeilings refuses a configuration above the ceilings a stored record is
// held to, so the encoder never writes a hash that [Encoder.Match] would refuse.
func (e *Argon2idEncoder) validateCeilings() error {
	switch {
	case uint64(e.memory) > maxRecordMemory:
		return fmt.Errorf("%w: memory %d KiB; at most %d KiB", ErrInvalidParameters, e.memory, maxRecordMemory)
	case uint64(e.iterations) > maxRecordIterations:
		return fmt.Errorf("%w: iterations %d; at most %d", ErrInvalidParameters, e.iterations, maxRecordIterations)
	case uint64(e.threads) > maxRecordThreads:
		return fmt.Errorf("%w: threads %d; at most %d", ErrInvalidParameters, e.threads, maxRecordThreads)
	case e.saltLength > maxRecordSaltLen:
		return fmt.Errorf("%w: salt length %d bytes; at most %d", ErrInvalidParameters, e.saltLength, maxRecordSaltLen)
	case e.keyLength > maxRecordKeyLen:
		return fmt.Errorf("%w: derived key length %d bytes; at most %d",
			ErrInvalidParameters, e.keyLength, maxRecordKeyLen)
	}

	return nil
}

// NewArgon2idEncoder returns scrty's default password encoder: Argon2id with
// 64 MiB of memory, 1 iteration, 4 threads, a 16-byte salt and a 32-byte derived
// key.
//
// Sizing: each concurrent verification allocates the configured memory, 64 MiB by
// default, for the duration of the call — verification costs as much as encoding.
// The encoder itself bounds nothing: the peak is the memory times the number of
// derivations running at once. The authenticator bounds that number with its
// verification slots (authenticate.WithPasswordVerificationLimit), so size the
// slots from the memory budget. A verification derives with the memory its
// stored record demands, and a record stronger than this encoder's is not
// downgraded, so the peak is slots × the largest memory any stored record
// demands, at most 1 GiB, which can exceed slots times this encoder's own
// memory. The source rate limit bounds sustained guessing, not
// a burst of concurrent attempts. A caller that runs Match outside the
// authenticator bounds its own concurrency.
func NewArgon2idEncoder(opts ...Argon2idOption) (*Argon2idEncoder, error) {
	e := &Argon2idEncoder{
		memory:     defaultArgon2idMemory,
		iterations: defaultArgon2idIterations,
		threads:    defaultArgon2idThreads,
		saltLength: defaultArgon2idSaltLength,
		keyLength:  defaultArgon2idKeyLength,
		random:     rand.Reader,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}

	if err := e.validate(); err != nil {
		// Returned as an untyped nil, not as e: handing back the typed pointer
		// would give the caller a non-nil Encoder wrapping a rejected encoder.
		return nil, err
	}

	return e, nil
}

// Encode hashes input with a fresh salt, returning the algorithm, parameters,
// salt and derived key as one record.
//
// A salt that cannot be read is returned as an error and never silently replaced
// with a zero or reused value: every stored hash depends on that salt being
// unpredictable.
func (e *Argon2idEncoder) Encode(input string) ([]byte, error) {
	salt := make([]byte, e.saltLength)
	if _, err := io.ReadFull(e.random, salt); err != nil {
		return nil, fmt.Errorf("password: read salt: %w", err)
	}

	key := argon2.IDKey([]byte(input), salt, e.iterations, e.memory, e.threads, e.keyLength)

	return fmt.Appendf(nil, "argon2id$%d$%d$%d$%s$%s",
		e.memory, e.iterations, e.threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Match reports whether input produces encoded.
//
// The parameters and salt come from encoded, not from this encoder, and the key
// is derived at the stored key's own length. The comparison is constant-time: a
// byte-by-byte one returns sooner the earlier it finds a difference, which leaks
// how much of a guess was right.
func (e *Argon2idEncoder) Match(input string, encoded []byte) bool {
	memory, iterations, threads, salt, want, ok := parseArgon2id(encoded)
	if !ok {
		return false
	}

	// The derived key is as long as the stored one, so a hash written with a
	// different key length still verifies. The bound makes the narrowing provably
	// safe rather than merely unreachable: len is an int, and nothing here has
	// established that it fits in the uint32 the derivation takes.
	keyLength := len(want)
	if uint64(keyLength) > math.MaxUint32 {
		return false
	}

	got := argon2.IDKey([]byte(input), salt, iterations, memory, threads, uint32(keyLength))

	return subtle.ConstantTimeCompare(got, want) == 1
}

// parseArgon2id reads an encoded hash. It reports false for anything it does not
// recognise, including a hash belonging to another algorithm.
func parseArgon2id(encoded []byte) (
	memory, iterations uint32, threads uint8, salt, key []byte, ok bool,
) {
	parts := strings.Split(string(encoded), "$")
	if len(parts) != argon2idFields || parts[0] != "argon2id" {
		return 0, 0, 0, nil, nil, false
	}

	memory64, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil || memory64 > maxRecordMemory {
		return 0, 0, 0, nil, nil, false
	}

	// Below argon2's own minimums this would panic rather than error, and above
	// the ceiling one record decides how long the login path runs.
	iterations64, err := strconv.ParseUint(parts[2], 10, 32)
	if err != nil || iterations64 < 1 || iterations64 > maxRecordIterations {
		return 0, 0, 0, nil, nil, false
	}

	threads64, err := strconv.ParseUint(parts[3], 10, 8)
	if err != nil || threads64 < 1 || threads64 > maxRecordThreads {
		return 0, 0, 0, nil, nil, false
	}

	// Measured before decoding, so an oversized field costs a length check and
	// not an allocation the size of the field.
	if b64.DecodedLen(len(parts[4])) > maxRecordSaltLen || b64.DecodedLen(len(parts[5])) > maxRecordKeyLen {
		return 0, 0, 0, nil, nil, false
	}

	salt, err = b64.DecodeString(parts[4])
	if err != nil || len(salt) < minRecordSaltLen || len(salt) > maxRecordSaltLen {
		return 0, 0, 0, nil, nil, false
	}

	key, err = b64.DecodeString(parts[5])
	if err != nil || len(key) < minRecordKeyLen || len(key) > maxRecordKeyLen {
		return 0, 0, 0, nil, nil, false
	}

	// ParseUint bounded each value to its field width above, so these conversions
	// cannot truncate.
	return uint32(memory64), uint32(iterations64), uint8(threads64), salt, key, true
}

var _ Encoder = (*Argon2idEncoder)(nil)

// Recognizes reports whether encoded is an Argon2id record Match would derive a
// key from: well formed, and within the ceilings on what a record may demand.
// It derives nothing.
func (e *Argon2idEncoder) Recognizes(encoded []byte) bool {
	_, _, _, _, _, ok := parseArgon2id(encoded)

	return ok
}

// NeedsUpgrade reports whether a stored hash should be replaced.
//
// An Argon2id record needs upgrading when any one of its parameters (memory,
// iterations, threads, salt length or key length) is below this encoder's,
// even if another is above. The re-encoded hash carries exactly this encoder's
// parameters, so a hash never moves back and forth between two settings. A
// record with every parameter at or above this encoder's is left alone.
//
// A record of another built-in algorithm also reports true, but a login only
// asks once the password verified, and this encoder does not verify another
// algorithm's hash: moving users between algorithms at login needs a consumer
// encoder that verifies both. Anything unparseable is left alone. It derives
// nothing.
func (e *Argon2idEncoder) NeedsUpgrade(encoded []byte) bool {
	memory, iterations, threads, salt, key, ok := parseArgon2id(encoded)
	if !ok {
		return recognisedElsewhere(encoded, "argon2id")
	}

	return memory < e.memory || iterations < e.iterations || threads < e.threads ||
		len(salt) < e.saltLength || len(key) < int(e.keyLength)
}

// recognisedElsewhere reports whether encoded is a well formed record of a
// built-in algorithm other than own. Such a hash is older than, or foreign to,
// the encoder asking, so it is worth replacing; garbage is not.
func recognisedElsewhere(encoded []byte, own string) bool {
	if own != "argon2id" {
		if _, _, _, _, _, ok := parseArgon2id(encoded); ok {
			return true
		}
	}

	if own != "scrypt" {
		if _, _, _, _, _, ok := parseScrypt(encoded); ok {
			return true
		}
	}

	return own != "bcrypt" && (&BcryptEncoder{}).Recognizes(encoded)
}
