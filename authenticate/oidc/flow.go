package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/pkg/clock"
)

// DefaultFlowTTL is how long a login flow stays completable after Authorize
// when WithFlowTTL is not given.
const DefaultFlowTTL = 10 * time.Minute

// MaxFlowTTL is the longest flow lifetime WithFlowTTL accepts. A flow is a
// pending authorization request, and the bound matches the one the library's
// OIDC provider puts on its own pending requests. It is fixed: a longer
// lifetime only lets unfinished flows hold the flow store longer.
const MaxFlowTTL = 30 * time.Minute

// flowSecretBytes is the length of every random value a flow carries: the
// state, the nonce, the PKCE verifier and the in-memory store's handle. 32
// bytes is 256 bits of entropy.
const flowSecretBytes = 32

// randomURLToken draws n bytes from r and returns them base64url-encoded
// without padding. A short read is an error, never a shorter token.
func randomURLToken(r io.Reader, n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", &randomDrawError{cause: err}
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}

// randomDrawError is what randomURLToken returns for a failed read. It builds
// its text only when asked, where fmt.Errorf would build it on the spot:
// the cause is the consumer's random source's error, and rendering one that
// is a join fanning out takes seconds before any caller can sanitize it. The
// text is the one fmt.Errorf gave, and fmt still recovers a cause whose
// Error panics. Deferring the text also means a cause is never rendered
// before the port sanitizer walks it, and that walk calls only Unwrap.
type randomDrawError struct{ cause error }

func (e *randomDrawError) Error() string {
	return fmt.Sprintf("oidc: drawing a random value: %v", e.cause)
}
func (e *randomDrawError) Unwrap() error { return e.cause }

// s256Challenge returns the PKCE S256 code challenge for verifier:
// base64url(SHA-256(verifier)) without padding (RFC 7636, section 4.2).
func s256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// DefaultMaxFlows is how many unexpired flows a MemoryFlowStore holds before
// it refuses new ones, when WithMemoryFlowStoreMaxFlows is not given.
const DefaultMaxFlows = 100_000

// ErrFlowStoreFull is returned by MemoryFlowStore.Begin when the store already
// holds its maximum of unexpired flows.
var ErrFlowStoreFull = errors.New("oidc: flow store full")

// MemoryFlowStore keeps login flows in process memory. It is the FlowStore a
// RelyingParty uses when WithFlowStore is not given, and it is safe for concurrent
// use.
//
// Complete decides existence, the provider and state bindings, single
// completion and expiry under one mutex, compares the state in constant time,
// and removes the flow only when every check passed, so a forged or mistaken
// callback cannot spend someone else's flow.
//
// It is per process and not durable: a flow begun on one instance cannot be
// completed on another, and a restart forgets every flow. A deployment of
// several instances without sticky routing supplies a shared FlowStore
// through WithFlowStore instead.
//
// Nothing runs in the background. Expired flows are pruned when Begin finds
// the store at its maximum, and by DeleteExpired; an expired flow still held is
// never completed. At its maximum of unexpired flows, Begin refuses with
// ErrFlowStoreFull rather than evicting one, since eviction would let whoever
// can start logins delete other people's flows.
type MemoryFlowStore struct {
	mu    sync.Mutex
	flows map[string]Flow
	// pruneAfter is no later than the earliest expiry among the held flows,
	// so a Begin at capacity before it knows, without scanning, that nothing
	// can be pruned.
	pruneAfter time.Time

	max    int
	clock  clock.Clock
	random io.Reader
}

// errFlowHandleTaken is returned by MemoryFlowStore.Begin when the handle it
// drew is already held: overwriting it would replace another login's flow.
var errFlowHandleTaken = errors.New("oidc: a login flow with this handle is already stored")

// MemoryFlowStoreOption customises a MemoryFlowStore at construction.
type MemoryFlowStoreOption func(*MemoryFlowStore) error

// WithMemoryFlowStoreMaxFlows sets how many unexpired flows the store holds before Begin
// refuses with ErrFlowStoreFull. The default is DefaultMaxFlows (100,000).
func WithMemoryFlowStoreMaxFlows(maxFlows int) MemoryFlowStoreOption {
	return func(s *MemoryFlowStore) error {
		if maxFlows <= 0 {
			return fmt.Errorf("%w: WithMemoryFlowStoreMaxFlows must be positive, got %d", ErrConfig, maxFlows)
		}
		s.max = maxFlows
		return nil
	}
}

// WithMemoryFlowStoreClock replaces the clock expiry is judged against. The
// default is clock.System(). A nil clock, typed nil included, is a
// configuration error.
func WithMemoryFlowStoreClock(clk clock.Clock) MemoryFlowStoreOption {
	return func(s *MemoryFlowStore) error {
		if nilcheck.IsNil(clk) {
			return fmt.Errorf("%w: WithMemoryFlowStoreClock was given nil", ErrConfig)
		}
		s.clock = clk
		return nil
	}
}

// WithMemoryFlowStoreRandom replaces the source flow handles are drawn from.
// The default is crypto/rand.Reader. The reader must be safe for concurrent
// use, as crypto/rand.Reader is.
func WithMemoryFlowStoreRandom(src io.Reader) MemoryFlowStoreOption {
	return func(s *MemoryFlowStore) error {
		if nilcheck.IsNil(src) {
			return fmt.Errorf("%w: WithMemoryFlowStoreRandom was given nil", ErrConfig)
		}
		s.random = src
		return nil
	}
}

// NewMemoryFlowStore returns an empty in-memory flow store.
//
// With no options it holds at most DefaultMaxFlows unexpired flows, judges
// expiry by clock.System() and draws handles of 32 bytes from crypto/rand.Reader.
// NewRelyingParty builds one with its own clock and random source when no
// WithFlowStore is given.
//
// An option given a meaningless value (a maximum of zero or less, a nil clock
// or a nil random source) is a wiring mistake: NewMemoryFlowStore returns a
// nil store and an error wrapping ErrConfig, before the store takes any
// traffic. A nil option is ignored.
func NewMemoryFlowStore(opts ...MemoryFlowStoreOption) (*MemoryFlowStore, error) {
	s := &MemoryFlowStore{flows: make(map[string]Flow), max: DefaultMaxFlows, clock: clock.System(), random: rand.Reader}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(s); err != nil {
			return nil, err
		}
	}

	return s, nil
}

// Begin stores flow under a fresh random handle and returns the handle.
//
// When the store holds its maximum of flows it first prunes the expired ones;
// if none has expired it refuses with ErrFlowStoreFull and evicts nothing.
//
// The flow's request-derived strings, Next and HandoffChallenge, are copied
// before they are kept, so a string that views a buffer the caller's framework
// reuses for its next request cannot change the flow afterwards.
func (s *MemoryFlowStore) Begin(_ context.Context, flow Flow) (string, error) {
	h, err := randomURLToken(s.random, flowSecretBytes)
	if err != nil {
		return "", err
	}
	flow.Next = strings.Clone(flow.Next)
	flow.HandoffChallenge = strings.Clone(flow.HandoffChallenge)

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.flows) >= s.max {
		s.pruneLocked(s.clock.Now())
		if len(s.flows) >= s.max {
			return "", ErrFlowStoreFull
		}
	}
	if _, taken := s.flows[h]; taken {
		return "", errFlowHandleTaken
	}
	s.flows[h] = flow
	if len(s.flows) == 1 || flow.ExpiresAt.Before(s.pruneAfter) {
		s.pruneAfter = flow.ExpiresAt
	}

	return h, nil
}

// pruneLocked removes the flows expired at now, unless none can have. Call it
// with mu held.
func (s *MemoryFlowStore) pruneLocked(now time.Time) {
	if now.Before(s.pruneAfter) {
		return
	}

	var earliest time.Time
	for h, f := range s.flows {
		if !now.Before(f.ExpiresAt) {
			delete(s.flows, h)
			continue
		}
		if earliest.IsZero() || f.ExpiresAt.Before(earliest) {
			earliest = f.ExpiresAt
		}
	}
	s.pruneAfter = earliest
}

// Complete returns the flow named by handle and removes it, if and only if it
// exists, was begun for provider, carries state, and has not expired. Every
// refusal is ErrInvalidState and leaves the store unchanged. An empty state
// never matches.
//
// The checks and the removal happen under one lock, so of several callers
// racing on one flow exactly one succeeds. A flow is expired from its
// ExpiresAt instant on.
func (s *MemoryFlowStore) Complete(_ context.Context, handle, provider, state string) (Flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, found := s.flows[handle]
	if !found || f.Provider != provider || state == "" ||
		subtle.ConstantTimeCompare([]byte(state), []byte(f.State)) != 1 ||
		!s.clock.Now().Before(f.ExpiresAt) {
		return Flow{}, ErrInvalidState
	}
	delete(s.flows, handle)

	return f, nil
}

// DeleteExpired removes the flows whose expiry is before the cutoff and
// returns how many it removed. It judges expiry against the cutoff alone,
// never the store's clock.
//
// A zero cutoff is refused with ErrRetainSinceRequired and nothing is removed:
// the zero time is what a caller who forgot to compute a cutoff passes.
func (s *MemoryFlowStore) DeleteExpired(_ context.Context, before time.Time) (int, error) {
	if before.IsZero() {
		return 0, ErrRetainSinceRequired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var removed int
	for h, f := range s.flows {
		if f.ExpiresAt.Before(before) {
			delete(s.flows, h)
			removed++
		}
	}

	return removed, nil
}

var _ FlowStore = (*MemoryFlowStore)(nil)

// FlowExpiryTask returns the task that deletes the expired login flows of relyingParty through
// relyingParty.PurgeExpiredFlows.
//
// The task is named "oidc-flows"; a consumer renames it by
// setting Name on the returned value. It sets no Interval, because only the
// deployment knows its cadence, and it accepts no cutoff: the manager uses its
// own clock's now. It never deletes a flow that has not expired, and it never
// touches OIDC links or identity records.
func FlowExpiryTask(relyingParty *RelyingParty) expiry.Task {
	return expiry.Task{Name: "oidc-flows", Run: relyingParty.PurgeExpiredFlows}
}
