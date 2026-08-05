// Package attestation defines a deliberately minimal ENVELOPE for
// third-party attestations about agents — most immediately, proof-of-
// personhood and per-action approval receipts, but the envelope is
// intentionally not specific to those.
//
// WHY THIS EXISTS
//
// External review (GitHub issue erc-8004/erc-8004-contracts#92, comment
// from RomasBartas) made a correct observation: every defense Veylux has
// built so far — stake tiers, conductance, SybilRank propagation,
// arbitration — raises the COST of controlling many identities, or
// relocates WHO you must trust. None of them BOUND how many identities a
// single real human can hold. That bound, if it exists at all, requires
// some form of human verification, which is also the actual conclusion of
// the empirical study this project cites (arXiv:2606.26028): reputation
// stays manipulable until anchored in robust human verification.
//
// WHY VEYLUX DOES NOT IMPLEMENT PERSONHOOD ITSELF
//
// Verifying humans requires trusting a verifier. Veylux's design has
// consistently refused to introduce a single point of trust — the
// whitepaper explicitly rejects the "attested scorer" option for exactly
// this reason, and the signal export (see SIGNAL_FORMAT.md) exists
// precisely so that Veylux does not have to be the canonical scorer.
// Becoming the canonical personhood authority would contradict both of
// those choices, and would also break permissionless entry: today anyone
// can mint an identity with no gatekeeper (see identity.NewIdentity), and
// requiring verification-by-someone before an agent counts would end that.
//
// WHAT THIS PACKAGE DOES INSTEAD
//
// It defines an envelope with exactly three fields — which agent, which
// scheme, and an opaque payload — and nothing else. Veylux NEVER parses,
// validates, interprets, or acts on Payload. It is carried through the
// signal export unmodified, for consumers who independently decide which
// schemes and issuers they trust.
//
// This is a deliberate design choice, not an omission. A richer, more
// prescriptive schema (fixed signature fields, a registry of known
// issuers, a validation routine) would confer soft standard-setting power
// on Veylux over how personhood proofs must be structured, and would
// advantage issuers whose existing designs happen to match. Keeping
// Payload opaque means a scheme that does not exist yet, using
// cryptography nobody here anticipated, fits exactly as well as any
// scheme that exists today.
package attestation

import (
	"encoding/json"
	"errors"
	"sync"

	"veylux/identity"
)

var (
	ErrNoAgent  = errors.New("attestation must name the agent it concerns")
	ErrNoScheme = errors.New("attestation must name a scheme so consumers know how to parse the payload")
)

// Envelope is the complete, deliberately minimal structure Veylux defines
// for a third-party attestation about an agent.
//
// Veylux specifies exactly three things: which agent the attestation
// concerns (so a consumer can join it against the rest of the signal
// export), a free-form scheme identifier (so a consumer knows which
// parser to reach for), and an opaque payload (which Veylux never reads).
//
// NOTHING about the payload's structure is specified by Veylux — not
// signature format, not proof system, not field names, not versioning.
// Issuers version their own payloads via the Scheme string (e.g.
// "example-scheme/v1" -> "example-scheme/v2") independently of Veylux's
// own format version.
type Envelope struct {
	// Agent is the agent this attestation concerns.
	Agent identity.AgentID `json:"agent_id"`

	// Scheme is a free-form, UNREGISTERED identifier naming the
	// attestation scheme, so a consumer knows how to interpret Payload.
	// Veylux does not maintain a list of valid schemes, does not validate
	// this string against anything, and does not endorse any scheme by
	// accepting it here.
	Scheme string `json:"scheme"`

	// Payload is arbitrary, scheme-defined data. VEYLUX NEVER READS THIS.
	// It is stored and re-emitted byte-for-byte in the signal export. Its
	// meaning, structure, validity, and cryptographic properties are
	// entirely the concern of the scheme named above and of whichever
	// consumer chooses to trust that scheme.
	//
	// Typed as json.RawMessage specifically so that it round-trips
	// unmodified: Veylux cannot accidentally normalize, reorder, or
	// reinterpret its contents, which matters if the payload contains a
	// signature over its own exact bytes.
	Payload json.RawMessage `json:"payload"`
}

// Validate checks ONLY the envelope's own two required fields. It
// deliberately does NOT validate Payload in any way — not its structure,
// not its signature, not whether Scheme is a scheme anyone has heard of.
// A "valid" envelope by this function's standard is one Veylux can route
// and export, and says nothing whatsoever about whether the attestation
// inside it is true, trustworthy, or cryptographically sound.
func (e Envelope) Validate() error {
	if e.Agent == "" {
		return ErrNoAgent
	}
	if e.Scheme == "" {
		return ErrNoScheme
	}
	return nil
}

// Store holds submitted attestation envelopes for inclusion in the signal
// export. It is a passive carrier, deliberately: nothing in Veylux reads
// from this store to influence scoring, tiering, suspicion, or any other
// decision. An agent with zero attestations is treated EXACTLY the same
// as an agent with many — permissionless entry is preserved, and no
// agent is penalized for the absence of a personhood proof.
type Store struct {
	mu      sync.RWMutex
	byAgent map[identity.AgentID][]Envelope
}

func NewStore() *Store {
	return &Store{
		byAgent: make(map[identity.AgentID][]Envelope),
	}
}

// Submit records an attestation envelope. Returns an error only if the
// ENVELOPE itself is malformed (missing agent or scheme) — never because
// of anything about the payload, which is not inspected.
//
// Note that anyone can submit an attestation about any agent. This is
// intentional and not a vulnerability in Veylux's model: since Veylux
// never acts on attestations, a spurious or forged submission cannot
// change any agent's score. It is the CONSUMER's responsibility to verify
// the payload's cryptography against whatever scheme it claims, and to
// disregard attestations from issuers they don't trust. Veylux carrying
// an attestation is not a claim that it is genuine.
func (s *Store) Submit(env Envelope) error {
	if err := env.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byAgent[env.Agent] = append(s.byAgent[env.Agent], env)
	return nil
}

// ForAgent returns a copy of all attestations submitted about one agent.
func (s *Store) ForAgent(agent identity.AgentID) []Envelope {
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.byAgent[agent]
	out := make([]Envelope, len(src))
	copy(out, src)
	return out
}

// All returns a copy of every attestation in the store, for inclusion in
// the signal export.
func (s *Store) All() []Envelope {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Envelope
	for _, envs := range s.byAgent {
		out = append(out, envs...)
	}
	return out
}

// Count returns how many attestations are stored for an agent. Provided
// for observability/dashboards only — deliberately NOT used anywhere in
// scoring, so that "has more attestations" never implicitly becomes "is
// more trusted" inside Veylux itself.
func (s *Store) Count(agent identity.AgentID) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byAgent[agent])
}
