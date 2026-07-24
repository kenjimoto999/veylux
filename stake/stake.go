// Package stake implements Layer 1 of Sybil defense: economic bonding.
//
// The core idea: minting an agent identity (identity.NewIdentity) is free.
// But before that identity is allowed to participate in the reputation
// network at any meaningful trust level, its operator must lock up real
// capital. Bad, provably-fraudulent behavior gets that capital slashed.
//
// This does not stop a well-funded attacker from staking many times — but
// it makes the cost of N fake identities scale linearly (or worse) with N,
// instead of staying at zero. Combined with the clustering defense in the
// graph package, this becomes expensive fast.
package stake

import (
	"errors"
	"sync"
	"time"

	"veylux/identity"
)

var (
	ErrInsufficientStake = errors.New("stake below minimum bonding requirement")
	ErrNoSuchStake       = errors.New("no stake found for this agent")
	ErrAlreadySlashed    = errors.New("stake already fully slashed")
)

// MinimumBond is the minimum amount (in the settlement asset's smallest
// unit, e.g. USDC micro-units) required to register at the base trust tier.
// Higher trust tiers require progressively larger bonds — see TierForBond.
const MinimumBond uint64 = 10_000_000 // e.g. 10 USDC at 6 decimals

// Bond represents one agent's staked capital.
type Bond struct {
	Agent     identity.AgentID
	Amount    uint64
	Sponsor   identity.AgentID // optional: who veyluxed for / co-staked this agent
	CreatedAt time.Time
	Slashed   uint64 // cumulative amount slashed from this bond
}

// Tier is a coarse trust level derived from bond size. Real, low-value
// agent interactions (e.g. a $0.01 API call) don't need the same
// assurance as a $5,000 vendor payment — tiering keeps the barrier to
// entry low for small honest agents while still pricing out mass Sybil
// attacks at the tiers that matter.
type Tier int

const (
	TierUnbonded Tier = iota // no stake — allowed to exist, not to transact meaningfully
	TierBasic                // minimum bond — small-value interactions only
	TierTrusted               // 10x minimum — mid-value interactions
	TierInstitutional         // 100x minimum — large-value, high-stakes interactions
)

func TierForBond(amount uint64) Tier {
	switch {
	case amount >= MinimumBond*100:
		return TierInstitutional
	case amount >= MinimumBond*10:
		return TierTrusted
	case amount >= MinimumBond:
		return TierBasic
	default:
		return TierUnbonded
	}
}

// Ledger is a concurrency-safe in-memory stake registry. In a production
// deployment this would be backed by an actual settlement layer (e.g. a
// smart contract escrow, per the EIP-8004/EIP-8183 style "Job" primitive
// discussed in the design doc) rather than an in-process map — this
// implementation models the interface so the rest of the system can be
// built and tested against it now.
type Ledger struct {
	mu     sync.RWMutex
	bonds  map[identity.AgentID]*Bond
}

func NewLedger() *Ledger {
	return &Ledger{
		bonds: make(map[identity.AgentID]*Bond),
	}
}

// Deposit stakes `amount` for `agent`, optionally recording a `sponsor`
// (see the human-sponsorship anchor described in the design doc). Deposits
// accumulate: an agent can top up its bond over time to move up tiers.
func (l *Ledger) Deposit(agent identity.AgentID, amount uint64, sponsor identity.AgentID) *Bond {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, exists := l.bonds[agent]
	if !exists {
		b = &Bond{
			Agent:     agent,
			CreatedAt: time.Now().UTC(),
			Sponsor:   sponsor,
		}
		l.bonds[agent] = b
	}
	b.Amount += amount
	return b
}

// Slash penalizes an agent's bond following a proven dispute (see the
// dispute-resolution gap discussed earlier — this ledger assumes an
// external arbiter has already reached a verdict and calls Slash with the
// result). Slashed funds are modeled as routed to a victim-compensation
// pool rather than simply burned, per the design doc's Layer 4.
func (l *Ledger) Slash(agent identity.AgentID, amount uint64) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.bonds[agent]
	if !ok {
		return 0, ErrNoSuchStake
	}
	available := b.Amount - b.Slashed
	if available == 0 {
		return 0, ErrAlreadySlashed
	}
	slashAmount := amount
	if slashAmount > available {
		slashAmount = available
	}
	b.Slashed += slashAmount
	return slashAmount, nil
}

// EffectiveStake returns the agent's current bond net of any slashing.
func (l *Ledger) EffectiveStake(agent identity.AgentID) (uint64, Tier, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	b, ok := l.bonds[agent]
	if !ok {
		return 0, TierUnbonded, ErrNoSuchStake
	}
	net := b.Amount - b.Slashed
	return net, TierForBond(net), nil
}

// Sponsor returns who (if anyone) veyluxed for this agent's bond.
func (l *Ledger) Sponsor(agent identity.AgentID) (identity.AgentID, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	b, ok := l.bonds[agent]
	if !ok {
		return "", false
	}
	return b.Sponsor, b.Sponsor != ""
}

// Seeds returns every bonded agent's effective (post-slashing) stake,
// keyed by agent ID. This is used as the seed set for graph-based trust
// propagation (see graph.PropagateTrust): only agents who have put real
// capital at risk are eligible to seed trust for others, because seed
// trust must itself be costly to fake — an attacker who could cheaply
// mint seed-worthy agents would defeat the propagation defense at its
// root, not just work around it.
func (l *Ledger) Seeds() map[identity.AgentID]float64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make(map[identity.AgentID]float64, len(l.bonds))
	for id, b := range l.bonds {
		net := b.Amount - b.Slashed
		if net > 0 {
			out[id] = float64(net)
		}
	}
	return out
}
