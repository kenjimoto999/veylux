// Package stake implements Layer 1 of Sybil defense: economic bonding.
//
// The core idea: minting an agent identity (identity.NewIdentity) is free.
// But before that identity is allowed to participate in the reputation
// network at any meaningful trust level, its operator must lock up real
// capital. Bad, provably-fraudulent behavior gets that capital slashed.
//
// This does not stop a well-funded attacker from staking many times. For
// TIER purposes (TierForBond below), splitting capital across many
// identities is already unattractive since each identity's tier depends
// only on its OWN stake, not a shared pool. For SEED-TRUST purposes
// specifically (see Seeds/SeedWeight below), splitting used to be exactly
// as effective as staking honestly under a linear model — a real gap,
// identified via external review, that convex seed weighting now closes.
// See SeedWeight's doc comment for the details and the honest tradeoff it
// introduces.
package stake

import (
	"errors"
	"math"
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
	Sponsor   identity.AgentID // optional: who vouched for / co-staked this agent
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

// Sponsor returns who (if anyone) vouched for this agent's bond.
func (l *Ledger) Sponsor(agent identity.AgentID) (identity.AgentID, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	b, ok := l.bonds[agent]
	if !ok {
		return "", false
	}
	return b.Sponsor, b.Sponsor != ""
}

// SeedConvexityExponent controls how raw stake converts into seed-trust
// weight for graph propagation (see graph.PropagateTrust). This is NOT 1.0
// (linear) on purpose — see the SeedWeight doc comment below for why.
const SeedConvexityExponent = 1.5

// SeedWeight converts a raw stake amount into seed-trust weight using a
// convex (superlinear) transform: weight = stake^1.5 rather than
// weight = stake.
//
// WHY THIS MATTERS — this closes a real vulnerability identified via
// external review (see SECURITY_REVIEW.md, "seed dilution"): under linear
// weighting, an attacker splitting capital C across N fake identities
// (each staking C/N) contributes EXACTLY the same total seed weight as
// one honest identity staking C — splitting is free. Concretely, with
// linear weighting: N * (C/N) = C, regardless of N.
//
// Under convex weighting, splitting strictly reduces total contributed
// weight: N * (C/N)^1.5 = C^1.5 / sqrt(N), which shrinks as N grows. An
// attacker who splits $1,000 of capital across 100 fake identities keeps
// only ~10% of the seed influence they'd get by staking the same $1,000
// as one identity. This directly disincentivizes using many cheap
// identities to dilute or pollute the propagation seed set.
//
// THE TRADEOFF, STATED HONESTLY: convex weighting also amplifies the
// influence of large, legitimate stakers relative to many small ones —
// it trades Sybil-splitting resistance for increased whale/centralization
// risk in who seeds trust for the network. 1.5 is a starting point, not a
// value derived from a formal security proof; a real deployment should
// treat this exponent as a tunable parameter to study, not a fixed
// constant to trust blindly.
func SeedWeight(stakeAmount uint64) float64 {
	if stakeAmount == 0 {
		return 0
	}
	return math.Pow(float64(stakeAmount), SeedConvexityExponent)
}

// TotalStaked returns the sum of all agents' effective (post-slashing)
// stake currently in the ledger. Used as one input to the epoch-jitter
// seed for tier-ceiling randomization (see reputation.tierCeilingForEpoch)
// — deriving unpredictability partly from aggregate network state that
// isn't fully known in advance to an outside attacker, though a large
// enough attacker contributing to that aggregate could partially
// influence it. See that function's doc comment for the full honest
// caveat on what this does and doesn't guarantee.
func (l *Ledger) TotalStaked() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	var total uint64
	for _, b := range l.bonds {
		total += b.Amount - b.Slashed
	}
	return total
}
// by reputation.Engine.ExportSignals to produce the standardized signal
// export format (see SIGNAL_FORMAT.md) — deliberately a plain copy, not a
// live reference, so callers can't mutate ledger state through it.
func (l *Ledger) AllBonds() []Bond {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]Bond, 0, len(l.bonds))
	for _, b := range l.bonds {
		out = append(out, *b)
	}
	return out
}

// Seeds returns every bonded agent's effective (post-slashing) stake,
// converted to seed-trust WEIGHT (via SeedWeight, not raw stake) and keyed
// by agent ID. This is used as the seed set for graph-based trust
// propagation (see graph.PropagateTrust): only agents who have put real
// capital at risk are eligible to seed trust for others, and the convex
// conversion specifically resists the seed-splitting attack described in
// SeedWeight's doc comment above.
func (l *Ledger) Seeds() map[identity.AgentID]float64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make(map[identity.AgentID]float64, len(l.bonds))
	for id, b := range l.bonds {
		net := b.Amount - b.Slashed
		if net > 0 {
			out[id] = SeedWeight(net)
		}
	}
	return out
}
