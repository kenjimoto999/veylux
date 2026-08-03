// Package dispute implements Layer 4 of Sybil defense: dispute resolution
// and arbitration, closing a gap explicitly left open in earlier versions
// of this project (see SECURITY_REVIEW.md history) — without this, the
// write-time-cost mechanism in reputation.RecordEventChecked could rate-
// limit event submission but had no way to actually slash a proven-
// fraudulent event, since "proven" requires someone to adjudicate.
//
// DESIGN, AND ITS HONEST LIMIT: disputes are resolved by a pool of staked
// arbiters (must hold at least stake.TierTrusted to register) via majority
// vote. This is a real, working mechanism — but it does not eliminate the
// underlying trust problem, it moves it: instead of trusting arbitrary
// event submitters, the system now trusts a smaller, staked, accountable
// set of arbiters not to collude. That is a strictly better position (the
// arbiter set is smaller, staked, and slashable — see CollusionRisk below
// for what happens if they do collude anyway) but it is not a claim that
// arbitration is trustless. No dispute-resolution mechanism the authors
// are aware of (Kleros, Aragon Court, or otherwise) claims to fully
// eliminate this "who arbitrates the arbiters" question — this
// implementation is honest about sitting in the same category.
package dispute

import (
	"errors"
	"sync"
	"time"

	"veylux/identity"
	"veylux/reputation"
	"veylux/stake"
)

var (
	ErrArbiterNotEligible = errors.New("arbiter does not meet the minimum stake tier to register")
	ErrDisputeNotFound    = errors.New("no such dispute")
	ErrAlreadyVoted       = errors.New("this arbiter has already voted on this dispute")
	ErrVotingClosed       = errors.New("voting window has closed for this dispute")
	ErrNotYetResolvable   = errors.New("voting window still open and quorum not yet reached")
)

// MinimumArbiterTier is the minimum stake tier required to register as an
// arbiter. Requiring real stake (not just any identity) means a
// low-effort attempt to stack the arbiter pool with fake arbiters costs
// real capital, same principle as Layer 1 bonding generally.
const MinimumArbiterTier = stake.TierTrusted

// VotingWindow is how long a dispute stays open for votes before it can
// be resolved on a timeout basis (in addition to early resolution via
// quorum — see Resolve).
const VotingWindow = 72 * time.Hour

// QuorumFraction is the fraction of registered arbiters whose votes are
// enough to resolve a dispute early, before the full voting window
// elapses, provided a strict majority among those votes agrees.
const QuorumFraction = 0.5

// Verdict is an arbiter's individual vote on a dispute.
type Verdict int

const (
	VerdictPending Verdict = iota
	VerdictUpheld           // the disputed event is judged legitimate
	VerdictFraudulent        // the disputed event is judged fabricated/fraudulent
)

// EventRef identifies the specific event being disputed. Matches the
// (agent, counterparty, timestamp) tuple used in reputation.Event, since
// that's the smallest set of fields that uniquely identifies a real event
// without requiring the reputation package to assign explicit event IDs.
type EventRef struct {
	Agent        identity.AgentID
	Counterparty identity.AgentID
	Timestamp    time.Time
}

// Case is one dispute under consideration.
type Case struct {
	ID        string
	Event     EventRef
	Evidence  string // hash or URI pointing to off-chain evidence; not interpreted here
	OpenedAt  time.Time
	OpenedBy  identity.AgentID

	votes  map[identity.AgentID]Verdict // arbiter -> their vote
	final  Verdict                      // VerdictPending until Resolve succeeds
	closed bool
}

// Registry manages arbiters and open disputes. Safe for concurrent use.
type Registry struct {
	mu       sync.RWMutex
	stakes   *stake.Ledger
	arbiters map[identity.AgentID]bool
	cases    map[string]*Case
	nextID   uint64
}

func NewRegistry(stakes *stake.Ledger) *Registry {
	return &Registry{
		stakes:   stakes,
		arbiters: make(map[identity.AgentID]bool),
		cases:    make(map[string]*Case),
	}
}

// RegisterArbiter admits an agent as an eligible arbiter, provided it
// meets MinimumArbiterTier. Re-registering is a no-op; an arbiter whose
// stake later drops below the tier is NOT automatically removed here —
// eligibility to keep voting on already-open cases is checked at
// registration time, deliberately, so a dispute in progress can't be
// disrupted by an arbiter's stake fluctuating mid-vote. A production
// deployment may want stricter continuous eligibility checks.
func (r *Registry) RegisterArbiter(agent identity.AgentID) error {
	_, tier, err := r.stakes.EffectiveStake(agent)
	if err != nil || tier < MinimumArbiterTier {
		return ErrArbiterNotEligible
	}
	r.mu.Lock()
	r.arbiters[agent] = true
	r.mu.Unlock()
	return nil
}

// OpenDispute files a new dispute against a specific event. Any agent may
// open a dispute — the cost of a frivolous dispute is borne by arbiter
// time, not directly punished here; a production deployment may want to
// require a small bond to open a dispute, refunded only if it's upheld,
// to discourage spam disputes. Not implemented in this reference version.
func (r *Registry) OpenDispute(openedBy identity.AgentID, ev EventRef, evidence string) *Case {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextID++
	id := formatCaseID(r.nextID)
	c := &Case{
		ID:       id,
		Event:    ev,
		Evidence: evidence,
		OpenedAt: time.Now().UTC(),
		OpenedBy: openedBy,
		votes:    make(map[identity.AgentID]Verdict),
		final:    VerdictPending,
	}
	r.cases[id] = c
	return c
}

// CastVote records a registered arbiter's verdict on an open case. Each
// arbiter may vote exactly once per case.
func (r *Registry) CastVote(arbiter identity.AgentID, caseID string, verdict Verdict) error {
	if verdict != VerdictUpheld && verdict != VerdictFraudulent {
		return errors.New("vote must be VerdictUpheld or VerdictFraudulent")
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.arbiters[arbiter] {
		return ErrArbiterNotEligible
	}
	c, ok := r.cases[caseID]
	if !ok {
		return ErrDisputeNotFound
	}
	if c.closed {
		return ErrVotingClosed
	}
	if _, already := c.votes[arbiter]; already {
		return ErrAlreadyVoted
	}
	c.votes[arbiter] = verdict
	return nil
}

// Resolve attempts to close a case, either because quorum (QuorumFraction
// of all registered arbiters) has been reached, or because VotingWindow
// has elapsed since it opened. Returns the final verdict and whether the
// case was actually closed by this call (false if still pending).
//
// CollusionRisk, stated plainly: if a majority of REGISTERED arbiters are
// controlled by a single attacker (e.g., an attacker stakes enough
// capital to register many arbiter identities themselves), Resolve will
// faithfully return whatever verdict that majority votes for, including a
// false VerdictUpheld protecting the attacker's own fraudulent event, or a
// false VerdictFraudulent used to grief an honest competitor. This
// mechanism assumes the arbiter pool is not majority-controlled by any
// single actor — the same trust assumption underlying most staked
// arbitration systems, and one this implementation does not solve, only
// states honestly. See dispute_test.go's TestArbiterCollusionSucceeds for
// a demonstration of exactly this failure mode, included on purpose so
// it's visible rather than hidden.
func (r *Registry) Resolve(caseID string) (Verdict, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	c, ok := r.cases[caseID]
	if !ok {
		return VerdictPending, false, ErrDisputeNotFound
	}
	if c.closed {
		return c.final, true, nil
	}

	totalArbiters := len(r.arbiters)
	votesCast := len(c.votes)
	windowElapsed := time.Since(c.OpenedAt) >= VotingWindow

	quorumReached := totalArbiters > 0 && float64(votesCast) >= QuorumFraction*float64(totalArbiters)
	if !quorumReached && !windowElapsed {
		return VerdictPending, false, ErrNotYetResolvable
	}

	var upheld, fraudulent int
	for _, v := range c.votes {
		if v == VerdictUpheld {
			upheld++
		} else if v == VerdictFraudulent {
			fraudulent++
		}
	}

	final := VerdictUpheld // ties, or zero votes at window timeout, default to Upheld —
	// absence of a clear fraudulent majority should not itself
	// be treated as proof of fraud.
	if fraudulent > upheld {
		final = VerdictFraudulent
	}

	c.final = final
	c.closed = true
	return final, true, nil
}

// Case returns a read-only snapshot of a case's current state, or nil if
// not found.
func (r *Registry) Case(caseID string) *Case {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.cases[caseID]
	if !ok {
		return nil
	}
	cp := *c
	cp.votes = make(map[identity.AgentID]Verdict, len(c.votes))
	for k, v := range c.votes {
		cp.votes[k] = v
	}
	return &cp
}

// VoteCounts returns how many votes of each verdict a case has received
// so far — useful for monitoring/UI without exposing individual arbiters'
// votes if that's a design goal (this reference implementation doesn't
// hide them via Case(), but a real deployment might).
func (c *Case) VoteCounts() (upheld, fraudulent int) {
	for _, v := range c.votes {
		if v == VerdictUpheld {
			upheld++
		} else if v == VerdictFraudulent {
			fraudulent++
		}
	}
	return
}

func formatCaseID(n uint64) string {
	const digits = "0123456789"
	if n == 0 {
		return "case-0"
	}
	buf := make([]byte, 0, 12)
	for n > 0 {
		buf = append([]byte{digits[n%10]}, buf...)
		n /= 10
	}
	return "case-" + string(buf)
}

// ApplyVerdict is the piece that makes dispute resolution actually
// consequential rather than just a recorded opinion. Call this once,
// after Resolve reports a case as closed. If the verdict is
// VerdictFraudulent, this:
//
//  1. Slashes `slashAmount` from the accused agent's stake (see
//     stake.Ledger.Slash) — the capital consequence.
//  2. Invalidates the specific disputed event in the reputation engine
//     (see reputation.Engine.InvalidateEvent) — the reputation
//     consequence, so the fraud actively hurts the accused's trust score
//     going forward, not just their stake balance.
//
// If the verdict is VerdictUpheld, this is a no-op — an upheld event
// needs no further action; it was already contributing normally.
//
// Idempotency note: calling this twice for the same resolved case will
// slash twice and re-invalidate (a no-op the second time, since
// InvalidateEvent only flips already-positive events). Callers should
// call this exactly once per resolved case — a production deployment
// would want the Registry itself to track "verdict applied" state to
// enforce this; not implemented in this reference version.
func ApplyVerdict(c *Case, stakes *stake.Ledger, engine *reputation.Engine, slashAmount uint64) error {
	if c.final != VerdictFraudulent {
		return nil
	}
	if _, err := stakes.Slash(c.Event.Agent, slashAmount); err != nil {
		return err
	}
	engine.InvalidateEvent(c.Event.Agent, c.Event.Counterparty, c.Event.Timestamp)
	return nil
}
