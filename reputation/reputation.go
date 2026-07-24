// Package reputation combines the stake (Layer 1), graph-cluster (Layer 2),
// and time-decay (Layer 3) defenses into one trust score other agents can
// query before deciding whether to transact.
//
// Design principle: reputation is earned ONLY from verified outcomes, never
// bare claims. An "Event" here should only ever be constructed after
// external, checkable proof of completion — an on-chain settled payment, a
// signed deliverable receipt, a third-party arbiter's verdict. This package
// does not itself verify outcomes; it assumes the caller (the settlement /
// dispute layer) already did, and focuses purely on turning verified
// history into a Sybil-resistant trust signal.
package reputation

import (
	"math"
	"sync"
	"time"

	"veylux/graph"
	"veylux/identity"
	"veylux/stake"
)

// Event is one verified, outcome-backed interaction between two agents.
type Event struct {
	Counterparty identity.AgentID
	Value        float64 // normalized economic weight of the interaction
	Timestamp    time.Time
	Positive     bool // did the outcome verify as successful/fulfilled?
}

// record is the internal per-agent history the engine maintains.
type record struct {
	events []Event
}

// halfLife controls decay speed: reputation contribution from an event
// halves every `halfLife` duration. This bounds how long a slow-built,
// then-dormant Sybil farm's fabricated history stays valuable — it must
// keep transacting with diverse, unrelated counterparties to stay trusted,
// which raises its ongoing cost, not just its setup cost.
const halfLife = 90 * 24 * time.Hour // 90 days

// Engine ties together the three defense layers into queryable trust
// scores. Safe for concurrent use.
type Engine struct {
	mu      sync.RWMutex
	history map[identity.AgentID]*record

	stakes *stake.Ledger
	trust  *graph.TrustGraph

	// propagationRank is a periodically-refreshed cache of SybilRank-style
	// trust propagation scores (see graph/sybilrank.go). It is deliberately
	// NOT recomputed on every Score() call: full-network power iteration is
	// O(iterations × edges), too expensive to redo per request at scale.
	// Call RefreshTrustPropagation on a schedule (e.g. every few minutes,
	// or after a burst of new stake/events) instead.
	propMu          sync.RWMutex
	propagationRank map[identity.AgentID]float64
}

func NewEngine(stakes *stake.Ledger, trust *graph.TrustGraph) *Engine {
	return &Engine{
		history: make(map[identity.AgentID]*record),
		stakes:  stakes,
		trust:   trust,
	}
}

// RefreshTrustPropagation recomputes the SybilRank-style propagation scores
// for the whole network from the current set of staked seed agents, and
// atomically swaps in the new cache. This is the operation that closes the
// "bridge attack" gap described in graph/sybilrank.go — run it periodically
// in production (e.g. via a ticker in the calling service), not per-request.
func (e *Engine) RefreshTrustPropagation(workers int) {
	seeds := e.stakes.Seeds()
	ranks := e.trust.PropagateTrust(graph.SeedSet(seeds), 0, workers)

	e.propMu.Lock()
	e.propagationRank = ranks
	e.propMu.Unlock()
}

// RecordEvent ingests one verified outcome and updates the trust graph.
// Call this only after external verification of the outcome — this
// function does not check truthfulness, only bookkeeping.
func (e *Engine) RecordEvent(agent identity.AgentID, ev Event) {
	e.mu.Lock()
	r, ok := e.history[agent]
	if !ok {
		r = &record{}
		e.history[agent] = r
	}
	r.events = append(r.events, ev)
	e.mu.Unlock()

	weight := ev.Value
	if !ev.Positive {
		// Failed/disputed outcomes still create a graph edge (the
		// interaction happened) but contribute negative weight to trust
		// scoring downstream — handled in Score(), not here, since the
		// graph package models structural connectivity, not sentiment.
		weight = math.Max(weight*0.1, 0.01)
	}
	e.trust.AddEdge(graph.Edge{From: agent, To: ev.Counterparty, Weight: weight})
}

// decayedValue applies exponential decay to a single event's contribution
// based on its age.
func decayedValue(ev Event, now time.Time) float64 {
	age := now.Sub(ev.Timestamp)
	if age < 0 {
		age = 0
	}
	decayFactor := math.Pow(0.5, age.Hours()/halfLife.Hours())
	v := ev.Value * decayFactor
	if !ev.Positive {
		return -v // negative outcomes actively hurt score, decaying too
	}
	return v
}

// TrustScore is the full, explainable output for a given agent — every
// component that fed into the final number is exposed so a caller (or a
// human auditor) can see WHY an agent is or isn't trusted, rather than
// getting an opaque single float.
type TrustScore struct {
	Agent                identity.AgentID
	StakeTier            stake.Tier
	StakeAmount          uint64
	RawHistoryScore      float64 // decayed sum of verified event outcomes
	ConductanceSuspicion float64 // 0.0-1.0, local-neighborhood heuristic (graph.go)
	PropagationSuspicion float64 // 0.0-1.0, network-wide trust propagation (sybilrank.go)
	SuspicionPenalty     float64 // combined: the WORSE (higher) of the two independent signals
	FinalScore           float64 // combined, bounded 0.0-1.0
	SampleSize           int
}

// Score computes the current trust score for an agent, combining all three
// layers. This is the function other agents call before deciding whether
// to transact with, hire, or pay `agent`.
func (e *Engine) Score(agent identity.AgentID) TrustScore {
	e.mu.RLock()
	r, ok := e.history[agent]
	var events []Event
	if ok {
		events = append(events, r.events...)
	}
	e.mu.RUnlock()

	now := time.Now().UTC()
	var raw float64
	for _, ev := range events {
		raw += decayedValue(ev, now)
	}

	stakeAmt, tier, err := e.stakes.EffectiveStake(agent)
	if err != nil {
		stakeAmt, tier = 0, stake.TierUnbonded
	}

	conductanceSuspicion := e.trust.SuspicionScore(agent)

	// Propagation suspicion: 1 minus the cached SybilRank-style rank.
	// Before the first RefreshTrustPropagation call, no cache exists yet —
	// in that case we fall back to conductance alone rather than treating
	// every agent as maximally suspicious, so the system is still usable
	// pre-warmup, just with only one of the two defenses active.
	e.propMu.RLock()
	propRank, haveProp := e.propagationRank[agent]
	propCacheExists := e.propagationRank != nil
	e.propMu.RUnlock()

	propagationSuspicion := conductanceSuspicion
	if propCacheExists {
		if haveProp {
			propagationSuspicion = 1.0 - propRank
		} else {
			// Agent has never received any propagated trust at all (e.g.
			// brand new, or genuinely isolated) — treat as maximally
			// unproven, not maximally trusted, on the propagation axis.
			propagationSuspicion = 1.0
		}
	}

	// Take the WORSE (higher) of the two independent suspicion signals.
	// This is the crux of defense-in-depth: an attacker must simultaneously
	// defeat local conductance AND network-wide propagation to get a low
	// combined suspicion score — see graph/sybilrank.go for why these two
	// algorithms catch different attack shapes.
	suspicion := conductanceSuspicion
	if propagationSuspicion > suspicion {
		suspicion = propagationSuspicion
	}

	// Combine: history is squashed into 0-1 via a saturating curve (more
	// verified volume matters, but with diminishing returns, so one huge
	// transaction can't instantly buy max trust), then discounted by
	// suspicion, then floored by stake tier — an agent with zero stake
	// caps out at a low ceiling regardless of history, since history
	// itself could theoretically be faked before graph analysis matures
	// enough to catch it. Stake is the hard economic backstop.
	historyComponent := raw / (raw + 10.0) // saturates toward 1.0
	if historyComponent < 0 {
		historyComponent = 0
	}

	tierCeiling := map[stake.Tier]float64{
		stake.TierUnbonded:      0.15,
		stake.TierBasic:         0.55,
		stake.TierTrusted:       0.85,
		stake.TierInstitutional: 1.0,
	}[tier]

	final := historyComponent * (1.0 - suspicion)
	if final > tierCeiling {
		final = tierCeiling
	}

	return TrustScore{
		Agent:                agent,
		StakeTier:            tier,
		StakeAmount:          stakeAmt,
		RawHistoryScore:      raw,
		ConductanceSuspicion: conductanceSuspicion,
		PropagationSuspicion: propagationSuspicion,
		SuspicionPenalty:     suspicion,
		FinalScore:           final,
		SampleSize:           len(events),
	}
}

// BatchScore scores many agents concurrently — useful for a dashboard or a
// periodic network-wide re-scoring sweep.
func (e *Engine) BatchScore(agents []identity.AgentID, workers int) []TrustScore {
	if workers <= 0 {
		workers = 8
	}
	jobs := make(chan identity.AgentID, len(agents))
	results := make(chan TrustScore, len(agents))

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for a := range jobs {
				results <- e.Score(a)
			}
		}()
	}
	for _, a := range agents {
		jobs <- a
	}
	close(jobs)
	go func() { wg.Wait(); close(results) }()

	out := make([]TrustScore, 0, len(agents))
	for r := range results {
		out = append(out, r)
	}
	return out
}
