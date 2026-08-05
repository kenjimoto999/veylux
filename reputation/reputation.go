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
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"veylux/attestation"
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

	// rateMu guards recentEvents, used by RecordEventChecked (see below) to
	// implement a write-time cost: a stake-tiered cap on how many events an
	// agent can have recorded against it per rolling 24h window. This is a
	// PARTIAL implementation of the "write-time cost, slashable on dispute"
	// mechanism recommended via external review (see SECURITY_REVIEW.md,
	// "adaptive threshold gaming") — it raises the cost of rapidly
	// generating many fabricated graph edges, but does NOT implement
	// per-event slashing, since that requires the dispute/arbitration layer
	// (Layer 4) that is explicitly out of scope for this reference
	// implementation. Kept separate from the plain RecordEvent used
	// throughout the existing test suite so that scenario-construction code
	// isn't forced to reason about rate limits it isn't testing.
	rateMu       sync.Mutex
	recentEvents map[identity.AgentID][]time.Time

	// epochMu guards the cached, periodically-recomputed tier-ceiling
	// jitter (see currentTierCeilings) — one of two mechanisms added in
	// response to external review's "adaptive threshold gaming" critique
	// (see SECURITY_REVIEW.md section 5b). This does NOT claim to solve
	// that problem — see currentTierCeilings' doc comment for the honest
	// scope of what it actually does.
	epochMu        sync.Mutex
	epochComputed  bool
	cachedEpoch    int64
	cachedCeilings map[stake.Tier]float64
}

// baseTierCeilings are the UNJITTERED starting points for each tier's
// maximum trust score. These exact numbers are published in this open,
// MIT-licensed repository — which is precisely the fact that motivates
// jittering them (see currentTierCeilings below) rather than using them
// as literal, static bright lines an attacker can compute against once
// and target forever.
var baseTierCeilings = map[stake.Tier]float64{
	stake.TierUnbonded:      0.15,
	stake.TierBasic:         0.55,
	stake.TierTrusted:       0.85,
	stake.TierInstitutional: 1.0,
}

// EpochDuration is how often tier-ceiling jitter is recomputed.
const EpochDuration = 6 * time.Hour

// CeilingJitterRange is the disclosed maximum fractional perturbation
// applied to each base ceiling per epoch (e.g. 0.10 = ceilings can shift
// by up to ±10% of their base value). Disclosing the RANGE openly, while
// making the exact per-epoch value unpredictable in advance, is a
// deliberate design choice — this is not "security through obscurity" of
// the whole mechanism, only of the exact instantaneous parameter.
const CeilingJitterRange = 0.10

// currentTierCeilings returns this epoch's (possibly jittered) tier
// ceilings, recomputing them once per EpochDuration and caching between
// calls to avoid doing aggregate-scan work on every single Score() call.
//
// WHY THIS EXISTS — response to external review's "adaptive threshold
// gaming" critique (SECURITY_REVIEW.md section 5b): since this scoring
// logic is open-source, an attacker can read baseTierCeilings above and
// construct a topology/stake position engineered to land exactly at a
// known ceiling. Jittering the ceiling by an unpredictable (to an outside
// observer, in advance) amount each epoch means a topology tuned against
// today's exact ceiling may miss tomorrow's, which raises the cost of
// adaptation from "compute once" to "continuously re-optimize against a
// moving target."
//
// HOW THE JITTER IS SEEDED, AND THE HONEST LIMIT OF THIS APPROACH: the
// per-epoch seed is derived from (epoch number, total staked capital,
// total recorded event count) — values that depend on aggregate network
// state, not just a fixed public formula. This is NOT a cryptographically
// secure source of unpredictability: a sufficiently large attacker who
// contributes a significant share of total stake or event volume could
// partially influence or estimate the seed. A production deployment
// wanting a hard, formal unpredictability guarantee should source epoch
// randomness from an external beacon (e.g. drand, or a blockchain's own
// randomness) instead — not implemented here, since this reference
// implementation has no blockchain dependency. This mechanism should be
// understood as raising the cost of static, one-time threshold
// optimization, NOT as eliminating adaptive threshold gaming as a
// category — see SECURITY_REVIEW.md for that fuller, honest framing.
func (e *Engine) currentTierCeilings() map[stake.Tier]float64 {
	epoch := time.Now().UTC().Unix() / int64(EpochDuration.Seconds())

	e.epochMu.Lock()
	defer e.epochMu.Unlock()
	if e.epochComputed && e.cachedEpoch == epoch {
		return e.cachedCeilings
	}

	totalStaked := e.stakes.TotalStaked()

	e.mu.RLock()
	var totalEvents uint64
	for _, r := range e.history {
		totalEvents += uint64(len(r.events))
	}
	e.mu.RUnlock()

	seedInput := make([]byte, 24)
	binary.BigEndian.PutUint64(seedInput[0:8], uint64(epoch))
	binary.BigEndian.PutUint64(seedInput[8:16], totalStaked)
	binary.BigEndian.PutUint64(seedInput[16:24], totalEvents)
	digest := sha256.Sum256(seedInput)

	// Map the first 8 bytes of the digest to a jitter fraction in
	// [-CeilingJitterRange, +CeilingJitterRange].
	rawUint := binary.BigEndian.Uint64(digest[0:8])
	normalized := float64(rawUint) / float64(math.MaxUint64) // in [0,1]
	jitter := (normalized*2 - 1) * CeilingJitterRange         // in [-range, +range]

	ceilings := make(map[stake.Tier]float64, len(baseTierCeilings))
	for tier, base := range baseTierCeilings {
		adjusted := base * (1 + jitter)
		if adjusted > 1.0 {
			adjusted = 1.0
		}
		if adjusted < 0 {
			adjusted = 0
		}
		ceilings[tier] = adjusted
	}

	e.cachedEpoch = epoch
	e.cachedCeilings = ceilings
	e.epochComputed = true
	return ceilings
}

// EventsPerDayForTier returns how many events may be recorded against an
// agent per rolling 24-hour window, based on its current stake tier. These
// numbers are a starting point for discussion, not values derived from a
// formal analysis — a real deployment should tune them against actual
// observed honest-agent transaction volume.
func EventsPerDayForTier(tier stake.Tier) int {
	switch tier {
	case stake.TierInstitutional:
		return 2000
	case stake.TierTrusted:
		return 200
	case stake.TierBasic:
		return 20
	default: // TierUnbonded
		return 5
	}
}

// ErrRateLimited is returned by RecordEventChecked when an agent has
// exceeded its stake-tiered event-submission rate for the current window.
var ErrRateLimited = errors.New("event rate limit exceeded for this agent's current stake tier")

func NewEngine(stakes *stake.Ledger, trust *graph.TrustGraph) *Engine {
	return &Engine{
		history:      make(map[identity.AgentID]*record),
		stakes:       stakes,
		trust:        trust,
		recentEvents: make(map[identity.AgentID][]time.Time),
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

// RecordEventChecked is RecordEvent plus a stake-tiered write-time rate
// limit (see EventsPerDayForTier). This is the entry point the production
// HTTP API uses (see api/server.go); RecordEvent itself remains available,
// unrate-limited, for constructing test scenarios that aren't specifically
// exercising the rate limiter.
//
// WHAT THIS DOES AND DOES NOT SOLVE: this raises the marginal cost of an
// attacker rapidly generating many fabricated graph edges from a single
// identity — they must either wait out the window or acquire enough stake
// to reach a higher tier's cap, both of which cost something. It does NOT
// implement per-event slashing on dispute (that needs Layer 4 arbitration,
// which doesn't exist yet), and it does NOT stop an attacker from simply
// using MORE identities in parallel, each under its own cap — that attack
// shape is instead the job of the seed-weighting and graph-structural
// defenses elsewhere in this package and the graph package. Write-time
// cost and structural detection are meant to compose, per the external
// review that prompted this method's addition — neither is a complete
// answer alone.
func (e *Engine) RecordEventChecked(agent identity.AgentID, ev Event) error {
	_, tier, err := e.stakes.EffectiveStake(agent)
	if err != nil {
		tier = stake.TierUnbonded
	}
	limit := EventsPerDayForTier(tier)

	now := time.Now().UTC()
	cutoff := now.Add(-24 * time.Hour)

	e.rateMu.Lock()
	times := e.recentEvents[agent]
	// Prune anything outside the rolling window before checking the count,
	// so the limit is a true "per rolling 24h" cap, not a lifetime cap.
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		e.recentEvents[agent] = kept
		e.rateMu.Unlock()
		return fmt.Errorf("%w: agent has recorded %d events in the last 24h, tier limit is %d",
			ErrRateLimited, len(kept), limit)
	}
	kept = append(kept, now)
	e.recentEvents[agent] = kept
	e.rateMu.Unlock()

	e.RecordEvent(agent, ev)
	return nil
}

// InvalidateEvent retroactively marks a specific, previously-recorded
// event as fraudulent (flips Positive to false), so it actively hurts the
// accused agent's decayed history score going forward rather than merely
// stopping counting toward it. Intended to be called by dispute-
// resolution code (see the dispute package) after a Verdict of
// VerdictFraudulent — this is the piece that makes "slashable on dispute"
// actually affect REPUTATION, not just the agent's stake balance (see
// stake.Ledger.Slash for the separate capital consequence).
//
// Matches on the (agent, counterparty, timestamp) tuple, since events
// don't currently carry an explicit ID — see dispute.EventRef. If more
// than one event happens to share all three fields exactly (edge case:
// two identical-timestamp interactions between the same pair), ALL
// matching events are invalidated, which is deliberately conservative
// (better to over-invalidate a rare exact-timestamp collision than under-
// invalidate a genuine fraud). Returns how many events were invalidated;
// zero means no matching event was found.
func (e *Engine) InvalidateEvent(agent, counterparty identity.AgentID, timestamp time.Time) int {
	e.mu.Lock()
	defer e.mu.Unlock()

	r, ok := e.history[agent]
	if !ok {
		return 0
	}
	count := 0
	for i := range r.events {
		ev := &r.events[i]
		if ev.Counterparty == counterparty && ev.Timestamp.Equal(timestamp) && ev.Positive {
			ev.Positive = false
			count++
		}
	}
	return count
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
	TierCeilingApplied   float64 // this epoch's (possibly jittered) ceiling for StakeTier — see currentTierCeilings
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

	tierCeiling := e.currentTierCeilings()[tier]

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
		TierCeilingApplied:   tierCeiling,
		SampleSize:           len(events),
	}
}

// ===========================================================================
// Signal export — see SIGNAL_FORMAT.md
//
// External review (GitHub issue erc-8004/erc-8004-contracts#92) suggested
// that what's actually durable here isn't Veylux's specific scoring
// algorithm — detection heuristics will keep needing to evolve as
// attackers adapt to whatever's published — but a STABLE DATA FORMAT that
// lets different scoring approaches (this one, wallet-age/clustering
// heuristics, a future write-time-cost-only scorer, etc.) all consume the
// same underlying signals and interoperate. This section is that: the raw
// stake commitments and verified-event graph, exported plain, with no
// scoring logic applied. Anyone can compute their own score from this
// export using their own algorithm.
// ===========================================================================

// StakeCommitment is one agent's raw, exported stake position.
type StakeCommitment struct {
	Agent           identity.AgentID `json:"agent_id"`
	EffectiveStake  uint64           `json:"effective_stake"`
	Tier            string           `json:"tier"`
	SeedWeight      float64          `json:"seed_weight"` // convex-transformed, see stake.SeedWeight
}

// VerifiedEventRecord is one raw, exported verified event — a single edge
// in the underlying trust graph, with no decay or scoring applied.
type VerifiedEventRecord struct {
	Agent        identity.AgentID `json:"agent_id"`
	Counterparty identity.AgentID `json:"counterparty_id"`
	Value        float64          `json:"value"`
	Timestamp    time.Time        `json:"timestamp"`
	Positive     bool             `json:"positive"`
}

// SignalExport is the full standardized export: raw signals only, no
// scoring. See SIGNAL_FORMAT.md for the versioning policy and the
// rationale for keeping this separate from any particular scoring
// algorithm.
type SignalExport struct {
	FormatVersion    string                `json:"format_version"`
	GeneratedAt      time.Time             `json:"generated_at"`
	StakeCommitments []StakeCommitment     `json:"stake_commitments"`
	VerifiedEvents   []VerifiedEventRecord `json:"verified_events"`

	// Attestations carries third-party attestation envelopes (e.g.
	// proof-of-personhood, per-action approval receipts) submitted about
	// agents. VEYLUX NEVER READS THE PAYLOADS and never uses these in
	// scoring — see the attestation package's doc comment for why this is
	// a deliberate design choice rather than an unfinished feature.
	// Consumers who wish to use these must independently decide which
	// schemes and issuers they trust, and parse the payloads themselves.
	Attestations []attestation.Envelope `json:"attestations"`
}

// SignalFormatVersion follows independent semantic versioning from
// ProtocolVersion (see version.go) — the export FORMAT can stay stable
// across scoring-algorithm changes, which is the whole point of
// separating them.
const SignalFormatVersion = "1.1.0"

// ExportSignals produces the full standardized signal export: every
// staked agent's raw stake commitment, every verified event across the
// whole engine, and any submitted attestations — with zero scoring
// applied. Intended for external tools (a different scorer, an auditor, a
// dashboard) to consume the same underlying data this engine uses
// internally, without depending on Veylux's specific algorithm.
//
// NOTE ON THE attestations PARAMETER: the attestation store is passed in
// here rather than held as a field on Engine, deliberately. Because the
// Engine never holds a reference to it, no scoring code path in this
// package CAN read attestations even by accident — the "Veylux never acts
// on attestations" guarantee is enforced by structure, not just by
// discipline. Pass nil if you have no attestation store; the export
// simply omits them.
func (e *Engine) ExportSignals(attestations *attestation.Store) SignalExport {
	bonds := e.stakes.AllBonds()
	commitments := make([]StakeCommitment, 0, len(bonds))
	for _, b := range bonds {
		net := b.Amount - b.Slashed
		_, tier, _ := e.stakes.EffectiveStake(b.Agent)
		commitments = append(commitments, StakeCommitment{
			Agent:          b.Agent,
			EffectiveStake: net,
			Tier:           tierName(tier),
			SeedWeight:     stake.SeedWeight(net),
		})
	}

	e.mu.RLock()
	var events []VerifiedEventRecord
	for agent, r := range e.history {
		for _, ev := range r.events {
			events = append(events, VerifiedEventRecord{
				Agent:        agent,
				Counterparty: ev.Counterparty,
				Value:        ev.Value,
				Timestamp:    ev.Timestamp,
				Positive:     ev.Positive,
			})
		}
	}
	e.mu.RUnlock()

	var envelopes []attestation.Envelope
	if attestations != nil {
		envelopes = attestations.All()
	}

	return SignalExport{
		FormatVersion:    SignalFormatVersion,
		GeneratedAt:      time.Now().UTC(),
		StakeCommitments: commitments,
		VerifiedEvents:   events,
		Attestations:     envelopes,
	}
}

func tierName(t stake.Tier) string {
	switch t {
	case stake.TierBasic:
		return "basic"
	case stake.TierTrusted:
		return "trusted"
	case stake.TierInstitutional:
		return "institutional"
	default:
		return "unbonded"
	}
}

// BoundaryClusterEpsilon is how close (in absolute FinalScore terms) an
// agent must sit to its tier's ceiling to count as "clustered at the
// boundary" for DetectBoundaryClustering.
const BoundaryClusterEpsilon = 0.02

// BoundaryClusterSuspicionThreshold is the fraction of a tier's scored
// population that must be clustered at the boundary before that
// clustering itself is treated as a suspicious signal. Organic, honest
// variation across many independent agents should not produce a sharp
// pile-up at one exact numeric boundary — real diversity spreads out. A
// pile-up close to a known threshold is itself a tell that agents may
// have been engineered (individually or by a common operator) to land
// just under a cutoff, which is a different, second-order signal from
// anything conductance or propagation catch directly.
const BoundaryClusterSuspicionThreshold = 0.30

// DetectBoundaryClustering is the second mechanism added in response to
// external review's "adaptive threshold gaming" critique. It does not
// look at any single agent in isolation — it looks at the SHAPE of the
// whole scored population per tier, checking whether an unusually large
// fraction sit suspiciously close to their tier's ceiling (see
// BoundaryClusterEpsilon), which is not something a genuinely diverse,
// organic population of agents would naturally produce.
//
// HONEST LIMIT: an attacker aware of this specific detector could try to
// evade it by deliberately scattering their fabricated agents' scores
// rather than clustering them at the ceiling — this is, again, an arms
// race, not a closed problem. This function makes ONE specific evasion
// pattern (many agents tuned to land just under a cutoff) detectable; it
// does not make evasion in general impossible. Flagged agents here are
// marked for additional scrutiny (e.g. priority for manual dispute
// review), not automatically penalized further in this reference
// implementation — a production deployment might choose to apply an
// additional suspicion penalty to flagged agents, but doing so
// automatically would itself become a new target to game, which is why
// this reference implementation stops at flagging rather than acting.
func DetectBoundaryClustering(scores []TrustScore) map[identity.AgentID]bool {
	byTier := make(map[stake.Tier][]TrustScore)
	for _, s := range scores {
		byTier[s.StakeTier] = append(byTier[s.StakeTier], s)
	}

	flagged := make(map[identity.AgentID]bool)
	for _, group := range byTier {
		if len(group) == 0 {
			continue
		}
		var clustered []identity.AgentID
		for _, s := range group {
			if s.TierCeilingApplied-s.FinalScore <= BoundaryClusterEpsilon && s.TierCeilingApplied-s.FinalScore >= 0 {
				clustered = append(clustered, s.Agent)
			}
		}
		fraction := float64(len(clustered)) / float64(len(group))
		if fraction >= BoundaryClusterSuspicionThreshold {
			for _, id := range clustered {
				flagged[id] = true
			}
		}
	}
	return flagged
}

// BatchScoreWithClusterDetection runs BatchScore, then applies
// DetectBoundaryClustering across the results, returning both the scores
// and the set of agents flagged for the boundary-clustering pattern.
// Convenience wrapper — see DetectBoundaryClustering's doc comment for
// what "flagged" does and doesn't mean here.
func (e *Engine) BatchScoreWithClusterDetection(agents []identity.AgentID, workers int) ([]TrustScore, map[identity.AgentID]bool) {
	scores := e.BatchScore(agents, workers)
	flagged := DetectBoundaryClustering(scores)
	return scores, flagged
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
