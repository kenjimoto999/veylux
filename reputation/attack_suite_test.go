package reputation_test

import (
	"fmt"
	"testing"
	"time"

	"veylux/graph"
	"veylux/identity"
	"veylux/reputation"
	"veylux/stake"
)

// TestWhitewashingAttack simulates a DIFFERENT attack than the bridge
// attack tested earlier: an agent behaves badly, gets caught and slashed,
// then tries to escape the damage by abandoning that identity and minting
// a brand new one (identities are free to create — see identity.go).
//
// This tests something the earlier tests didn't: does the SYSTEM AS A
// WHOLE make abandoning a punished identity actually costly, or does
// whitewashing let a bad actor simply shrug off consequences for free?
//
// Expected property: the new identity starts at TierUnbonded (must
// re-stake from zero) and has zero history (must rebuild reputation from
// zero) — so whitewashing forfeits BOTH the slashed stake AND all
// accumulated trust. The attacker is not better off than a first-time
// participant; they're worse off, having lost their original stake.
func TestWhitewashingAttack(t *testing.T) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)
	now := time.Now().UTC()

	// Build a modest honest network so there's real structure to compare
	// against, not just an isolated pair.
	honest := make([]identity.AgentID, 8)
	for i := range honest {
		honest[i] = identity.AgentID(fmt.Sprintf("hw-honest-%d", i))
		stakes.Deposit(honest[i], stake.MinimumBond*3, "")
	}
	for i, a := range honest {
		for j, b := range honest {
			if i >= j {
				continue
			}
			engine.RecordEvent(a, reputation.Event{
				Counterparty: b, Value: 1.0, Timestamp: now.Add(-100 * time.Hour), Positive: true,
			})
		}
	}

	// Original identity: builds real reputation with the honest network,
	// then gets caught doing something bad and slashed.
	original := identity.AgentID("whitewasher-original")
	stakes.Deposit(original, stake.MinimumBond*5, "")
	for i := 0; i < 4; i++ {
		engine.RecordEvent(original, reputation.Event{
			Counterparty: honest[i], Value: 1.0, Timestamp: now.Add(-50 * time.Hour), Positive: true,
		})
	}
	preSlashScore := engine.Score(original)

	slashed, err := stakes.Slash(original, stake.MinimumBond*5)
	if err != nil {
		t.Fatalf("slash failed: %v", err)
	}
	if slashed == 0 {
		t.Fatalf("expected a nonzero slash amount")
	}

	// Now the attacker abandons `original` and mints a fresh identity,
	// re-staking only the MINIMUM bond (attacker is trying to minimize
	// further losses after getting caught once).
	fresh := identity.AgentID("whitewasher-fresh")
	stakes.Deposit(fresh, stake.MinimumBond, "")
	freshScore := engine.Score(fresh)

	t.Logf("Original identity BEFORE being caught: final=%.3f stake_tier=%v",
		preSlashScore.FinalScore, preSlashScore.StakeTier)
	t.Logf("Fresh whitewashed identity AFTER abandoning original: final=%.3f stake_tier=%v sample_size=%d",
		freshScore.FinalScore, freshScore.StakeTier, freshScore.SampleSize)

	// The core property: whitewashing must NOT let the attacker recover
	// anywhere close to their pre-slash trust level for free.
	if freshScore.FinalScore >= preSlashScore.FinalScore {
		t.Fatalf("whitewashing attack succeeded: fresh identity (%.3f) scored as well as or better than "+
			"the original's earned reputation (%.3f) — abandoning a punished identity should NOT be free",
			freshScore.FinalScore, preSlashScore.FinalScore)
	}
	if freshScore.SampleSize != 0 {
		t.Fatalf("fresh identity should start with zero history, got sample_size=%d", freshScore.SampleSize)
	}

	t.Logf("PASS: whitewashing cost the attacker their entire slashed stake (%d units) plus all "+
		"accumulated reputation — the fresh identity has to rebuild from zero, same as any new participant",
		slashed)
}

// TestSlowBurnDormancyAttack simulates an attacker who builds a Sybil
// cluster slowly, specifically to look "established" rather than
// suspiciously new — then goes dormant before attempting to cash in the
// reputation. Tests whether time-decay still limits stale reputation's
// value even for a patient attacker.
func TestSlowBurnDormancyAttack(t *testing.T) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)
	now := time.Now().UTC()

	sybils := make([]identity.AgentID, 8)
	for i := range sybils {
		sybils[i] = identity.AgentID(fmt.Sprintf("slowburn-%d", i))
		stakes.Deposit(sybils[i], stake.MinimumBond, "")
	}
	// Build the ring's internal reputation 200 days ago (well past the
	// 90-day half-life), then go completely dormant — no activity since.
	longAgo := now.Add(-200 * 24 * time.Hour)
	for i, a := range sybils {
		for j, b := range sybils {
			if i == j {
				continue
			}
			engine.RecordEvent(a, reputation.Event{
				Counterparty: b, Value: 3.0, Timestamp: longAgo, Positive: true,
			})
		}
	}
	engine.RefreshTrustPropagation(8)

	dormantScore := engine.Score(sybils[0])
	t.Logf("Dormant Sybil ring member (last activity 200 days ago, ~2.2 half-lives): "+
		"raw_history=%.4f final=%.4f", dormantScore.RawHistoryScore, dormantScore.FinalScore)

	if dormantScore.RawHistoryScore <= 0 {
		t.Fatalf("expected some nonzero decayed history, got %.4f", dormantScore.RawHistoryScore)
	}

	// Compare against an identical ring that stayed active recently, to
	// isolate decay's effect from the structural suspicion penalty (which
	// should be similar for both, since the graph SHAPE is the same).
	activeSybils := make([]identity.AgentID, 8)
	for i := range activeSybils {
		activeSybils[i] = identity.AgentID(fmt.Sprintf("activeburn-%d", i))
		stakes.Deposit(activeSybils[i], stake.MinimumBond, "")
	}
	recently := now.Add(-time.Hour)
	for i, a := range activeSybils {
		for j, b := range activeSybils {
			if i == j {
				continue
			}
			engine.RecordEvent(a, reputation.Event{
				Counterparty: b, Value: 3.0, Timestamp: recently, Positive: true,
			})
		}
	}
	engine.RefreshTrustPropagation(8)
	activeScore := engine.Score(activeSybils[0])

	t.Logf("Structurally identical, RECENTLY active ring member: raw_history=%.4f final=%.4f",
		activeScore.RawHistoryScore, activeScore.FinalScore)

	const expectedDecayFactor = 0.21 // approx 0.5^(200/90)
	const tolerance = 0.05
	ratio := dormantScore.RawHistoryScore / activeScore.RawHistoryScore
	t.Logf("Decay ratio observed: %.4f (expected roughly %.4f +/- %.2f)", ratio, expectedDecayFactor, tolerance)

	if ratio > expectedDecayFactor+tolerance {
		t.Fatalf("dormant ring's history did not decay as much as expected: ratio=%.4f, wanted <= %.4f",
			ratio, expectedDecayFactor+tolerance)
	}
}

// TestRealisticTopologyStillCatchesEmbeddedSybilRing embeds the same kind
// of Sybil cluster used in earlier tests inside a much larger, realistic
// scale-free network (see networkgen_test.go) instead of a small hand-built
// mesh. Real networks have hub nodes with very high degree, which changes
// what "looks structurally unusual" means compared to a small toy graph —
// this is a genuinely harder test than the earlier bridge-attack test.
func TestRealisticTopologyStillCatchesEmbeddedSybilRing(t *testing.T) {
	const networkSize = 300
	stakes, _, engine, agents := buildScaleFreeNetwork(networkSize, 3, 7)
	now := time.Now().UTC()

	sybils := make([]identity.AgentID, 10)
	for i := range sybils {
		sybils[i] = identity.AgentID(fmt.Sprintf("embedded-sybil-%d", i))
		stakes.Deposit(sybils[i], stake.MinimumBond, "")
	}
	for i, a := range sybils {
		for j, b := range sybils {
			if i == j {
				continue
			}
			engine.RecordEvent(a, reputation.Event{
				Counterparty: b, Value: 2.5, Timestamp: now.Add(-time.Hour), Positive: true,
			})
		}
	}
	// One bridge edge into the large realistic network, connecting to an
	// early (and therefore likely high-degree hub) node.
	engine.RecordEvent(sybils[0], reputation.Event{
		Counterparty: agents[0], Value: 5.0, Timestamp: now.Add(-time.Hour), Positive: true,
	})

	engine.RefreshTrustPropagation(16)

	sybilScore := engine.Score(sybils[0])
	honestSample := engine.Score(agents[networkSize/2])

	t.Logf("Sybil ring embedded in %d-node realistic network: suspicion=%.3f final=%.3f",
		networkSize, sybilScore.SuspicionPenalty, sybilScore.FinalScore)
	t.Logf("Genuine agent from the same realistic network: suspicion=%.3f final=%.3f",
		honestSample.SuspicionPenalty, honestSample.FinalScore)

	if sybilScore.SuspicionPenalty <= honestSample.SuspicionPenalty {
		t.Fatalf("embedded Sybil ring was not flagged as more suspicious than a genuine agent in a "+
			"realistic topology: sybil=%.3f, honest=%.3f", sybilScore.SuspicionPenalty, honestSample.SuspicionPenalty)
	}
}

// TestNaiveBaselineComparison quantifies, with an actual number, how much
// Veylux's combined defense reduces a Sybil attacker's score compared to a
// system with NO defenses at all (see baseline.go). This turns "Veylux is
// better than doing nothing" from an assumed claim into a measured one —
// though see the file-level comment in baseline.go for the honest limits
// of this comparison (it's a floor, not a comparison against the more
// sophisticated systems already live in the ERC-8004 ecosystem).
func TestNaiveBaselineComparison(t *testing.T) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)
	now := time.Now().UTC()

	sybils := make([]identity.AgentID, 12)
	for i := range sybils {
		sybils[i] = identity.AgentID(fmt.Sprintf("baseline-sybil-%d", i))
		stakes.Deposit(sybils[i], stake.MinimumBond, "")
	}
	for i, a := range sybils {
		for j, b := range sybils {
			if i == j {
				continue
			}
			engine.RecordEvent(a, reputation.Event{
				Counterparty: b, Value: 4.0, Timestamp: now.Add(-time.Hour), Positive: true,
			})
		}
	}
	engine.RefreshTrustPropagation(8)

	target := sybils[0]
	naive := engine.NaiveScore(target)
	veyluxScore := engine.Score(target)

	// Normalize naive score onto a comparable 0-1-ish scale using the same
	// saturating curve Veylux uses internally, so the comparison is fair
	// rather than comparing raw units to a 0-1 score directly.
	naiveNormalized := naive / (naive + 10.0)

	reduction := 0.0
	if naiveNormalized > 0 {
		reduction = 1.0 - (veyluxScore.FinalScore / naiveNormalized)
	}

	t.Logf("Sybil ring member — naive baseline score (normalized): %.3f", naiveNormalized)
	t.Logf("Sybil ring member — Veylux combined score:               %.3f", veyluxScore.FinalScore)
	t.Logf("Measured reduction from Veylux's defenses: %.1f%%", reduction*100)

	if reduction < 0.5 {
		t.Fatalf("expected Veylux to reduce the Sybil ring's effective score by at least 50%% versus "+
			"the naive baseline, measured reduction was only %.1f%%", reduction*100)
	}
}
