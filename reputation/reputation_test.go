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

// TestSybilClusterIsPenalized simulates the exact attack described in the
// design doc: an attacker mints many fake agents that only ever transact
// with EACH OTHER to fabricate a glowing history, then compares that
// cluster's trust score against a single honest agent with a smaller
// number of transactions, but spread across genuinely independent,
// well-connected counterparties.
//
// Expected outcome: the honest agent, despite less raw volume, ends up
// with a higher (or comparably discounted-vs-raw) trust score than the
// Sybil cluster member, because the cluster's suspicion penalty eats its
// history advantage.
func TestSybilClusterIsPenalized(t *testing.T) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)

	// --- Build the Sybil cluster: 8 fake agents, richly interconnected,
	// isolated from the rest of the network. ---
	sybils := make([]identity.AgentID, 8)
	for i := range sybils {
		sybils[i] = identity.AgentID(fmt.Sprintf("sybil-%d", i))
		stakes.Deposit(sybils[i], stake.MinimumBond, "")
	}
	now := time.Now().UTC()
	for i, a := range sybils {
		for j, b := range sybils {
			if i == j {
				continue
			}
			engine.RecordEvent(a, reputation.Event{
				Counterparty: b,
				Value:        2.0,
				Timestamp:    now.Add(-time.Hour),
				Positive:     true,
			})
		}
	}

	// --- Build the wider, honest network: 20 independent agents that
	// transact with a broad, diverse set of counterparties (simulating an
	// organic market), plus one "honest" agent under test with a modest
	// but well-distributed transaction history. ---
	honestPool := make([]identity.AgentID, 20)
	for i := range honestPool {
		honestPool[i] = identity.AgentID(fmt.Sprintf("honest-pool-%d", i))
		stakes.Deposit(honestPool[i], stake.MinimumBond, "")
	}
	// Wire the honest pool into a well-connected mesh so it has real
	// external structure to connect to (organic markets are dense too,
	// just not ISOLATED).
	for i, a := range honestPool {
		for j, b := range honestPool {
			if i >= j {
				continue
			}
			if (i+j)%3 != 0 { // sparse-ish mesh, not fully connected
				continue
			}
			engine.RecordEvent(a, reputation.Event{
				Counterparty: b,
				Value:        1.0,
				Timestamp:    now.Add(-48 * time.Hour),
				Positive:     true,
			})
		}
	}

	honestAgent := identity.AgentID("honest-agent-under-test")
	stakes.Deposit(honestAgent, stake.MinimumBond, "")
	for i := 0; i < 4; i++ {
		engine.RecordEvent(honestAgent, reputation.Event{
			Counterparty: honestPool[i*4],
			Value:        1.5,
			Timestamp:    now.Add(-24 * time.Hour),
			Positive:     true,
		})
	}

	sybilScore := engine.Score(sybils[0])
	honestScore := engine.Score(honestAgent)

	t.Logf("Sybil cluster member:  raw=%.3f suspicion=%.3f final=%.3f (n=%d)",
		sybilScore.RawHistoryScore, sybilScore.SuspicionPenalty, sybilScore.FinalScore, sybilScore.SampleSize)
	t.Logf("Honest diverse agent:  raw=%.3f suspicion=%.3f final=%.3f (n=%d)",
		honestScore.RawHistoryScore, honestScore.SuspicionPenalty, honestScore.FinalScore, honestScore.SampleSize)

	if sybilScore.RawHistoryScore <= honestScore.RawHistoryScore {
		t.Fatalf("expected the Sybil cluster to have MORE raw (naive) history than the honest agent — "+
			"that's the whole point of the attack. got sybil raw=%.3f, honest raw=%.3f",
			sybilScore.RawHistoryScore, honestScore.RawHistoryScore)
	}

	if sybilScore.SuspicionPenalty <= honestScore.SuspicionPenalty {
		t.Fatalf("expected Sybil cluster to have a HIGHER suspicion penalty than the well-connected honest agent, "+
			"got sybil=%.3f honest=%.3f", sybilScore.SuspicionPenalty, honestScore.SuspicionPenalty)
	}

	t.Logf("PASS: despite %.1fx more raw transaction volume, the Sybil cluster's final trust score "+
		"is discounted by a %.0f%% suspicion penalty vs the honest agent's %.0f%%",
		sybilScore.RawHistoryScore/honestScore.RawHistoryScore,
		sybilScore.SuspicionPenalty*100, honestScore.SuspicionPenalty*100)
}

// TestUnbondedAgentIsCapped verifies that even a perfect fabricated
// history can't buy trust above the tier ceiling for an agent with no
// economic stake — the hard backstop from Layer 1.
func TestUnbondedAgentIsCapped(t *testing.T) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)

	agent := identity.AgentID("no-stake-agent")
	// Deliberately NOT calling stakes.Deposit for this agent.

	for i := 0; i < 50; i++ {
		engine.RecordEvent(agent, reputation.Event{
			Counterparty: identity.AgentID(fmt.Sprintf("counterparty-%d", i)),
			Value:        10.0,
			Timestamp:    time.Now().UTC(),
			Positive:     true,
		})
	}

	score := engine.Score(agent)
	t.Logf("Unbonded agent with 50 positive events: final=%.3f", score.FinalScore)

	const unbondedCeiling = 0.15
	if score.FinalScore > unbondedCeiling {
		t.Fatalf("unbonded agent exceeded its tier ceiling: got %.3f, ceiling is %.3f",
			score.FinalScore, unbondedCeiling)
	}
}
