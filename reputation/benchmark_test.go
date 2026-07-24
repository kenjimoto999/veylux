package reputation_test

import (
	"fmt"
	"math/rand"
	"testing"
	"time"

	"veylux/graph"
	"veylux/identity"
	"veylux/reputation"
	"veylux/stake"
)

// buildSyntheticNetwork constructs a graph of `n` agents with roughly
// `avgDegree` random edges each, used to benchmark performance at a scale
// closer to a real deployment than the small, hand-constructed correctness
// tests elsewhere in this package.
func buildSyntheticNetwork(n, avgDegree int) (*stake.Ledger, *graph.TrustGraph, *reputation.Engine, []identity.AgentID) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)
	now := time.Now().UTC()

	agents := make([]identity.AgentID, n)
	for i := range agents {
		agents[i] = identity.AgentID(fmt.Sprintf("agent-%d", i))
		stakes.Deposit(agents[i], stake.MinimumBond, "")
	}

	rng := rand.New(rand.NewSource(42)) // deterministic for reproducible benchmarks
	for i, a := range agents {
		for k := 0; k < avgDegree; k++ {
			j := rng.Intn(n)
			if j == i {
				continue
			}
			engine.RecordEvent(a, reputation.Event{
				Counterparty: agents[j],
				Value:        rng.Float64() * 5,
				Timestamp:    now.Add(-time.Duration(rng.Intn(72)) * time.Hour),
				Positive:     rng.Float64() > 0.05, // ~5% disputed outcomes
			})
		}
	}
	return stakes, trust, engine, agents
}

// BenchmarkBatchScore measures throughput of scoring the whole network
// concurrently — this is the operation that must stay fast for the
// concurrency design (worker-pool fan-out over goroutines) to be worth
// anything in practice, not just correct in principle.
//
// Run with: go test ./reputation/... -bench=BenchmarkBatchScore -benchtime=3x
func BenchmarkBatchScore(b *testing.B) {
	const n = 5000
	_, _, engine, agents := buildSyntheticNetwork(n, 12)
	engine.RefreshTrustPropagation(0) // 0 = default worker count

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = engine.BatchScore(agents, 0)
	}
}

// BenchmarkPropagateTrust measures the cost of the more expensive
// operation — full network power iteration — in isolation, since this is
// the piece explicitly NOT run per-request (see api/server.go's
// background refresh loop) precisely because it's heavier than per-agent
// scoring.
func BenchmarkPropagateTrust(b *testing.B) {
	const n = 5000
	stakes, trust, _, _ := buildSyntheticNetwork(n, 12)
	seeds := graph.SeedSet(stakes.Seeds())

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = trust.PropagateTrust(seeds, 0, 0)
	}
}

// TestBatchScoreConcurrencyScales is a correctness+smoke test (not a
// strict performance assertion, since CI hardware varies) that a larger
// worker count doesn't change the RESULT, only the wall-clock time — i.e.
// verifying there's no data race or worker-count-dependent bug in the
// concurrent path. Run with -race to make this test actually meaningful:
//
//	go test ./reputation/... -run TestBatchScoreConcurrencyScales -race
func TestBatchScoreConcurrencyScales(t *testing.T) {
	_, _, engine, agents := buildSyntheticNetwork(500, 8)
	engine.RefreshTrustPropagation(4)

	serial := engine.BatchScore(agents, 1)
	parallel := engine.BatchScore(agents, 16)

	toMap := func(scores []reputation.TrustScore) map[identity.AgentID]float64 {
		m := make(map[identity.AgentID]float64, len(scores))
		for _, s := range scores {
			m[s.Agent] = s.FinalScore
		}
		return m
	}
	serialMap, parallelMap := toMap(serial), toMap(parallel)

	if len(serialMap) != len(parallelMap) {
		t.Fatalf("result count mismatch: serial=%d parallel=%d", len(serialMap), len(parallelMap))
	}
	for agent, sv := range serialMap {
		pv, ok := parallelMap[agent]
		if !ok {
			t.Fatalf("agent %s missing from parallel result set", agent)
		}
		// Epsilon, not exact equality — and NOT machine-epsilon-tight
		// either. reputation.Score() calls time.Now() on every invocation
		// and trust decays continuously (see halfLife in reputation.go),
		// so two calls to Score() for the same agent, made even a few
		// milliseconds apart in real wall-clock time, WILL legitimately
		// produce slightly different values — that's the decay mechanism
		// working correctly, not a bug. For a 90-day half-life, a few
		// milliseconds of elapsed time between the serial and parallel
		// BatchScore calls in this test predicts a difference on the
		// order of 1e-9 to 1e-8, purely from decay math (verified against
		// real measurements during development — see project history).
		// epsilon is set well above that expected timing-induced drift,
		// so it still catches a GENUINE bug (a real race or wrong logic
		// produces differences many orders of magnitude larger than
		// decay-over-milliseconds ever would).
		const epsilon = 1e-6
		diff := sv - pv
		if diff < 0 {
			diff = -diff
		}
		if diff > epsilon {
			t.Fatalf("worker-count-dependent result for %s: serial=%.9f parallel=%.9f (diff=%.2e > epsilon=%.2e) — "+
				"this is larger than expected time-decay drift between calls, likely a genuine bug",
				agent, sv, pv, diff, epsilon)
		}
	}
}
