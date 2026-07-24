package reputation_test

import (
	"fmt"
	"math/rand"
	"time"

	"veylux/graph"
	"veylux/identity"
	"veylux/reputation"
	"veylux/stake"
)

// buildScaleFreeNetwork generates a more realistic honest network using
// preferential attachment (the Barabási–Albert model): each new node
// connects to `m` existing nodes, chosen with probability proportional to
// how many connections those nodes already have. This produces a few
// highly-connected "hub" agents and many sparsely-connected ones — the
// same degree distribution seen in real social and transaction networks,
// unlike the uniform-random or hand-built meshes used in earlier tests.
//
// This matters for honest self-assessment: a defense that only works
// against toy-uniform graphs but breaks down on realistic, hub-heavy
// topology would be a real gap worth knowing about before anyone else
// finds it.
func buildScaleFreeNetwork(n, m int, seed int64) (*stake.Ledger, *graph.TrustGraph, *reputation.Engine, []identity.AgentID) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)
	now := time.Now().UTC()
	rng := rand.New(rand.NewSource(seed))

	agents := make([]identity.AgentID, n)
	// degreeList holds one entry per existing EDGE ENDPOINT — sampling
	// uniformly from this list is what implements "probability
	// proportional to current degree" (nodes with more edges appear more
	// times in the list, so they're more likely to be picked).
	var degreeList []int

	for i := 0; i < n; i++ {
		agents[i] = identity.AgentID(fmt.Sprintf("net-%d", i))
		stakes.Deposit(agents[i], stake.MinimumBond, "")

		if i == 0 {
			degreeList = append(degreeList, i)
			continue
		}
		linksToMake := m
		if linksToMake > i {
			linksToMake = i
		}
		targets := make(map[int]bool, linksToMake)
		for len(targets) < linksToMake {
			var target int
			if len(degreeList) == 0 {
				target = rng.Intn(i)
			} else {
				target = degreeList[rng.Intn(len(degreeList))]
			}
			if target == i {
				continue
			}
			targets[target] = true
		}
		for target := range targets {
			engine.RecordEvent(agents[i], reputation.Event{
				Counterparty: agents[target],
				Value:        0.5 + rng.Float64()*2,
				Timestamp:    now.Add(-time.Duration(rng.Intn(24*30)) * time.Hour),
				Positive:     rng.Float64() > 0.03, // ~3% naturally disputed
			})
			degreeList = append(degreeList, i, target)
		}
	}
	return stakes, trust, engine, agents
}
