// Package graph (this file) implements a second, independent Sybil defense
// algorithm: trust propagation via power iteration, in the style of
// SybilRank (Cao et al., NSDI 2012). It exists specifically to close a
// known weakness in the local-conductance heuristic in graph.go.
//
// THE GAP THIS CLOSES — the "bridge attack":
//
// Local conductance (SuspicionScore in graph.go) looks only at an agent's
// IMMEDIATE neighborhood. An attacker who knows this can defeat it cheaply:
// build the same dense Sybil cluster as before, but add just ONE or TWO
// extra edges connecting the cluster to well-connected honest agents. That
// small number of "bridge" edges can be enough to push boundary-weight
// above the threshold that made the cluster look suspicious, even though
// the cluster is still fake — local conductance can't see past one hop.
//
// SybilRank-style propagation defends against this because it doesn't
// stop at one hop: trust is propagated outward from a small set of
// well-staked "seed" agents, spreading across MANY short paths, for a
// bounded number of steps proportional to log(network size) — enough
// hops to reflect real community structure, but few enough that trust
// still can't "leak" far past a narrow bridge into an otherwise isolated
// cluster. A cluster connected to the honest network by only 1-2 edges
// receives only a thin trickle of propagated trust through that bottleneck,
// however densely connected it is internally — exactly the case local
// conductance misses.
//
// The two algorithms are deliberately kept independent (see
// reputation.Engine, which combines both). An attacker who tunes an attack
// to defeat one is unlikely to simultaneously defeat the other without a
// much larger, much more expensive restructuring of their whole Sybil
// cluster's connectivity.
package graph

import (
	"math"
	"sort"
	"sync"

	"veylux/identity"
)

// SeedSet maps an agent to its seed trust weight — in practice this should
// be derived from stake amount (see stake.Ledger), since seed trust must
// itself be something costly to fake. An attacker who could cheaply mint
// seed-worthy agents would defeat this defense at its root.
type SeedSet map[identity.AgentID]float64

// PropagateTrust runs concurrent power iteration over the trust graph,
// starting from `seeds` and spreading trust along verified-interaction
// edges for `iterations` steps. Returns a normalized rank per agent in
// [0.0, 1.0], where higher = more reachable, via many independent paths,
// from the trusted seed set.
//
// Recommended `iterations`: ceil(log2(N)) where N is network size — this
// matches SybilRank's guidance that early-terminated random walks of
// roughly this length are long enough to mix within honest communities
// but short enough that they don't leak meaningfully across narrow,
// low-degree bridges into Sybil regions.
func (g *TrustGraph) PropagateTrust(seeds SeedSet, iterations int, workers int) map[identity.AgentID]float64 {
	g.mu.RLock()
	// Snapshot the graph structure under the read lock, then release it —
	// power iteration can then run against the immutable snapshot without
	// holding the lock for the whole (potentially expensive) computation,
	// so writers (new events arriving) aren't blocked during a re-score.
	nodes := make([]identity.AgentID, 0, len(g.nodes))
	for n := range g.nodes {
		nodes = append(nodes, n)
	}
	adjSnapshot := make(map[identity.AgentID]map[identity.AgentID]float64, len(g.adj))
	degree := make(map[identity.AgentID]float64, len(g.adj))
	for n, neighbors := range g.adj {
		cp := make(map[identity.AgentID]float64, len(neighbors))
		var deg float64
		for peer, w := range neighbors {
			cp[peer] = w
			deg += w
		}
		adjSnapshot[n] = cp
		degree[n] = deg
	}
	g.mu.RUnlock()

	if iterations <= 0 {
		iterations = defaultIterations(len(nodes))
	}
	if workers <= 0 {
		workers = 8
	}

	// Normalize seed weights to sum to 1.0 so total trust mass in the
	// system is conserved across iterations regardless of how many seeds
	// were supplied or their raw stake magnitudes.
	var seedTotal float64
	for _, w := range seeds {
		seedTotal += w
	}
	trust := make(map[identity.AgentID]float64, len(nodes))
	for _, n := range nodes {
		trust[n] = 0
	}
	if seedTotal > 0 {
		for id, w := range seeds {
			if _, exists := trust[id]; exists {
				trust[id] = w / seedTotal
			}
		}
	}

	for step := 0; step < iterations; step++ {
		trust = propagateOneStep(nodes, adjSnapshot, degree, trust, workers)
	}

	// SybilRank's key normalization: divide each node's accumulated trust
	// by its own degree. Without this, a Sybil node could artificially
	// inflate its raw trust simply by hoarding many low-value internal
	// edges; dividing by degree yields a per-edge "trust density" that is
	// what actually distinguishes honest from Sybil regions.
	ranked := make(map[identity.AgentID]float64, len(nodes))
	var maxRank float64
	for _, n := range nodes {
		d := degree[n]
		r := 0.0
		if d > 0 {
			r = trust[n] / d
		}
		ranked[n] = r
		if r > maxRank {
			maxRank = r
		}
	}
	if maxRank > 0 {
		for n := range ranked {
			ranked[n] /= maxRank
		}
	}
	return ranked
}

// propagateOneStep computes trust_{t+1}(v) = sum over neighbors u of
// trust_t(u) * weight(u,v) / degree(u) — i.e. each node distributes its
// current trust proportionally across its edges. Parallelized per-node
// since each node's new value only reads the PREVIOUS step's trust map
// (never mutates it), making this embarrassingly parallel.
func propagateOneStep(
	nodes []identity.AgentID,
	adj map[identity.AgentID]map[identity.AgentID]float64,
	degree map[identity.AgentID]float64,
	prev map[identity.AgentID]float64,
	workers int,
) map[identity.AgentID]float64 {
	next := make(map[identity.AgentID]float64, len(nodes))
	var mu sync.Mutex // guards `next` map writes only; reads of `prev`/`adj` need no lock (immutable this step)

	jobs := make(chan identity.AgentID, len(nodes))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for v := range jobs {
				// Sort neighbor keys before summing — same reproducibility
				// fix as graph.SuspicionScore (see graph.go): Go map
				// iteration order is randomized per-run, and floating-point
				// addition is not associative, so an unsorted sum can
				// produce a technically-correct but non-reproducible
				// result. For a trust protocol, "two independent parties
				// computing the same score from the same state get
				// bit-identical results" is a real property worth paying
				// a small sort cost for, not just a nice-to-have.
				neighbors := make([]identity.AgentID, 0, len(adj[v]))
				for u := range adj[v] {
					neighbors = append(neighbors, u)
				}
				sort.Slice(neighbors, func(i, j int) bool { return neighbors[i] < neighbors[j] })

				var incoming float64
				for _, u := range neighbors {
					weight := adj[v][u]
					du := degree[u]
					if du == 0 {
						continue
					}
					incoming += prev[u] * weight / du
				}
				mu.Lock()
				next[v] = incoming
				mu.Unlock()
			}
		}()
	}
	for _, n := range nodes {
		jobs <- n
	}
	close(jobs)
	wg.Wait()
	return next
}

func defaultIterations(n int) int {
	if n <= 1 {
		return 1
	}
	it := int(math.Ceil(math.Log2(float64(n))))
	if it < 1 {
		it = 1
	}
	return it
}
