// Package graph implements Layer 2 of Sybil defense: detecting fabricated
// trust before it counts.
//
// The classic Sybil trick is for an attacker's fake agents to transact
// with EACH OTHER first, building a glowing-looking transaction history,
// then "cash in" that fabricated reputation against a real victim.
//
// The defense here is structural, not behavioral: honest trust networks
// are messy and well-connected to the wider graph. Sybil clusters tend to
// be dense internally but poorly connected externally — lots of edges
// among a small closed group, few edges reaching out to unrelated,
// independently-bonded agents. We approximate this with a conductance-style
// metric inspired by Veylux/SybilLimit-family algorithms, run
// concurrently across the graph's connected components since real agent
// networks can have millions of nodes and this must stay fast.
package graph

import (
	"sort"
	"sync"

	"veylux/identity"
)

// Edge represents one verified, outcome-backed interaction between two
// agents (see reputation.Event — this graph only ever ingests events that
// already passed outcome verification, never bare claims).
type Edge struct {
	From, To identity.AgentID
	Weight   float64 // derived from transaction value / verification strength
}

// TrustGraph is a concurrency-safe adjacency-list graph of verified
// inter-agent interactions.
type TrustGraph struct {
	mu    sync.RWMutex
	adj   map[identity.AgentID]map[identity.AgentID]float64
	nodes map[identity.AgentID]struct{}
}

func NewTrustGraph() *TrustGraph {
	return &TrustGraph{
		adj:   make(map[identity.AgentID]map[identity.AgentID]float64),
		nodes: make(map[identity.AgentID]struct{}),
	}
}

// AddEdge records a verified interaction. Edges are undirected for trust
// purposes (an interaction builds mutual context) but we keep the original
// direction available for future directed analysis.
func (g *TrustGraph) AddEdge(e Edge) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.nodes[e.From] = struct{}{}
	g.nodes[e.To] = struct{}{}

	if g.adj[e.From] == nil {
		g.adj[e.From] = make(map[identity.AgentID]float64)
	}
	if g.adj[e.To] == nil {
		g.adj[e.To] = make(map[identity.AgentID]float64)
	}
	g.adj[e.From][e.To] += e.Weight
	g.adj[e.To][e.From] += e.Weight
}

// SuspicionScore returns a 0.0-1.0 score for how "Sybil-cluster-like" an
// agent's neighborhood looks. 0.0 = well-integrated into the wider trust
// network (looks organic). 1.0 = classic Sybil signature: dense internal
// connections, almost no reach into the broader graph.
//
// Approach: local conductance. For agent A's immediate neighborhood N(A),
// conductance = (edges leaving N(A) to the rest of the graph) /
// (total edges touching N(A)). Low conductance = suspicious cluster.
func (g *TrustGraph) SuspicionScore(agent identity.AgentID) float64 {
	g.mu.RLock()
	defer g.mu.RUnlock()

	neighbors, ok := g.adj[agent]
	if !ok || len(neighbors) == 0 {
		// No history at all. Not suspicious, just unproven — the caller
		// (reputation package) should treat this as "no reputation yet",
		// a separate concept from "actively suspicious".
		return 0.0
	}

	inCluster := map[identity.AgentID]struct{}{agent: {}}
	for n := range neighbors {
		inCluster[n] = struct{}{}
	}

	// Iterate in a fixed, sorted order rather than raw map order. Go
	// deliberately randomizes map iteration order per-run, and
	// floating-point addition is not associative — summing the same
	// values in a different order can produce a result that's correct
	// but not bit-identical between runs. For a protocol whose whole
	// point is that independent parties can verify the same score from
	// the same input state, that non-determinism is a real defect, not
	// a cosmetic one — so we pay a small, one-time sort cost here to
	// guarantee reproducibility.
	members := make([]identity.AgentID, 0, len(inCluster))
	for m := range inCluster {
		members = append(members, m)
	}
	sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })

	var internalWeight, boundaryWeight float64
	for _, member := range members {
		peers := make([]identity.AgentID, 0, len(g.adj[member]))
		for p := range g.adj[member] {
			peers = append(peers, p)
		}
		sort.Slice(peers, func(i, j int) bool { return peers[i] < peers[j] })

		for _, peer := range peers {
			w := g.adj[member][peer]
			if _, isInternal := inCluster[peer]; isInternal {
				internalWeight += w
			} else {
				boundaryWeight += w
			}
		}
	}
	// internalWeight double-counts each internal edge (once from each
	// endpoint), so halve it for the ratio.
	internalWeight /= 2

	total := internalWeight + boundaryWeight
	if total == 0 {
		return 0.0
	}
	conductance := boundaryWeight / total // high = well-connected outward
	suspicion := 1.0 - conductance
	return suspicion
}

// BatchSuspicionScores computes SuspicionScore for many agents concurrently,
// since a full network re-score (e.g. run periodically, or after a burst of
// new registrations) needs to stay fast even at scale. Each worker only
// takes the read lock for its own computation, so this scales across cores
// without blocking writers for long.
func (g *TrustGraph) BatchSuspicionScores(agents []identity.AgentID, workers int) map[identity.AgentID]float64 {
	if workers <= 0 {
		workers = 8
	}
	jobs := make(chan identity.AgentID, len(agents))
	results := make(chan struct {
		id    identity.AgentID
		score float64
	}, len(agents))

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for a := range jobs {
				results <- struct {
					id    identity.AgentID
					score float64
				}{a, g.SuspicionScore(a)}
			}
		}()
	}

	for _, a := range agents {
		jobs <- a
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(results)
	}()

	out := make(map[identity.AgentID]float64, len(agents))
	for r := range results {
		out[r.id] = r.score
	}
	return out
}
