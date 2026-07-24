// Package reputation (this file) implements a deliberately naive baseline
// scorer — reputation based purely on raw verified transaction count/value,
// with NONE of Veylux's defenses (no stake requirement, no graph analysis,
// no decay). This exists so tests can report a concrete, honest number for
// "how much does Veylux's combined defense actually reduce a Sybil
// attacker's score, compared to doing nothing at all" — a measured
// comparison instead of an assumed one.
//
// This is intentionally simple. It is NOT meant to represent any specific
// competing system in the ERC-8004 ecosystem (EigenTrust-style compute
// layers and reviewer-reputation approaches are considerably more
// sophisticated than this) — it's a floor, not a fair fight. A real
// comparison against those specific systems would require running their
// actual implementations, which is outside what can be done here; see
// SECURITY_REVIEW.md for that limitation stated plainly.
package reputation

import "veylux/identity"

// NaiveScore computes reputation as simply the sum of verified event
// values a given agent has, with no stake requirement, no graph-structure
// analysis, and no time decay. This is the "what if we did nothing"
// baseline.
func (e *Engine) NaiveScore(agent identity.AgentID) float64 {
	e.mu.RLock()
	defer e.mu.RUnlock()

	r, ok := e.history[agent]
	if !ok {
		return 0
	}
	var total float64
	for _, ev := range r.events {
		if ev.Positive {
			total += ev.Value
		} else {
			total -= ev.Value
		}
	}
	if total < 0 {
		total = 0
	}
	return total
}
