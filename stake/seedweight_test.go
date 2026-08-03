package stake_test

import (
	"fmt"
	"testing"

	"veylux/identity"
	"veylux/stake"
)

// TestSeedWeightResistsSplitting directly proves the property that closes
// the seed-dilution gap identified via external review (GitHub issue
// erc-8004/erc-8004-contracts#92): under the OLD linear weighting, an
// attacker splitting capital C across N fake identities contributed
// EXACTLY the same total seed weight as staking C honestly as one
// identity — splitting was free. This test proves the new convex
// weighting makes splitting strictly worse for the attacker, and
// quantifies by how much.
func TestSeedWeightResistsSplitting(t *testing.T) {
	const totalCapital = 100_000_000 // attacker's total available capital

	honest := stake.NewLedger()
	honestAgent := identity.AgentID("honest-single-staker")
	honest.Deposit(honestAgent, totalCapital, "")
	honestSeeds := honest.Seeds()
	honestWeight := honestSeeds[honestAgent]

	splitCounts := []int{1, 5, 20, 100}
	var previousRatio float64 = 1.1 // sentinel > 1.0 so the first comparison always passes

	for _, n := range splitCounts {
		attacker := stake.NewLedger()
		perIdentity := uint64(totalCapital) / uint64(n)
		for i := 0; i < n; i++ {
			id := identity.AgentID(fmt.Sprintf("sybil-%d", i))
			attacker.Deposit(id, perIdentity, "")
		}
		var totalAttackerWeight float64
		for _, w := range attacker.Seeds() {
			totalAttackerWeight += w
		}

		ratio := totalAttackerWeight / honestWeight
		t.Logf("n=%-4d  total seed weight = %.1f  (%.1f%% of honest single-staker weight)",
			n, totalAttackerWeight, ratio*100)

		if n == 1 {
			// Splitting into exactly 1 "split" is just the honest case —
			// ratio should be ~1.0, not meaningfully less.
			if ratio < 0.99 || ratio > 1.01 {
				t.Fatalf("n=1 should match the honest baseline almost exactly, got ratio=%.4f", ratio)
			}
			previousRatio = ratio
			continue
		}

		// The core property: MORE splitting must yield STRICTLY LESS
		// total seed weight than less splitting, for the same total
		// capital. If this ever fails, convex weighting has stopped
		// resisting the splitting attack it was added to close.
		if ratio >= previousRatio {
			t.Fatalf("splitting into n=%d identities did not reduce total seed weight relative to "+
				"fewer splits: this_ratio=%.4f, previous_ratio=%.4f — the seed-dilution gap is NOT closed",
				n, ratio, previousRatio)
		}
		previousRatio = ratio
	}

	// Concretely: splitting into 100 identities should leave the attacker
	// with meaningfully less than half the seed influence of staking
	// honestly — this is the headline number worth being able to cite.
	finalRatio := previousRatio
	if finalRatio > 0.5 {
		t.Fatalf("expected splitting into 100 identities to cost the attacker at least half their "+
			"potential seed influence, but they retained %.1f%%", finalRatio*100)
	}
}

// TestSeedWeightZeroStakeIsZero is a basic sanity check on the new
// function's edge case.
func TestSeedWeightZeroStakeIsZero(t *testing.T) {
	if w := stake.SeedWeight(0); w != 0 {
		t.Fatalf("expected zero stake to produce zero seed weight, got %.4f", w)
	}
}
