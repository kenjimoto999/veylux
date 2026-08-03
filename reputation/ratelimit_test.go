package reputation_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"veylux/graph"
	"veylux/identity"
	"veylux/reputation"
	"veylux/stake"
)

// TestEventRateLimitByTier proves the write-time cost mechanism added in
// response to external review (GitHub issue erc-8004/erc-8004-contracts#92,
// "write-time cost... starves the graph of cheap sybil edges"): an
// unbonded agent should hit its rate limit quickly, while a well-staked
// (Institutional tier) agent should be able to record far more events
// before being throttled, for the same wall-clock window.
func TestEventRateLimitByTier(t *testing.T) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)
	now := time.Now().UTC()

	counterparty := identity.AgentID("rl-counterparty")
	stakes.Deposit(counterparty, stake.MinimumBond, "")

	// --- Unbonded agent: no stake at all, lowest tier, lowest cap. ---
	unbonded := identity.AgentID("rl-unbonded")
	unbondedLimit := reputation.EventsPerDayForTier(stake.TierUnbonded)

	var lastErr error
	successCount := 0
	for i := 0; i < unbondedLimit+5; i++ {
		lastErr = engine.RecordEventChecked(unbonded, reputation.Event{
			Counterparty: counterparty, Value: 1.0, Timestamp: now, Positive: true,
		})
		if lastErr == nil {
			successCount++
		}
	}
	t.Logf("Unbonded agent (limit=%d): succeeded %d times out of %d attempts, final error: %v",
		unbondedLimit, successCount, unbondedLimit+5, lastErr)

	if successCount != unbondedLimit {
		t.Fatalf("expected exactly %d successful events before throttling, got %d",
			unbondedLimit, successCount)
	}
	if !errors.Is(lastErr, reputation.ErrRateLimited) {
		t.Fatalf("expected the final attempt to fail with ErrRateLimited, got: %v", lastErr)
	}

	// --- Institutional-tier agent: large stake, highest cap. Should be
	// able to record far more events in the same test before throttling. ---
	institutional := identity.AgentID("rl-institutional")
	stakes.Deposit(institutional, stake.MinimumBond*100, "") // pushes into TierInstitutional
	institutionalLimit := reputation.EventsPerDayForTier(stake.TierInstitutional)

	if institutionalLimit <= unbondedLimit {
		t.Fatalf("expected institutional tier to have a HIGHER rate cap than unbonded, "+
			"got institutional=%d unbonded=%d", institutionalLimit, unbondedLimit)
	}

	institutionalSuccesses := 0
	for i := 0; i < unbondedLimit+5; i++ { // same small attempt count as the unbonded case
		err := engine.RecordEventChecked(institutional, reputation.Event{
			Counterparty: counterparty, Value: 1.0, Timestamp: now, Positive: true,
		})
		if err == nil {
			institutionalSuccesses++
		}
	}
	t.Logf("Institutional agent (limit=%d): succeeded %d out of %d attempts (same count that "+
		"throttled the unbonded agent)", institutionalLimit, institutionalSuccesses, unbondedLimit+5)

	if institutionalSuccesses != unbondedLimit+5 {
		t.Fatalf("expected the institutional-tier agent to succeed on ALL %d attempts "+
			"(well under its %d/day cap), but only %d succeeded",
			unbondedLimit+5, institutionalLimit, institutionalSuccesses)
	}
}

// TestEventRateLimitDoesNotAffectPlainRecordEvent confirms that the
// existing, unrate-limited RecordEvent (used throughout the rest of the
// test suite to construct scenarios) is genuinely unaffected by this
// change — this is a regression guard, not a security test.
func TestEventRateLimitDoesNotAffectPlainRecordEvent(t *testing.T) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)
	now := time.Now().UTC()

	agent := identity.AgentID("plain-record-event-agent")
	unbondedLimit := reputation.EventsPerDayForTier(stake.TierUnbonded)

	// Record far more events than the unbonded rate limit would allow,
	// using the plain (unchecked) RecordEvent — this must never fail or
	// be silently dropped.
	for i := 0; i < unbondedLimit*3; i++ {
		engine.RecordEvent(agent, reputation.Event{
			Counterparty: identity.AgentID(fmt.Sprintf("counterparty-%d", i)),
			Value:        1.0, Timestamp: now, Positive: true,
		})
	}

	score := engine.Score(agent)
	if score.SampleSize != unbondedLimit*3 {
		t.Fatalf("expected all %d plain RecordEvent calls to be recorded with no rate limiting, "+
			"got sample_size=%d", unbondedLimit*3, score.SampleSize)
	}
}
