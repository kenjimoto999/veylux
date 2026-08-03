package dispute_test

import (
	"testing"
	"time"

	"veylux/dispute"
	"veylux/graph"
	"veylux/identity"
	"veylux/reputation"
	"veylux/stake"
)

func setup(t *testing.T) (*stake.Ledger, *reputation.Engine, *dispute.Registry) {
	t.Helper()
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)
	reg := dispute.NewRegistry(stakes)
	return stakes, engine, reg
}

func registerArbiters(t *testing.T, stakes *stake.Ledger, reg *dispute.Registry, n int, tierMultiplier uint64) []identity.AgentID {
	t.Helper()
	arbiters := make([]identity.AgentID, n)
	for i := range arbiters {
		arbiters[i] = identity.AgentID(fmtID("arbiter", i))
		stakes.Deposit(arbiters[i], stake.MinimumBond*tierMultiplier, "")
		if err := reg.RegisterArbiter(arbiters[i]); err != nil {
			t.Fatalf("failed to register arbiter %d: %v", i, err)
		}
	}
	return arbiters
}

func fmtID(prefix string, n int) string {
	digits := "0123456789"
	if n == 0 {
		return prefix + "-0"
	}
	buf := []byte{}
	for n > 0 {
		buf = append([]byte{digits[n%10]}, buf...)
		n /= 10
	}
	return prefix + "-" + string(buf)
}

// TestArbiterMustMeetMinimumTier proves an agent with insufficient stake
// cannot register as an arbiter, and one with enough stake can.
func TestArbiterMustMeetMinimumTier(t *testing.T) {
	stakes, _, reg := setup(t)

	tooSmall := identity.AgentID("under-tier")
	stakes.Deposit(tooSmall, stake.MinimumBond, "") // TierBasic, below MinimumArbiterTier (Trusted)
	if err := reg.RegisterArbiter(tooSmall); err == nil {
		t.Fatal("expected registration to fail for an under-tier agent")
	}

	bigEnough := identity.AgentID("trusted-tier")
	stakes.Deposit(bigEnough, stake.MinimumBond*10, "") // TierTrusted
	if err := reg.RegisterArbiter(bigEnough); err != nil {
		t.Fatalf("expected registration to succeed for a Trusted-tier agent, got: %v", err)
	}
}

// TestHonestEventUpheldHasNoConsequence proves a genuine event, disputed
// but upheld by arbiter majority, results in no slashing and no
// reputation invalidation.
func TestHonestEventUpheldHasNoConsequence(t *testing.T) {
	stakes, engine, reg := setup(t)
	arbiters := registerArbiters(t, stakes, reg, 5, 10)

	agent := identity.AgentID("honest-agent")
	counterparty := identity.AgentID("honest-counterparty")
	stakes.Deposit(agent, stake.MinimumBond*5, "")
	ts := time.Now().UTC()
	engine.RecordEvent(agent, reputation.Event{
		Counterparty: counterparty, Value: 2.0, Timestamp: ts, Positive: true,
	})
	scoreBefore := engine.Score(agent)

	c := reg.OpenDispute(counterparty, dispute.EventRef{Agent: agent, Counterparty: counterparty, Timestamp: ts}, "evidence-ref-1")
	// All 5 arbiters vote Upheld — unanimous, clear majority.
	for _, a := range arbiters {
		if err := reg.CastVote(a, c.ID, dispute.VerdictUpheld); err != nil {
			t.Fatalf("vote failed: %v", err)
		}
	}
	verdict, closed, err := reg.Resolve(c.ID)
	if err != nil {
		t.Fatalf("resolve failed: %v", err)
	}
	if !closed || verdict != dispute.VerdictUpheld {
		t.Fatalf("expected case closed with VerdictUpheld, got closed=%v verdict=%v", closed, verdict)
	}

	resolvedCase := reg.Case(c.ID)
	if err := dispute.ApplyVerdict(resolvedCase, stakes, engine, stake.MinimumBond); err != nil {
		t.Fatalf("ApplyVerdict failed: %v", err)
	}

	scoreAfter := engine.Score(agent)
	if scoreAfter.StakeAmount != scoreBefore.StakeAmount {
		t.Fatalf("upheld event should not change stake: before=%d after=%d",
			scoreBefore.StakeAmount, scoreAfter.StakeAmount)
	}
	if scoreAfter.SampleSize != scoreBefore.SampleSize {
		t.Fatalf("upheld event should not change sample size")
	}
	t.Logf("Honest event upheld correctly: no slash, no invalidation. Stake unchanged at %d",
		scoreAfter.StakeAmount)
}

// TestFraudulentEventSlashedAndInvalidated is the core positive-path test:
// a disputed event, judged fraudulent by arbiter majority, actually costs
// the accused agent BOTH stake (slashing) and reputation (the event flips
// to counting against them via decay math, since InvalidateEvent marks it
// non-positive).
func TestFraudulentEventSlashedAndInvalidated(t *testing.T) {
	stakes, engine, reg := setup(t)
	arbiters := registerArbiters(t, stakes, reg, 5, 10)

	accused := identity.AgentID("fraudulent-agent")
	victim := identity.AgentID("victim-counterparty")
	stakes.Deposit(accused, stake.MinimumBond*5, "")
	ts := time.Now().UTC()
	engine.RecordEvent(accused, reputation.Event{
		Counterparty: victim, Value: 5.0, Timestamp: ts, Positive: true,
	})

	stakeBefore, _, _ := stakes.EffectiveStake(accused)

	c := reg.OpenDispute(victim, dispute.EventRef{Agent: accused, Counterparty: victim, Timestamp: ts}, "evidence-ref-fraud")
	// 4 of 5 arbiters vote Fraudulent — clear majority.
	for i, a := range arbiters {
		verdict := dispute.VerdictFraudulent
		if i == 4 {
			verdict = dispute.VerdictUpheld // one dissenting vote
		}
		if err := reg.CastVote(a, c.ID, verdict); err != nil {
			t.Fatalf("vote failed: %v", err)
		}
	}
	verdict, closed, err := reg.Resolve(c.ID)
	if err != nil {
		t.Fatalf("resolve failed: %v", err)
	}
	if !closed || verdict != dispute.VerdictFraudulent {
		t.Fatalf("expected case closed with VerdictFraudulent, got closed=%v verdict=%v", closed, verdict)
	}

	const slashAmount = stake.MinimumBond * 2
	resolvedCase := reg.Case(c.ID)
	if err := dispute.ApplyVerdict(resolvedCase, stakes, engine, slashAmount); err != nil {
		t.Fatalf("ApplyVerdict failed: %v", err)
	}

	stakeAfter, _, _ := stakes.EffectiveStake(accused)
	if stakeAfter != stakeBefore-slashAmount {
		t.Fatalf("expected stake to drop by exactly the slash amount: before=%d after=%d slash=%d",
			stakeBefore, stakeAfter, slashAmount)
	}

	scoreAfter := engine.Score(accused)
	if scoreAfter.RawHistoryScore >= 0 {
		t.Fatalf("expected the invalidated event to now contribute NEGATIVELY to raw history score, "+
			"got %.4f", scoreAfter.RawHistoryScore)
	}
	t.Logf("PASS: fraudulent event cost the accused both stake (%d slashed) and reputation "+
		"(raw history flipped to %.4f, now actively hurting their score)", slashAmount, scoreAfter.RawHistoryScore)
}

// TestArbiterCollusionSucceeds is an HONEST demonstration of this
// mechanism's known limitation, included on purpose rather than hidden —
// see the CollusionRisk doc comment on Registry.Resolve. If a single
// actor controls a majority of REGISTERED arbiters, they can force
// whatever verdict they want, including protecting their own fraud. This
// test doesn't assert the system prevents this (it can't, as designed) —
// it demonstrates the failure mode exists, so anyone evaluating this
// mechanism sees the boundary explicitly rather than discovering it later.
func TestArbiterCollusionSucceeds(t *testing.T) {
	stakes, engine, reg := setup(t)

	// A single attacker registers 3 arbiter identities (staking Trusted
	// tier for each — this costs real capital, but is still just ONE
	// actor controlling a majority of a small arbiter pool).
	colludingArbiters := registerArbiters(t, stakes, reg, 3, 10)
	// One genuine, independent arbiter.
	honestArbiter := identity.AgentID("independent-arbiter")
	stakes.Deposit(honestArbiter, stake.MinimumBond*10, "")
	if err := reg.RegisterArbiter(honestArbiter); err != nil {
		t.Fatalf("failed to register honest arbiter: %v", err)
	}

	attacker := identity.AgentID("colluding-fraud-agent")
	victim := identity.AgentID("colluder-victim")
	stakes.Deposit(attacker, stake.MinimumBond*5, "")
	ts := time.Now().UTC()
	engine.RecordEvent(attacker, reputation.Event{
		Counterparty: victim, Value: 5.0, Timestamp: ts, Positive: true,
	})
	stakeBefore, _, _ := stakes.EffectiveStake(attacker)

	c := reg.OpenDispute(victim, dispute.EventRef{Agent: attacker, Counterparty: victim, Timestamp: ts}, "evidence-genuinely-fraudulent")

	// The 3 colluding arbiters (attacker's own sockpuppets) vote Upheld,
	// protecting the attacker's fraudulent event. The 1 honest arbiter
	// votes Fraudulent, correctly.
	for _, a := range colludingArbiters {
		if err := reg.CastVote(a, c.ID, dispute.VerdictUpheld); err != nil {
			t.Fatalf("vote failed: %v", err)
		}
	}
	if err := reg.CastVote(honestArbiter, c.ID, dispute.VerdictFraudulent); err != nil {
		t.Fatalf("vote failed: %v", err)
	}

	verdict, closed, err := reg.Resolve(c.ID)
	if err != nil {
		t.Fatalf("resolve failed: %v", err)
	}

	// This is the documented failure mode: the colluding majority (3 of 4
	// arbiters) forces VerdictUpheld despite the event genuinely being
	// fraudulent and one honest arbiter correctly identifying it.
	if !closed || verdict != dispute.VerdictUpheld {
		t.Fatalf("expected the colluding majority to force VerdictUpheld (demonstrating the known "+
			"limitation), got closed=%v verdict=%v — if this changed, either the mechanism changed "+
			"or this test needs updating, not a silent pass", closed, verdict)
	}

	resolvedCase := reg.Case(c.ID)
	_ = dispute.ApplyVerdict(resolvedCase, stakes, engine, stake.MinimumBond)
	stakeAfter, _, _ := stakes.EffectiveStake(attacker)
	if stakeAfter != stakeBefore {
		t.Fatalf("expected NO slashing to occur given the (forced, colluded) Upheld verdict, "+
			"but stake changed: before=%d after=%d", stakeBefore, stakeAfter)
	}

	t.Logf("DOCUMENTED LIMITATION CONFIRMED: 3 colluding arbiters (a single funded actor) "+
		"overrode 1 honest arbiter and forced VerdictUpheld on a genuinely fraudulent event. "+
		"Attacker's stake remains untouched at %d. This is the real, stated boundary of "+
		"stake-based arbitration — see dispute.go's CollusionRisk documentation.", stakeAfter)
}
