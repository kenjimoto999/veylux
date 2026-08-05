package attestation_test

import (
	"encoding/json"
	"testing"
	"time"

	"veylux/attestation"
	"veylux/graph"
	"veylux/identity"
	"veylux/reputation"
	"veylux/stake"
)

// TestAttestationsNeverAffectScoring is the most important test in this
// package. The entire design rationale for keeping attestations opaque
// and passive (see attestation.go's package doc) rests on one claim:
// Veylux carries attestations but NEVER acts on them, so an agent with
// many attestations scores identically to an agent with none, all else
// being equal.
//
// If this test ever fails, the design has been violated — permissionless
// entry would be broken (agents without a personhood proof would be
// penalized) and Veylux would have implicitly endorsed whichever issuer's
// attestations it started counting.
func TestAttestationsNeverAffectScoring(t *testing.T) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)
	store := attestation.NewStore()
	now := time.Now().UTC()

	// Two agents, set up IDENTICALLY in every respect that Veylux scores.
	withAttestations := identity.AgentID("agent-with-attestations")
	withoutAttestations := identity.AgentID("agent-without-attestations")
	counterparty := identity.AgentID("shared-counterparty")

	for _, a := range []identity.AgentID{withAttestations, withoutAttestations} {
		stakes.Deposit(a, stake.MinimumBond*3, "")
		for i := 0; i < 4; i++ {
			engine.RecordEvent(a, reputation.Event{
				Counterparty: counterparty,
				Value:        1.0,
				Timestamp:    now.Add(-24 * time.Hour),
				Positive:     true,
			})
		}
	}
	engine.RefreshTrustPropagation(4)

	// Load one agent up with many attestations from several "schemes".
	for i, scheme := range []string{"scheme-a/v1", "scheme-b/v2", "scheme-c/v1"} {
		for j := 0; j < 5; j++ {
			payload, _ := json.Marshal(map[string]any{
				"proof": "irrelevant-to-veylux",
				"n":     i*10 + j,
			})
			if err := store.Submit(attestation.Envelope{
				Agent:   withAttestations,
				Scheme:  scheme,
				Payload: payload,
			}); err != nil {
				t.Fatalf("submit failed: %v", err)
			}
		}
	}

	if store.Count(withAttestations) != 15 {
		t.Fatalf("test setup: expected 15 attestations stored, got %d", store.Count(withAttestations))
	}
	if store.Count(withoutAttestations) != 0 {
		t.Fatalf("test setup: expected 0 attestations for the control agent, got %d",
			store.Count(withoutAttestations))
	}

	scoreWith := engine.Score(withAttestations)
	scoreWithout := engine.Score(withoutAttestations)

	t.Logf("Agent WITH 15 attestations:  final=%.6f suspicion=%.6f tier=%v",
		scoreWith.FinalScore, scoreWith.SuspicionPenalty, scoreWith.StakeTier)
	t.Logf("Agent WITHOUT attestations:  final=%.6f suspicion=%.6f tier=%v",
		scoreWithout.FinalScore, scoreWithout.SuspicionPenalty, scoreWithout.StakeTier)

	// Scores must match to within tiny floating-point/timing tolerance —
	// see reputation/benchmark_test.go for why exact equality isn't the
	// right assertion for a continuously-decaying score.
	const epsilon = 1e-6
	diff := scoreWith.FinalScore - scoreWithout.FinalScore
	if diff < 0 {
		diff = -diff
	}
	if diff > epsilon {
		t.Fatalf("DESIGN VIOLATION: attestations changed the score. with=%.9f without=%.9f "+
			"(diff=%.2e). Veylux must never act on attestation data — see attestation.go's "+
			"package doc for why this guarantee matters.", scoreWith.FinalScore, scoreWithout.FinalScore, diff)
	}
	if scoreWith.SuspicionPenalty != scoreWithout.SuspicionPenalty {
		t.Fatalf("DESIGN VIOLATION: attestations changed the suspicion penalty: with=%.9f without=%.9f",
			scoreWith.SuspicionPenalty, scoreWithout.SuspicionPenalty)
	}
	if scoreWith.StakeTier != scoreWithout.StakeTier {
		t.Fatalf("DESIGN VIOLATION: attestations changed the stake tier")
	}
}

// TestPayloadRoundTripsUnmodified proves Veylux does not normalize,
// reorder, or reinterpret payload bytes. This matters concretely: if a
// payload contains a signature over its own exact byte sequence, any
// re-encoding by Veylux would invalidate that signature and make the
// attestation unverifiable by the consumer it was meant for.
func TestPayloadRoundTripsUnmodified(t *testing.T) {
	store := attestation.NewStore()

	// Deliberately awkward payload: unusual key ordering, extra
	// whitespace, and a nested structure — all things a naive
	// re-serialization would silently alter.
	original := json.RawMessage(`{"z_last":1,"a_first":"x",  "nested":{"b":2,"a":1}}`)

	if err := store.Submit(attestation.Envelope{
		Agent:   identity.AgentID("roundtrip-agent"),
		Scheme:  "byte-exact-scheme/v1",
		Payload: original,
	}); err != nil {
		t.Fatalf("submit failed: %v", err)
	}

	got := store.ForAgent(identity.AgentID("roundtrip-agent"))
	if len(got) != 1 {
		t.Fatalf("expected 1 stored attestation, got %d", len(got))
	}
	if string(got[0].Payload) != string(original) {
		t.Fatalf("payload was modified in storage.\n  original: %s\n  retrieved: %s\n"+
			"Payloads must round-trip byte-for-byte, since they may contain signatures "+
			"over their own exact bytes.", original, got[0].Payload)
	}
}

// TestEnvelopeValidationChecksOnlyEnvelopeFields proves Validate rejects
// a malformed ENVELOPE but accepts any payload whatsoever — including
// empty, nonsensical, or non-JSON-object payloads — since validating
// payload contents is explicitly not Veylux's job.
func TestEnvelopeValidationChecksOnlyEnvelopeFields(t *testing.T) {
	cases := []struct {
		name    string
		env     attestation.Envelope
		wantErr bool
	}{
		{
			name:    "missing agent is rejected",
			env:     attestation.Envelope{Scheme: "x/v1", Payload: json.RawMessage(`{}`)},
			wantErr: true,
		},
		{
			name:    "missing scheme is rejected",
			env:     attestation.Envelope{Agent: "a", Payload: json.RawMessage(`{}`)},
			wantErr: true,
		},
		{
			name:    "nonsense payload is ACCEPTED (not Veylux's job to judge)",
			env:     attestation.Envelope{Agent: "a", Scheme: "unknown-scheme/v99", Payload: json.RawMessage(`"just a string"`)},
			wantErr: false,
		},
		{
			name:    "empty payload is ACCEPTED",
			env:     attestation.Envelope{Agent: "a", Scheme: "x/v1"},
			wantErr: false,
		},
		{
			name:    "completely unknown scheme is ACCEPTED (no registry, by design)",
			env:     attestation.Envelope{Agent: "a", Scheme: "a-scheme-invented-tomorrow/v1", Payload: json.RawMessage(`{}`)},
			wantErr: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.env.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("expected an error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		})
	}
}

// TestExportCarriesAttestations proves attestations do appear in the
// signal export — they're passive, not discarded.
func TestExportCarriesAttestations(t *testing.T) {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)
	store := attestation.NewStore()

	agent := identity.AgentID("exported-agent")
	stakes.Deposit(agent, stake.MinimumBond, "")
	_ = store.Submit(attestation.Envelope{
		Agent:   agent,
		Scheme:  "some-scheme/v1",
		Payload: json.RawMessage(`{"k":"v"}`),
	})

	export := engine.ExportSignals(store)
	if len(export.Attestations) != 1 {
		t.Fatalf("expected the export to carry 1 attestation, got %d", len(export.Attestations))
	}
	if export.Attestations[0].Scheme != "some-scheme/v1" {
		t.Fatalf("scheme was altered in export: %q", export.Attestations[0].Scheme)
	}

	// And passing nil must be safe, for deployments with no store.
	exportNil := engine.ExportSignals(nil)
	if len(exportNil.Attestations) != 0 {
		t.Fatalf("expected no attestations when passing nil, got %d", len(exportNil.Attestations))
	}
}
