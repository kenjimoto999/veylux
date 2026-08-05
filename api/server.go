// Package api exposes the reputation engine over HTTP so any agent runtime
// (an MCP tool, an A2A-speaking agent, a custom bot) can register, submit
// verified events, and query trust scores over the network — this is the
// "product surface" other agents actually integrate with.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"time"

	"veylux"
	"veylux/attestation"
	"veylux/graph"
	"veylux/identity"
	"veylux/reputation"
	"veylux/stake"
)

type Server struct {
	stakes       *stake.Ledger
	trust        *graph.TrustGraph
	engine       *reputation.Engine
	attestations *attestation.Store
	mux          *http.ServeMux

	// settlementToken, if set, is required (as a Bearer token) on
	// /v1/event. This closes the gap flagged in SECURITY_REVIEW.md: the
	// reference implementation previously accepted event submissions from
	// ANY caller, meaning anyone could fabricate verified-looking history
	// between arbitrary agent IDs. In production, only a trusted
	// settlement/arbitration source (the thing that actually confirmed a
	// payment settled or a dispute was resolved) should be able to call
	// this endpoint — see reputation.go's package doc for why event
	// integrity is the foundation everything else depends on.
	//
	// This is a minimal, single-shared-secret mechanism, appropriate for
	// a reference implementation talking to one trusted settlement
	// service. A real multi-party deployment would want per-caller
	// credentials and audit logging, not a single shared token — noted
	// explicitly so this isn't mistaken for a complete solution.
	settlementToken string
}

func NewServer() *Server {
	stakes := stake.NewLedger()
	trust := graph.NewTrustGraph()
	engine := reputation.NewEngine(stakes, trust)

	s := &Server{
		stakes:          stakes,
		trust:           trust,
		engine:          engine,
		attestations:    attestation.NewStore(),
		mux:             http.NewServeMux(),
		settlementToken: os.Getenv("VEYLUX_SETTLEMENT_TOKEN"),
	}
	if s.settlementToken == "" {
		log.Printf("WARNING: VEYLUX_SETTLEMENT_TOKEN is not set — /v1/event will accept submissions " +
			"from ANY caller with no authentication. This is fine for local testing, but see " +
			"SECURITY_REVIEW.md before running this anywhere else.")
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("POST /v1/identity", s.handleNewIdentity)
	s.mux.HandleFunc("POST /v1/stake", s.handleDeposit)
	s.mux.HandleFunc("POST /v1/event", s.requireSettlementAuth(s.handleRecordEvent))
	s.mux.HandleFunc("GET /v1/score/{agent}", s.handleScore)
	s.mux.HandleFunc("POST /v1/attestation", s.handleSubmitAttestation)
	s.mux.HandleFunc("GET /v1/export", s.handleExportSignals)
	s.mux.HandleFunc("GET /v1/healthz", s.handleHealth)
}

// requireSettlementAuth wraps a handler so it only proceeds if the caller
// presents the correct Bearer token in the Authorization header. Uses
// constant-time comparison (crypto/subtle) so responding to an invalid
// token doesn't leak timing information an attacker could use to guess
// the real one byte-by-byte.
func (s *Server) requireSettlementAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.settlementToken == "" {
			// No token configured — see the startup warning. Proceeding
			// unauthenticated is intentional for local dev, not a bug.
			next(w, r)
			return
		}
		const prefix = "Bearer "
		auth := r.Header.Get("Authorization")
		if len(auth) <= len(prefix) || auth[:len(prefix)] != prefix {
			writeErr(w, http.StatusUnauthorized, "missing or malformed Authorization header")
			return
		}
		provided := auth[len(prefix):]
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.settlementToken)) != 1 {
			writeErr(w, http.StatusUnauthorized, "invalid settlement token")
			return
		}
		next(w, r)
	}
}

func (s *Server) Handler() http.Handler { return s.mux }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// --- Handlers -------------------------------------------------------------

// POST /v1/identity — mints a fresh pseudonymous identity server-side for
// demo convenience. In real deployments, agents generate their own keypair
// locally (identity.NewIdentity) and NEVER send the private key over the
// wire — this endpoint only exists to make the reference demo runnable
// end-to-end without a client-side keygen step.
func (s *Server) handleNewIdentity(w http.ResponseWriter, r *http.Request) {
	id, err := identity.NewIdentity()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "keygen failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"agent_id": string(id.ID()),
	})
}

type depositReq struct {
	Agent   string `json:"agent_id"`
	Amount  uint64 `json:"amount"`
	Sponsor string `json:"sponsor_id,omitempty"`
}

// POST /v1/stake — Layer 1 defense entry point: bond capital to an agent
// identity. Amount is denominated in the settlement asset's smallest unit.
func (s *Server) handleDeposit(w http.ResponseWriter, r *http.Request) {
	var req depositReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Agent == "" || req.Amount == 0 {
		writeErr(w, http.StatusBadRequest, "agent_id and amount are required")
		return
	}
	bond := s.stakes.Deposit(identity.AgentID(req.Agent), req.Amount, identity.AgentID(req.Sponsor))
	amt, tier, _ := s.stakes.EffectiveStake(identity.AgentID(req.Agent))
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id":       bond.Agent,
		"effective_stake": amt,
		"tier":           tierName(tier),
	})
}

type eventReq struct {
	Agent        string  `json:"agent_id"`
	Counterparty string  `json:"counterparty_id"`
	Value        float64 `json:"value"`
	Positive     bool    `json:"positive"`
}

// POST /v1/event — records a VERIFIED outcome. In production this endpoint
// must only be callable by a trusted settlement/arbitration service (e.g.
// the escrow contract that confirms a payment settled, or a dispute
// resolver that confirms a deliverable was accepted) — never directly by
// the agents being scored, or this becomes trivially gameable.
//
// Uses RecordEventChecked (not the plain RecordEvent), which enforces a
// stake-tiered write-time rate limit — see reputation.go's
// EventsPerDayForTier doc comment for why this exists and what it does
// and doesn't solve.
func (s *Server) handleRecordEvent(w http.ResponseWriter, r *http.Request) {
	var req eventReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Agent == "" || req.Counterparty == "" {
		writeErr(w, http.StatusBadRequest, "agent_id and counterparty_id are required")
		return
	}
	ev := reputation.Event{
		Counterparty: identity.AgentID(req.Counterparty),
		Value:        req.Value,
		Timestamp:    time.Now().UTC(),
		Positive:     req.Positive,
	}
	if err := s.engine.RecordEventChecked(identity.AgentID(req.Agent), ev); err != nil {
		if errors.Is(err, reputation.ErrRateLimited) {
			writeErr(w, http.StatusTooManyRequests, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, "failed to record event")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

// POST /v1/attestation — accepts a third-party attestation envelope
// (e.g. proof-of-personhood, a per-action approval receipt) about an
// agent. See the attestation package's doc comment for the full rationale.
//
// DELIBERATELY UNAUTHENTICATED, and that is safe here specifically
// because Veylux never acts on attestations: a forged or spurious
// submission cannot change any agent's score, tier, or suspicion value,
// because no scoring code path reads this data at all. Verifying the
// payload's cryptography is the CONSUMER's job, against whatever scheme
// the envelope names. Veylux carrying an attestation is not a claim that
// it is genuine — only that someone submitted it.
func (s *Server) handleSubmitAttestation(w http.ResponseWriter, r *http.Request) {
	var env attestation.Envelope
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.attestations.Submit(env); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"status": "stored",
		"note": "Veylux does not validate, endorse, or act on attestation payloads — " +
			"consumers must verify these independently. See SIGNAL_FORMAT.md.",
	})
}

// GET /v1/export — returns the standardized raw-signal export (stake
// commitments + verified events + submitted attestations, no scoring
// applied). See SIGNAL_FORMAT.md. Added in response to external review
// recommending that the DATA FORMAT, not the scoring algorithm, is what's
// worth standardizing — this lets other tools compute their own scores
// from the same underlying signals.
func (s *Server) handleExportSignals(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.ExportSignals(s.attestations))
}

// GET /v1/score/{agent} — the core product: any agent can look up any
// other agent's trust score before deciding to transact with it.
func (s *Server) handleScore(w http.ResponseWriter, r *http.Request) {
	agent := r.PathValue("agent")
	if agent == "" {
		writeErr(w, http.StatusBadRequest, "agent id required in path")
		return
	}
	score := s.engine.Score(identity.AgentID(agent))
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id":              score.Agent,
		"stake_tier":            tierName(score.StakeTier),
		"stake_amount":          score.StakeAmount,
		"raw_history_score":     score.RawHistoryScore,
		"conductance_suspicion": score.ConductanceSuspicion,
		"propagation_suspicion": score.PropagationSuspicion,
		"suspicion_penalty":     score.SuspicionPenalty,
		"final_score":           score.FinalScore,
		"sample_size":           score.SampleSize,
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":   "ok",
		"protocol": veylux.Name,
		"version":  veylux.ProtocolVersion,
	})
}

func tierName(t stake.Tier) string {
	switch t {
	case stake.TierBasic:
		return "basic"
	case stake.TierTrusted:
		return "trusted"
	case stake.TierInstitutional:
		return "institutional"
	default:
		return "unbonded"
	}
}

// Run starts the HTTP server, blocking until it exits or ctx is cancelled
// by the caller shutting down the process. It also starts a background
// loop that periodically recomputes network-wide trust propagation (see
// graph/sybilrank.go) — this is deliberately NOT done per-request, since
// full power iteration over the whole graph is too expensive to redo on
// every score lookup at scale.
func (s *Server) Run(addr string) error {
	// Warm the propagation cache once immediately, then keep it fresh in
	// the background so scoring never runs entirely without this layer
	// active for longer than one refresh interval after startup.
	s.engine.RefreshTrustPropagation(0)
	go s.propagationRefreshLoop(30 * time.Second)

	log.Printf("veylux reputation service listening on %s", addr)
	return http.ListenAndServe(addr, s.Handler())
}

func (s *Server) propagationRefreshLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		s.engine.RefreshTrustPropagation(0)
	}
}
