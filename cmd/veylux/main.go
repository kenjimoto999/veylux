// Command veylux runs the reference implementation of the
// Sybil-resistant reputation service for AI agents.
//
// This is a reference / proof-of-concept implementation: pseudonymous
// identity (identity.NewIdentity), economic bonding (stake.Ledger),
// cluster-based Sybil detection (graph.TrustGraph), and time-decayed
// verified-outcome scoring (reputation.Engine), all exposed over a simple
// HTTP API any agent runtime can call.
//
// Run:
//
//	go run ./cmd/veylux
//
// Then, in another terminal:
//
//	curl -X POST localhost:8080/v1/identity
//	curl -X POST localhost:8080/v1/stake -d '{"agent_id":"...","amount":10000000}'
//	curl -X POST localhost:8080/v1/event -d '{"agent_id":"...","counterparty_id":"...","value":1.0,"positive":true}'
//	curl localhost:8080/v1/score/<agent_id>
package main

import (
	"log"
	"os"

	"veylux"
	"veylux/api"
)

func main() {
	addr := os.Getenv("VEYLUX_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	log.Printf("%s protocol v%s — %s", veylux.Name, veylux.ProtocolVersion, veylux.Tagline)
	srv := api.NewServer()
	if err := srv.Run(addr); err != nil {
		log.Fatalf("server exited: %v", err)
	}
}
