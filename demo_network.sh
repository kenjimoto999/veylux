#!/usr/bin/env bash
# demo_network.sh — builds a small, realistic 5-agent network against a
# running Veylux server, then shows how the suspicion score for one agent
# changes as it goes from "isolated pair" to "part of a wider network".
#
# Usage:
#   1. In one terminal: VEYLUX_ADDR=:8081 go run ./cmd/veylux
#   2. In another terminal, from the veylux/ project root:
#        chmod +x demo_network.sh
#        ./demo_network.sh
set -euo pipefail

HOST="localhost:8081"

# Extract the agent_id field from a JSON response without needing jq
# installed — good enough for this simple, known response shape.
extract_id() {
  sed -E 's/.*"agent_id":"([^"]+)".*/\1/'
}

echo "== Minting 5 agents =="
A=$(curl -s -X POST "$HOST/v1/identity" | extract_id)
B=$(curl -s -X POST "$HOST/v1/identity" | extract_id)
C=$(curl -s -X POST "$HOST/v1/identity" | extract_id)
D=$(curl -s -X POST "$HOST/v1/identity" | extract_id)
E=$(curl -s -X POST "$HOST/v1/identity" | extract_id)
echo "A=$A"
echo "B=$B"
echo "C=$C"
echo "D=$D"
echo "E=$E"

echo
echo "== Staking all 5 at the minimum bond =="
for AGENT in "$A" "$B" "$C" "$D" "$E"; do
  curl -s -X POST "$HOST/v1/stake" -d "{\"agent_id\":\"$AGENT\",\"amount\":10000000}" > /dev/null
done
echo "done."

echo
echo "== Checking A's score with ONLY A<->B history (isolated pair) =="
curl -s -X POST "$HOST/v1/event" \
  -d "{\"agent_id\":\"$A\",\"counterparty_id\":\"$B\",\"value\":1.0,\"positive\":true}" > /dev/null
curl -s "$HOST/v1/score/$A"
echo
echo "(expect high suspicion — A and B have only ever talked to each other)"

echo
echo "== Now wiring A, B, C, D, E into a realistic mesh =="
# A also transacts with C, D, E — not just B.
curl -s -X POST "$HOST/v1/event" -d "{\"agent_id\":\"$A\",\"counterparty_id\":\"$C\",\"value\":1.0,\"positive\":true}" > /dev/null
curl -s -X POST "$HOST/v1/event" -d "{\"agent_id\":\"$A\",\"counterparty_id\":\"$D\",\"value\":1.0,\"positive\":true}" > /dev/null
# B, C, D, E also transact amongst themselves, independent of A —
# this is what makes the network look organic rather than a closed ring
# fully dependent on A.
curl -s -X POST "$HOST/v1/event" -d "{\"agent_id\":\"$B\",\"counterparty_id\":\"$C\",\"value\":1.0,\"positive\":true}" > /dev/null
curl -s -X POST "$HOST/v1/event" -d "{\"agent_id\":\"$B\",\"counterparty_id\":\"$E\",\"value\":1.0,\"positive\":true}" > /dev/null
curl -s -X POST "$HOST/v1/event" -d "{\"agent_id\":\"$C\",\"counterparty_id\":\"$D\",\"value\":1.0,\"positive\":true}" > /dev/null
curl -s -X POST "$HOST/v1/event" -d "{\"agent_id\":\"$D\",\"counterparty_id\":\"$E\",\"value\":1.0,\"positive\":true}" > /dev/null
echo "done."

echo
echo "== Checking A's score again, now that A is part of a wider network =="
curl -s "$HOST/v1/score/$A"
echo
echo "(compare suspicion_penalty and final_score to the isolated-pair result above)"
