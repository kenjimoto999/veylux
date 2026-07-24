# Veylux: A Sybil-Resistant Reputation Protocol for Autonomous Agents

**v0.1.0 — July 2026**

## Abstract

As autonomous AI agents increasingly transact, hire one another, and act on
behalf of humans without per-action supervision, they need a way to answer
one question before every interaction: *can this counterparty be trusted?*
Reputation systems answer this today, but every reputation system built on
freely-creatable identities is vulnerable to Sybil attacks — an operator
minting many fake identities that transact with each other to fabricate a
trustworthy-looking history, then defrauding a real counterparty who trusts
that history. This is especially severe for software agents, where creating
identity #10,000 costs the same as creating identity #1: effectively
nothing. We propose Veylux, a protocol combining pseudonymous cryptographic
identity, economic bonding, graph-structural cluster detection, and
time-decayed verified-outcome scoring, such that fabricating trust at scale
becomes economically and structurally costly rather than free. Veylux is
open, has no issuing company, and is designed to be adopted as a shared
trust primitive underneath existing agent-communication protocols rather
than competing with them.

## 1. Introduction

Multiple open protocols now standardize how AI agents discover each other,
communicate, and pay one another. What none of them fully solve is trust:
several explicitly mark Sybil-resistant reputation as an open research
problem in their own specifications. Veylux is a focused attempt to close
that specific gap, deliberately scoped to interoperate with — not replace —
existing identity, messaging, and payment protocols.

## 2. The Sybil Problem, Precisely

A reputation system assigns trust based on interaction history. A Sybil
attack exploits the assumption that one identity roughly corresponds to one
independent participant. When identity creation is free, an attacker can:

1. Mint N fake agent identities.
2. Have them transact with each other, each transaction "verified" only by
   the fake agents' own mutual claims.
3. Present the resulting glowing history to a real, unrelated counterparty.
4. Extract value (payment, trust, delegated authority) before the fraud is
   discovered.

The attack's cost today is approximately zero, and its potential payoff
scales with however much the fabricated reputation is trusted for. This
asymmetry is the core problem Veylux addresses.

## 3. Design Principles

- **No layer is sufficient alone.** Identity, stake, graph structure, and
  time decay each defend against a different failure mode of the others.
  An attacker must defeat all four simultaneously.
- **Reputation is earned only from verified outcomes**, never asserted
  claims. A transaction only contributes to trust if it is independently
  checkable (on-chain settlement, signed deliverable receipt, arbitration
  verdict) — never "agent A says agent B did well."
- **Cost scales with attack scale.** Every defense is designed so that
  faking N identities' worth of trust costs meaningfully more than faking
  one, not the same amount.
- **Open and neutral.** Veylux is a specification and reference
  implementation, not a company. Nobody needs permission to run a node,
  integrate the API, or fork the protocol.
- **Interoperable, not competitive.** Veylux is designed to sit underneath
  existing agent identity (DIDs), messaging (A2A/MCP/ANP), and payment
  (x402 and related) protocols as a shared trust signal, not to replace
  them.

## 4. Protocol Layers

### 4.1 Layer 0 — Pseudonymous Identity

Every agent is a public/private keypair (Ed25519). Public key = identity.
No registration authority, no KYC, no permission needed — identical in
spirit to a Bitcoin address. This layer is explicitly *not* a Sybil
defense; it is the free, neutral anchor the other layers attach cost to.

### 4.2 Layer 1 — Economic Bonding

Before an identity can transact at a meaningful trust tier, its operator
locks real capital against it. Trust tiers (Unbonded, Basic, Trusted,
Institutional) gate the maximum interaction value appropriate to each bond
size, so small honest agents face low friction while large-value
interactions require proportionally larger, harder-to-fake commitment.
Proven fraud results in slashing, with slashed funds routed toward
compensating the harmed party rather than simply destroyed.

### 4.3 Layer 2 — Graph-Structural Cluster Detection

All verified interactions form a weighted trust graph. Fabricated trust
rings are structurally distinguishable from organic networks: dense
internal connectivity, weak connection to the broader graph. Veylux runs
**two independent structural algorithms** and takes the more suspicious
result from either:

1. **Local conductance** — the ratio of edges leaving an agent's immediate
   cluster to total edges touching it. Fast, cheap, but only looks one hop
   out — vulnerable to a "bridge attack" where an attacker adds a small
   number of edges from an otherwise-isolated Sybil cluster into the
   honest network, which can lower this specific score without changing
   the cluster's fundamental structure.
2. **SybilRank-style trust propagation** — concurrent power iteration
   spreading trust outward from staked seed agents for O(log N) steps.
   Resistant to the bridge attack above because it measures reachability
   from trusted seeds across many independent short paths, not boundary
   edge count at one hop; a narrow bridge still only leaks a thin trickle
   of propagated trust through the bottleneck.

Requiring an attacker to defeat both simultaneously is deliberate
defense-in-depth: the two algorithms have different blind spots, and a
graph shape crafted to fool one is unlikely to also fool the other without
substantially more expensive restructuring.

### 4.4 Layer 3 — Time-Decayed Verified History

Each verified event's contribution to trust decays exponentially (default
90-day half-life). A Sybil ring built slowly and then left dormant before
being "cashed in" loses value over time; sustained trust requires ongoing,
diverse, verified activity — raising the attacker's holding cost, not just
setup cost.

### 4.5 Layer 4 — Dispute Resolution and Compensation (specified, not yet implemented)

Slashing requires an external, itself Sybil-resistant arbitration
mechanism to adjudicate disputes and trigger `stake.Slash`. This is
intentionally out of scope for v0.1 — it is a distinct hard problem
(who arbitrates, and how do arbitrators resist collusion/Sybil attacks
themselves) and is called out explicitly as future work rather than
glossed over.

## 5. Trust Score Computation

For agent *A*, Veylux computes:

```
history(A)   = Σ over verified events e: value(e) × 0.5^(age(e) / 90 days)
                 [negative for disputed/failed outcomes]

suspicion(A) = 1 − conductance(A)     [graph.SuspicionScore, §4.3]

raw_trust(A) = saturate(history(A))   [diminishing returns on raw volume]

final(A)     = min( raw_trust(A) × (1 − suspicion(A)),  tier_ceiling(stake(A)) )
```

The stake-tier ceiling is a hard cap: no amount of fabricated or even
genuine transaction history can push an unbonded agent's trust score above
a low ceiling, because history verification itself has attack surface that
graph analysis alone may not yet catch at every scale. Stake is the
economic backstop underneath the structural and temporal defenses.

## 6. Why This Is Infrastructure, Not a Product

Veylux does not custody funds, does not take a transaction fee by protocol
design, and is not owned by an issuing entity. Its value, if it accrues
any, comes from becoming a shared, trusted primitive other agent
infrastructure integrates against — the same way TLS certificate
validation isn't a product any single company sells, but load-bearing
infrastructure the whole web depends on.

## 7. Status and Open Problems

This is a v0.1 reference implementation, not a hardened production system.
As of this revision, two independent structural defenses are implemented
and adversarially tested against each other: local conductance (§4.3) and
SybilRank-style trust propagation via concurrent power iteration, seeded
from staked agents. The combined suspicion signal is the worse (higher) of
the two, so an attacker must defeat both simultaneously — a "bridge attack"
that fools local conductance by adding a small number of edges into the
honest network is caught by propagation, which measures reachability from
trusted seeds over multiple hops rather than one-hop boundary weight alone.
See `reputation/adversarial_test.go` for the test that specifically
constructs this attack and verifies the combined defense holds.

Known open problems, stated plainly rather than hidden:

- Both structural algorithms are still heuristics, not proofs. A
  sufficiently well-resourced, adaptive attacker who studies this exact
  specification may find attack shapes neither algorithm catches — this
  needs ongoing adversarial testing, ideally from people other than the
  original implementers, plus benchmarking against published Sybil-attack
  datasets.
- The stake ledger here is in-memory; production deployment requires a
  real settlement layer (on-chain escrow) as the source of truth.
- Layer 4 (dispute resolution) is unimplemented and is arguably as hard a
  problem as the reputation layer itself.
- Trust propagation is currently recomputed on a fixed timer (every 30s in
  the reference server), not triggered adaptively by suspicious activity
  bursts — an attacker who times an attack between refresh cycles has a
  brief window where the propagation signal is stale.
- No formal security proof or adversarial audit has been performed.

## 8. A Note on Incentives

Veylux deliberately does not launch with a native token. A token bolted onto
an unproven mechanism creates speculative incentives disconnected from
whether the underlying trust mechanism actually works — a pattern
responsible for the failure of most token-first crypto projects. If Veylux
demonstrates real adoption and a genuine need for an economic layer beyond
simple staking (e.g., insurance pooling per §4.5), that is a decision for
a later, better-informed stage — not v0.1.

---

*Veylux is an open specification and reference implementation. There is no
company behind this document. Anyone may implement, fork, or extend the
protocol.*
