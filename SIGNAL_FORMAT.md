# Signal Format — Raw Data, Separate From Scoring

## Why this document exists

This came directly from external review (GitHub issue
[erc-8004/erc-8004-contracts#92](https://github.com/erc-8004/erc-8004-contracts/issues/92),
comment from `renezander030`). Their point, paraphrased: Sybil detection
heuristics will keep needing to evolve as attackers adapt to whatever a
scorer publishes — that's inherent to an open, MIT-licensed protocol where
anyone can read the exact thresholds. What's actually durable across that
churn isn't a specific scoring algorithm, it's a stable **data format**
that different scoring approaches can all consume.

Veylux's `GET /v1/export` endpoint (and `reputation.Engine.ExportSignals`
in code) is that: the raw stake commitments and verified-event graph,
exported with **zero scoring logic applied**. Anyone — a different
structural algorithm, a wallet-age/clustering heuristic like RNWY's, a
write-time-cost-only scorer, a human auditor — can compute their own score
from this same export.

## What's in the export

```json
{
  "format_version": "1.0.0",
  "generated_at": "2026-07-29T12:00:00Z",
  "stake_commitments": [
    {
      "agent_id": "<hex-encoded public key>",
      "effective_stake": 10000000,
      "tier": "basic",
      "seed_weight": 31622776.6
    }
  ],
  "verified_events": [
    {
      "agent_id": "<hex-encoded public key>",
      "counterparty_id": "<hex-encoded public key>",
      "value": 1.0,
      "timestamp": "2026-07-28T09:15:00Z",
      "positive": true
    }
  ]
}
```

**`stake_commitments`** — one entry per bonded agent. `effective_stake` is
raw, post-slashing stake. `seed_weight` is the same value after Veylux's
convex transform (see `stake.SeedWeight`) — included so a consumer doesn't
have to guess which convexity exponent was used, but a different scorer is
free to ignore it and compute its own weighting from `effective_stake`
directly.

**`verified_events`** — one entry per recorded event, i.e. one edge in the
underlying trust graph. No decay, no scoring, no suspicion analysis
applied — just the raw fact "agent X had a verified interaction with agent
Y, worth this much, at this time, positive or not."

## What's deliberately NOT in the export

- No `TrustScore`, no suspicion values, no final scores of any kind — this
  is the input to scoring, not an output of it.
- No claim about which agents are Sybils — that's exactly the judgment
  call this format is meant to let different algorithms disagree about.

## Versioning policy

`SignalFormatVersion` (currently `1.0.0`) is versioned independently from
`ProtocolVersion` (see `version.go`). The intent, per the review that
prompted this: the export format should be able to stay stable across
multiple generations of scoring-algorithm changes. A breaking change to
the format itself (renaming a field, changing a type) bumps the major
version; adding new optional fields does not.

## Honest limitations

- This is a v1.0.0 format proposal from a single reference implementation,
  not a ratified standard — it hasn't been reviewed by anyone beyond the
  person who designed it, same caveat as the rest of this project.
- The export is a full, unfiltered dump. At real network scale this needs
  pagination, incremental/delta exports, or a subscription model rather
  than "return everything" — not implemented here, noted as a real gap.
- Nothing about this format prevents a consumer from receiving a
  maliciously incomplete export from a dishonest node (e.g., omitting
  events that would hurt a favored agent's score). Format standardization
  doesn't solve source trust — that's a separate, harder problem this
  document doesn't claim to address.
