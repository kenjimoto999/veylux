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
  "format_version": "1.1.0",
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

## Attestations — an opaque envelope, deliberately

### Why this exists

External review (GitHub issue
[erc-8004/erc-8004-contracts#92](https://github.com/erc-8004/erc-8004-contracts/issues/92),
comment from `RomasBartas`) made a correct observation: every defense
Veylux has built — stake tiers, conductance, SybilRank propagation,
arbitration — raises the *cost* of controlling many identities, or
relocates *who* you must trust. None of them **bound how many identities a
single real human can hold**. That bound, if achievable at all, requires
some form of human verification — which is also the actual conclusion of
the empirical study this project cites (arXiv:2606.26028): reputation
stays manipulable until anchored in robust human verification.

### Why Veylux does not implement personhood itself

Verifying humans requires trusting a verifier. Veylux's design has
consistently refused to introduce a single point of trust, and
permissionless entry (anyone can mint an identity with no gatekeeper) is
a core property. Becoming a personhood authority would break both.

So Veylux does the same thing it did when asked to be the canonical
scorer: it defines a carrier and declines to be the authority.

### The envelope

```json
"attestations": [
  {
    "agent_id": "<hex-encoded public key>",
    "scheme": "<free-form, unregistered scheme identifier>",
    "payload": { "...": "arbitrary, scheme-defined, never read by Veylux" }
  }
]
```

Veylux specifies exactly three things:

- **`agent_id`** — which agent the attestation concerns, so consumers can
  join it against the rest of the export.
- **`scheme`** — a free-form string naming the scheme, so a consumer knows
  which parser to reach for. Issuers version their own payloads here (e.g.
  `example/v1` → `example/v2`) independently of this format's version.
- **`payload`** — arbitrary, scheme-defined data.

**Nothing about `payload` is specified by Veylux** — not signature format,
not proof system, not field names, not versioning. This is deliberate.
A richer, prescriptive schema would confer soft standard-setting power on
Veylux over how personhood proofs must be structured, and would advantage
issuers whose existing designs happen to match it. Keeping `payload`
opaque means a scheme that does not exist yet, using cryptography nobody
here anticipated, fits exactly as well as any scheme that exists today.

### Non-endorsement clause

> Veylux does not validate, endorse, rank, or maintain any list of
> attestation schemes or issuers. The `scheme` field is a free-form,
> unregistered string. Inclusion of an attestation in this export means
> only that **someone submitted it** — not that Veylux, or anyone else,
> considers it valid, genuine, or trustworthy. Consumers who wish to use
> these attestations must independently decide which schemes and issuers
> they trust, and must parse and cryptographically verify `payload`
> themselves. **Veylux never reads `payload`.**

That last sentence is an architectural commitment, not a promise of good
behavior: `reputation.Engine.ExportSignals` takes the attestation store as
a *parameter* rather than holding it as a field, so no scoring code path
in the engine can read attestation data even by accident. See
`attestation/attestation_test.go`'s `TestAttestationsNeverAffectScoring`,
which asserts that an agent with 15 attestations scores identically to an
otherwise-identical agent with none.

### What this means practically

- Attestations are **never required**. An agent with none is not penalized
  in any way — permissionless entry is fully preserved.
- Attestations **never affect Veylux's own scoring**, tiering, or
  suspicion values.
- `POST /v1/attestation` is deliberately unauthenticated. This is safe
  *specifically because* Veylux never acts on the data: a forged
  submission cannot change anyone's score. Verifying authenticity is the
  consumer's job.
- Payloads round-trip byte-for-byte (stored as `json.RawMessage`), so a
  signature over the payload's exact bytes remains verifiable — see
  `TestPayloadRoundTripsUnmodified`.

## Versioning policy

`SignalFormatVersion` (currently `1.1.0`) is versioned independently from
`ProtocolVersion` (see `version.go`). The intent, per the review that
prompted this: the export format should be able to stay stable across
multiple generations of scoring-algorithm changes. A breaking change to
the format itself (renaming a field, changing a type) bumps the major
version; adding new optional fields does not.

## Honest limitations

- This is a v1.1.0 format proposal from a single reference implementation,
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
