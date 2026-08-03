# Veylux — Self-Review Notes (Not a Security Audit)

## What this document is, and isn't

This is a self-review pass by the same people who wrote the code — looking
for the categories of issue a professional auditor would check first. It is
explicitly **not a substitute for a real audit**. The whole point of an
external audit is that someone with no stake in the code being "good"
looks at it; a self-review has the same blind-spot risk as the self-designed
adversarial tests already flagged in the whitepaper. Treat this as a
starting checklist for a real auditor, not as clearance.

## Known risk areas, stated plainly

### 1. Denial-of-service surface

- **Unbounded event history growth**: `reputation.Engine` stores every
  event for every agent forever, in memory, with no pruning. An agent
  (honest or malicious) that generates enough verified events could grow
  memory usage without bound. A real deployment needs either a retention
  policy (e.g. drop fully-decayed events older than N half-lives) or a
  persistent, paginated store rather than an in-memory map.
- **`graph.PropagateTrust` cost scales with network size**: full power
  iteration is O(iterations x edges), run on a timer (every 30s in the
  reference server). On a very large or fast-growing network, this could
  fall behind — the background refresh loop has no backpressure or
  overlap protection if one refresh takes longer than the interval.
- **No rate limiting on the HTTP API** (`api/server.go`): `/v1/event` and
  `/v1/stake` have no request throttling. An attacker could spam either
  endpoint to inflate memory/CPU cost even without a well-formed Sybil
  attack — this is a basic availability gap, not a reputation-logic one.

### 2. Trust assumptions — partially addressed, still incomplete

- **`RecordEvent` previously trusted its caller completely** with no
  authentication at all. This has been partially fixed: `/v1/event` now
  requires a Bearer token (`VEYLUX_SETTLEMENT_TOKEN`) via
  `requireSettlementAuth` in `api/server.go`, using constant-time
  comparison to avoid leaking timing information. **This is a minimal
  fix, not a complete one** — it's a single shared secret suitable for one
  trusted settlement source, not per-caller credentials, scoped
  permissions, or audit logging of who submitted what. A real
  multi-settlement-source deployment needs more than this.
- **Still unresolved**: no verification that a counterparty ID
  corresponds to a real, registered agent — the token gates *who can
  submit events*, not *whether the event's contents are sane*. Confirmed
  via manual testing (a placeholder string was accepted as a valid
  counterparty ID without error) and not yet fixed.
- If `VEYLUX_SETTLEMENT_TOKEN` is unset, the server falls back to
  unauthenticated mode with a loud startup warning, intentionally, for
  local development — this is not safe for anything beyond that.

### 3. Numerical/logic edge cases

- Fixed by this project, but worth an auditor re-checking independently:
  floating-point summation order non-determinism (see graph.go's sorted
  iteration) and the decay-induced timing sensitivity in concurrent score
  comparisons (see reputation/benchmark_test.go's epsilon comment). Both
  were real bugs found through actual testing, not hypothetical.
- **Integer overflow in `stake.Ledger`**: `Bond.Amount` and `Slashed` are
  `uint64`. `Deposit` does `b.Amount += amount` with no overflow check. An
  agent depositing near `math.MaxUint64` repeatedly could theoretically
  wrap around — low real-world likelihood given bond sizes, but a real
  auditor would flag unchecked arithmetic on financial quantities as a
  matter of course.

### 4. Algorithmic limitations, honestly restated

- Both Sybil-detection algorithms (local conductance, SybilRank-style
  propagation) are heuristics validated against attacks this project
  itself designed — see `TestBridgeAttackDefeatsConductanceAlone...` and
  the expanded suite in `attack_suite_test.go`. An adaptive attacker who
  studies this exact codebase might find attack shapes neither algorithm
  catches. **Update:** as of the external review in section 5 below, this
  is no longer purely hypothetical — a real reviewer identified a concrete
  gap (seed dilution) that self-testing had missed. See section 5.
- Small networks inherently read as more suspicious than large ones under
  local conductance — confirmed directly via manual testing against the
  live server (a 2-agent isolated pair and even a 5-agent mesh both showed
  high suspicion scores purely from network size, not malicious intent).
  This is a known, documented limitation, not a hidden one — but it means
  a newly-launched Veylux deployment with few users would flag its EARLIEST
  honest participants as suspicious, which is a real bootstrapping problem
  worth solving before any production use. **Still unsolved.**
- No comparison has been run against the EigenTrust-style, wallet-age, or
  reviewer-reputation systems already live in the ERC-8004 ecosystem, on
  shared test cases. `TestNaiveBaselineComparison` measures improvement
  over doing nothing, which is a much lower bar than improvement over the
  systems already in production use elsewhere. **Still unsolved.**

### 5. External review findings (GitHub issue erc-8004/erc-8004-contracts#92)

Credit: `renezander030` raised three points worth recording precisely,
since they're the first critique of this project from someone who didn't
build it — exactly the kind of scrutiny section 4 above says hasn't
happened yet.

**5a. "Filtering a lake that's already polluted."** Their argument: if
60-90% of an ecosystem's existing feedback graph is already Sybil-
coordinated (per the empirical study cited in the whitepaper), then a
scorer comparing against that graph's own structure is comparing against
data that's mostly already compromised. **Response:** Veylux's propagation
signal is seeded from staked agents specifically, not from the general
feedback graph — a meaningfully different starting point. **But this is
not a full rebuttal**: if minimum stake is cheap enough to acquire at
volume, the seed set itself dilutes the same way. This was a genuine,
previously undocumented gap. **Status: FIXED**, via convex seed weighting
(`stake.SeedWeight`, `SeedConvexityExponent = 1.5`) — see
`stake/seedweight_test.go` for a test proving splitting capital across 100
fake identities now retains only ~10% of the seed influence of staking
honestly as one identity, versus 100% under the old linear model. The fix
introduces a new, honestly-stated tradeoff: convex weighting also
amplifies large legitimate stakers relative to small ones, increasing
whale/centralization influence over who seeds network trust. The exponent
(1.5) is a starting point for discussion, not a value derived from formal
analysis.

**5b. "Sybil topologies adapt to whatever threshold the scorer
publishes."** Since Veylux is open-source and publishes its exact
suspicion-scoring logic, an adaptive attacker can read the whitepaper and
construct a topology specifically engineered to stay under whatever
threshold is published. **Status: SUBSTANTIALLY ADDRESSED, EXPLICITLY NOT
"SOLVED."** This is the sharpest point raised, and it belongs to the same
category of problem as spam filtering or fraud detection generally — a
permanent arms race against an adversary who can read the defender's
code. No system in that category honestly claims to be "solved," and
claiming otherwise here would be exactly the kind of overclaiming this
document exists to avoid. What was actually built, and what each part
does and doesn't achieve:

- **Epoch-jittered tier ceilings** (`reputation.currentTierCeilings`,
  `EpochDuration`, `CeilingJitterRange`) — the published base ceilings
  (`baseTierCeilings`) are perturbed by up to ±10% each 6-hour epoch,
  seeded from aggregate network state (total stake + total event count)
  rather than a fixed formula. This raises the cost of adaptation from
  "compute once against a static number" to "continuously re-optimize
  against a moving target." **Honest limit, stated in the code's own doc
  comment**: the seed is not a cryptographically secure randomness source
  — a large enough attacker contributing significant stake/event volume
  could partially influence or estimate it. A production deployment
  wanting a hard unpredictability guarantee needs an external randomness
  beacon (e.g. drand), not implemented here.
- **Boundary-clustering detection** (`reputation.DetectBoundaryClustering`)
  — flags agents whose scores sit suspiciously close to their tier's
  ceiling, when an unusually large fraction of their tier-peers do the
  same. This is a genuinely different, second-order signal from
  conductance/propagation — it catches "many agents independently tuned to
  land just under a cutoff" as a population-level tell. **Honest limit,
  stated in the code's own doc comment**: an attacker aware of this
  specific detector could evade it by deliberately scattering scores
  instead of clustering them — this closes one evasion pattern, not
  evasion in general.

Together, these two mechanisms make static, one-time threshold
optimization meaningfully more expensive and add one new detectable
evasion signature. They do not, and cannot honestly be claimed to,
eliminate adaptive threshold gaming as a category — that would require
solving the same open problem every adversarial security system faces.

**5c. Three places the scoring computation could live, each with a
different trust cost** (client-side library, attested scorer through a
validation registry, or write-time cost) — their recommendation was to
standardize the signal **format**, not the scoring **algorithm**, since
formats outlive scoring heuristics. **Status: IMPLEMENTED.** See
`SIGNAL_FORMAT.md` and the new `GET /v1/export` endpoint /
`reputation.Engine.ExportSignals` — raw stake commitments and verified
events are now exported with zero scoring applied, so a different scorer
(client-side detection, write-time-cost-only, wallet-age heuristics) can
consume the same underlying signals Veylux computes internally.

**5d. Write-time cost, and the dispute/arbitration gap it depended on.**
Originally implemented as a PARTIAL mechanism
(`reputation.EventsPerDayForTier`, `RecordEventChecked`) — rate-limiting
event submission by stake tier, explicitly documented at the time as
incomplete because real slashing needed a dispute/arbitration layer that
didn't exist. **Status: NOW STRUCTURALLY COMPLETE, with an honestly-scoped
remaining limitation.** The `dispute` package adds staked-arbiter majority
voting (`dispute.Registry`, minimum `stake.TierTrusted` to register as an
arbiter) and `dispute.ApplyVerdict`, which wires a `VerdictFraudulent`
resolution to BOTH a real stake slash (`stake.Ledger.Slash`) AND a real
reputation consequence (`reputation.Engine.InvalidateEvent`, which flips
the disputed event to actively count against the accused via existing
decay math). This is tested end-to-end: `dispute/dispute_test.go`'s
`TestFraudulentEventSlashedAndInvalidated` proves both consequences fire
correctly, and `TestHonestEventUpheldHasNoConsequence` proves a genuine
event survives a bad-faith dispute unharmed.

**The remaining limitation is stated plainly, not hidden**: this doesn't
eliminate the underlying trust problem, it relocates it — from "trust
arbitrary event submitters" to "trust that the staked arbiter pool isn't
majority-controlled by one actor." That's a strictly smaller, more
accountable (staked, slashable-in-principle) surface, but it is not
trustless. `dispute/dispute_test.go`'s `TestArbiterCollusionSucceeds` is
included ON PURPOSE to demonstrate this exact failure mode — a colluding
majority of arbiters can and does force a false verdict in that test, and
the test asserts that outcome rather than hiding it. No dispute-resolution
system the authors are aware of (Kleros, Aragon Court, or otherwise)
claims to fully close this "who arbitrates the arbiters" question, and
this reference implementation doesn't claim to be the exception.

## What a real audit engagement should specifically be asked to check

1. Add authentication/authorization to `RecordEvent` and the `/v1/event`
   endpoint, then re-verify the whole test suite still holds.
2. Stress-test the graph algorithms against attack patterns designed by
   someone who did NOT write this codebase.
3. Review `stake.Ledger` for financial-arithmetic safety (overflow,
   rounding, slashing edge cases) with the rigor applied to smart contract
   audits generally, even though this reference implementation is off-chain.
4. Load-test the HTTP API and the propagation refresh loop under realistic
   concurrent request volume, not just the correctness-focused Go tests
   included here.
5. Independently attempt the "small network looks suspicious" bootstrapping
   problem noted above — is there a principled fix, or does this require a
   fundamentally different approach for early-stage deployments?
6. Formally analyze whether `SeedConvexityExponent = 1.5` is the right
   value, or whether a different exponent (or a different function
   entirely) better balances Sybil-splitting resistance against
   whale-centralization risk (see section 5a).
7. Evaluate whether the epoch-jitter seed (section 5b) needs a real
   external randomness beacon for production use, and whether
   `BoundaryClusterEpsilon`/`BoundaryClusterSuspicionThreshold` are well-
   calibrated against real attack data rather than the illustrative
   values chosen here.
8. Independently attempt to defeat `DetectBoundaryClustering` by
   deliberately scattering fabricated scores rather than clustering them
   — the doc comment predicts this evasion is possible; verify.
9. Stress-test the `dispute.Registry` arbiter-collusion boundary
   (section 5d) against more realistic pool sizes and stake
   distributions than the small hand-built scenario in
   `TestArbiterCollusionSucceeds`.

## Bottom line

This project has real, tested defenses against the specific attacks it was
built to catch, and real, honestly-documented gaps everywhere else. Both
halves of that sentence are true at the same time, and a professional audit
is the next real gate before this should be trusted with anything of value.
