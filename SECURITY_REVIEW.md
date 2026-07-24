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
  catches. This has NOT been tested by anyone other than the original
  author as of this writing.
- Small networks inherently read as more suspicious than large ones under
  local conductance — confirmed directly via manual testing against the
  live server (a 2-agent isolated pair and even a 5-agent mesh both showed
  high suspicion scores purely from network size, not malicious intent).
  This is a known, documented limitation, not a hidden one — but it means
  a newly-launched Veylux deployment with few users would flag its EARLIEST
  honest participants as suspicious, which is a real bootstrapping problem
  worth solving before any production use.
- No comparison has been run against the EigenTrust-style, wallet-age, or
  reviewer-reputation systems already live in the ERC-8004 ecosystem, on
  shared test cases. `TestNaiveBaselineComparison` measures improvement
  over doing nothing, which is a much lower bar than improvement over the
  systems already in production use elsewhere.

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

## Bottom line

This project has real, tested defenses against the specific attacks it was
built to catch, and real, honestly-documented gaps everywhere else. Both
halves of that sentence are true at the same time, and a professional audit
is the next real gate before this should be trusted with anything of value.
