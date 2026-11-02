# Snowstorm implementation decisions

## Finite syndrome fingerprints do not prove arbitrary-set truth

The cell's count and GF(2^64) moments x, x^3, x^5 are finite fingerprints.
Passing a singleton/pair decode's algebraic, schedule and membership checks
is not a deterministic proof that it is an element of an arbitrary larger
underlying difference. Host body validation remains a separate requirement.
No probability bound or protocol safety theorem is established here.

During Session development, a supplemental fixture used consecutive explicit
IDs12001 through12010, alternating positive/negative signs. Independent direct
field arithmetic, a Gaussian solver and an exact binary-search schedule
reproduced the failing trace: +12009; −12008,−12010; +12000; −12002,−12006;
then attempted repeated +12002,+12006. The positive12000 was an algebraically
valid singleton alias from a seven-item source residual. The engine correctly
returned recoverable inconsistent_symbols on the repeated claim; raw/reference
reconstruction did not drift. An aligned affine octet such as12000..12007 has
zero XOR of these moments and can have zero signed count.

The exact consecutive-ID fixture is retained as a negative structural-alias
regression, expecting bounded recoverable inconsistency rather than universal
convergence. The separate600 supplemental convergence trials retain all six
difference sizes and100 trials each, but derive IDs with the real short_id
function from canonical fixture transaction hashes and a deterministic fresh
per-trial key. This corrects an unsupported fixture expectation, not the
production algorithm. Frozen acceptance tests were not altered. Full frozen
Node tests remain required and are not replaced by these supplemental tests.

Independent diagnostic provenance: scratch DIAG-session-model-20261026.md and
its independent code/JSON, plus session-model and session-model-diagnosis logs.
The pre-correction scratch fixture SHA256 is
fdbe0dc6c3d9b6b5cfd959c15074a7bd2fd6796551879ffea89cdae5b623755d.
The Session handoff records the corrected and negative fixture hashes and runs.
This limitation must remain explicit in evaluation and paper review.

## Session ownership and hot callbacks

SessionRequest owns exactly one logical request and checked RTT/deadline state.
SessionResponder owns one Store pin and its immutable raw-body, candidate-body,
root and exclusion metadata; expiry releases all dynamic metadata. Node must
sweep responder owners immediately when Store expires pins.

SessionModel captures Pending at open without constructing a peeler. Before a
root-mismatch path uses the model, explicit preparation constructs/reserves the
engine from the current own/plus/minus reference. Own removals while waiting
are retained in plus. RootMatched can therefore close without constructing a
peeler. Done releases engine storage and compacts membership while preserving
its reference. Node owns wave evidence lifetimes and clears the model after
its last permitted scoring wave; it must discover donors before compaction.

Private Peeler observers are borrowed for one run, execute only after a whole
One/Two has committed, and cannot allocate, invoke host code or reenter engine
mutation. SessionModel updates plus/minus and asserts the actual reference
before forwarding the committed audit. Rejecting/resource checks stay in the
precommit policy. The later Node omitted-minus-erasure mutation remains a
separate mandatory proof; an observer-only test cannot replace it.

## Pending support and suspension

Pending eligibility uses current live state: an in-flight fetch, an awaiting
admission record, or an actual committed positive decode still retained in an
OPEN model's plus entry. There is no per-height decode history. Each existing
plus record carries its own provenance bit; copied Pending, pooling and own
removal do not establish provenance. Own admission suppresses Pending without
erasing a genuine tag while that same plus entry remains. Negative removal,
model release and Done compaction erase the tag. Node must count only genuine
OPEN support and install a Done-only fetch before releasing its model support.
All record capacities, including the actual padded plus record size, enter
allocation accounting.

Resource suspension cancels in-flight work and speculative models but retains
every awaiting token, hash, donor generation and reservation. These records
remain eligible under the usual own/rejection filters until their host callback
or tip reset. Host admission remains allowed while speculative work is suspended.
Node prunes confidence only when neither own nor surviving Pending supports it.
These rules follow the separately approved contract corrections; they do not
retroactively describe the earlier frozen harness as consistent.

Supplemental allocation proofs use observable atomic counters, independently
summed pointer ledgers and -fno-assume-sane-operator-new. Calibration exercises
ordinary, aligned and shared ownership allocations and an allocation-free
control. Earlier ordinary-counter snapshots were optimized away around a
shared allocation; independent disassembly identified the cause. Requested
bytes remain measured from actual ownership, without a hardcoded body size.

## Contract v2 decisions

These decisions belong to contract v2 in the parent repository's
`docs/lotus-v2/snowstorm.md`. Nothing above this heading is changed by them. v2
is a contract only and has not been implemented or measured.

### Owner defaults (provisional)

Each default has a tag used in the specification. To revise one, change the named
sections and the listed tests. No other text should depend on it.

| Tag | Default | Sections | Tests | Effect of changing it |
|---|---|---|---|---|
| D1 | A recovered, admitted item enters `W` only through `A` and a strict majority vote | §5.7, §7.1 | T17, T19 | Immediate entry would let one peer reset the root run with each valid disclosure |
| D2 | "Verified recovery" means matching ID and hash plus validation. Only §§1–4 of `mempool-reconciliation.md` are adopted | §0, §7.1 | T19 | Its proposal IDs, Merklix zoom and wire commands stay out |
| D3 | The baseline is the binomial gate with v3 polls | §6, §8.3 | T13, T21 | Only the threshold functions and vectors change |
| D4 | The cut happens at freeze and when idle, and `EpochCutRequest` stays public | §5.4 | T18 | A host can already set `auto_cut=false` |
| D5 | A body arriving after its epoch froze goes to `U`, and the fetch token stays | §5.5, §7.4 | T19 | Records go dormant at freeze instead of ending |
| D6 | Voting may override host policy refusal, per the paper's full rule. The host decides each request. It is implemented after the basic epoch flow, and `policy_override` is off until then | §7.5 | T27 | The flag gates all of §7.5 |
| D7 | K defaults to `min(D,32)` as a Config value, and `D<3` idles | §8.1 | T9, T16 | Change `sample_size`, or the idle rule in §8.1 and §6.9 |
| D8 | Dependency closure is a derived constraint: a child is effectively OUT while an in-tip parent is outside `O_{k-1} ∪ W` | §8.5 | T27 | A pure rule, so no stored state depends on it |

### Questions decided while writing the contract

Each entry gives the question, the alternative and what was taken. These were
consequential or ambiguous, so they are listed for review rather than settled.

1. **Where do v2 declarations live?** Alternative: replace the v1 headers now.
   Taken: `snowstorm::v2` in `include/snowstorm/v2/`, because the frozen v1 harness
   and acceptance sources must keep compiling until adapted. This is a stage gate,
   not compatibility: v1 declarations are removed once in the retirement commit.
2. **Can a host admit a body whose short ID was rejected for recovery?**
   Alternative: keep the v1 exception that blocks it. Taken: yes, it enters `U`.
   The host's admission is the same logical admission, and blocking lets a ground
   invalid body censor a valid one. Rejection suppresses fetching only. Retires
   `T10_matching_invalid_collision_rejects_late_valid_body_explicitly`.
3. **What does idle mean?** Alternative: no active bodies at all. Taken: effective
   `W` is empty. Otherwise peers could prevent a cut indefinitely by disclosing IDs
   that never reach a majority.
4. **What happens with a ground short-ID collision?** Alternative: add a repair
   protocol for colliding bodies. Taken: no repair. It can stall a root run for
   that tip, is counted as `same_ids_different_root` and falls back to ordinary
   relay. Roughly 2^32 work creates one. §13 states this limitation.
5. **How are REPLY cells bounded?** Alternative: the paper's static formula, which
   leaves 4 cells at maximum M. Taken: a per-message bound after the exclusion list.
6. **How does a poller detect a wrong basis?** Alternative: trust the sketch.
   Taken: add `basis_check`. A finite-syndrome alias could otherwise apply a
   positional exclusion to the wrong ID. A mismatch is terminal and nonpunitive.
7. **May a fallback REPLY use positional or Elias–Fano exclusions?** Alternative:
   adopt them. Taken: raw only, since the poller may lack the set, and raw keeps the
   grammar small. Only REPLY_DIFF has positional encodings.
8. **How does a responder report a different tip?** Alternative: silence or reuse
   `prefix_mismatch`. Taken: add `tip_mismatch`, so the poller is not left waiting
   for a reply that will never be useful.
9. **Do abstentions update reply-time estimates?** Alternative: yes. Taken: no,
   because they do not measure transfer of a reply, and they could be used to shrink
   deadlines.
10. **What stops a node spinning when every peer abstains at once?** Taken: a round
    with no observations delays the next start to `round start + duration`. An
    idle node also respects `idle_poll_interval`.
11. **How is Config expressed?** Alternative: doubles. Taken: exact rationals, because
    protocol decisions are exact.
12. **What does `Frozen` carry?** Alternative: the paper's full cumulative set.
    Taken: `E_k` plus the overlay view, because emitting the cumulative set at every
    freeze costs quadratic bytes per tip.
13. **Is there a bucket-wide removal?** Alternative: keep it. Taken: no, because
    the host always knows the exact body.
14. **Does a responder need a work budget?** Taken: yes. One small poll can cost
    O(M) in proofs and historical encoding, and that work is not proportional to
    received bytes. Defaults are derived and configurable, not measured.
15. **Does the freeze check keep a separate manifest class for v2 headers?**
    Taken: no. `include/snowstorm/` already matches the checker's allowed paths.
16. **Do parents unknown to the core block a child?** Alternative: yes. Taken: no,
    they are treated as confirmed, and it is a host duty not to forward an
    untracked in-mempool parent's child. The core cannot tell these apart.

### Open risks

- **Exact run-threshold cost.** Exact `T_r` at K of 128 or more may be expensive. An
  implementation may need digest-pinned certified tables, which §8.3 permits. This
  has not been tried.
- **Maximum M.** v2 keeps M at or below 262,112. Above that, one message cannot
  carry a complete exclusion list.
- **Unmeasured behaviour.** No measurement covers chained transactions under
  dependency closure, completion on all-terminal rounds, or the isolated
  recovered-item path. Sizing defaults are under separate review.
