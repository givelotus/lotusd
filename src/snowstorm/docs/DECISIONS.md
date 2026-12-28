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

Contract v3, in the next heading, supersedes these where it says so. They are kept
because the reasoning still explains the entries v3 did not change.

### Provisional defaults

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

## Contract v3 decisions

These belong to contract v3, which resolves the independent review of v2 in
`docs/plans/snowstorm-node/contract-v2-review.md`. **Every decision here is
provisional, and no owner answer exists yet.** The coordinator chose them, including
the answers to review questions Q1 to Q6, with reasoning from the review. No agent
message substitutes for the owner's decision. v3 is a contract only
and has not been implemented or measured. Tags marked SIM depend on a separate simulation
lane that had not reported when this was written.

### Defaults (provisional)

| Tag | Default | Sections | Tests | Reasoning | To change it |
|---|---|---|---|---|---|
| D1 | Unchanged, but applies only while `W` is nonempty. A strict majority of K is `t_out` (§8.2) | §§5.7, 7.1 | T17, T19 | Only then is there a root run to protect | With D9 |
| D2–D5 | Unchanged | As v2 | As v2 | Not contested by the review | As v2 |
| D6 | **Rewritten for v5, provisional candidate, amended in v5.1, v5.2, v5.3, v5.4, v5.5, v5.6, v5.7, v5.8 and v5.9.** A host holds a validated conflicting body (holding set), votes pick the side in `W`, a member that isn't kept is blocked even when stored OUT (v5.4), an unresolved set's outpoints are marked until the tip after the bound, 30 rounds at K=37 and up to 73 near the floor (v5.6), and after a freeze the host drops the loser in bounded steps. FINAL-in lifts a mark. A denial marks listed outpoints with fewer than two tracked spenders, only after validation. A budget refusal marks nothing. A denial lift restarts a clock once per outpoint per tip. An evidence gate is optional and off. **Denial doesn't fail safe.** **The drop reverses the earlier default that a frozen winner doesn't replace the loser,** which was the coordinator's recommendation | §§1.5, 5.4, 7.1, 7.3, 7.6, 7.7, 8.2, 8.5, 13 | T33, T37-T41, T54 | The owner's direction on double spends, the v5 draft's review, the reviews of v5, v5.1 and v5.2 and the simulation. See the v5, v5.1, v5.2, v5.3, v5.4, v5.5 and v5.6 sections | §1.5 items 11 and 12, §8.5. `V3-OVERRIDE-DESIGN-NOTE.md` is superseded |
| D7 | K defaults to 37 (`a=23`, `q=0.4645`), configurable, latched by D13 and capped by D11. K=32 stays valid and in the built-in table range. **K is at least 7, by owner decision:** `D<7` opens no round, and the node keeps answering and relaying. K from 7 to 8 tolerates one lagging or silent peer on a lone item, slowly, and two silent peers. K=7 tolerates no hostile peer. K of 8 or more is the floor for tolerating one, for freezing, not for landing a double spend. A double spend has narrower limits near the floor (§8.5) | §§8.1, 8.3 | T9, T16, T13 | The owner prefers a prime K and is choosing between candidates. 37 is the coordinator's pick from those. Primality has no mathematical benefit here: what matters is how the threshold rounds. Calculation only, with independent `Bin(K,f)` support and root budget 1e-9: expected rounds to freeze at f=0.70 are 958 (K=31), 686 (K=32), 622 (K=33), 292 (K=37) and 199 (K=41); at f=0.90 they are 3.5, 3.4, 3.4, 3.2 and 3.1. `R` is 263 at K=37 against 94 at K=33, which only affects the slowest path at exactly the gate | Change `sample_size`, with table coverage |
| D8 | Unchanged for `W`. **v5.6.1:** closure blocks every child it names, so a stored-OUT or contested child with a parent out gains no IN run. **SIM** for its effect on chains under flips and the new vote rule, which is untested | §8.5 | T27 | Review M7 expects convergence, and suspects a child can reach a real FINAL-out | Awaits simulation |
| D9 | **Resolved as variant B, in the model only.** While `W` is empty, discovery never classifies OUT. An open body stays in `U`, a recovered body reaches `U` on admission, and an idle cut becomes due. Disclosure affects cut timing, never content | §§5.4, 7.1, 7.4 | T29 | The simulation: variant A froze 0.00 in its load cells. Not node evidence | §§5.4 and 7.1 only |
| D10 | **Resolved as variant B, with the return step, in the model only.** An idle cut returns active-OUT and retired bodies to `U`, discarding item state, with no epoch advance. B' (discovery rule only) is rejected. At most one automatic idle cut per window, and the empty-cut rule of §5.4. `min_cut_interval` stays 0, and no nonzero value is known safe | §5.4 | T18, T29 | B against B': one transaction 1.00 against 0.65 to 0.95, and fetch 10 at rate 0.1 gave 1.00 against 0.00. The cut limit never fired unforced, and is kept as a bound | §5.4 only |
| D11 | Score on a fixed integer lattice, `s=4`, `T_r` over the integer sum by a normative integer recursion with `Q=2^120`. `sample_size` at most 128; the built-in table covers K in 3..64 | §8.3 | T13 | Review B2. `s=4` against `s=8` differs negligibly (K=32, y=23: 70 against 69 rounds), and `s=2` is visibly worse | Change the constants in `evidence.h`, table bytes and vectors |
| D12 | Failure marks charged to the donor, with a quota per connection. Global ceiling reachable only through many PeerIds | §§7.3, 12 | T12, T35 | Review B4 | §12 quotas |
| D13 | K latched at the first round after a reset, and raised only at rollover, tip or performed idle cut. From v5.1, `K=min(K,D)` at every other round start. Churn at `D>=K` clears nothing | §8.1 | T30 | Review B5, and v5 review H1: with K=37 latched at D=24, one silent peer shed every item | §8.1 |
| D14 | `max_round_duration` (16 s default, unmeasured) and decay toward normal. From v5, a late reply updates its peer's estimate and casts no vote | §6.9 | T16, T21, T52 | Review B6, and node review B2 | §6.9 |
| D15 | State selected by prefix root against retained records, epoch number as hint. A node apart from its peers rejoins by catch-up (`mode=2`), appending later batches, with paced rounds and a probe outside K from v5.1. Every overlay of the tip is retained. **Completion under traffic converges in the model with no loss at subset shares up to 30%, and stalls everyone at 19% per-slot loss at a 30% share.** A node that froze the losing side, a denied node and an unselected superset freeze nothing more unless `a` peers share their root | §§5.6, 6.4, 6.11, 12, 13 | T32, T42-T46 | Reviews B2 and H1 of the v5 draft, B2, H2 and M1 of v5, and the delta on v5.1 | §6.11 |
| D16 | Ground short-ID collisions: one body per bucket in `W`, adoption by `root_vote`, and a repair exchange with per-peer limits. Marks on the repair path key by hash | §§3.2, 6.1, 6.6, 6.12, 8.5, 13 | T23, T47-T51 | The v5 draft's review (H5, M4) | §§6.12, 8.5 |
| D17 | `TipChanged` is delivered after the reorg settles. There is no `TipSettled` event or settling state in the core | §§1.5, 11.3 | T36 | See below | §§1.5, 11.3 |
| D18 | Node-wide responder bucket, per-poll base cost, charge at upper bound before work, balances starting small. Reply peels draw on no budget, and peel work has a stated bound from v5 | §§6.4, 12 | T34 | Review H4, node review H2 | §12 |
| D19 | **New in v5, provisional.** In a round sampling every pollable peer, a node draws one coin and skips this round's §8.2 update on items below `a` on both sides when it is 0 | §§1.4, 8.2 | T7, T37 | Node review B1. Reversed hysteresis doesn't remove the lock. A skipped update equals an ignored round | §8.2 |

### Questions decided while writing v3

1. **H8: `TipSettled` or `TipChanged` after re-admission?** Taken: `TipChanged` after
   re-admission. Read at `origin/main` `666033be0e`, and corrected by the v4 section:
   `ActivateBestChainStep` runs `updateMempoolForReorg`, which re-admits and then trims,
   inside `cs_main` and `MempoolMutex()`. So one "settled" journal mark can be written at
   the end of the same critical section with no new lock and no blocking. The host's owner thread applies journal entries to a shadow set up to that
   mark and delivers one event. `TipSettled` needs the same mark, and adds core state, a
   lost-signal stall and a timeout. Fast-sync paths with no re-admission mark at once.
2. **Is `T_r` the exact tail of the integer sum?** Taken: a normative round-up recursion
   instead. The exact rational tail needs numerators of about 18.8 kbit. Rounding each mass
   up keeps the budget as an upper bound, scaling by `2^r` makes the threshold constant at
   `4b`, and two exact fixed-point implementations give portable bytes with 256-bit
   intermediates. Exact-rational and fixed-point calculators agreed at K of 3, 4, 5, 8, 16
   (r up to 30–50) and 32 (r up to 12). This is a refinement of the coordinator's rule.
3. **Can an idle cut raise K?** The review said raise only at rollover. Taken: also at a
   performed idle cut and a tip, since no run exists at those points. Otherwise a node that
   started small would stay small while idle.
4. **Do donors have a claim limit as well as a mark quota?** Taken: yes,
   `max(16, floor(P/8))` live records per first donor. The review's marks quota alone leaves
   a sibling attack in which one peer fills `P` with slow fetches. This goes beyond the
   coordinator's list.
5. **How does a resync end an awaiting record (B3e)?** The review compared the record's
   sequence with `S`. `BodyOutcome` carries no sequence, so taken: any awaiting record
   whose body is absent from `entries` ends. The rare cost is that a body committed above
   `S` arrives as an ordinary admission to `U`, without item state.
6. **Does an override flag stay as a stub?** Taken: no.
   `policy_override`, `policy_waiting`, `AdmissionMode`, `AdmissionAuthorization`,
   `override_declined` and `BodyOutcome.descriptor` are removed from the headers, since
   nothing in the base flow may depend on them.
7. **Is the veto still gated?** Taken: no. FINAL-in waiting and its exits are unconditional
   (§7.5).
8. **H5 shape?** Taken: `ApiError last_error() const noexcept`, which is simpler than an
   action, since every failure stays local and needs no ordering against other actions.
9. **Is a run table part of the core's memory bound?** Taken: no. It is shared, immutable
   and built outside the core, so it counts as host memory.

### Open items

- **Owner review** of every tag above, and of Q1 to Q6, and the choice among prime K candidates.
  The coordinator's answers are not owner answers.
- **Simulation lane:** D9, D10, D8 on chains, and `min_cut_interval=0`.
- **Unmeasured values:** `max_round_duration`, all budgets and quotas, `min_cut_interval`
  and the `apply(empty, M)` cost of about 4.7 million hash operations at maximum M.
- **Sizing:** the policy is open (§6.8). The interface and hostile-input bounds are fixed.
- **Run table digest:** not recorded until Stage B, with two independently written
  generators. Table generation at K in 3..128 needs about `1.1·10^12` DP transitions, so it
  is offline work.
- **§8.8:** nothing bounds the probability of a split freeze. Live asynchronous replies and
  correlated preferences are open obligations.

## Contract v4 decisions

These belong to contract v4, which resolves the independent re-review in
`docs/plans/snowstorm-node/contract-v3-review.md`. **Everything is still provisional and
unfrozen, and no owner answer exists yet.** Earlier tags stay in force, except as stated.

### Open owner question: D6

**The blast radius is larger than v3 said.** A variant or conflict split stops the whole
network for that tip, not a minority. By calculation, assuming independent support at K=32,
expected rounds to freeze are about 3.3 million at 65% agreement, 686 at 70%, 24 at 75% and
8.9 at 80%. At K=37, the v4.3 default, they are about 1.7 million, 292, 18 and 7.4. An even split, which an ordinary double-spend race can produce, stops everyone when only that pair is in `W` (v4.5 qualifies this; see §13).
The attacker's cost is one transaction per block. A simulation is checking the numbers.
Ordinary block validity and relay are unaffected.

The D6 decision itself is unchanged for now: no override or replacement in this version. The
owner has to decide whether that still stands. Everything depending on it sits behind one
seam, the `refused` row of §7.3 and `RefusalReason` (§7.6), and a later replacement would
reach the core through the journal as ordinary removals and admissions. So adding it stays
additive. Only T33 and that row would change.

### Decisions taken

1. **N1. When do charges reset?** Taken: at tip reset, with the over-quota flag. Reconnects
   already buy a new quota, so this costs no security, and it stops honest long-lived peers
   being muted permanently (§§11.3, 12).
2. **How is `failure_quota` kept from being aimed at honest peers?** Taken: split marks into
   fault and refusal. Both count toward `Q`, since they use the same storage, but the report
   fires only when fault marks alone reach `Q`. An attacker's split can still spend an honest
   peer's quota at one node until the next tip. That is stated in §13.
3. **M3. How does an awaiting record exit?** Alternative: a journal position in
   `BodyOutcome`. Taken: `awaiting_admission_limit`, for final and nonfinal records. It needs
   no change to the host event and covers any lost notification. The cost is that a very slow
   admission loses item state and enters `U`.
4. **M1 and L2.** The return step is now unconditional on every performed idle cut and sets
   `recovery_epoch` to 0, so §8.1's "no run exists at those points" is true without exception.
5. **M2.** A live record's discloser is registered as an alternate, uncharged, without being
   able to change anything else, and an over-quota donor is not registered.
6. **M4.** Row 2 is now an open body, ahead of the quota row, because it creates no claim.
   While suspended, only an `awaiting_admission` record retargets from dormant.
7. **M5.** A cut stays due until performed, and only `TimerFired` performs an automatic idle cut. A
   cut with an empty selection counts as performed.
8. **M6.** The decay's `normal` is computed at the next round start, for that round's sample.
9. **M7 and L4.** One list per scope, inclusive of its `R`. Generators need arbitrary
   precision for `v(y)` and `e'`, and 256 bits for the recursion.
10. **Math lane interfaces.** `FallbackInput` lends `{index, empty}` cells and a workspace.
    Both floor fields say the bound holds only for honest cells. Extension work is charged as
    it runs, and a distinct ID counts its 56-byte item record and 128-byte schedule row, plus
    the 32-byte slot table share that v4.2 added.
    The 128-byte rule now reads per record type.
11. **Parking.** Miner-template lag and bounded receiver parking are named as local host
    policies, §1.5 item 10, with no core state. They are Stage D work.

### H8 corrections to D17

D17 stands. These correct its reasoning, at `origin/main` `666033be0e`, and name the mark sites:

- **`ActivateBestChain`:** the locks span the **inner** loop only, from `validation.cpp:7811`,
  and are released between segments. Each section is consistent and settled, so one mark per
  section. A deep reorg coalesces only because of the fixed slot.
- **`UnwindBlock`:** one scope covers all disconnects, with re-admission in a `Defer` at scope
  exit (`:8104`). The mark goes after it runs, by an RAII object declared before `deferred`
  or inside the lambda. It is also needed where `disconnectpool.isEmpty()` skips the update,
  and on the `ret=false` path. `UpdatedBlockTip` does not fire here, so the mark is the only
  signal.
- **`ActivateVerifiedFastSyncPivot`:** mark only on the branch that changes the tip. The else
  branch (`:4149`) calls `ConnectBlockReset` with no tip change, so a hook there would be false.
- **Snapshot activation** (`:11712`): needs its own mark.
- **Others:** `PreciousBlock` reaches `ActivateBestChain`. `LoadChainTip` precedes mempool load
  and is covered by §11.4. System-error returns (`:7586`, `:7674`) are fatal, and RAII covers
  them.
- **First mark:** `importMempool` removals (`:7579`) precede the first `ConnectBlockReset`.
  The first mark goes at the section's first mutation, or the owner reads only up to a
  settlement mark.

### Declined

Nothing in the re-review's Medium or Low lists was declined.

## Contract v4.1 corrections

v4.1 applies corrections V1 to V6 and the smaller notes from the "v4 verification" section of
`docs/plans/snowstorm-node/contract-v3-review.md`. It adds no decision, and everything stays
provisional. Two entries needed a definition rather than rewording:

- **Refund (V5).** v4's "difference between that bound and the cells actually sent" could read
  as refunding nearly everything. It now reads `reply_cell_room` minus cells sent, so a
  mid-extension abstention, which sends none, refunds that part only.
- **Sizing and votes (V4).** Sizing, and any platform variation in it, can change abstentions,
  runs and FINAL timing. It cannot change what a decoded reply votes.

## Contract v4.2 corrections

v4.2 applies four corrections from the finished math work. It adds no decision or rule, changes
no budget figure, and everything stays provisional.

- **Cached cells.** `max_cells+1` from M=131071, because probe 131071 lies above the prefix.
- **Units.** Extension work is an upper bound, with re-walks and non-consecutive searches
  charged, and one hit possibly charged twice.
- **Unit costs.** One run under load measured about 5 to 90 ns per unit. Any time limit must
  assume the dearest shape. If all of the node-wide `2^24` units per second were extension work,
  the dearest shape would be about 1.5 seconds of work per second, so that default needs
  measuring before it can be called a time bound.
- **Bytes and §2.** 216 bytes per item at maximum M, about 57 MB, in place of 184 and 48 MB. §2's
  results are normative, and its table and instruction choices are implementation.

## Contract v4.3 default K

v4.3 changes the default `sample_size` from 32 to 37 and nothing else. It adds no semantics, and
everything stays provisional. See D7 for the reasoning and its limits.

- **K=32 remains supported.** It stays valid and in the built-in table range. Its check values
  and vectors stay wherever they test the formula rather than the default.
- **K=37 check values.** `a=23`, `e'(a)=17`, `e'(K)=436`, `R` 263 root and 272 item, `T_3` 578
  and 595, `T_4` 643 and 660, from the scratch integer generator that also reproduces the K=32
  row. This is not an independent oracle.
- **Correction to earlier reasoning.** D7 used to say K=33 beats K=32 at about 70% support, by 41
  rounds against 70. That compared 72.7% support with 71.9%, so most of the gap came from how the
  fraction rounds to a whole peer count. At the same f the gap is about 10%: 622 against 686 rounds
  at f=0.70.

## Contract v4.4 answers

v4.4 answers the node implementer's Q1 to Q13 and corrects §13. Everything stays provisional. `CONTRACT.md` has the table of each answer and what it affects, and this section records the reasoning for the ones that changed behaviour or text.

### Provisional defaults

The overnight goal lists these as defaults for unanswered decisions, except K=37, which is D7's. The owner hasn't decided any of them and can reverse each: K=37; an unresolved double spend may leave after bounded time and wait for a block; a frozen winner doesn't replace the loser in the mempool; a real conflict frozen on both sides stays split until the next tip; a flip may override first-seen. v4.4 adds no mechanism for leaving after bounded time or for a flip. The next revision takes those from the simulation.

### Q10: FINAL-in with stored OUT

Ruled out. The run and the counters measure different things, so a run may qualify while `count_out` is larger (reported at seed 2730009, counters 8 and 10; I didn't rerun it). Holding FINAL back until the counters agree would delay a decision that has spent its confidence budget, on the strength of stale history. Leaving the state in place makes §8.5's "live FINAL-in winner" block nothing and leaves an item that can never leave. So FINAL-in sets stored IN.

### Q7: variants

The implementer's reading was literal and conservative, and this revision doesn't keep it. It made a child's membership depend on whether a node also tracks the other variant, which nodes can legitimately differ on, and so split roots. A frozen variant with a live other variant would block the child for the whole tip. The worry that this admits "a child of the losing variant" doesn't apply: a child names a TxId, which variants share, along with their outputs, so it's valid under the kept one.

### Q13: small populations

Checked with a separate calculation over the exact K=37 `T_r`, for hypergeometric support: D=39 gives 263 rounds, D=41 1.19e19, D=64 5.7e14, D=100 2.75e9, D=1000 2.81e6. The binomial row is reproduced at 1.734 million, 292, 17.9 and 7.44. All assume `floor(0.65D)` supporters, every peer answering and a stable root. The table comes from the scratch generator, not an independent oracle. The simulation hasn't checked these.

## Contract v4.5: review of v4.4

v4.5 applies `docs/plans/snowstorm-node/contract-v4.4-review.md` in the parent. The review accepted Q7, Q10, Q13 and the nine standing readings, and rejected v4.4's sit-out for Q8. Everything stays provisional.

### Q8: one idle cut per round

**The sit-out is removed.** A sitting-out node votes NO on a body it holds, so "not yet" became a self-sustaining NO. In the review's toy model, not the node, 1000 nodes reached 0% frozen in 3000 rounds at most arrival spreads from 2 to 50 rounds, against 4 to 52 rounds on v4.3. There was no conflict and no attacker. It also had no benefit on a real host, which never tracks both bodies. No sit-out was implemented on `snowstorm/node-impl`.

**The rule now.** At most one automatic idle cut runs between round ends. Reasoning, not measured:

- **The observed loop.** A voted-down body can't repeat within one `apply` or one round, since a vote needs replies to a round opened after the cut, and those arrive in later calls. So it is already bounded at once per round, and the contract now says so and keeps that as a stated cost: a voted-off node doesn't freeze until the tip. That loop never made a node unsafe.
- **What the limit newly bounds.** Repeated cuts driven by disclosures or removals between round ends, including the large deferred `U` case T18 pinned.
- **The empty-cut exception.** Idle rounds are `idle_poll_interval` apart, 1 second by default. So an empty cut doesn't hold back a cut made due by `U` changing. Corrected after the delta review: the failure at about two round durations comes from a **repeating** wait on re-selection, which this limit never causes, and not from a one-time wait before first selection. The exception saves 1 to 4 rounds of first-selection latency in that review's toy model, and liveness doesn't need it. The cost is that a host admission that leaves `U` entirely deferred can still cost one selection, which a valid transaction has to pay for.
- **Selection** doesn't depend on earlier votes.

If a later vote rule needs a host that tracks both bodies, the review's smaller answer is an ordering rule among conflicting bodies. That isn't adopted here.

### Smaller changes

- **M1.** §3.1 now says a parent is satisfied by a body in `O_{k-1} ∪ W`, matching §§5.4 and 8.5. Being tracked isn't enough.
- **M2.** §13's even-split claim holds with only the pair in `W`. With other items, the pair may drop out and the rest freeze, so the stall band at load may be nearer 60% to 72%. This is from the toy model, for the simulation lane to confirm.
- **M3.** §5.4 and `node.h` warn about a nonzero `min_cut_interval` of about two round durations or more.
- **L1, L2.** A small minority can't stop a freeze, though it can delay one. A probation-marked Pending ID isn't in `Ref`, in §7.1 too.

## Contract v5: provisional candidate for owner review

v5 is built on v4.5. Its evidence is a simulation model, hand reasoning and a few small models of single sections. None of it is node evidence, and the owner has decided none of it. Only the quoted direction is the owner's: "a double spend shouldn't stall things. Snowstorm should flip everything to one side or the other like snowball unless something is whack."

### Vote rule (§8.2)

Reversed hysteresis with `t_in=24`, `t_out=19`, cap 2 and FINAL-in gate 31 at K=37. The formula for other K is unverified. At 10% hostile it froze 1.00 against seven attackers at three loads, with one exception (contrarian, rate 100, spread 5: 0.90 frozen at all nodes, 1.00 per node, latency 25). Echo at 20% is cured, and contrarian and random-guess attackers beat it at 15-20%. **So no 20% liveness claim is made.** Rejected, with reasons in the simulation lane's report: MATCH casts no item vote, IN-biased thresholds, accept voting, and a deadline for every item.

### Where the raw results differ from the summary given to this contract

- **`off_chain`.** The contract was asked to note that prefix splits appeared only at 26/23 under 20% echo. In the raw cells they also appear at 26/19 (1 run of 660) and 28/21 (1 of 54). At 24/19 there are none at 20% (90 runs), and 4 at 30% echo. §13 states the raw counts.
- **Baseline.** 0.88/0.85/0.47 and 0.29/0.07/0.01 are worst-attacker figures averaged over spreads. The worst single spread gives 0.72/0.65/0.27 and 0.26/0.06/0.01. §13 gives both.
- **Bound cells.** The double-spend cells at 1.00 ran 25/19 and 26/19. **24/19 with the bound was never run,** and §13 lists it as untested.
- **Fabricated IDs.** The raw results are about one fetch outcome per tick: 600 over 600 ticks and 300 over 300, at 20% hostile, on v4.5's rules, 25/19 and 26/19 only. They aren't 600 over 300.

### Conflict rules (§§1.5, 7.3, 7.6, 8.5)

Applied from `docs/plans/snowstorm-node/v5-draft-review.md`: B1 (contested state, preferred member, capped counters), H2 (stated in §13), H3 (one-shot outpoint limit, fee-rate eviction, a byte limit, a rate-based script budget, denial marks the set contested), H4 (own depth number, stepped removal), M1 (uncharged `frozen_conflict`), M2 (hold backoff, needing a new event), M3 (host journals the removal first).

**The review recommended dropping replacement, and the coordinator's provisional default followed it.** The simulation then showed that default failing as a standalone rule, and the coordinator reversed it and asked for this note. v5 holds the winner as a host-verified body as the base flow and drops the loser after a freeze, with no lock hold above `loser_step_limit` entries. §7.6's sentence that no vote can cause a host to admit anything is replaced.

### Catch-up and repair (§§6.11, 6.12)

B2 (exit needs a freeze and a good prefix probe), H1 (`behind_epoch` only after a long wait), H5 (one body per bucket, adoption by `root_vote`), M4 (marks by hash), and the review's lower-severity notes, are applied. All are hand reasoning.

### Run table

Checked, and unchanged. Score and `T_r` don't read counters, and the gate only removes paths, so §8.3's budget proof still holds. The sentence that `a` is the single threshold for every role was wrong after this, and T13's map obligation changes with it. No frozen fixture is invalidated by the table.

### Node review blockers (§§6.9, 8.2, 12)

- **B1.** Checked with `scratchpad/v3/lock.py`, a lock-step model of §8.2 alone, not durable and not the node. Reversed hysteresis has the same lock as the majority rule, at exact half split at K=D and even N, and at no other start. The coin at `n=D` gave none in 30 seeds per start, for N from 4 to 38, at most 24 rounds. It draws per round and not per item, so a round costs one draw. The reviewer's patch used a coin at every round below `a`. Limiting it to `n=D` leaves the N=200 evidence untouched, and rests on the review's result that `D>K` escapes the lock.
- **B2.** A late reply updates the estimate. One record per peer, keeping the oldest, because a newer record would replace the one the slow reply is answering, forever, once the reply time passes two rounds. The reviewer's unbounded patch cured four scenarios. This bounded form hasn't run.
- **H2.** §12 now requires a sort and merge per commit. Reply peels draw on no budget.
- **M2.** K=3 stays valid. It owes no stall with all peers honest and answering, and D7 is reworded.

### Test-lane questions (C2, C3, C4, C6, C7, C8)

See `CONTRACT.md`. C8 widens node review B1: T9 at 20 nodes locked on a 10:10 split with identical delays. T9's added jitter is a workaround, and the rule has to pass without it.

### Cut rate (§5.4)

Delta review N1 and N2, and the simulation's 5040 cut runs (variant B, K=37, N=200, 5 to 10 seeds per cell). No nonzero `min_cut_interval` is known safe. The cut limit never fired unforced. A cut counts as empty only if nothing is eligible at that moment, and a version running an empty cut ahead of a due real cut froze 0 in all 9 cells.

### Choices made here that the simulation didn't run

K lowered at `D<t_in(K)`. The conflict counter rule starting when the node knows of the conflict, not from the body's start. Per-item vote counts for the `a` floor. `hold_limit` not contesting a set with a FINAL-in member. Any value in §1.5 items 11 and 12 and in §§6.11 and 6.12.

## Contract v5.1: review of v5

Applied from `docs/plans/snowstorm-node/contract-v5-review.md`. None of it has run on a node. The owner has decided none of it. Only the coordinator's direction to fix these findings shaped it, and the choices below are the contract author's.

### B1, hold denial (§§1.5, 7.3, 8.5, 13)

Marks last until the tip and key on outpoints, and clocks run across rollovers. FINAL-in at gate `g` lifts a mark. A denial bit lifts when the refused side becomes tracked. `hold_budget` is a separate refusal with no mark. "Denial fails safe" is withdrawn, because the model had a two-sided freeze. **Choice made here:** a contested body stays open and isn't selected, and a disclosure activates it under §7.1 row 2, in both columns, so it can gain evidence. A cut activating it would have changed §5.4's selection and added every marked body to `A`. Disclosure is on demand, and matches the model where nobody discloses. **Not modelled.** The partial-denial band stays open, and §13 states it with the cost of filling `H`.

### B2 and M1, catch-up (§§6.9, 6.11)

`catchup_poll_interval` 1 s at the poller, `catchup_serve_interval` 500 ms at the responder, and a refused poll doesn't restart it. The arithmetic behind that is the review's: a root success was about 10^-136 per round at 200 ms and D=38. The probe moves to an extra slot outside K, so K=3 can reach `a`. Exit also fires on a probe alone when `W` is empty. A node that can't exit polls at the standing interval, and §6.11 states the cost. The trigger and `prefix_isolated_rounds` count at `> K-a`. All hand reasoning.

### H1, K (§8.1)

`K=min(K,D)` at every round start, replacing `D<t_in(K)`. The review proposed a threshold at `D-t_in(K) < floor(D·beta_max)` and an alternative of counting OUT only on NO evidence. **Choice made here:** `min(K,D)`, as the coordinator asked to consider, since it needs no threshold, covers the 19% per-slot case the threshold doesn't, and keeps D13's point: churn at `D>=K` clears nothing. Cost: a lost connection at `D<K` can clear runs, once per value of K per epoch. The toy supports K=D, and the simulator's K is fixed.

### H2, nodes apart from peers (§§6.11, 13)

Stated, with why a node that froze the loser waits for the tip. A remedy is a design change for the owner: a second lineage, or an item path that freezes without a root match. The remediation direction is met for subset and compatible cases and for a loser who hasn't frozen.

### H3, retries (§§6.7, 12)

One retry per `rescue_interval` node-wide, round robin, no timer. First peels stay per round, and §12 gives the review's estimate. T53 pins it.

### Smaller findings

M2: `conflict_outpoints` replaces `conflicting_body`, since the core can't derive an untracked body's outpoints. M3: distinct bodies, `loser_step_pause`, and malleability stated as unexamined. M4: stated in §8.1, formula unchanged. M5: §13 and T50. M6: §13's table as listed, using `v5a` and `v5b`. L1, L3 and L4: a sentence each. L2 needed nothing.

### Results received while writing (§13)

`v5c` at 24/19: a refused valid body stalls unrelated traffic with no attacker (`hold` .80, rate 0.2: .209, worst .032). **§13 states it as an open defect against the owner's bar, and this version has no fix.** The simulation lane is tracing the mechanism. Refused bodies froze at up to 7.89% of node-body pairs. Fabricated IDs: none froze or reached FINAL-in in 240 runs. The 20% NO and silent stalls were a model error, and `v5b`'s 20% rows are being rerun.

## Contract v5.2: delta review of v5.1

Applied from the `## v5.1 delta` section of `docs/plans/snowstorm-node/contract-v5-review.md`. None of it has run on a node, and the owner has decided none of it.

### N1, a fourth body (§§1.5, 7.3, 13)

The review's candidate, with one change. **The core applies the two-spender test, not the host,** so `conflict_outpoints` keeps its checks, the core's result is deterministic from its own state, and a host's second spender still in the journal sets a bit that the arrival lifts. Reasoned: with two tracked spenders the node votes on a real set, and the bound covers it. A run of the author's copy of the simulator (`scratchpad/v52/`, not durable) gave 1.000 with the pair resolved, in every denied share from 10% to 50% at starts of 50 and 65%, 10 seeds per cell. That's close to a tautology, since everyone then holds both.

**The same runs show the rule doesn't make denial expensive.** A node can have its count filled by bodies only it holds, then refuse the winner with two tracked spenders. That run chose nodes at random, and §13 now has the targeted figures from `v6n1`. The count not freeing is what makes that denial permanent. Changing that needs evidence-gated entry, and this version doesn't invent it.

**Withdrawn in v5.3.** This section proposed a clock at refusal for a lone body because a race row stalled less than a mark at 20 to 25%. That row chose nodes at random, so a share already held the winner, and aimed at the losing side the route is worse. It's now an owner decision with `v6n1`'s numbers in §13.

### N2, N3, N7, catch-up (§6.11)

**Held at the coordinator's request, with no rule.** The model compared only a peer's working root, where §6.11's responder also matches retained overlay roots. With that added, one seed per cell, a catch-up node converged under traffic at 10% and 30% subset shares, and suppressing FINAL-out changed nothing. `v6n2` tests it with spread and loss. No FINAL-out rule and no statement that catch-up finishes only when traffic slows. The author's own runs of pacing and of reactivating retired IDs have the same gap and aren't used. §6.11 now says retained means every overlay of the tip.

### N4, N5, N6, N8

N4: `hold_limit` only after validation. N5: at the table's limit a conflict set is contested with no record, so that the failure is the pair being out and not a pair with no bound, with the price in §13. No per-donor share, as `hold_limit` charges no donor. N6: **a lift doesn't restart a running clock, because a restart would let anyone who can displace a body defeat the bound.** The cost is that a recovered node past the bound comes back only through FINAL-in, and §6.11's row now says so. N8: §6.8's sentence limited to sizing, probe after the polls, separate timers.

### §13

The four sentences, the H1 and H2 wording, and `v6b`: 2,480 runs at N=200, K=37 on the corrected model. No safety claim at 20%, where 1 of 1,760 runs froze two-sided. The refused-body defect stays open.

## Contract v5.3: delta review of v5.2

Applied from the `## v5.2 delta` section of `docs/plans/snowstorm-node/contract-v5-review.md` and the simulation's `v6n1` and `vr`. It's the last revision planned before the contract freezes, unless a safety blocker appears. None of it has run on a node, and the owner has decided none of it.

- **V1.** A count refusal lists only outpoints at the limit. Host sentence.
- **Bound at one spender.** A clock runs on, and the bound fires. Consistent with the model, whose clock doesn't stop when a body leaves.
- **N6, one restart.** This reverses v5.2's rule at the coordinator's request, on the review's run: .582 to 1.000 at 20%, .855 to .933 at 25%. **Checked for what v5.2 avoided:** a pair spends at most 30 rounds in `W` before a denial and 30 after the lift, so 60 once. Several outpoints can't take turns, as a set's clock is the earliest. **A choice made here:** with the bound firing at one spender, a clock running through a denial would set the bound bit before the lift, making the restart useless. So no bound bit is set on an outpoint carrying a denial bit, whose body is out anyway. The review's patch cleared the mark at the restart, which has the same effect in that scenario.
- **§6.11's broken sentence** was this author's error, cut by a v5.1 edit. It's restored from v5.
- **Evidence gate (§7.7).** Specified at the coordinator's request, as an option off by default and an owner decision. The reasons it stays off are in the text. `FetchBody.displace` and `evidence_gate` default to off. The record's state and a gate bit exist only with it on.
- **Lone body.** The pinned mark stays, and §13 records the owner decision.
- **`vr`.** Stated in §13 with its cost. The refuser majority vote isn't added.
- **N2, N3 and N7 close, from `v6n2`,** 1,440 runs, 5 seeds per cell, model only. They came from the missing overlay comparison. With it, a subset converges with no loss at shares up to 30%, the larger side reaches .996 or better, and suppressing FINAL-out changes nothing, so there's no such rule. **A stall remains at 19% per-slot loss at a 30% share, on both sides, with the mechanism untraced.** §6.11 and §13 say so, along with the reliance on shared batch boundaries. The `tgt` rows of that table are a variant no rule here uses.

## Contract v5.3.1: text corrections from the delta review of v5.3

Applied from the `## v5.3 delta` section of `docs/plans/snowstorm-node/contract-v5-review.md`, at the coordinator's request. The review found no safety blockers. No rule changes, and the owner has decided none of it.

- **R1. This author's v5.3 claims were wrong.** The figure .582 to 1.000 came from a case with no lift, which the restart doesn't reach, and this file's "same effect in that scenario" doesn't hold. §8.5 now gives cases A, B and C, and §6.11 says that case A past the bound doesn't rejoin that way. The restart stays as a rule. Only case C, not run, needs it.
- **§13.** The cells named "random guess" are `adv_vote=10`, YES on all. The 338 off-chain runs include 102 bar-`g` runs that weren't listed.
- **§6.11.** Suppressing FINAL-out cures one failing cell, so "changes nothing" was too strong, and no rule follows.
- **§7.7.** Its evidence is a different rule. G1 to G5 are recorded as things to fix before the gate is turned on.
- **T39.** Count first when a body is over the count and `H` is also full.
- **Editorial.** "Held" leftovers in §6.11, "no simulation result" there and in §13, and "Exit 2 is hand reasoning".

## Contract v5.4: gaps the node found

Applied at the coordinator's request from Q15, Q20, Q22, Q23 and Q24 of the node's questions at `7cb02b243c`. None of it has been decided by the owner.

- **Blocking (Q20, Q24).** Chose the blocked reading: both the node and the tests' `is_blocked` already use it, and it leaves one member at a time building an IN run. T27's arm assumed otherwise. **The simulator's own rule is the other reading,** since it sets its block flag only on a body that would otherwise be in `W`. Patching a copy to block the stored-OUT loser changed the flag's count and nothing else in 610 paired runs over 61 cells, 10 seeds per cell at K=37, so the choice is untested in any route where it matters, and a scripted route like T27's shows the delay. The patch ran on a scratch copy, not in the simulator directory.
- **Timing (Q24).** The node's reading: §8.5 already says recomputation happens on membership events. A model evaluating before the round's disclosures is the model's error.
- **Small K (Q22).** `min(K-1, a+1)`. Other options were setting `t_in=a` below K=8, which would also fix K=7's two silent peers, and leaving K=3 at 3 so §8.2's table didn't change. The first changes K=7 and more behaviour than this question needs. The second leaves one lacking peer shedding every item at K=3, which the T17 note shows. **Left open:** a silent peer at K=3 still prevents a freeze, since `a=3`, and two silent peers at K=7 and 8 still shed. Those need the owner if small networks with silent peers matter.
- **Q23.** Five readings checked against the text, and all stand. §8.5's "lasts until the tip" for a set with no record was the text at fault.
- **Q15.** Superseded by `conflict_outpoints`.

## Contract v5.5: the review of v5.4

Applied at the coordinator's direction from `docs/plans/snowstorm-node/contract-v5.4-review.md`. None of it has been decided by the owner. The review's models were read and rerun, and the small-K cells were run on a scratch node at `7cb02b243c` with only the formula and the bound changed. No check contradicted a decision here.

- **`t_in`: `a` at K of 8 or less, `a+1` from K=9.** v5.4's `t_in=2` at K=3 was a regression: one refusing peer stopped every freeze with no signal, and v5.4's check measured preference, not freezing. K=7 and 8 under v5.4 stopped and churned with two silent peers. The cost is the echo share at K=7 and 8, from 4 peers to 3, and shedding at K=3. Stopping at K=9 is a judgement.
- **The churn at K=3 is bounded only for a peer that eventually holds the body.** On the node, a lagging peer costs 12 cuts per seed against 8 to 10. With a refusing peer and no other traffic, idle cuts go on: 6048 per seed in 4 simulated seconds. Other traffic freezes without the body, and that is what `t_in=2` could not do.
- **The bound's default: `max(30, L(K)+17)`, provisional, flagged by the coordinator for the owner.** A double spend then lands on one side at K=4, 5 and 7 with a silent peer, in the model and on the node, where a flat 30 left it contested everywhere. The cost is that a pair can hold `W` for up to 398 rounds at K=4, which matters when there is no silent peer, or in the dead zone. **Alternatives:** keep 30 and document the failure, which the review offers as the fallback. Zero as the "derived" value follows `max_indexed_inputs`.
- **Readings chosen for clarity items.** C4: blocking of a run is per item, as both the first paragraph of §8.5 and the node have it. C5 is named, not ruled on: the review offered a rule, and this revision takes none, so `conflict_double_final_in` stays reachable in a three-way set.
- **Left open, for the owner.** The dead zone in the conflict rule: the node reached it from starts of 5:1 at K=6 and 6:2 at K=8 at any bound tested, while half starts landed, so the review's model and the node disagree on which starts reach it, not on whether it exists. It's not obvious and local to fix, since replacing `K/2` with a count of answers changes K=37 as well. The lower `TxKey` being favoured at level margins is also open.

## Contract v5.6: the delta review of v5.5, and K at least 7

Applied at the coordinator's direction from the delta review in `docs/plans/snowstorm-node/contract-v5.4-review.md`. **K at least 7 is the owner's decision.** The fallback was directed as a needed fix, and the bound and pacing are provisional and undecided by the owner. The review's numbers were checked and none was wrong: the zone by a separate formula, the bound against the real table, the model's K<D cells rerun, and F1 and F3 on a separately patched scratch node at `bed2f95f91`. Two points refine it, below.

- **Conflict-rule fallback (F1).** `y+n>=a`, then the plurality. Other options: only at `n=D`, which misses K<D, including N=40 with 5 silent. A longer bound, which moves no counter. It's only reasoned safe: §8.2 gives the argument, and **the simulator hasn't run it, so §13's cells need a rerun.**
- **The floor (F2).** Per the review's list. Refinement: its "a flap across 7 clears nothing" holds only with K at most `D`. Coming back below K lowers K, which clears runs under the old rule, so §8.1 says so.
- **The bound (F3).** `y=K-floor(K/5)` and **+18, which costs one round at most and fixes the literal worst case** where the mark wins at step 3. It moves K=22 from 30 to 31, and K=19 stays at 30. **A cost the review counts in rounds only:** with silent peers rounds can double to 16 s under §6.9, so 73 rounds can be many minutes. On the node, a K=8, 2 silent seed took 81 simulated seconds to end. K=7, 8 and 9 stay out with two silent peers. K=8 sits one round from the 42-round run, so a change there is possible and not relied on.
- **Pacing (F4).** Hand reasoning, not run. **It could disturb variant B's cells** at low arrival rates with spread, by about one interval and possibly more, since a voted-down body repeating until peers fetch it is exactly what it paces. `min_cut_interval`'s failure mechanism doesn't arise by reasoning, since an arrival ends the pacing. Accepting the churn instead stays open.
- **The cumulative sizing bank** (removed in v5.36 with cumulative catch-up). Stated that a host policy couldn't choose a cumulative length, the node's reading. Adding a bank to the interface was the alternative, and it changed a virtual signature for no known need.
- **Q26.** Marked unverified, no budget.

## Contract v5.6.1: closure and a child no conflict step kept

Asked by the test lane, through the coordinator. A stored-OUT child in no conflict set has an IN run and its parent leaves `W`. §8.5 calls the child effectively OUT, says activating a constraint clears the blocked item's run, and elsewhere separates effectively OUT from blocked, so the text didn't settle it. The node and the model both kept the run.

- **Chosen: blocked, and the run clears.** A kept run can only buy FINAL-in, for a child that can't enter `W`, and that FINAL-in then outranks its rivals for its lifetime. Set membership shouldn't decide this: the same child in a conflict set was already blocked.
- **Other option: effectively OUT, not blocked, run kept.** It reaches FINAL-in up to one parent wait sooner, up to 3 rounds outside a conflict set. §8.3's bound holds on it too, so it's not a budget failure. It was rejected for what that FINAL-in does after a flip.
- **A contested child is included,** by the text's naming of the mark and the conflict step only, and because its FINAL-in would lift marks. Its cost is that it lifts them later. This one goes beyond the case asked, and it is the first part to reverse if a run shows a landing lost.
- **Evidence:** hand reasoning. Nothing has run it, on chains or otherwise.

## Contract v5.7: the delta review of v5.6.1

Applied at the coordinator's direction from the delta review in `docs/plans/snowstorm-node/contract-v5.4-review.md`. **None of these is the owner's decision.** The owner decides whether selective reply delay is in scope, and whether to require a peer-selection rule.

- **The fallback's safety claim is withdrawn.** It was this file's author's reasoning, and it looked at each moment and not at freezing one node and then moving the rest. Reproduced in the review's model before writing: `t7.py`'s sequence gives 1 node on A and 34 on B in 10 of 10 seeds at floor `a`, and with the fallback off 1 on A and 34 contested. The N=38 row, 10, 3 and 7, also reproduced. The rest of the table is the review's, not rerun.
- **The floor: `K-floor(K/5)`, as a `Config` value, provisional.** Other options: keep `a`, which leaves N=38 at 3 hostile, or drop the fallback, which leaves the dead zone at every silent share. A value above K and a value of `a` give both of those, so the owner's decision needs no change of rule. Floors of 26 to 33 cost an attacker 5 to 8 at N=38, and none restores 10. Its cost: at K=37 with 9 silent, the pair contested at every node in 5 of 10 seeds. Run on the review's scratch binaries at `bed2f95f91`.
- **Pacing: the delayed form.** Other option: drop it, which the text still offers. Read and accepted, with two costs the review doesn't list, both by reading: a new body at least every 4 s alongside a refused one never paces, and a spread above 4 s can bring back an interval. The 4 s is the review's provisional value. **A requested cut neither counts nor ends pacing,** since anything it changes ends it in its own right, and that's what the node's code already does. An empty cut ends it, the node lane's reading.
- **A Pending item isn't blocked by closure.** The node can't read parents from a body it doesn't have. Other options: hold a FINAL-in at admission, which overwrites a terminal decision, or stop a Pending item's run, which costs the path §8.5 relies on for a body behind a kept member. Accepted as a limit.
- **The retired child gets a §6.11 row and a §13 line, and no rule.** The row is small, and a fix would change §7.1 or the return step.
- **Peer selection: open, no rule,** at the coordinator's direction. Checked against `an_dq1`, `an_dq1b`, `an_dq2`, `an_dq2b` and the addrman runs, pooled by hand from their tables.

## Contract v5.8: the delta review of v5.7

Applied at the coordinator's direction from the delta review in `docs/plans/snowstorm-node/contract-v5.4-review.md`. **None of these is the owner's decision.** The owner still decides whether selective reply delay is in scope, and whether to require a peer-selection or peer-replacement rule.

- **A body conflicting any live FINAL-in body is OUT, kept or not.** The review's reasoning was checked by hand and holds: C needs only `y>=a` for a root run, so it can freeze beside a live FINAL-in B while another node keeps B. Other option: keep C in `W` and own that freeze. Rejected, since §8.5 claims the failure is toward the pair being out. **One correction:** the review says until the tip, and a FINAL-in also ends at rollover, an idle cut or removal, so the text says while those FINAL-ins live, at most until the tip. A contested third member keeps its exception, so a longer chain can still make another pair.
- **The bound's table is rerun.** N=60 reproduced: floor 30 at 4, 2, 2, 0, 0, no fallback at 9, 7, 6, 4, 3. It's the same model and seeds, so it checks the arithmetic and doesn't give independent evidence, and the N=38 rows are the review's.
- **§8.2's dependence table is taken from `an_seq2` and `an_sq5`, not the review's summary.** One correction: the review says that at 75% sight or less neither floor reaches half. `an_seq2` has floor `a` at N=200, h=60, 15 of 30, at 75%. Floor 30 never reached half at any sight below 100%.
- **The N=45 rows are dropped from §8.2.** They came only from the model with the head start, and no simulator cell matches them.
- **The stall starts "at about 12%" only because 12% is the lowest share `an_fa6` ran.** `an_fa3` already has 1 of 30 seeds stalled at 10% at D=37, and the text says so. Every one of these runs has a conflicting pair, so whether the stall needs one is unseparated.
- **`contested_min_time` isn't added,** at the coordinator's direction, until the instrumented K=8 run reports. §8.5 says only that the bound isn't to be raised to cover a slow fetch.

## Contract v5.9: `contested_min_time`

Applied at the coordinator's direction, from the wording in the v5.7 delta review of `docs/plans/snowstorm-node/contract-v5.4-review.md`, after the trace in `scratch/daemon/trace-b9-*`. **Not the owner's decision.** It's provisional, and so is the 2 s.

- **A floor under the rounds.** Other options, from the review: count only rounds where the node held both bodies, which changes nothing, since the clock already starts then; count only rounds where peers' votes show both, which gives an attacker or silent peers an indefinite hold; add the time on top of the rounds, which adds attack rounds at every RTT; raise the bound, which makes §8.2's attack cheaper.
- **Trace, read before writing.** The summaries give the 5 misses of 24, all 6-3, and the slowest node at 227 to 294 rounds under the large bound, and with the floor up to 322 rounds and 175 ms, 3245 holds and 0 fires. Per-node votes in one slow try show `y` of 4 and 5 at K=7 while clocks started up to 95 ms apart, then 7 once the last nodes joined. So that one case fits peers not yet being there, in a link-at-a-time join. One try was read in this detail, not all five, and `q-bound-floor.patch` tests each outpoint and not the set.
- **A lift's restart doesn't move the time,** following the review's "it doesn't restart". The restart still gives the rounds back, so §8.5's 60 rounds stands, with the time as an alternative floor. If a denied node's lift ever needs fetch time at peers too, that would be the place to change.
- **`Config` has no real fetch timeout, so 2 s is unchecked against one.**
- **Doubling, by reading.** They cover opposite cases, and §8.5 says so. No run has had both active.

## Contract v5.10: one frame, the denied row, relay, and N1 left open

Written at the coordinator's direction. **None is the owner's decision.** All provisional.

- **One frame reads "idle" once.** From the node's Q32. Q32's "nothing is decided sooner" is corrected: a run that one ID at a time would clear and then restore now stands, which is why §8.6 is amended. Accepted because no round captures inside a frame. Read against the code at `712c768921`. The 4 of 3,000 seeds and the timings are the node lane's, not rechecked.
- **The denied row.** "If most nodes are denied, roots lack the pair everywhere" holds for one pair. With many pairs, nodes denied different subsets have no majority root.
- **`stalled_relay_after`.** 30 s is a placeholder, unmeasured. Item 13 restores relay only, and isn't built. The worst case an attacker can reach is ordinary relay.
- **N1 stays open.** The owner is deciding between the refuser vote and other answers. This text adopts neither that vote nor the stop as a limit. A cut on stall was considered and not proposed: it can't give a denied node its peers' root, and it hasn't been modelled.
- **The K=37 cut rule isn't here.** It waits for its test. Nothing in this revision depends on it.

## Contract v5.11: the delta review of v5.8 to v5.10

Written at the coordinator's direction, from "Delta review of contracts v5.8, v5.9 and v5.10" in `docs/plans/snowstorm-node/contract-v5.4-review.md`. **None is the owner's decision.** All provisional. No finding is rejected. Some choices the findings left open:

- **D1, item 11's "another donor may deliver it".** Resolved by making the text true, not by a new route. Letting the per-donor refusal skip hold backoff, so another donor is asked at once, or making the limit a rate, may be the real fix, as the control suggests. It's untested, it changes what a flood can make a node fetch, and it's for the daemon lane to try first.
- **F3, order at a quota.** Ascending ID order, which gives the oracle one answer. The review's other choice, limiting the test to frames under quota, leaves the order dependence in place.
- **F4.** An open note with a hand figure, not a price. The figure rests on reading when the node recomputes, and it leaves out the idle walk.
- **R2.** The age rule replaces the class rule, as the review says, so the allowance has nothing left to allow.
- **R3.** Per-hop time is stated. Forwarding at once isn't adopted: it's untried, and it changes every receiver's bytes on a stuck mesh. It's the first option if minutes per path turns out to be too long.
- **R4, once.** Once per admission, and a relay at admission counts. Age survives a tip reset, since the body has waited that long. A restart forgets both, at most one more relay per body.
- **V9. The 2 s stands.** The review's result is a direction from a model it rates as unpriced, against a measured failure with no attacker. Lowering it on that isn't justified, and there's no evidence for which lower value keeps the K=7 and 8 result. The price column is added, and an attacker cell is owed.
- **V8.** N=45's status comes from `an_seq1.txt` and `an_seq2.txt`, which have no attacker row for it. The denominators are derived from the base rows of `an_sq5.txt`, not printed there.
- **Not taken up.** A digest hash in §8.1, which the review notes as Low and for the freeze step.
- **N1 stays open,** and the refuser vote isn't adopted. The K=37 cut rule waits for its test.

## Contract v5.12: the cut interval, backoff, transient waits, and the v5.11 review

Written at the coordinator's direction, from the daemon lane's runs and "Delta review of contract v5.11". **None is the owner's decision.** All provisional. No finding is rejected.

- **`min_cut_interval` delays only a cut that returns no body.** This is the tested form, as the scratch switch ran it. I considered exempting a cut that returns only contested bodies, so that §7.1's per-round empty cut keeps its interval, but that form wasn't run. At a nonzero interval that cost is then what it is at 0, the default. The harness's default of 1000 should change to 0 or say why.
- **`hold_budget` backs off per (donor, ID)**, as the switch did. `hold_limit` keeps per ID, since a full `H` or an outpoint count is about this node, not a donor.
- **The transient wait answer is `hold_budget`.** It's stated under §1.5 item 5 with its flood cost: no donor is charged, and refetches are bounded by space events at once per second per (donor, ID).
- **"Once" is per peer connection, and only an unsuppressed relay counts,** matching what the daemon lane was told to build (N3).
- **Eligible** is read as the node and the test author read it, so no code changes. The circular reading is rejected.
- **The FINAL-in route:** row 2 joins a live Pending item, as §6.12 step 5 does, rather than ending a FINAL-in lifetime.
- **Q34's `has_active_child`** walks when a parent arrives after its active child. §8.5's closure already requires the child to be blocked at once, so the text needs no change, and the node now meets it.
- **N7:** the 2 s floor stays. The argument now says a lower floor would likely keep the K=7 and 8 result, that the comparison mixes K, and what's owed.
- **Refuser vote:** recorded as possibly unnecessary for N1's stalls, which were transient refusals. It stays open for policy refusals, which the model's defect is, and for K=37.
- **Not run:** ordinary load and any attacker with the new cut rule. An attacker against the new backoff. Rates: every N1 cell is one or two runs.

## Contract v5.13: hold scope, the waiting share, and the K=37 stall

Written at the coordinator's direction, from "Delta review of contract v5.12", the daemon lane's M1 and K=37 notes and the node lane's Q35 to Q37. **None is the owner's decision.** All provisional. No finding is rejected.

- **`hold_scope` (Q37, M2).** The core can't tell which limit refused, so the host says. It's required with no default, since the tier is unreleased. `donor` covers a per-donor count or bucket, the waiting share and the waiting deadline. `node` covers the node-wide bucket and a full waiting set.
- **The waiting share (M1)** is the daemon's default form, binding once the set is half full. Charging the donor at a child's timeout is rejected: it stalled honest sequence B. The remaining flood cost, eight uncharged donors filling the set, is stated, not fixed.
- **§5.4 (Q35).** The core's rule kept its text form after the rerun on `cf682e9419`, 27 of 28. The scratch rule's runs aren't cited for it.
- **§7.5 (Q36).** A joined twin doesn't end a FINAL-in record. This matches the existing exits, so the node changes rather than the text.
- **M3.** The 8-node results are framed as runs without contention, where stock A didn't stall either. N1's original loads were machine load averages, a timing condition.
- **The refuser-vote framing** no longer says host changes may make the vote unnecessary. At K=37 the stall came back, and there is no in-epoch recovery. Its missing bodies were transient refusals, which the vote as written for policy refusals may not cover.
- **The stall cut** is described as an open proposal for the owner, with its costs. It isn't adopted, since it changes what FINAL means within an epoch.
- **Item 14, the owner thread,** is host guidance from the daemon's starvation fix.
- **Not run:** an attacker against the scoped backoff or the share, ordinary load with the cut rule, the stall cut.

## Contract v5.14: the K=37 stall after `hold_scope`, and two proposals

Written at the coordinator's direction, from "Delta review of contract v5.13", the daemon lane's K=37 runs on `c96c6d25ec` and `9f53949426`, and the test author's T27 case. **None is the owner's decision.** All provisional. No finding is rejected.

- **Evidence (P1).** At K=37 sequence A stalled in 4 of 12 CPU-starved runs and 1 of 6 unloaded runs (partially) while the core backed off per ID. Since `hold_scope`, 0 of 5 starved and 0 of 2 unloaded runs stalled. This is stated as fitting the refetch-and-refuse loop, not as the stall being gone. The two pre-fix unloaded stalls are attributed to the earlier host.
- **The stall cut (P2)** stays an unadopted proposal. The text now says what it wouldn't do: it wouldn't fire before the block, it needs fewer than about `K-a` short peers, and it leaves the cause, so it may cycle. Its safety isn't modelled. The new evidence weakens its case.
- **Scoped clearing** is proposed, not adopted, with the 59-60 refetches as its evidence. Since per (donor, ID) alone ended them, it saves fetches and isn't needed for the stall. Adopting it would change the `HoldSpaceAvailable` header.
- **The ancestor walk is `node` scope,** as is a full outpoint table. Both refuse every donor alike.
- **A row 2 join leaves no route for new donors.** Accepted: it follows from decoding, needs a short-ID collision, and admission or repair can still end the record.
- **P3 to P5** and the retired-pair wording are corrections, not rule changes.

## Contract v5.15: room again, every host limit's outcome, and the evidence's host

Written at the coordinator's direction, from "Delta review of contract v5.14". **None is the owner's decision.** All provisional. No finding is rejected.

- **Q1: the text defines room, and the daemon changes.** Item 11 now says, per limit, what counts as room again, and that a bucket has room once it has refilled to the refused charge. Adopting the daemon's once-a-second timer instead was rejected: it refetches bodies whose limits haven't freed, which is the 59-60 loop in the n16 stall. Leaving room undefined was rejected too: a conforming host would then send nothing for a refilling bucket, and a body only that donor offers would wait for the tip. The K=37 evidence is restated as coming from the timer host. Whether per (donor, ID) removed the stall is kept as a hypothesis.
- **Q2:** 55 of 91 bodies were refused 59 or 60 times, and 36 were refused 2 to 5 times. "Same donor" is dropped, since the traces have no donor field.
- **Q3:** the ancestor walk gets room on a dropping job, which sends an event.
- **Q4:** a full outpoint table is `hold_limit`, the lasting kind, as a full `H` is. It is still refetched once per space event, as any `hold_limit` is.
- **Q5:** depth over 3 is `node` `hold_budget`, with room when a held body leaves holding. The daemon's tip-long `context` would refuse an honest chain received out of order. Inputs over the bound are `resource`. A body that would displace its own ancestors is `context`.
- **Q6:** "doesn't strengthen", with the Fisher p of about 0.21.
- **Q7:** scoped clearing now states where `hold_backoff_limit` starts (the latest refusal), that it covers per-ID backoffs too, that `hold_limit` events carry `node`, the total rate (1 + D a second), and that adopting it changes Config and the header. Its gain on a conforming host isn't known.
- **Q8:** the test map is fixed in V2-TEST-RETIREMENT.md.

## Contract v5.16: holding limits that only a freeze frees

Written at the coordinator's direction, from "Delta review of contract v5.15". **None is the owner's decision.** All provisional. No finding is rejected. One figure is corrected: R1 gives `success_threshold(37)` as 31. By §8.3 it is `a`=23, and 31 is `g`, so a sample fails with more than `K-a`=14 mismatched replies, not 6. The attack stands.

- **R1, options for depth and the walk.**
  - Room when the held set changes: rejected. Nothing in holding changes before the freeze, so the cycle isn't broken.
  - Count depth only through ancestors IN in `W`: rejected. The chain is IN once the node moves, so depth doesn't fall.
  - Let them mark as `hold_limit`: rejected. The refused child shares no tracked outpoint, and the double spend's outpoint has two tracked spenders, which §7.3 doesn't mark.
  - A FINAL-in exemption reported by the core: works, but needs a new core action and keeps a speculative limit.
  - **Recommended: (a) drop the depth limit**, relying on `H`, per-donor counts and budgets, which free without a freeze or leave another donor room. And **(b) replace the walk** with a direct-parent check against the conflicts' descendant set, which is exact, because any descendant of a displaced body is displaced.
  - Both are host-only. Cost: (a) up to `H` held-ancestor visits per body, paid through budgets; (b) a descendant set per conflict, at most the mempool, cached.
  - Put in item 11 as Proposed for the owner. §13 states the attack meanwhile.
- **R2:** the charge is capped at the bucket's size rather than refused, so an honest large consolidation can still be held, at one full bucket.
- **R3:** the full table's `hold_limit` comes after validation, in CONTRACT.md.
- **R4:** "outstanding" ends at the next event sent. A deadline's room is a tracked parent, matching the scoped-clearing proposal.
- **R5:** a coin spent twice in held ancestry is `context`, like self-displacement. Avalanche finality is `context` and should be unreachable. The no-conflict race goes back to ordinary admission with no charge, since the body is admissible.
- **R6:** the scope lists in §7.3 and the `HoldScope` comment are updated.

## Contract v5.17: holding as a conflict map

**The owner's decision, relayed by the coordinator on 2026-11-04:** the depth and ancestor-walk limits, and proposals (a) and (b) of v5.16, are rejected as arbitrary restrictions. Holding becomes a conflict map, an index from each outpoint to every transaction trying to spend it. The rest is written from that decision and "Delta review of contract v5.16", and is provisional where not stated as decided.

- **The map** replaces conflict detection with a lookup per input, validation with the chain plus the body's own ancestry, and the drop's conflict search with a winner per outpoint.
- **Ancestry consistency** is one test: no outpoint spent twice within the ancestry. It covers self-displacement and coins spent twice. Persistent ancestry sets make it O(inputs × log n) for a body with one tracked parent. A body with several parents pays a merge bounded by the smaller ancestries, which isn't per input, and is charged to its budget. That's the honest bound.
- **Memory is shared with the mempool,** with fee-rate eviction across both and no `H` count. A full pool refuses `hold_limit` for a direct conflict, as a full `H` did, and `hold_budget` `node` for a body sharing no outpoint. The S1 tail now has that outcome.
- **The one-shot count stays.** Memory doesn't stop one output streaming variants, and each variant joins a core conflict set.
- **Proposed, for the owner:** a FINAL-out mempool body becomes evictable. Without it, a losing side that outbids and fills the pool rebuilds the cycle at mempool scale (§13).
- **S2** is gone: there is no descendant set. **S3** is gone: there are no repeated held-ancestor walks, and merges are charged. **S4** is gone: one admission decision, no retry. **S5** is stated: up to about 2.4 times undercharge.
- **Safety.** §7.3's outcomes keep their kinds and the Order rule. §8.5 is unchanged: the core sees the same tracked bodies and direct conflicts, and validity of a body given its inputs' coins is the same as before. **No core, header declaration or wire change.** Only the `HoldScope` comment changes.

## Contract v5.18: holding's room, FINAL-out eviction, Avalanche, and honest merge costs

**Owner's decisions, relayed by the coordinator:** FINAL-out mempool bodies are evicted first, with their descendants (T7's addition included). Snowstorm replaces per-transaction mempool voting: Avalanche pre-consensus is off with Snowstorm, while block-level Avalanche and staking-reward voting stay, and staking in Snowstorm is future work. **The coordinator's direction for T1/T3:** held bodies don't evict mempool bodies, holding has its own room as a share of memory, held bodies compete there by fee rate with FINAL-out first, and congestion mustn't refuse a winner. The rest is from "Delta review of contract v5.17", and is provisional.

- **T1 and T3.** Holding's room is 1/8 of the pool's memory and of M, reserved. A held body never evicts a mempool body, since its fee is never paid unless it wins. The fee floor for holding is the static relay minimum. So congestion alone can't keep a winner out. Filling holding's room by an attacker remains the stated denial path. Its cost paragraphs in §13 are rewritten: the one-shot count doesn't bound a held cone.
- **T2.** Ancestry lookups are made only for held members and the body. Merges are skipped when parents nest, which makes chains and ladders O(log n) per body. **I chose not to keep sets for mempool bodies.** Building them lazily on a braided DAG is quadratic, and a held winner descending from a braid of a few thousand paid bodies would then wait out the tip, the walk attack again. The mempool ancestry is instead found by an uncapped visited-set walk: linear, at most the mempool part, never refusing. That differs from the walk the owner rejected, which was capped at 1,024 and refused past it. Braids of held bodies still merge quadratically, bounded by holding's room, and are charged. All merge and walk work runs in steps that are sized and charged before they run, with no step over a bucket and no cap, so it's not unpaid. Set nodes count against holding's room.
- **T4:** a child links one variant, and a loser variant's children relink to the winner.
- **T5:** the map covers every mempool entry. "Tracked" is the core's word.
- **T6:** the drop finds its cone in steps from a stack revalidated each step, so children added mid-drop are found.
- **T7:** adopted as decided, with descendants that aren't FINAL-out going too.
- **T8:** a missing parent goes to the waiting path.

## Contract v5.19: exact lookups, FINAL-out room, commit, and borrowing

Written at the coordinator's direction, from "Delta review of contract v5.18". All provisional except the owner's two decisions, the map and FINAL-out eviction. **Correction:** v5.18's item 11 marked holding's own room as decided. It was the coordinator's direction, not the owner's, and is now marked provisional.

- **U1.** Lookups cover every member newly added by a walk, a walk set or a merge, made after the set is complete. Exactness: a conflicting pair was either already in one parent's checked set, or one member is new and its lookup finds the other. For mempool-only additions the host may instead test the contested mempool bodies against the added set, which is cheaper when few are contested.
- **U2.** A held body may take the room of mempool bodies named by `HeldEvictable`, and only those. The losing side's own cone then gives its room to the winner's chain as it goes FINAL-out. **Residual:** a winner chain longer than holding's room plus free mempool room plus the FINAL-out bodies, about 8,192 floor-fee bodies at a congested node, paid when mined. A core report of FINAL-in to the host would close it, but that's a core change and isn't proposed.
- **U3.** A commit step under one lock hold. A dry bucket parks the body on the waiting path, with progress kept by (ID, hash) until the tip or the body leaves, so honest work isn't charged twice. At the deadline the token is answered `hold_budget`, and a refetch resumes.
- **U4.** A walk set per mempool parent, shared by siblings. The honest delay falls from about 10 s per held body over a 10,000-body mempool ancestry (a minute at the whole mempool part) to that once per parent, plus lookups.
- **U5.** A relink replaces the loser variant with the winner in the affected sets.
- **U6 to U8.** Wording ("may be mined"; a braid drains the node bucket; item 15's parking sentence), children pushed one at a time, and **borrowing: recommended and adopted provisionally.** Each part may use the other's unused room, and reclaims its own by evicting borrowers. The mempool part never has less than its 7/8, so T1's safety is kept, and it doesn't need the owner. It also helps a long winner chain at an uncongested node.

## Contract v5.20: transferred room, sound contested test, full commit rechecks

Written at the coordinator's direction, from "Delta review of contract v5.19". Kept to its deltas, since the daemon lane is implementing from v5.19. All provisional except the owner's decisions.

- **V1, the transfer reading.** Room taken from a FINAL-out mempool body moves to holding. The mempool part's 7/8 floor is reduced by it until that conflict's drop, or the tip. Under a loan reading, a congested mempool part would reclaim it by evicting the floor-fee winner chain first, which undoes U2. The cost falls only on room held by bodies voted out.
- **V2.** The contested test tests held rivals against the complete set. Otherwise it refuses an honest held child of a losing side's mempool descendant.
- **V3.** The commit adds the tip, `frozen_conflict`, the holding limits, and the mempool part's minimum fee on conversion. Progress survives the deadline answer.
- **V4.** Relinks swap in mempool walk sets too. Pending sets make commits wait for the swap.
- **V5.** Kept progress is evictable, first and ahead of every held body, so charged chunks never keep out a held body. Sets in use go with their last user.
- **V6.** §13: a held body evicts undecided mempool bodies only when they borrow holding's room.

## Contract v5.21: room moves at naming, substitution relinks, fee-ordered progress

Written at the coordinator's direction, adopting the fixes in "Delta review of contract v5.20". All provisional except the owner's decisions.

- **W1.** v5.20 moved room only when a held body evicted a FINAL-out body. At a congested node, ordinary arrivals evicted the cone first and kept its room, so the long chain still stalled. Room now moves when the core names the body, and the naming is a room event. A congested node whose losing cone covers the chain's excess over holding's room now freezes before the block. The residual in §13 is unchanged: a chain longer than holding's room, free room and the FINAL-out bodies together.
- **W2.** The pending-set wait coupled commits to the drop worker. It either deadlocks under the lock or needs a resume path keyed to drop progress, and it left unreached sets stale and unmarked. It's replaced by one atomic substitution entry. That's exact because variants share TxId, inputs and outputs, so sets differ only in that key.
- **W3.** Progress first in eviction let a floor-fee held stream recharge an honest high-fee walk forever. Ordering progress by its body's fee rate stops that.
- **W4.** Per-conflict accounting is stated. A lost drop job returns its room at that conflict's next `Frozen` or the tip.

## Contract v5.22: progress protected by charged work, traversal through the entry, per-body room

Written at the coordinator's direction, from "Delta review of contract v5.21". All provisional except the owner's decisions.

- **X1.** v5.21's worked attack used a floor-fee attacker, but a held loser bids above the winner for free. **Chosen: charged tokens.** Progress is evicted only by a body or chunk that has already been charged more tokens. **Rejected: a per-donor protected share,** because identities are cheap and an attacker's donors would protect its own progress just as well. A paid fee would protect too, but held fees aren't paid. **Residual:** attrition. Each eviction costs the attacker more spent budget than the honest recharge, so a sustained attacker can still stop a walk that needs more than its share of the node rate between evictions, within the fill and braid already stated in §13.
- **X2.** Child-link traversals read through the substitution, so evicting a FINAL-out loser variant mid-relink keeps its relinked children.
- **X3.** Moved room is kept per named body and returned at that body's drop or the tip. The lost-job wording now matches item 12's "the next `Frozen`".
- **X4.** **Chosen: steps.** Kept descendant sizes would cost an ancestor walk on every mempool admission and eviction, with no depth limit.

## Contract v5.23: eviction credit, non-evicting returns, visit details

Written at the coordinator's direction, from "Delta review of contract v5.22". All provisional except the owner's decisions. The review judged items 11 and 12 stable enough to implement, and these are rule details.

- **Y1.** Cumulative tokens let one heavily charged attacker body evict progress on every later chunk at chunk cost. Charged tokens are now a credit, and each eviction spends the evicted progress's tokens from it, so every eviction costs new budget greater than the honest recharge. The residual is attrition at the attacker's share of the node rate, and the shared node bucket is part of that cost. Honest walks still all complete: the largest is never evicted by a smaller one.
- **Y2.** A return lowers holding's room for new bodies and evicts nothing, so held winners that haven't moved yet aren't evicted.
- **Y3.** "Every named body is dropped" is removed. Three cases return only at the tip, bounded.
- **Y4.** The visit is discarded at the tip and revalidates each popped incarnation, with a moved flag per incarnation. An arrival evicting a descendant before the visit reaches it leaks that room to the mempool part, bounded and accepted. A double-named descendant returns at the later drop.
- **Y5.** Progress ending is a room event. The substitution entry is removed only after the map's child links are swapped too.

## Contract v5.24: credit from current progress; items 11 and 12 frozen for implementation

Written at the coordinator's direction, from "Delta review of contract v5.23". All provisional except the owner's decisions.

- **Z1.** Credit that outlived its progress, and credit that included the input charge, let two honest walks evict each other's restarts in turn, a livelock. Credit now counts only tokens charged for the current progress since its last restart, excluding inputs, less what evictions spent, and being evicted forfeits it. An evictor's credit is at most its own progress, so the largest walk is never evicted, evictions go only from larger to smaller progress, and by induction every honest walk completes. Attacker attrition is unchanged.
- **Z2.** Each eviction costs the attacker "at least", not "more than", the honest recharge.
- **Freeze.** On the reviewer's recommendation, items 11 and 12 of §1.5 are marked frozen for implementation. Any later change needs a reviewed contract revision. Their values remain provisional, and the owner's decisions are unchanged.

## Contract v5.25: the frozen exemption, and three daemon-review points

Written at the coordinator's direction, from the independent review of the daemon's conflict-map steps 5 to 7b. Items 11 and 12 stay frozen apart from these.

- **D4, the owner's decision.** Until the tip, frozen bodies and every mempool ancestor of a frozen held body are exempt from mempool trimming and expiry, and the mempool may exceed its limit by that amount. Without this, trimming a frozen winner's parent left the winner in no pool, or with a dangling input, and broke templates until the tip. **The bound** is what the vote froze within one tip. The exempt bodies are already in the pool, and the mempool part exceeds its own limit only by frozen winners moving in, at most holding's room. The text extends the exemption to the mempool ancestors of any frozen body, which this implies, because evicting an ancestor takes its descendants.
- **D1.** Cleanup swaps are optional, and the daemon keeps its entries until the tip, bounded by replacements per tip and charged to holding's room. With entries kept, a set can hold both keys, and lookups canonicalize them.
- **D2.** A fall in the mempool part's own use counts as a room event for a space wait, checked at the removal, so the daemon's 100 ms poll is replaced by events.
- **D3.** Credit excludes the chunk about to run, as the daemon does. This is the conservative choice, and the induction is unchanged, since credit is still at most current progress.

## Contract v5.26: the confirmation review of v5.25

Written at the coordinator's direction. Items 11 and 12 stay frozen apart from these points.

- **The held-ancestor exemption follows from rules in force, and doesn't widen the owner's decision.** Item 11 already says holding never evicts a frozen body, and evicting a held parent takes its frozen child. Together with the owner's D4 decision, that makes every ancestor of a frozen body exempt, held or in the mempool part, on every eviction path. Reclaiming borrowed room counts as trimming. The test is by exact (ID, hash).
- **The bound, in the reviewer's preferred reading.** The overflow is borrowed room that holding can't reclaim until the tip. It exists only while nothing non-exempt is left to trim, and it's at most holding's current room, including room moved from FINAL-out bodies. So the pool never exceeds its memory.
- **D1.** Incarnation checks under an entry compare the winner, so substitution alone never triggers a redo. Lookups compare canonical keys.
- **D2.** The mempool-fall event also wakes full-room `hold_limit` and `hold_budget` `node` refusals. The once-per-second cap is on the wire event only.
- **D3.** A parked chunk keeps its charge.

## Contract v5.27: the paper and simulator reconciliation

Written at the coordinator's direction, from the independent analyst's `docs/plans/snowstorm-node/paper-reconciliation.md`. Every change is classed as agreement semantics, wire, implementation bug fix, or tunable operating profile. None is agreement semantics or wire.

| ID | Decision | Contract | Tests | Reason |
|---|---|---|---|---|
| D20 | **New, provisional.** Reply sizing separates a decoder calibration `S_q(d)` of this core's own peeler, which carries an identity and digest, from the policy, which picks a floor and `q`. The default `fallback_floor_cells` is **128**: the owner's decision (Q2), as a provisional profile value until the core-peeler calibration and daemon burst and pause runs exist. `q` is a stated profile value, 0.90. The paper's 128/q90 is its own operating profile and isn't imported | §6.8, §10 | T26_*, a new table-hash test | The paper's principle carries over, but its numbers come from another implementation and protocol. Porting-ledger rows 17 and 18 rejected 16- and 64-cell floors on evidence from before the decoder correction, and no recorded decision addressed 128 under the corrected decoder |

- **Q2 (owner).** The floor is 128, and `q` stays a stated profile value. The built-in model's "at or above the ledger's q99" claim is false at d=32 and d=64. The contract never repeated it, and now says it mustn't be claimed. The claim itself is in a code comment in the core's `sizing.cpp`, which is listed for the math lane.
- **Q3 (owner).** The published v0.1 is `snowstorm.pdf`, SHA256 `2ee3f3cd42a8d796cde99d160fadf798d9a04d5c5febd71c19e6e6c33c71ce87`, identical to the IPFS-published file. Later builds carry modifications. It's cited by that hash, and the paper isn't edited.
- **Q4 (owner).** The recovery-study simulator source `6949206e…` was overwritten and no copy exists. This is recorded as a provenance caveat, and no number from that study is imported.
- **Q1 is open.** It asks whether FINAL-out and FINAL-in-waiting decisions survive an idle cut. D10, §5.4's return step and §8.4 are unchanged, and nothing written here assumes either answer.
- **GF(2^64).** The core never had the simulator's two defects. Fixed known-answer vectors are named as a required independent oracle. The scratch draft isn't adopted without independent review.
- **v5.26 Low items.** The holding floors exclude exempt bodies until the tip. A drop may remove a frozen descendant of a later loser, and item 9's fallback then applies. The winner's incarnation is recorded at registration. A parked chunk's charge is lost if its progress is evicted.
- **Flagged only.** The stale "implemented & verified" and "Production Protocol" banners on the older miniblock documents. `lotus-snowstorm-spec` is preserved.
- **From the re-review of the daemon's 7b fixes, in v5.27.** R4: a parent that's a variant of a frozen body isn't exempt through a frozen child, because the frozen winner covers that ID and losers go first. R3: waking follows the existing smallest-need condition, now clarified: a waiter's need is its step's overrun, a refused body's need is its own size, and only those that fit are woken, smallest first. R5: an exempt frozen fill trims arrivals and raises the rolling minimum fee rate, which can outlast the tip.
- **The confirmation review of v5.27, in v5.27.** The substitution entry for a frozen body with a variant in the pool is now registered at `Frozen`, not when the relink starts. That closes a window in which trimming a non-exempt loser variant followed raw child links and took a frozen child. The Changes bullet now admits the required core and header changes. §10's backlog age is a per-body field counted in §12, or the host computes it. The reconciliation report is cited by its hash, `5f191e1dc060df90fe3f9ddd24cfe2f1e38f0c4a9f4516cd4dae3e76858b548e`, because it is untracked. The class labels and the R5 referent are corrected.
- **The re-check of v5.27.** The owner thread takes no lock, so the drop worker registers the entries in its first steps, stepped and idempotent. Until an entry exists, eviction paths read a frozen ID's variant's children through the frozen view, which closes the window without a lock on the owner thread. An entry's charge never refuses or evicts.

## Contract v5.28: Q1 decided, keep the evidence

Written at the coordinator's direction.

- **Q1, the owner's decision. Agreement semantics.** The owner was asked "At an idle cut, what should happen to the evidence each transaction has gathered so far?" and answered: "Keep the evidence. Tallies carry over until the epoch freezes or a new block arrives; a transaction already voted out stays out instead of being re-voted." The owner's model is that there's no final state, only a threshold of evidence, and FINAL names the crossing.
  - **D10 is revised.** The return step keeps all item state, and selection skips FINAL-out IDs.
  - **The v2 stranding returns, bounded.** Only FINAL-out bodies and FINAL-in waiting items strand, for at most one tip interval. Active stored-OUT bodies stay votable.
  - **Oracles.** `cut_model` and `vote_model` change because the rule they model changes, not to fit an implementation. Their old behaviour is the v5.27 rule, preserved in the v5.27 archive.
  - **Affected tests:** `T18_return_step_is_unconditional_with_recovery_epoch_zero`, `T27_veto_exit_by_idle_cut`, `T38_pair_alone_waits_in_u_through_an_idle_cut_and_a_tip_clears_it`, `T19_frame_votes_before_the_cut_are_discarded_by_it`, and `T18_a_reply_after_a_return_step_that_selects_nothing_decodes_against_the_new_reference`.
- **Q40. Implementation bug fix.** The core's 4n+16 claim reservation is the arbitrary term. Honest decodes give about 1.37 items per cell, so it over-reserves by roughly 3x. A peel now reserves about 2n+16 and grows on demand up to the claim limit, and growth never changes which replies decode. §12 has no half-capacity bound and no reservation. The test's strict half is an implementation check that catches near-cap resources under honest load, so it stays. **The floor clamp drafted first is withdrawn,** because the independent review of the core's v5.27 implementation preferred the reservation fix and the floor is left at 128.
- **Q38.** The built-in uncalibrated model stays the default. A calibrated table comes through `Config`, and the text already allowed this. It now says so.
- **Clarifications.** The core enforces only the floor on a host policy. The censored report splits open and active bodies.
- **R4 gap.** The text blesses the daemon's exemption of a loser variant through a frozen mempool child's link until the drop relinks it, and rejects an in-place swap at eviction time. The mempool's own trimming follows its own links, and a swap there would add relinking under the trim's lock. The exemption costs only the variant's room until the drop or the tip.
- **From the independent review of the core's v5.27 implementation.** §10's elapsed time runs to the last input, since the core is sans-IO. Decode counters count only replies that reach the peel. The oldest admission may be found by a scan. The built-in model claims q90 at most, and the contract claims no more.
- **The confirmation review of v5.28.**
  - **H1 goes to the owner.** A node whose local FINAL-out disagrees with peers that froze the body used to recover at an idle cut. Under kept evidence it can't, and it freezes nothing more until the tip unless `a` peers share its root. The owner's answer may not have weighed this.
  - **M2.** The forced-empty-cut attack on contested lifts is gone.
  - **M3.** A kept current-epoch record carries its tally to an admitted body, through row 1 whether `W` is empty or not.
  - **M4.** A Pending FINAL-out keeps a per-ID marker until the freeze or the tip, so "voted out stays out" holds for it too.
  - **M5.** The K relatch at an idle cut now clears kept runs. The flap path is stated and bounded, idle node only.
  - **M6.** The loser-variant exemption covers every eviction path.
  - **L7 to L11 are wording:**
    - the stall-cut proposal names v5.27's return step;
    - pacing is close to moot;
    - a kept active parent leaves its child in `U`;
    - reservation growth is pre-admitted;
    - the 17 to 166 range is cited to the implementation review.
- **N1, from the re-check.** FINAL-out markers have their own bound, `P`, and stay charged to the first donor's live-record limit, so disclosing fake IDs that are voted out can't fill item records. At either cap no marker is kept and the refusal is counted: a later body may then be re-voted, which costs only the old behaviour, never refused tracking.

## Contract v5.29: H1 decided, defer to the network

Written at the coordinator's direction.

- **H1, the owner's decision. Agreement semantics.** The question: a node whose own evidence crossed "out" on a transaction that the network froze in keeps that verdict until the tip under v5.28, so it can't freeze further epochs. The owner's answer: "Defer to the network. Keep the evidence, but when the node learns through catch-up that peers froze an epoch containing the transaction, it drops its own 'out' verdict on it and follows the network."
  - **Learning** is a qualifying run of verified REPLY_MATCH replies on the yield root, the root that includes the retired ID, at budget `epsilon` with the root table: the evidence a freeze needs. A single listing or match never counts. The wire can't tell a retained overlay match from a working-root match, so the node follows peers holding that root, and then freezes it.
  - **Dropped:** the item's FINAL-out, or a Pending FINAL-out marker. **Kept:** `count_out`. `count_in` is raised to `count_out` plus the cap and the stored preference becomes IN, so the evidence stays and the network's verdict leads. Once per ID per tip, so no ping-pong.
  - **Interactions.** `HeldEvictableWithdrawn` un-names a body, and its room returns as at a drop. Marks are untouched and a contested body doesn't yield. FINAL-in waiting vetoes as before. The drop is unchanged.
  - **Cost.** False listings buy at most every other catch-up round, only while the working root has no live run, plus one fetch per ID per tip from the lister's own quota.
  - **Word choice.** "Yield", not "defer", because §5.4 already uses deferral for cuts.
- **Donor marker slots.** The reviewer's optional clause is added: a donor's markers keep its slots within `max(16, floor(P/8))`.
- **No wire change.** Trial polls use the existing `root` field, and the responder already matches retained overlay roots.
- **After the confirmation review (Y1–Y4).** A candidate must be listed by at least `a` slots in one ordinary round, and candidates are recomputed each round, so one hostile listing can't poison every trial and nothing accumulates. `W_y` takes a candidate's direct rivals OUT, since losing a conflict is the main way to FINAL-out, with a mirror counter rule. It also takes a candidate's body in `U` and its supported stored-OUT descendants IN. A FINAL-in rival isn't overridden, because the owner's answer concerns 'out' verdicts. That case is open for the owner.
- **Re-check (Z1–Z3).** A supported body in `U` whose in-tip parents are candidates or followers is a follower too. The text also states that honest listings include peers' working members, so a match needs `W_y` to equal some peer's root exactly, and that a round with fewer than `a` decoded replies has no candidates.

## Contract v5.30: yielding is symmetric

Written at the coordinator's direction.

- **The owner's decision. Agreement semantics.** The open question was whether a node's FINAL-in on `X` should also yield when the network froze its rival `Y`. The owner answered "Yes, symmetric." Both verdicts yield to the same evidence: a qualifying yield run with at least `a` matches each round, at the same tip and epoch.
  - **`X`:** FINAL-in dropped; stored OUT, `count_in` kept, `count_out = count_in + cap`, run cleared, nonfinal.
  - **`Y`:** a candidate as an in-rival; stored IN, `count_out` kept, `count_in = count_out + cap`; any FINAL-out dropped.
  - **Holding and the drop.** `X` isn't named `HeldEvictable`. Once `Y` freezes, the drop takes `X` and its descendants as the outpoint's loser, so no naming or new action is needed.
  - **Pending FINAL-in.** It has no body, so it is nobody's rival. Its veto holds until §7.5's exits.
  - **Marks.** Dropping a FINAL-in doesn't re-set the marks it lifted.
  - **Once per ID per tip,** in any role.
  - **Cost.** The same as a false freeze. The bar is `a` per round, not FINAL-in's `g`, which the owner's "same evidence" implies.
- **Z1–Z3** from v5.29's re-check are carried unchanged, and this version's confirmation review covers them.
- **After the confirmation review (S1–S3).** Once per ID per tip could stall: `Y` moved IN, then a Pending FINAL-in `X'` whose body arrived took `W` from it, and nothing could follow the network again. It is replaced by no reversal within a tip, so the same direction may repeat on a new qualifying run. A FINAL-in candidate keeps its FINAL-in. `X`'s descendants in `U` stay unselected.

## Contract v5.31: the v5.28–v5.30 implementation review

Written at the coordinator's direction, from the review of `snowstorm/node-impl-v527` at `8939f4bd41`.

- **Repeat-cut pacing removed.** Under kept evidence a later idle cut can't re-select an earlier cut's bodies, so two automatic idle cuts share a root only when both are empty, which already ended the pacing. The rule couldn't fire, and its three tests had lost their premise. The bound that matters is `idle_poll_interval` for kept bodies. A stall cut, if ever adopted, needs its own pacing.
- **C1 and C2.** S1's clause, "a pinned rival stays IN in `W_y`", contradicted §8.5, which could still let the candidate win, and the node could run endless trials. Now pinning needs a rival a yield moved IN that is still stored IN, pinned candidates leave `W_y`, readiness is a fixpoint, and a trial needs a ready candidate.
- **C5.** Removal markers share `P` rather than getting separate accounting. Each one costs an attacker a body voted out and removed here, and refusing one at the cap falls back to pre-v5.28 behaviour, which is safe.
- **C7.** The epoch stats measure from the epoch's first performed cut, because the epoch number and its evidence carry over an idle cut.
- **C3, C4 and C8** state bounds that §12 lacked. B2, B3, B5 and B8 are bug fixes, and only B3 and B5 need text.
- **Harness limit.** The test lane accepts a non-working `mode=2` root only when no root run is live, and doesn't recompute `W_y`. That is consistent with §6.11 as a necessary condition, but some rows can't run until it recomputes.
- **After the confirmation review (P1–P5).** A rival that a yield moved IN and that is now stored OUT is left as it is, with no mirror rule and no OUT entry, so no reversal or ping-pong follows. The direction cap is one direction per ID. The pacing premise is restated: each body is selected at most once per incarnation, so the earlier wording, that two cuts share a root only when both are empty, was too strong. Followers are computed in topological order. The stale pacing citations in §§8.1 and 13 are marked as v5.27 behaviour. The peel's factor of two is uncharged work inside §12's bound.

## Contract v5.32: Q1 corrected, every epoch start sweeps in what is held

Written at the coordinator's direction.

- **The v5.28 Q1 entry is superseded.** The question was misunderstood. The owner's words: "Everything that wasn't in the last epoch, that we have, without conflicts, gets swept into the next epoch when it starts and you vote for them. I'm not sure about this nonsense where they get kept out."
- **Reading.** An epoch that agrees on nothing, so that `W` empties, has ended, and its idle cut is the next epoch's start for this rule. So v5.27's return step is restored at every performed cut, with FINAL-out included. The epoch number still advances only at a freeze.
- **Paper and simulator.** At a freeze they match the contract: `appendices/epochs.tex:13`, and `snowstorm_rateless_stream.cpp:2622-2635`, which clears `final_out_bits` and sets `known_bits = held_bits` at IN. On an epoch that agrees on nothing they are silent and only wait: `confidence.tex:128`, `core.tex:38`, and the simulator's idle cut at `:2688-2712`, which runs only with no active item and skips FINAL-out. By reading they would stall on T52, and v5.27 passed it.
- **Removed:**
  - FINAL-out markers, including C5 and the donor slot clause;
  - selection condition 4;
  - the kept-record clauses;
  - the stranding bound, including its false sentence;
  - the marker parts of the yield.
- **Scoped:** the yield's no-reversal record and the C4 cap are now per epoch, since item state restarts at every cut.
- **Restored:** repeat-cut pacing and `repeat_cut_hold`, since the re-select loop returns with the return step. C7 is reverted.
- **Added:** `HeldEvictableWithdrawn` at a return to `U`, which v5.27 lacked.
- **Kept:** the yield, its symmetry and C1, C2, C6, C8, B3 and B5; v5.27's sizing and metrics; v5.28's Q38, Q40 growth, §10 points, censored split and R4.
- **After the confirmation review (M1, L1–L7).** The withdrawal covers every named body whose item a cut or rollover discards, including a yield fetch's body in `U`, and a drop's second end of the same record is a no-op. Wording fixes cover the tip-only lead-in, the pinned wait, "between cuts" in place of "per epoch", T52 named in full, and H1's evidence holding only between cuts.

## Contract v5.33: unreachable yield-fetch text removed

Written at the coordinator's direction, from a test lane and node lane question on the yield fetch, removed with the yield in v5.36.

- **Reading.** Under v5.32, removal ends an item's lifetime (§8.4), and no marker is kept, so a removed retired body's ID has no FINAL-out item and isn't a yield candidate. An in-rival needs a tracked body by definition. So v5.29's yield fetch "for a retired body the host removed" can't arise, and neither can v5.32's review finding M1, a yield-fetch body in `U` withdrawn at a cut.
- **Removed:** the yield fetch, its §12 bound and `yield_fetches`; the M1 test row.
- **Narrowed:** the withdrawal at a cut or rollover names retired bodies only. Naming happens only at FINAL-out, and a body leaves retired only by a cut, a yield or removal, so the rule is as broad as anything can reach.
- **Added:** §5.3's retired row states that removing the last body ends the item.
- **No behaviour change and no wire change.** The v5.32 M1 entry above is superseded.

## Contract v5.34: the one-shot count's own table, `yield_lister` removed

Written at the coordinator's direction, from the daemon review and the node lane.

- **The gap.** The one-shot count's entries outlive their bodies until the tip and were charged to holding's room, so a held parent with thousands of outputs and donated children spending fresh ones, evicted later by fee, could leave about 200k entries filling the room at 1/8 of 300 MB and shut holding until the tip. **It dates from the conflict map:** v5.17 removed the separate outpoint table, and v5.18 charged the count to holding's room. v5.33 didn't change it.
- **Options considered.** Freeing an entry once no tracked body spends its outpoint reopens the variant stream the count exists to stop. Accepting the cost would let one spend shut all of holding until the tip, unlike §13's fill, which must be renewed. **Chosen: the count's own bound and a lasting refusal,** the old behaviour. One-shot needs only that no entry is forgotten within a tip, which a refusing bound keeps.
- **The bound counts held-created entries only,** the coordinator's decision. Mempool-created entries are bounded by the mempool's own admission and trimming, and the mempool must never lock holding out.
- **`yield_lister`** was read only by the yield fetch removed in v5.33, and leaves §12.
- **After the confirmation review.** Mempool-created entries outlive their bodies, so "bounded by the mempool's size" holds only if they take the mempool's room: they are now charged to the mempool part's own use until the tip, which the mempool's trimming already bounds, and never to the held bound. Under v5.33 they took holding's room, so mempool churn could fill holding too. This placement is a reversible choice made without the owner. An entry belongs to the part whose admission first counted its outpoint. A body sharing no outpoint is refused `resource`, since `hold_limit` needs a nonempty list. §7.3's recovery and §8.5's denial row name the full table, and §13 states the new marks and the mempool-routing cost.
- **After the second review.** The mempool placement lets churned bodies' entries fill the mempool part until the tip. **Open for the owner.** Every placement leaves a fill: holding's room under v5.33, the mempool now, and a separate share only refuses earlier, while freeing entries early breaks one-shot. The contract defines saturation (the mempool refuses bodies needing new entries as when full, until the tip) and states the cost in §13, rather than choosing. A table refusal of a body sharing no outpoint is `hold_budget` `node`, as for full room, so no honest donor is charged.

## Contract v5.35: one-shot persistence removed at the owner's direction

- **The owner rejected v5.34's count table.** The owner's words: "You need all the coins, and snowstorm isn't exactly separate from the mempool or gbt. Why would this be significant amounts of memory or a problem? The whole point of that coin tracking is to enable finding conflicts in the first place. Why would there be anything in the mempool that wouldn't be getting votes?" The map finds conflicts among the bodies held, so its size follows what is held. The memory problem came only from v5.18's rule that entries persist through the tip after the last spender leaves.
- **Removed at the owner's direction:** that persistence ("one-shot"). An entry lives exactly as long as some body in the pool spends its outpoint, charged with that body's usage, and the limit is 3 bodies at once. Also removed: v5.34's separate table, `max_outpoint_counts`, both saturation refusals and the attribution rule. v5.34's `yield_lister` removal is kept, and v5.34's v5.17/v5.18 history stands.
- **What persistence guarded against, checked before writing:** a stream of variants on one outpoint, each evicted and replaced, each joining a conflict set the core votes on. **It is a cost, not a safety or liveness break.** Only a party able to spend the outpoint can make a rival with another TxId, and same-TxId variants are bucket twins, not rivals. Each replacement costs relay and a donor-charged fetch and validation. The core's contested clock and marks are per outpoint and last until the tip, and a later body keeps the old clock, so the stream can't extend the vote past the bound or reach FINAL-in once marked; it holds only that owner's coin and its descendants. Other bodies freeze as before.
- **What changes with it:** a leaving spender is a room event for an outpoint-limit refusal, so a denied node can recover within a tip. "Own bodies first" now lasts while the attacker keeps its bodies held, up to the tip; its §13 figures were measured under persistence.

## Contract v5.36: query the previous epoch

- **The owner's decision: "query the previous epoch".** A node behind its peers keeps polling its own epoch, and peers answer from the batch they froze in it, read-only and with no fetch, as the paper's simulator does (`snowstorm_rateless_stream.cpp`, historical replies from `hist_rec->batch_sids`). The contract already had this as §6.4 step 3's historical state, so v5.36 is deletion.
- **Why.** A FINAL-out on a body peers froze came mostly from v5's cumulative catch-up, which answered from each responder's moving `O ∪ W`: a body still in most peers' `U` drew NO (review N2, `contract-v5-review.md:336`). Historical replies answer from frozen batches, which removes that route at its source.
- **Removed:** v5's cumulative catch-up (the trigger, `mode=2`, the probe, the exit, `catchup_behind_wait`, `catchup_poll_interval` and `catchup_standing_interval`), REPAIR_REQ `scope=1`, and `frozen_conflict_with_network`. `catchup_serve_interval` is renamed `repair_serve_interval`. Wire version 3 stays, with no negotiation.
- **Removed with the yield:** H1 (v5.29) and its symmetric form (v5.30); P1; C1 to C4, C6 and C8; B3 and B5 as they apply to the yield. The v5.36 direction-cap proposal ("a yield that doesn't fit is refused whole") is dropped.
- **Accepted by the owner:** a node that froze a different batch (a subset, an extra or the loser) stays apart until the tip; a node that reached FINAL-out in an honest timing race on a body peers froze stays apart until the tip (§13). v6n2's subset convergence, which needed cumulative catch-up, no longer applies. *Superseded in part on 2026-12-13:* the second node freezes its peers' batch by adoption, taking the retired body back, and stays apart only where adoption's conditions fail (freeze by adoption, v5.44, below).

## Contract v5.37: refusers follow the majority, silent peers are replaced, K is 37

- **The owner's decision: "a refusing node follows the majority".** A node whose host refused a body it fetched keeps the ID with its hash and no body, starting OUT, and votes on it like any other item, as the review model's `vr` rule did (3000 runs, frozen 1.000 at every `hold` from .20 to .95). The §13 refused-body defect is resolved.
- **Its stated cost.** A node can freeze a body it refused and must then fetch it before using it. If the fetch fails, the member stays absent until the tip, and the host uses an earlier overlay or ordinary selection. The paper's simulator never freezes a body it lacks, since a FINAL-in item without its body keeps the freeze veto until admission, so this fallback is hand reasoning. Minority bodies leak in at acceptance .50 to .55 in the model.
- **Choices made here, the simplest found:** a refused ID is advertised and in `W` when IN; it never vetoes; it refetches from a donor with no backoff; its body is fetched by the host after a freeze, under the host's own policy; refused IDs and absent members count toward M. A dormant or idle record still ends on a refusal, since it has no item.
- **The owner's decision: "silent peers are replaced".** A host rule: an outbound peer with `silent_poll_limit` (8, a starting value) consecutive polls unanswered before the next poll to it is dropped and replaced. No core change. The simulator's replacement runs never finished, and no result is claimed.
- **The owner's decision on connections and small networks.** A limit of 500 with a target of 250 outbound; inbound refused once it exceeds outbound plus 64, with the lowest-value inbound evicted while over; the 37-peer sample drawn from outbound Snowstorm peers only; Snowstorm off, with the ordinary mempool policy, for a tip that a node starts with fewer than 37 outbound Snowstorm peers. Dropping below 37 within a tip pauses rounds; the node is off from the next tip if still below.
- **Removed with it:** D7's floor of 7 and `sample_size`, D13's latch and `K=min(K,D)`, D19's tie coin, `t_in=a` at K=7 and 8, and the default bound's dependence on K (`L(K)`, now a flat 30). The run table's bytes are unchanged, and only its K=37 row is read.
- **Accepted with the coin's removal:** at `D=37` exactly, as on a full mesh of 38, an exact half split can hold a lone body until the block.
- **Not decided:** nothing further on outbound counts or small networks. The per-peer memory cost at 500 peers is unmeasured.
- **After its review.** Every performed cut ends refused IDs at the return step, as v5.32's rule discards other item state. An off node performs no cut and answers every poll REPLY_ABSTAIN(`resource_limited`), so it is no fixed voter; the host applies the same `D>=37` rule. The core counts refused IDs and absent members toward M and answers `capacity` past it. Every `RefusalReason` but `frozen_conflict` makes a refused ID. While a member is absent its rival can be mined by ordinary selection, and full holding can keep it absent until the tip.
- **After its delta review.** REPLY_ABSTAIN(`resource_limited`) doesn't reset the silent-peer count, so an off peer, which abstains to every poll, is replaced and isn't dead weight in on-nodes' samples. §13 states that an idle refuser can't follow the majority until it has a live epoch, and the rollout cost of off peers before replacement.

## Contract v5.38: clarifications of v5.37 for the test lane

- **An off node with a tip, polled under another tip context.** `tip_mismatch` wins. §6.4's steps 1 (structure) and 2 (tip) run first, and an off node answers `resource_limited` in place of step 3 onwards. One order, stated in §6.4 step 2 and §8.1.
- **A refused ID's refetch that fails.** `not_found` or `invalid`/unbound charges the donor and marks that (peer, ID) unavailable; a disconnect makes no mark. The next usable donor is tried at the next round end, and with none the record returns to `refused`, still voting with no body. It never enters `final_in_waiting`. This follows the paper's simulator, whose voter keeps voting on a missing body while its poller retries other donors (G7, `refuse_body_frac`).
- **A refusal past M.** The counting is dropped: the record ends, with no counter.
- **Stats names.** The test lane's names are kept: `RecordState::refused`, `Stats::snowstorm_on`, `Stats::refused_ids` (the size of `N`) and `Stats::frozen_absent_members` (absent members not yet admitted, this tip).
- **After its review.** The general `not_found` row and the `PeerDisconnected` paragraph now defer to the refetch rule for a `refused` record. A refused ID's failed refetch sets no probation, since the ID stays in `Ref`. A REPAIR_REQ to an off node runs structure and tip, then gets no reply, since §6.12 defines no abstain for repair.

## Contract v5.39: a refused ID's key reaches the core

The core lane found that a refused ID is held as its key, sits in `W` and in `Frozen.batch`, but the core never learns its txid. The smallest options consistent with the paper, whose commitment and batches are sets of keys:

- **(a) `BodyOutcome` carries the txid on `refused` rows,** required there and illegal elsewhere. Not a handle: the host refused the body, and a handle would pin it.
- **(b) The commitment takes `TxKey`s.** ρ depends only on the key set, the daemon's root already reads only txid and tx_hash, and so a key with no body enters it like any other. No placeholder body is made.
- **(c) A frozen absent member is in `Frozen.batch` as its key with incarnation 0 and a null handle** (incarnations are nonzero), and `overlay_view` covers its key. No second `Frozen` comes at its admission, since the host admitted it.
- **Deleted: a waiting retry's expected hash.** From the tests lane: a live record learns a hash only from `admitted`/`held` (which wait for admission), `invalid`/matched (which ends it) or a refusal (now a refused ID), so no waiting record has one. The v5.13 sentence that a body "with its expected hash" can end a record after a row 2 join now reads "a body under that ID". The veto of a waiting FINAL-in record whose ID has a row 2 twin stays: it needs only a short-ID collision and a failed fetch, no hash.
- **Core-lane readings:** (1) a requested cut on an off tip isn't performed (`performed=false`), changes nothing and sets no error: confirmed, now stated in §§5.4 and 8.1. (2) Before any tip, a poll draws `tip_mismatch`: confirmed by §6.4 step 2, which runs before the off answer. (3) `derive_limits` takes no sample size, since K is 37: confirmed; the contract doesn't name it, and v5.37's lane list already makes it use K=37.
- **After its review.** A refused ID or a frozen absent member has no inputs, so with its key now in ρ it could sit beside a variant of its TxId. The core treats each as directly conflicting with every other key of the same TxId, so a refused ID and its variants form a conflict set (with no clock, superseded by the second review below) and a variant of an absent member conflicts with `O_{k-1}`; ρ never holds two keys with one TxId. `body_txid` is ignored on `not_found` and trusted like the binding. Repair-bound records are separate from §7.2's one record per ID, end on any failure and never wait, and the no-expected-hash claim is scoped to §7.7 off.
- **After its second review.** A set of one TxId without a clock would lose §8.5's bound. A TxId fixes its inputs, so a refused ID takes the spent outpoints of the first tracked body of its TxId and is their spender for conflicts, clocks, marks and contested status, which restores the bound. Two variants both refused with none tracked still form a set with no clock, stated in §13. Repair-bound records count toward `P`.
- **After its third review.** A refused ID with its TxId's outpoints counts as a tracked spender for the denial-bit rules, so a `hold_limit` beside a lone variant starts a clock, and taking outpoints with a denial bit lifts it as lift 2 does. Both are bounded.

## Contract v5.40: no waiting record has a row 2 twin

- **From the tests lane.** v5.39 kept the veto of a waiting FINAL-in record with a row 2 twin, as needing "only a short-ID collision and a failed fetch, no hash". That was wrong: §7.4 row 1 consumes a record with no hash at any `TxAdmitted` under its ID, so the twin never sits in `U` beside it. A twin sits beside a live record only when the record has an expected hash the twin doesn't match, which with §7.7 off means `awaiting_admission` or `refused`, and neither enters `final_in_waiting`.
- **Deleted:** the v5.39 sentence and the v5.13 paragraph's route to `final_in_wait_limit` after a join. Kept: an active twin doesn't lift an awaiting record's veto, which is reachable.
- **Clarified:** a row 2 twin joins a refused ID's item as it joins a Pending one, so one ID never has two items.
- **After its review.** When a record ends while a joined twin is active, the twin keeps the item. An admission refused for capacity that ends a FINAL-in record is listed as a veto exit and emits `final_in_wait_abandoned`. The claims are scoped to discovery records and to §7.7 off.

## Contract v5.42, 2026-12-12: the sample size is each node's own, odd, and 37 by default

- **The owner's decision.** Sample sizes "can be totally independent" per node, and "37 was just the best error rates for consensus and a non-even number": 37 is a default, not a protocol constant. **"Non-even makes it so no round can be a tie,"** so K is odd, and an even value is refused.
- **Why now.** The reset testnet has about 15 nodes. With K fixed at 37 a node needs 37 outbound Snowstorm peers, so a network that small never turns Snowstorm on (v5.37: "test networks need at least 38 nodes").
- **What it does.** `Config::sample_size` returns as a static value fixed at construction, default 37. It is odd, at least 7 and within the run table. A round samples exactly K, and a tip is on from `D>=K`, the existing gate. The daemon reads it from the hidden `-snowstormsamplesize`, odd values from 7 to 63, and stops at startup on any other. It is hidden like the other host options, since it may need changing on the fly.
- **Why it is safe to differ between nodes.** No message carries K, a responder answers from its own state, and qualifying a run is a local event (§8.8). Checked against `wire.h` and the responder, by reading.
- **Why 7 is the floor.** `t_in=a+1` is 4 of 3, 4 of 4, 5 of 5 and 6 of 6 at K from 3 to 6, so a stored-IN item counts OUT with one silent peer, or always. From K=7 it is at most `K-1`.
- **Thresholds.** One derivation, unchanged, through `success_threshold`, `vote_thresholds` and the run table: K=9 gives `a=6`, `t_in=7`, `t_out=5` and a FINAL-in gate of 8; K=15 gives 10, 11, 8 and 13; K=37 gives 23, 24, 19 and 31 as before. The table's bytes and digest don't change.
- **Not restored from v5.36:** K following `D` down, D13's latch, D19's tie coin, `t_in=a` at K=7 and 8, and the bound's dependence on K. v5 review H1's failure, K latched above `D`, can't recur, since a node with fewer than K pollable peers opens no round.
- **Its stated cost.** Only K=37 has been simulated, and DECISIONS.md:430 still holds: the formula for other K is unverified. Exactly `K-a` silent peers shed every item: 3 at K=9 and 5 at K=15, against 14 at K=37. A small K is for small networks and tests, with that understood.
- **The version.** v5.42, since the node's code already cites §8.5 rules as v5.41 and no v5.41 text was found on any branch. The specification is landed in the parent repository as `docs/lotus/snowstorm-core.md`, from the unmerged `snowstorm/node` branch, with §8.1 and the other statements of a fixed K revised.
- **No manifest.** The acceptance tests are under version control like the rest of the source, and no checksum manifest of them is kept.

## Contract v5.43, 2026-12-12: §8.5.1 states the incumbency rules the node runs

- **What it is.** The specification's §8.5.1 states, from this node's code, the incumbency rules it marks [v5.41], whose draft text was not found. No node change.

## Contract v5.44, 2026-12-13: a node below its sample size polls every peer it has

- **Superseded** by the owner's second decision of 2026-12-13, below: on mainnet and testnet no round polls fewer than K. Kept as the record of what was built and tested.
- **The owner's decision.** "It's on by default, but isn't polling unless we have at least 15 peers on testnet, or 37 on mainnet. I think it should always be on and polling." A node with fewer pollable peers than K polls every one of them; with K or more it samples K as before. Below 7 polled peers it freezes only when every one answers and agrees, down to one peer (a two-node network). The network-size estimate is not an input ("we can adjust that later after testnet"). The testnet's default K is 15; mainnet and regtest stay at 37 (`CChainParams::SnowstormSampleSize`, the daemon's default for `-snowstormsamplesize`).
- **What it does.** One rule, `polled_peers(D, K) = min(D, K)` (`evidence.h`), read by the core (`can_open_round`, `open_round`, the tip's on or off, the idle cut window) and by the host (its relay gate and `getsnowstorminfo`). A tip is on exactly when that is nonzero at its `TipChanged`, so only a node with no pollable peer is off, as any node below K was before. A round's thresholds are those of the number it polled, `n`: from 7 up the existing derivation at `n` (`success_threshold`, `vote_thresholds`, the plurality floor and the run table's row for `n`, which covers every `n` from 3 to 64, even ones included). Below 7, `a=n`: the root succeeds, an item side wins and a stored-IN item stays IN only when all `n` answer and agree (`t_in` is capped at `n`, which changes nothing from 7 up, where `a+1<=n-1`). A run scored at one `n` is cleared when a round polls another (§8.6 already said a change of K clears the root run; the item runs follow it).
- **The run length below 7, decided by the owner on 2026-12-13.** With 1 to 6 peers polled, where every peer must answer and agree, the root run and an item run alike qualify after 3 unanimous rounds in a row (`UNANIMOUS_RUN_LENGTH`, `evidence.h`). The length formula is for fresh random samples; polling the same fixed peers again adds no new evidence; safety there rests on unanimity. This supersedes the length rule first written in this lane, the least `r>=3` with `p0^(n·r) <= b` (41 rounds at `n=1`, 42 for an item side, then 21, 14, 11, 9 and 7). That rule's item-side extra round came only from its bound, `epsilon/2` for an item side against `epsilon` for the root, not from any order between items and the root, so it is not kept. From 7 polled up nothing changes.
- **Not restored from v5.36:** D19's tie coin. Polling every peer draws the same peers each round, so an exact split among them stays split until the bound or the block, as CONTRACT.md's consequences row already says of a network at exactly K. At an even `n` a round in a conflict set with `y=n` moves nothing, as before at any `y=n`.
- **What isn't known.** Nothing below K has been simulated. Below 7 one silent or disagreeing peer stops every freeze until the host replaces it (§1.5 item 17).
- **The network-size gate, decided by the owner on 2026-12-13. Superseded and removed**, below: `may_freeze`, `ESTIMATE_COVER` and `GateEstimate` are deleted, and the estimate is reported only. The sub-bullets are the record of what was built and why it was withdrawn.
- **The network-size gate as first decided.** A node with fewer pollable peers than K still polls every one, but only when the network-size estimate says those peers and itself are about the whole network; with no estimate yet it opens no round and is off for the tip, mining ordinarily. This is the owner's original condition ("provided we're connected to enough of the network"), which the first v5.44 text set aside ("we can adjust that later after testnet").
  - *The reason.* `feature_snowstorm_conflict.py` failed on staging with a two-sided freeze. In one run (case 15-23, the third conflict on one tip), after a split's halves rejoined, 2 nodes froze spend A (overlay root `97e5655297a7`) and 36 froze spend B (`080c3e337189`); each side's block template held its own spend until a block decided. The test's rejoin dials in ascending index order, so each A node's first 14 outbound links went to other A nodes; polling `min(D, K)` of them, the two froze A at `k <= 14` within a few rounds, before any B node reached them (their outpoint marks, held set and losers show they never tracked spend B; an independent review, R1, showed this from the run's connection timeline). A late B node with one peer, already frozen on A, then followed it at `k = 1`. Before this lane no round opened below K, so no prefix of a rejoin could freeze on its own. (A first reading, that the A side froze polling 37 and 33 peers fed by B nodes' one-peer rounds, was wrong: the sampled `round_k` was that of post-freeze idle rounds.) The gate closes it: with an estimate of about 38, no round opens below K. `feature_snowstorm_scenarios.py` failed the same way in kind: a tiny group froze a small early batch during a rejoin, and a node behind it was apart until the tip.
  - *The rule.* `may_freeze(n, K, E)` (`evidence.h`): at `n>=K` yes; at `0<n<K` only when `E` exists and `(n + 1) * F >= E`, `F = 3/2` (`ESTIMATE_COVER`), `E` compared unrounded; at `n=0` no. It gates the round, not only the freeze, so the small rounds that moved preferences in the conflict run do not happen. At the tip it is the existing on or off decision, read by the core and the host alike: "cannot freeze" is "off for the tip", ordinary relay and ordinary templates. Within a tip it is v5.37's pause, generalised from "no peer" to "peers that do not cover the tip's estimate".
  - *F, measured.* An exact simulation of `netsize::EstimateFromMinima` (3,000 to 4,000 trials a case; the lane notes have the script and its output). A whole network's `E/T` has the same spread for every T from 2 to 39: with a full 61-block window p1 0.67, p99 1.6; with the 16-block minimum p1 0.48, p99 2.5. False refusal (a whole small network gated): F=1.25 12% full / 26% fresh, F=1.5 2% / 13%, F=1.75 0.1-0.5% / 6-7%, F=2 0.05% / 3%. False freeze (an exact half of a network split within a tip, the estimate taken at the split): F=1.25 0.2-0.5%, F=1.5 4-6%, F=1.75 20-24%, F=2 40-50%. As a split lasts, each half's own estimate falls towards its size: at F=1.5 about 10% after 10 blocks, 50% after 30, 96% after 60, when each half is in effect a network of its own. F=1.5 was chosen. A group smaller than a half (a rejoining node with 1 to 4 peers of 39) never passes.
  - *A measured option, not taken.* A tip-count condition, "no round within a tip below `min(n at the tip's arrival, K)`", removes every within-tip split or rejoin case deterministically and leaves the estimate to decide only at a tip's arrival. The owner chose the estimate rule alone; this is recorded in case the exact-half rate matters on the testnet.
  - *Not changed.* The sample size, polling at K, the thresholds below K and the 3-round unanimous run; all now subject to `may_freeze`. The estimate is the node's own and is read once per tip.
  - *What the estimate is (reviews R2, R2b).* One definition, in `netsize::Gossip::GetEstimate`, read by the gate, the metric and `getnetworkinfo` alike: the median over the settled blocks this node saw arrive at the tip, none unless at least 16 of them have a minimum and those are more than half of them. A block is seen at the tip when it entered the window as the new tip, past initial download, at the front (no better header known), while a source was connected: a peer that had delivered a claim whose proof checked. No other block that enters counts. This is fixed as the block enters, before any claim for it. Only these count because a node learns a block's true minimum only if it was connected while the block's claims were spreading.
  - *Why blocks seen at the tip (R2b).* R2's restart deflation (one peer minimum among 60 of the node's own, an estimate of about 2 on a 38-node network) was first fixed by inferring which blocks peers had covered: blocks entering while any peer was connected, or for which a peer sent any claim, plus a startup window and held claims for blocks not yet in it. Every such inference was forgeable at no cost, re-review R2b showed: a peer that only set the service bit covered every new block; 32 claims with a broken proof and a large id, unchecked, covered 32 own-only blocks of a restarted node and gave an estimate of 0.79 (reproduced); held claims were checked on the scheduler thread with no penalty; a one-block disconnect brought the bottom block back own-only and covered; catching up after IBD or hours offline covered own-only blocks. Blocks seen at the tip need no inference: a block new to the network reaches every honest node's peers after this node has it, so its minimum is the network's unless the node is eclipsed. The startup window, held claims and the covered flag are gone. A claim is checked before anything changes; one from a peer that has sent no valid claim is checked even if it improves nothing, so a broken one is always penalised, and once a peer is a source its non-improving claims are not checked, as before. The cost: no estimate for about 19 blocks after a start, the end of IBD or a long catch-up, so a network smaller than K runs without Snowstorm for that long.
  - *Who is heard (R2c).* A claim is processed only from a full-relay peer that advertised NODE_NETWORK_SIZE (`IsNetsizePeer`, the one rule for sending claims and hearing them); from any other it is ignored unchecked, as an unnegotiated invshort is, and the gossip ignores a claim from a peer it was never given. R2c found the hole this closes: a peer without the bit was never a source, so every claim it sent was checked, and replaying one valid claim cost a proof check a message with no penalty (reproduced: 20 of 20 broken claims checked after valid ones). A known peer cannot do the same: its first valid claim, improving or not, makes it a source, after which its claims that improve nothing are not checked, so a replay is checked once (`a_replayed_claim_is_checked_at_most_once`). `getsnowstorminfo` reports the estimate itself; the F a node that makes no claims adds goes into the comparison only (`SnowstormHost::GateEstimate`).
  - *Which tip.* The host asks for the estimate of the tip it has. For a tip already in the window, or one above the window's tip, the result is the same before and after the gossip processes it (a block entering is never among its tip's settled blocks, and blocks entering below a tip are not seen at the tip). For any other tip the gossip has not seen (a jump of two or more, a reorganisation to a height not one above) it is none, so the node is off for that tip if the host reads first. A reorganisation onto a branch four or more long whose tip is one above the window's tip reads the old branch's settled blocks before the gossip sees it: blocks this node saw at the tip, so honest, but other blocks.
  - *A node that makes no claims (R2b).* `-listen=0` or `-snowstorm=0`: `E` counts claiming nodes, and this node is not one, so the gate compares its peers alone, `n * 3/2 >= E`; the host adds 3/2 to `E` (`(n + 1) * 3/2 >= E + 3/2`). Such a node has a minimum only where a peer sent one, so most of its blocks seen at the tip must have one. It still sets the service bit: it relays, which a node behind it needs, and the bit no longer makes any block count. The comparison is unrounded: rounding up made F 4/3 at three nodes (false refusals at three nodes 6.8% for 2.0%, checked by simulation). Only a node that runs Snowstorm and listens claims, so `E` counts the nodes a Snowstorm node could poll; a listening node behind a NAT is still counted.
  - *Not addressed.* At `n>=K` the gate is not read. Every two-sided case at `D>=K` stands as the contract's known limit: a clustered or partitioned topology with a group of K or more (on testnet, K=15, any group of 16), hold denial at `D>=K`, a hostile voting share, an eclipse. This change covers only rounds below K.
- **Freeze by adoption, decided by the owner on 2026-12-13.** The owner's words: "majority votes for a different overlay tip root should pull the node forward." A node behind its peers polls its own prefix and peers answer from the batch they froze there (§6.11 row 1, v5.36). That catches it up, except when it holds an item FINAL-in that the batch excludes: `score_items` skips final items and §8.4 makes FINAL immutable, so the item never left `W`, the node's root never matched, and it could not freeze until the tip.
  - *The rule, first form (superseded below).* A run of rounds with `a` replies reporting one root R other than this node's let a round that did not freeze W freeze S, the bodies the replies asserted, when S's overlay root from the node's own bodies was R and S a batch the node could freeze. S becomes W and the existing `freeze()` freezes it, so W's other members return to open for the next epoch, FINAL-in ones too (item state is per epoch, as at any freeze), and one conflicting with S loses by the frozen-conflict rule. That part stands.
  - *Not the first form.* The first form released a FINAL-in item to ordinary voting (`yield_final_in`). An independent review (R3) showed it on the core: a rival already FINAL-out stayed retired while the released spend went FINAL-out, so neither froze; at testnet's K = 15 every quorum `a <= y < g` set the contested bound on the yield round and ejected both spends (40 of the reviewer's 69 yields); undecoded replies and YES votes counted towards the run (a yield in 3 rounds at K = 37); an idle cut kept the run; a release could repeat every 4 rounds; and it raised a false anomaly and a duplicate one. Each needed its own repair in conflict marks, retirement and item runs. Adoption needs none: no finality changes, and root equality is the check, so a quorum that lies about R can only make the node freeze a conflict-free, closed set of its own bodies that hashes to R, and only with a freeze's evidence.
  - *The guard.* As first written, adoption skipped `evaluate_freeze`'s wait for a FINAL-in Pending item; the review's proof 5 showed that left a `final_in_waiting` record behind its discarded item (with `auto_cut` off). It now takes all of a freeze's guards (below).
  - *Tests.* The review's two traps, `a_node_takes_the_batch_with_its_rival_after_the_rival_went_final_out` and `a_node_takes_a_quorums_batch_with_its_rival_past_the_contested_bound`; `historical_replies_bring_a_node_behind_to_the_batch_even_when_it_is_final_in_outside_it`, `a_minority_cannot_make_a_node_adopt` (22 of 37), `a_node_adopts_a_batch_with_the_rival_of_its_final_in_spend`, `a_lying_quorum_changes_nothing`, `a_batch_with_a_body_the_node_lacks_waits_for_the_body`, `a_node_adopts_only_a_batch_it_could_freeze` and `the_adoption_run_is_cleared_by_tip_epoch_k_and_every_cut` (`test/v2_impl_node_tests.cpp`).
  - *Only a frozen batch (the adoption review, decided 2026-12-13 in line with the owner's words).* An independent review (`review-adoption.md`) held the first adoption: it took any root `a` replies reported, frozen or not, and its schedule 2.4-B (K = 15, D = 15, all honest) froze nothing on either side without adoption and conflicting batches on both sides with it (20 and 20, 12 adoptions): two communities' extras adopted their cores' unfrozen working sets, which then froze on the extras' historical answers. A node behind is pulled forward; adoption must never create a freeze where no peer has frozen. Adoption never creates a freeze: it takes a batch at least `a` polled peers have already frozen, proven by their answering at its prefix. No reply says it came from a frozen batch (the header is the poll's, echoed; a historical root and an active one over the same set are equal), so the proof is a poll at that batch's prefix and the next epoch, which only a peer that froze it answers with a vote (`select_state`, §6.4 step 3). No wire change. The review's other findings go with the first form's machinery: S is the set a reply reported, as the node's own bodies, checked against R, so the count of replies asserting a FINAL-out ID (fed by every discovery, inbound POLLs and exclusions included: a single inbound peer could block or forge it) and the per-item yes-over-no selection (19 excluders and 16 asserters under one root adopted {a}) are deleted, not repaired. A retired member's HeldEvictable is withdrawn as it returns. A freeze's guards apply, the FINAL-in Pending one included, so no `final_in_waiting` record outlives its item. The reported sets are within the claim limit, in §12's accounting and freed at round end; the proof polls are at most one per peer that reported R, once per run. Tests: `a_proof_poll_is_answered_only_by_a_peer_that_froze_the_batch` (every state of a peer that didn't freeze abstains; `a - 1` confirmations adopt nothing, `a` do; no poll is sent again within the run), `adoption_never_creates_a_freeze_in_the_reviews_schedule` (2.4-B ported: 0 and 0 on both sides, with and without adoption; 168 proof polls, none confirmed), `inbound_polls_and_exclusions_count_for_nothing_in_adoption` (proofs 1a, 1b, 2), `the_adopted_set_is_the_one_that_hashes_to_the_root` (6a), `a_retired_member_taken_back_is_withdrawn_as_evictable` (4), `a_final_in_pending_item_vetoes_adoption` (5), `adoption_takes_a_freezes_guards_and_is_accounted` (6b, §12). The stall test adopts one round later than before (run qualified in round 3, adopted in round 4). `adoption_on_clustered_meshes` at 200 seeds, rerun with the proof: +0/-0 in all 35 cells, two-sided and split, 158 adoptions (159 before), every one of them a batch its peers had frozen. The residual: `a` polled peers that vote R and answer its proof without having frozen it can make the node freeze a conflict-free, closed set of its own bodies whose root is R: the evidence a freeze itself takes, from the same number of peers.
  - *Retry, and one S (the adoption re-review, `review-adoption-2.md`).* The re-review passed the safety of the frozen-only rule (all six findings and item 7 gone; 2.4-B 0/0; its 9,000-seed model and 360-seed real-node study +0/-0) and held two liveness and lifecycle faults, both reproduced. One attempt per run: honest peers with W = S, still unfrozen, qualify the run before they freeze, the first proof gets behind_epoch abstentions, and the run (which no later round ends while `a` report R) never asks again; so too when one of exactly `a` answers is lost (its tests 2, 3, 7: 0 of 6 extras in an honest K = 15 mesh ever adopted). Now proof polls that have not made `a` confirm by the next round end end the attempt, and the run restarts on R at length 0: the next attempt follows a whole qualifying run, so the rate stays one set of at most K polls per qualifying run and 2.4-B stays 0/0. And a proof poll went to a peer gone since it replied; now only to peers still connected. The reported sets moved out of the slot record (which they had brought to exactly §12's 128 bytes): a set is kept only as S, from a reply of the run's root in a round that can qualify the run, and only the first that passes the checks (two sets can't share a root), so the node holds one S, at most M keys, not one set per slot. An inconsistent vote on a proof poll is misbehaviour, as a bad MATCH was. The proof poll's cell now encodes B, the node's A_cap without S, not the empty set: no wire change, but a peer that froze S with a W near B at k+1 answers with a difference of a few IDs (143 bytes in the test) where the empty set drew a fallback sized to its set (4,884 bytes there, up to megabytes in a large mempool); far from B, a fallback near the 128-cell floor (3,708 bytes). The confirming check follows: the difference's size and basis check must follow from B (an XOR, so only B's check is kept). Tests: `peers_that_freeze_after_the_first_proof_still_bring_the_node_along` (test 2), `a_lost_proof_answer_costs_a_run_not_the_adoption` (test 3), `an_honest_mesh_whose_core_freezes_late_brings_its_extras_along` (test 7, its network kept: core 14/14 freeze, extras 6/6 adopt), `proof_attempts_are_one_set_per_qualifying_run`, `no_proof_poll_goes_to_a_peer_gone_since_it_replied` (test 4), `an_inconsistent_proof_answer_is_misbehaviour`, `a_proof_polls_answer_is_small_from_a_peer_with_a_set_of_its_own`, `adoption_keeps_one_set_not_one_per_slot` (slot record 80 bytes). The acceptance suite's T27 retired-child case asserted v5.36's rule, apart until the tip, and failed from the adoption change (the harness rejected the proof poll, at epoch k+1, as a poll at the wrong epoch); it is now `T27_a_node_that_retired_a_child_peers_froze_adopts_their_batch_before_the_tip`, which asserts adoption's outcome in that scenario and fails with `set_batch_adoption(false)`, and the harness audits a proof poll and an adopted batch by §6.11's steps 3 and 5 in place of the ordinary poll's epoch and the freeze's batch-equals-W checks. Latency: unchanged when the first proof is answered (run in round 3, adoption in round 4); after a failed attempt, adoption comes 5 rounds after it (one to end it, a run of 3, one to answer).
  - *Clustered meshes at or above K (condition 4).* `adoption_on_clustered_meshes` (`SNOWSTORM_ADOPTION_STUDY_SEEDS=200`): two communities, each node linked to all of its own and `inter` of the other's, 5 to 15 ms within and 18 to 38 ms across, adoption on and off on the same 200 seeds per cell, at K=15 (N=40, inter 3 to 6) and K=37 (N=60, inter 8 to 12), five starting points (one spend per community, skewed, two random nodes, a quarter cut off for 2 s and rejoined, and "busy": a second conflict and two shared bodies, so items go FINAL-in before roots freeze). In all 35 cells the two-sided count (both spends of a coin frozen somewhere) and the split count (nodes' first batches differ) are identical with and without adoption, seed for seed: +0/-0 everywhere. Adoption fired 159 times (158 in "busy", 137 of them at K=15, inter 4; one in "random") and changed no outcome. Where the topology splits, it splits with or without adoption (for example "busy" K=15 inter 4: 194 of 200 two-sided either way); where it does not, adoption has nothing to repair. The reviewer's +3/-0 and +6/-0 for the item-level yield are not reproduced for adoption: in this model it neither adds a two-sided freeze nor removes one.

## Contract v5.44, second decision of 2026-12-13: rounds need the minimum polled peers, K outside regtest

- **The owner's decisions.** "let's just not turn on snowstorm < 15 nodes on testnet, and <37 on mainnet. But we do need to test that it works somehow." And of the network-size estimate: "Keep it, report only"; "The network size estimate is still interesting to me as a metric".
- **The rule.** `rounds_may_open(n, minimum)` (`evidence.h`): a round that polls `n = polled_peers(D, K)` peers may open when `n>0` and `n>=minimum`. The minimum is `Config::min_polled`, 0 for K; the core refuses one above K. It is read where `may_freeze` was: the tip's on or off, `can_open_round`, the idle cut window, and the host's relay gate. No chain parameter is added: the minimum is `SnowstormSampleSize()`, 37 on mainnet and 15 on testnet, and the host passes it in (`SnowstormMinPolled`, `node/snowstorm.h`), the one copy.
- **Testing below K.** `-snowstormminpolled` lowers the minimum on regtest only and is refused on mainnet and testnet. The thresholds below K, a(n), and the 3-round unanimous run below 7 are unchanged and are exercised only with it; every functional test that runs Snowstorm on fewer than K nodes sets it explicitly.
- **Deleted, not kept beside it.** `may_freeze`, `ESTIMATE_COVER` (F = 3/2), the `+1` for the node itself, `TipChanged::network_size`, the host's `GateEstimate` and `SnowstormDependencies::counted_in_estimate`.
- **The estimate, reported only.** The netsize gossip, the blocks seen at the tip, the sources, `getnetworkinfo`'s `estimated_network_size`, `getsnowstorminfo`'s `host.network_size_at_tip` and the `fullnode_estimated_network_size` metric stay. Nothing reads them to decide anything. The metric `fullnode_snowstorm_network_size_at_tip` is removed: it repeated the gossip's own estimate, so one reported estimate remains. `getsnowstorminfo` gains `host.min_polled` and `host.rounds_closed`, which says why rounds are closed ("polled n of minimum m").
- **Why the gate was withdrawn.** An exact simulation of `EstimateFromMinima` showed the median estimator spans about 0.59 to 1.84 times the true size between its 5th and 95th percentiles at 16 blocks, so a node with clearly too few peers (`ceil(N/1.5) - 2`) passed the gate about a third to half of the time at any window. `feature_snowstorm_conflict_slow_join.py` failed about half its loaded runs that way: two nodes with estimates of 24 and 28 on a 38-node network opened rounds at 16 and 18 peers and froze the minority spend.
- **Accepted, testnet only.** With K = 15 a node with 15 or more peers polls, so a node that joins with 16 of 38 nodes as peers, all on one side of a double spend's arrival order, can freeze that side at a(16)=11. Mainnet's K = 37 does not have this exposure at its size; the lane notes record the case for the specification.

## 2026-12-13: a block of the first frozen batches keeps the rest frozen (§11.3)

- **The owner's decision.** "It should wipe everything UNDER the new tip — unless it's a tip that is not part of the miniblock list." A connected block that holds exactly batches `E_1..E_k` of the `n` frozen on the old tip leaves `E_{k+1}..E_n` frozen on the new tip as its epochs `1..n-k`; any other block, a disconnect or a reorg resets everything, as before. Why now: templates hold the layer one behind the newest, so with two or more batches the newest was left out of every block and voted again every time.
- **Two fields, one place each.** The host decides what is consumed and what may be kept (`CarryAcross`) and sends them in `TipChanged::consumed_epochs` and `kept_epochs`; the core refreezes (`carry_batches`). No second event.
- **How the host knows.** From facts of the tip mark alone, never from removals the journal accumulated: a section that set the tip once, by connecting a block on its start (`CChain::Changes`, `Chainstate::m_last_connected`), hands the block itself to the mark (`TipMark::connected`, null otherwise and when unread marks coalesce). `k` is the `j` for which the block's transactions, coinbase aside, are exactly layers `1..j`, none still in the mempool at the mark. A first form read the section's removals for the block and the end tip's parent; an independent review showed both can be stale (a fork that mines a member and fails inside `ActivateBestChain`'s loop, or a section that ends where it began, leaves a removal for a block that isn't the tip), and the host tests now reproduce both. The receiver's sealed-header lookup (`MatchCandidateOverlay`) isn't used: it runs only for sealed headers, in the net layer and before validation, and misses blocks mined here, full blocks and compact blocks.
- **Across a capture (2026-12-14).** A mempool capture takes the tip mark not yet read (`SnowstormJournal::BeginCapture`), and an overflowed journal keeps its mark for that capture instead of handing it to a reader that must discard it. When the mark is for the capture's tip, the capture's reset decides the carry by the same test, from the mark's connected block and the shadow the capture has just rebuilt: the mempool after the mark, which can't hold the block's transactions. Before, a block that connected while a capture was due (after a journal overflow) was reset with nothing kept. It was still one tip change: the capture had cleared the mark.
- **Minable on the new tip.** A kept layer is mined only if a block can hold it with every kept layer before it, by the new tip's rules: its block size limit, which can be lower than the old tip's, the signature-check and script-cost budgets that follow from it, and its fee floor, which can be higher. The host stops the kept layers at the first that `node::MinableOnTip` refuses, as for a member gone from the pool. That one function is the tip's rule for the miner's overlay step too (it replaced `PassesFeeFloor`). This node's mining options are left out of it on purpose: keeping must be the same on every node, so `-blockmaxsize`, `-blockmintxfee` and priorities stay in the assembler, which passes over a layer they exclude (re-review C). The coinbase's room is the largest coinbase consensus allows, from `lotus::v2::MAX_COINBASE_BYTES` itself (the owner's decision, so the two can't diverge), with the header and the transaction count: one reservation, `BlockFitter::CoinbaseAndHeaderSize`, for the carry and for every template. It replaced two reservations of 1,000 bytes, under which a coinbase past about 1,860 bytes, as a pool's with many workers is, made a full template fail the size limit (re-review 3).
- **Absent members (re-review B).** The host fills a frozen absent member when its body arrives, even when the core isn't given the body before the tip (a record covered by the mark, or a forward refused for capacity). The core used to leave such a member out of its batch, so the host kept the layer and the core didn't. Now the core counts every member its epoch froze and lets `surviving` decide, so the host's live set is the one source: the other option, filling only after the core accepted the body, would tie the host's frozen layers, which the miner reads, to the core's capacity.
- **The empty cut (re-review E).** A carry that keeps every survivor ends with the tip's cut over an empty open set, as every tip with nothing surviving and every freeze with nothing open do. A peer sees nothing of it: the node is idle, has no round open, polls at the idle interval as it would after a freeze, and answers from the epoch, prefix and root a node that froze the batch by votes has (`a_carry_that_keeps_everything_shows_peers_what_a_freeze_does`). Left as is.
- **Short IDs.** A kept batch's members are the bodies its epoch froze (`frozen_in`), not every body of its IDs, so a collision across batches can't stand in for a member. Its record is made by the function a freeze uses (`record_batch`), so its IDs are each listed once. Two members of one ID under the new tip's key end the carry there: a freeze on that tip holds one body per ID (§8.5), so no peer's fresh batch can hold both.
- **One publication.** The host publishes the new tip's frozen view and frozen sets once, after the carried layers, so the miner, block rebuild and relay never see the new tip with nothing frozen in between. Validation listeners hear of the frozen set change once too (`NotifyFrozenSet` at the end of the reset), so Chronik sends no status event for a transaction kept frozen across the block. The miner builds on the layer one behind the newest (`SnowstormHost::ChooseTemplate`), so its block is layers `1..n-1`: the block the carry takes.
- **A member gone from the pool.** The core keeps a batch only when every member is in `surviving`: one that left in the tip change, for whatever reason (conflict with the block, a height rule the mempool applies), or that is a frozen absent member whose body the host doesn't have, starts that batch and every later one over in `U`.
- **Off for the tip.** Nothing is kept, so a tip that can't freeze never holds frozen batches it can't build on; with exclusive relay off, the bodies are relayed and mined ordinarily.
- **Counters.** A carried batch is a `Frozen` with `carried` set. The host counts it in `frozen.carried`, not in `frozen.batches` or the freeze latency, and otherwise handles it as any freeze: its layer, frozen spends and template.
- **Templates.** With the template one layer behind the newest, a single carried layer is the newest; whether it may be mined at once is the template lane's rule, not changed here.
- **Behind and FINAL-in.** A node behind at the carry starts the tip with fresh item state and catches up by §6.11's first row (tested in the core with K peers). A node FINAL-in on an item outside its peers' batch in the same epoch stays apart until the tip (§8.4: FINAL is immutable); this mirrors v5.36's accepted FINAL-out case and is put to the owner, with no yield built. *Answered on 2026-12-13:* such a node freezes its peers' batch by adoption (below), and so does the FINAL-out case.

## 2026-12-16: read inputs under a frozen spend (§1.5, §11.3)

- **The owner's decision.** Remove `SnowstormHost::ReadsFrozenSpendLocked` so a transaction reading a coin (input kind `05`) is accepted into Snowstorm while a frozen batch spends that coin. `SpendsFrozenInputLocked` stays: spending an input a frozen batch already spends remains a real conflict (`REFUSED_FROZEN_CONFLICT`).
- **Why.** Refusing readers of a frozen spend (added in `6ce0c54f0e` to keep a later reader from cutting carry-over) prevented an oracle coin updated every block from being read from the moment its update froze until the next block: the old coin was refused and the replacement coin is unconfirmed until mined. Removing the refusal lets a reader freeze in a later layer and be mined in the same block when a template takes both layers.
- **Carry-over and cost.** When a block mines only up to the spend and leaves the reader out, `CTxMemPool::removeReadersOfSpent` evicts the dead reader before `EndTipSection` and `CarryAcross` run. Carry-over sees the dead reader gone, keeps the layers before it, and stops at its layer; that layer and later layers return to `U` to be voted and frozen again on the new tip, the same path already taken when a block does not match the frozen prefix. The cost is at most one re-freeze per block of the layers after a dead reader, which is latency, not safety; a dead reader pays no fee because it is never mined.
- **Not added.** Trimming dead readers out of carried layers is not added here.
- **Tests.** `a_reader_of_a_frozen_spend_is_admitted_and_mined_with_it` and `a_block_spending_a_read_coin_stops_carry_at_the_readers_layer` in `src/test/snowstorm_host_order_tests.cpp`, and `test/functional/feature_snowstorm_reads.py`.


## 2026-12-27: no count limits the transactions agreed on (§§1.4, 6.1, 12)

- **The owner's decision.** He never approved a limit on Snowstorm's list of transactions, and the node must be able to reach 100,000 transactions a second, 12,000,000 in a two-minute block. `max_set_size` was 65,536 by default and 262,112 at most, and a node over it tracked nothing more until the block, so its template stopped there too.
- **What M is now.** What the format can count: a cell's count is a signed 32-bit number and a peel adds its claims to the reference, so `MAX_SET_SIZE = 2^30`, which is the default. How many bodies there are is the mempool's to decide, by its size. `-snowstormmaxset` stays for tests of the refusal at a limit.
- **What is left of 262,112: the exclusions of one epoch.** It was the number of 8-byte IDs one message can list, so that a REPLY's raw list of exclusions always fits. The set no longer has to fit, but the exclusions still do, and a REPLY_DIFF may name no more than 262,123 of them in any encoding (§6.1). They are the advertised IDs a node votes against, and not only double spends: a transaction starts at one node, whose peers vote NO until they have it. With 300,000 transactions given at once to eight nodes, an eighth to each, one node excluded 270,206 of its 284,084, no node could answer, and that tip agreed on nothing more. So about 262,000 is still the most that may be new to the network within one epoch, and never a limit on the set, a tip or a block. Raising it changes the wire format, which is the owner's to decide.
- **What no longer follows M.** The limits on what a peer can make this node do or remember without proof: recovery records, failure marks, signed claims in a peel and the probe index. They follow `w = min(M, 262112)`, the value each had at the old largest M, and bound work in flight and never the set. The largest honest peel is about two claims a cell, 149,784, well under `2w`.
- **What follows the set itself.** The sketch's storage doubles as bodies come and is given back when the sketch is cleared. The responder budgets, since a poll visits the whole set: a fixed one would leave a node with a large set unable to answer.
- **A limit on the transactions in flight was built first and dropped.** It counted only bodies not yet agreed, so each freeze made room for more. Nodes whose rooms filled with different transactions never agreed on any: 100 transactions, a room of 16 and nine nodes that took them in different orders froze nothing in two minutes. No count may refuse a body.
- **Older nodes.** One that runs 20.0.2 or earlier refuses the 65,537th body, tracks nothing after its next tip or resync above that, and abstains on a poll of a set above 262,112. The wire format is the same, so up to 65,536 nothing differs.
- **Templates.** With no limit on the set, more can be frozen than a block holds, by its size or by its fee floor, which rises with the size. The miner then takes the newest overlay that fits. It gave up after eight before, and its template held no overlay.

## 2026-12-27: wire version 4, replies that carry differences only (§§6.1, 6.2, 6.4, 6.6, 6.8, 11.6, 12)

- **The owner's decision.** Exchange only the differences, and roll it out compatibly: a node speaks both versions, and a later release drops version 3.
- **Why.** A version 3 reply lists every ID its sender votes against, and a message holds about 262,000. Those are not only double spends: a transaction starts at one node, whose peers vote NO until they have it. A node past that number had no answer at all.
- **What version 4 changes.** A POLL also encodes the poller's candidate set, as its size and a prefix of cells, unless that is the whole advertised set. One reply, kind 2, replaces REPLY and REPLY_DIFF. It gives two sets, the advertised IDs and the candidates, each as a difference against what the poll encoded or as a sketch. The candidates can also be a list, when that is the shortest, or one byte that says they are the whole set. The other kinds differ in the version byte alone.
- **Why the candidates are encoded, and not the exclusions.** The exclusions were built first, since they are usually none. A vote then took both sets: YES needs an ID in the one and outside the other. In a run of eight nodes given 300,000 transactions at once, one node's set differed from the others' by 41,000 and its exclusions by 60,000. No message held cells for both, so neither decoded, its votes never moved, and the tip agreed on 227. The candidates settle every vote alone. They differed by 18,000 there, and the advertised set matters only for finding transactions.
- **What a vote means is unchanged**, and so are the thresholds. An item gets YES when it is in the sender's candidate set and NO when it isn't, as in version 3. `both_versions_cast_the_same_votes` gives two nodes the same sets for 150 rounds, one in each version, and they stand alike after each. One case is better: when the advertised set doesn't decode, a version 3 reply settles few votes or none, and a version 4 reply still settles all that the candidates do. Items the candidates leave in doubt abstain, unless they are known to be missing from the sender's set, which is NO.
- **There is always an answer.** No size of either set draws an abstention. What doesn't fit in one message goes in several: see the next entry.
- **Which version a link uses.** The highest both ends speak. A node says that it speaks version 4 with a bit in `sendinvshort`, bit 17, beside Snowstorm's own bit 16. A node keeps only the bits it offers itself, so an older one drops it, and the two use version 3. The bit comes in the message that announces Snowstorm, so the version is known before a peer can be polled. One round polls each peer in its own version, with the same set.
- **A network of both versions.** On a version 3 link a node still abstains past about 262,000 exclusions. Between new nodes the replies go on. Of 37 polled, a batch freezes in 3 rounds with none silent, 5 rounds with 6 silent, 36 with 10, about 260 with 13, and never with 14. Nodes that run 20.0.2 or earlier refuse the 65,537th transaction, so they stop taking part long before the format does, and what they lack draws NO and not silence.
- **What stays after version 3 goes.** Its replies are in `wire_v3.cpp`, `wire_v3.h` and `node_v3.cpp`. Removing it is deleting those, the two message structs, the calls to them, and the version 3 frame in `open_round`.
- **Work.** The encoding of the candidate set is kept between calls and moved by what changed. A peer can make a node encode it from nothing only by asking for a longer prefix than any before, and the length then doubles. It is charged to the peer.

## 2026-12-27: a version 4 reply may take several messages (§§6.1, 6.4, 6.6, 6.7, 6.8, 6.9, 12)

- **The owner's decision.** A reply may be split over several messages. One message decodes about 90,000 differences, which is one second of traffic at 100,000 transactions per second.
- **A message covers a range of IDs.** `split` and `part` name it: the IDs whose top `split` bits are `part`. Within its range a message is a whole reply, with its own sizes, checks and forms. The receiver decodes it and counts its votes when it comes. Nothing is put together, so the order doesn't matter, and a lost message costs the votes of its own range only.
- **Why not one long sketch cut into pieces.** That was the other way. Losing a third of it leaves the rest undecodable, so one lost message would cost every vote, and the receiver would hold up to the whole sketch for each peer until it ended.
- **How a node splits.** It halves a range until the message fits. Every section is in its shortest form, and a list is one of them for the advertised set too. So all the messages together never take more than listing the sender's own two sets, 8 bytes for an ID, whatever the poll says. That is the only bound. Nothing limits how many messages there are.
- **How long a sketch is.** The estimate by empty cells ends where no cell is empty, a few hundred differences for a small poll. From 64 cells on, the counts of the cells give the difference at any size. Forged counts can only bring more cells, up to the list. A range gets its share and a sixteenth more.
- **Messages that don't come as they should.** Lost, or its sender stopped: the slot stays unanswered, the round waits for it until its deadline, and what came counts. The items of a missing range abstain. Late, after its round: ignored, as any late reply. Repeated, or about IDs already read: ignored and counted, no penalty. Another `root_vote` than the first message's: a fault, and the slot ends there. Two polls at one peer are told apart by their poll IDs.
- **What a vote means is unchanged**, and so are the thresholds. `a_reply_in_parts_casts_the_votes_of_a_whole_one` gives two nodes the same replies for 120 rounds, one whole and one cut at random, shuffled and partly repeated. They stand alike after each.
- **Memory for replies that aren't finished.** The ranges that came, about 48 bytes each, and one undecoded residual for a peer, as before. 37 peers that each sent 31 messages and stopped, 32 MB in all, left 69 KB and 1.5 MB. The most that 37 residuals can take is 111 MB, as with one message. All of it goes with the round.
- **A reply cut very fine.** A message reads and encodes only its own range of what this node knows, and ranges don't overlap. So 16,384 messages that each name a new ID cost 44 ms with 200,000 transactions.
- **Work.** Every cell and every listed ID is a unit of the poller's work budget, and is paid for before anything is encoded. When the budget pays for some of the messages, those go. The first is chosen by the poll's nonce, so the next poll brings others.
- **Measured**, between two nodes. Time is one core's at the receiver. The first reply also records what the receiver lacked, and the later ones of the round find it known.

  | Differences | In common | Messages | Size | First reply | A later one |
  |---|---|---|---|---|---|
  | 10,000 | 300,000 | 1 | 0.23 MB | 0.2 s | 0.02 s |
  | 150,000 | 500,000 | 2 | 3.2 MB | 0.8 s | 0.2 s |
  | 262,000 | 1,000,000 | 4 | 6.39 MB | 1.1 s | 0.3 s |
  | 1,000,000 | 300,000 | 4, lists | 6.4 MB | 0.3 s | 0.25 s |
  | 1,000,000 | 3,000,000 | 16 | 24.8 MB | 3.5 s | 2.2 s |

  From one peer at most 65,532 unknown transactions are recorded at a time (`max_donor_claims`), so a larger gap closes with the help of several peers. Votes don't depend on it.

  A first reply's size goes by an estimate from about 100 cells. For 262,000 differences, ten pairs of sets gave 5.0 to 7.1 MB. Three were too short, and their next reply was whole. From then on it takes 6.35 to 6.39 MB, 24.4 bytes for each difference.


## 2026-12-27: the byte limits on replies fit nodes 262,000 transactions apart

- **The owner's decision.** The limits allow for a gap of 262,000 transactions between two nodes, with one such reply from each peer a second and 37 peers. Waiting replies from all peers may take up to about 200 MB.
- **The values.** All in `snowstorm_host.cpp`, from 262,000 differences at 24.4 bytes each, which is 6.39 MB.

  | Limit | Before | Now | A reply of 6.39 MB |
  |---|---|---|---|
  | Replies from a peer, a second | 2 MiB | 6.39 MB | one |
  | Replies from a peer, at once | 8 MiB | 8 MiB | fits |
  | Queued at the sender, for a peer | 8 MiB | 8 MiB | fits |
  | Queued at the receiver, from a peer | 16 MiB | 16 MiB | fits |
  | Queued at the receiver, from all | 128 MiB | 200 MB | 31 of them, and 37 take 237 MB |

  What is over a limit is dropped message by message, and what came still counts.
- **When a reply takes more.** It gives two sets, the advertised IDs and the candidates. The figures are for candidates that are the whole of the first set, which take one byte. When both need a sketch, a reply takes up to twice as much.
- **What it takes of the network.** 37 such replies a second are 237 MB, or 1.9 Gbit/s, each way.
- **Hostile replies.** The full rate also lets a hostile peer send more. See the next section.
- **The work budget for answering polls is not changed.** It is in `scale_budgets`, `node_responder.cpp`. With `C` = 64 + the transactions held, 262,112 at least, + 149,784, a node spends `max(2^24, 16 C)` units a second and `max(2^22, 4 C)` at once, over all peers. Each peer has 16 C and 4 C, and starts with C. These were derived and never measured (§12): the work of a poll follows the set and not the bytes that ask for it. Measured with `measure_answers`:

  | Held, poll | Units | Time | The budget pays for | 37 a second take |
  |---|---|---|---|---|
  | 300,000, agrees | 300,080 | 23 ms | 55 a second | 0.8 s |
  | 300,000, 262,000 apart | 674,944 | 33 ms | 24 a second | 1.2 s |
  | 1,000,000, agrees | 1,000,080 | 83 ms | 18 a second | 3.1 s |
  | 1,000,000, 262,000 apart | 1,525,936 | 149 ms | 12 a second | 5.5 s |

  For 37 polls a second it would have to be 25 million units with 300,000 held and 56.5 million with 1,000,000. One thread can't do that work in a second, so a larger budget alone doesn't get there. Answering has to cost less first: each answer reads the whole set.

## 2026-12-28: replies larger than this node expects are read last (§12)

- **The owner's decision.** Keep the limits for 262,000 transactions, and make hostile replies cheaper. The owner's idea is the main signal: the transactions a node itself sees say how large a reply should be.
- **What is expected.** 65,536 bytes, and 24.4 bytes for each transaction this node validated and admitted in the last 4 seconds, up to 6.39 MB. An ID that a peer only names doesn't count, so raising it takes real, valid, paying transactions.

  | Admitted a second | Expected reply |
  |---|---|
  | 10 | 66.5 KB |
  | 1,000 | 163 KB |
  | 10,000 | 1.04 MB |
  | 65,000 and more | 6.39 MB |

- **When its own count is too low.** After a cold start, a time apart or a sudden burst, this node is the one that is far away, and so most replies are large. The size that more than half of the peers polled reach is expected too, in that round and the next. A peer not heard from counts as zero. So 18 hostile peers of 37 can't raise it, and 19 can. With 19 they would control the votes as well.
- **A larger reply waits, and nothing is refused.** It is read when the thread has nothing else to do, or for a tenth of the time when it always has, or once 100 MB wait. It stays charged to the receive queue. Votes, thresholds, samples and penalties are as before. A reply still waiting at the round's deadline counts as late, as one stuck behind others in the queue did.
- **Claims that come to nothing.** When at least 1,000 bodies asked of a peer never came, and they are more than 16 times those that did, only the 65,536 bytes are expected of it and it is read last. The record fades, so a peer recovers by delivering.
- **Where 4 seconds comes from.** Eight nodes on one machine, 25 s of steady load, polls once a second. The table gives the reply's size as a part of 24.4 bytes for each transaction admitted in the last 4 seconds, without the 65,536 bytes.

  | Admitted a second | Median | 99 of 100 | Largest |
  |---|---|---|---|
  | 200 | 0.01 | 0.04 | 0.05 |
  | 1,000 | 0.02 | 0.19 | 0.54 |
  | 3,000 | 0.24 | 6.5 | 36 |

  Up to 1,000 a second no reply waited. At 3,000 the machine was at its limit and transactions came in bursts: 18 replies waited, of about 1,600 of any size, and all were read. Higher rates and real network delays are not measured. An error here costs an honest reply its place in the queue and not its vote.
- **What it costs now.** `measure_attack`, one round of 37 peers that all answer at once, hostile replies first, each 6.3 MB and the dearest known. Median of three, in ms of processor time. "Before" is the old code with the old order.

  | Held, hostile peers | Honest replies all read after, before | Now | Hostile replies take, before | Now |
  |---|---|---|---|---|
  | 300,000, 1 | 812 | 154 | 618 | 386 |
  | 300,000, 7 | 2,156 | 137 | 1,950 | 1,367 |
  | 1,000,000, 1 | 1,659 | 511 | 1,088 | 578 |
  | 1,000,000, 7 | 3,258 | 460 | 2,710 | 1,910 |

  The last column is spare time of the thread. The replies became cheaper because encoding walks eight schedules at once and a decode no longer inserts what it stages.
- **What a hostile peer still can do.** Stay just within the expected size, and be read in turn. Name IDs as missing that this node holds, for which nothing is fetched, so nothing counts against it. Take the thread's spare time. Delay one round as much as by not answering. One message of 2 MB, once begun, is read to its end: 0.1 to 0.2 s.

  | Admitted a second | Hostile replies of just the expected size take, 300,000 held, 1 peer / 7 | 1,000,000 held |
  |---|---|---|
  | 10 | 75 / 262 ms a round | 215 / 731 ms |
  | 1,000 | 75 / 210 ms | 247 / 753 ms |
  | 10,000 | 130 / 365 ms | 359 / 1,120 ms |
  | 100,000 | 678 / 1,674 ms | 771 / 2,126 ms |

  So the ordering helps least at the full rate, where such replies are normal.
- **A node 262,000 behind everybody** takes 12.5 s of its thread for all 37 replies, and 14.0 s before (medians). For 100,000 it is 3.0 s and 3.7 s. A round may last 16 s.
- **Not done.** Replacing peers whose claims come to nothing. It changes who is polled, and helps whoever can offer more new peers. Ending a round before every reply is read would change votes.
