# Snowstorm executable contract

## Contract v5.40 status

**Contract v5.40 is a contract only, and its vote, conflict, historical-service and repair rules are a provisional candidate for owner review. Declarations aren't an implementation.** Its specification is the marked section of the parent repository's `docs/lotus/snowstorm-core.md`, which is at v5.44 (see below; its §8.1.1, "The number polled", states the v5.44 rule), and its declarations are in `include/snowstorm/v2/`, namespace `snowstorm::v2`. The namespace and path keep their names, because they name the post-v1 stage rather than a contract revision. The review-draft span has marker-inclusive SHA256 `05af6622920307471ad662919da1a43eb210029cb5ac8c3f14e56f9e671468db`. That hash identifies a draft resolving the independent re-review of v3, its v4 verification, the node implementer's questions and the reviews of v4.4, v4.5, the v5 draft, v5, v5.1, v5.2, v5.3, v5.4, v5.5 and the node, with corrections from the math work and a new default `sample_size`, not a frozen revision. The v5.5 text, SHA256 `f3993fc9a74cbe0c43b9a5b3bc610c513b12541b475c1739185576fdd19be63b`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v5.5-span.md`. The v5.4 text, SHA256 `126f3cdc081df8a6a2b21176e1cb1207c1bf80fb777aa2db0995b01a07bc0cce`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v5.4-span.md`. The v5.3.1 text, SHA256 `ff499b8808352ba717d53d6d873943098774c8bfc7799ca22df2bdc67be9fee5`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v5.3.1-span.md`. The v5.3 draft, SHA256 `a53ae4a8a1c2e9cd1583b51628b634e1316fecb2b01f1231cf548dbc564e977b`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v5.3-span.md`. The v5.2 draft, SHA256 `326e7de9e31a4f1ac60d281334d56270b2023c22e440f80076d9ef6134f44f46`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v5.2-span.md`. The v5.1 draft, SHA256 `40a7943fd13d52455fe418a4e710053a6ae2cd143d2e3643d48597a8ed5f3bb1`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v5.1-span.md`. The v5 draft, SHA256 `66ac5626e59ae0dfd1352bcfea8fa0c29f21e705b4b845f215eb31e5298bb651`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v5-span.md`. The v4.5 draft, SHA256 `b5547770ad9ad033c85c4de0de28d4674cf48179f090f3e8b7ccc0513ef50723`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v4.5-span.md`. The v4.4 draft, SHA256 `2d7f493503d38358adb4e3da94b163ba81b65803a54a1cc3359b5d487d31c5e5`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v4.4-span.md`. The v4.3 draft, SHA256 `91ad2e58cd09bb13ededeabe3cbb877d91b1769d0ac02933fbe3295f6ac11c95`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v4.3-span.md`. The v4.2 draft, SHA256 `fcf856bb476e3cfeb1014b86615d89ceca5b029b5c4be2933abfe11cb007713c`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v4.2-span.md`. The v4.1 draft, SHA256 `442fd5031635f07d049dd0cc982c2722e18d227c6dd94ab79dc1728c16a43706`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v4.1-span.md`. The v4 draft, SHA256 `e1435f34b3dfde29a92bd8e53c9fb0cdeaee1528c33dc79c268165b9fad69b80`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v4-span.md`. The v3 draft, SHA256 `7173ef43815949b3bbb22a65c77b763be5fc61f24238ec3fbd2443c1a5274cd0`, is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v3-span.md`. The v2 draft, SHA256 `ba7c0de346a264dfcbd33a234c7d4f33143ec81a9317c599f60f848ed6f2a930`, was reviewed and never frozen or implemented, and is archived at `docs/plans/snowstorm-node/archive/snowstorm-core-v2-span.md`.

All its decisions are provisional. Rules marked [SIM] rest on a simulation model, not a node, and §13 states the gaps. **The model supports liveness at about 10% hostile peers, not 20%.** **§13 records an open defect: in the model, a valid body some honest nodes refuse stalls unrelated traffic with no attacker, and no rule here fixes it.** [DECISIONS.md](docs/DECISIONS.md) lists what is open. The owner hasn't decided the following provisional defaults, and can reverse any of them: K=37; an unresolved double spend may leave after bounded time and wait for a block; a node takes a double spend's winner through the holding set, and its host drops the loser from the mempool after a freeze, in bounded steps; a real conflict frozen on both sides stays split until the next tip; a flip may override first-seen; `contested_bound` defaults to `max(30, L(K)+18)` with `L` at `y=K-floor(K/5)`, which leaves K=37 at 30; a repeated identical idle cut is paced. K at least 7 is the owner's decision, and §8.2's conflict-rule fallback answers a defect the review found, so neither of those is in this list. **The drop reverses an earlier default**, that a frozen winner doesn't replace the loser, which was the coordinator's recommendation and never the owner's. The simulation goes against that default as a standalone rule (§13).

## What contract v5 changes for the node and tests

| Rule | Sections | Node code | Oracles | Tests |
|---|---|---|---|---|
| Reversed hysteresis, caps, tie coin | §8.2 | `node_vote_rules.h` `update_majority`; `node_round.cpp` step 2 | `vote_model`, `constraint_scenario.h` | T13, T21, T27, T30, T37 |
| FINAL-in gate | §8.3 | `node_vote_rules.h` `round_side` | `vote_model` | T13, T27. No change to `run_table_model`: table and digest are unchanged |
| K latched and following `D` down (changed in v5.1) | §8.1 | `node_round.cpp` K latch | `vote_model` | T30 |
| Preferred member, contested state, one body per bucket | §8.5 | `node_sets.cpp` conflict step and selection | `constraint_model`, `cut_model` | T18, T27, T37, T38, T49 |
| Second body active OUT at a cut | §5.4 | `node_sets.cpp` `perform_cut` | `cut_model` | T18 |
| Held, hold backoff, `frozen_conflict`, `HoldSpaceAvailable`, `HeldEvictable` | §§1.2, 1.3, 7.1, 7.3 | `node_recovery.cpp`, `node.cpp` | `set_class_model` | T10, T19, T31, T39 |
| Cut window, empty-cut rule | §5.4 | `node.cpp`, `node_sets.cpp` | `cut_model` | T18, T29 |
| Late replies | §§6.5, 6.9, 11.5 | `node_poller.cpp` | `vote_model` | T16, T21, T52 |
| Catch-up | §§6.1, 6.2, 6.4-6.6, 6.11 | `wire.cpp`, `node_responder.cpp`, `node_poller.cpp`, `limits.cpp` | `wire_model`, `capture_model`, `set_class_model` | T11, T23, T32, T42-T46 |
| Repair | §§6.1, 6.10, 6.12 | `wire.cpp`, `node_responder.cpp`, `node_poller.cpp`, `node_recovery.cpp` | `wire_model` | T11, T23, T47-T51 |
| Peel work bound | §12 | `peeler_engine.cpp` | Bounds by hand | T12, T23 |
| Holding set and loser drop | §§1.5, 7.6, 11.3 | Host only | Host cases | T40, T41, daemon boundary cases |

## The owner's decision of 2026-12-13: a block of the first frozen batches keeps the rest

"It should wipe everything UNDER the new tip — unless it's a tip that is not part of the miniblock list." **Where this section differs from §11.3 below, this section wins.** [DECISIONS.md](docs/DECISIONS.md) records the decision and the choices made in the lane.

**§11.3, as decided.** `TipChanged` is the atomic reset of §11.3, with one exception. When the host finds that the connected block holds exactly the members of batches `E_1..E_k` of the `n` the old tip froze, and nothing else, it sets `TipChanged::consumed_epochs = k`; in every other case, for any other block, a disconnect, a reorg, or tip marks that coalesced, it is 0. It also sets `TipChanged::kept_epochs`, how many of `E_{k+1}..E_n`, from the first, the new tip can still mine: each with every one before it is minable on the new tip by that tip's rules alone. With `k > 0`, and with Snowstorm on for the new tip and `surviving` tracked, the core refreezes up to `kept_epochs` of `E_{k+1}..E_n` in order on the new tip as its epochs `1..`, with no vote, from the empty prefix: each keeps its members and bodies, and its record, prefix root and overlay root are built as a freeze builds them (one record function; roots take no tip input), so they are those of the same batches frozen afresh on the new tip. A batch's members are the bodies its epoch froze, never looked up by short ID. A kept batch's members include its frozen absent members, so `surviving` alone decides: one whose body the host has is carried with that body, whether or not the core was given it before the tip. A kept batch with a member that is not in `surviving` (it left the pool in the tip change, or is an absent member whose body the host doesn't have), or with two members of one short ID under the new tip's key (a freeze there holds one body per ID, §8.5), starts over in `U`, and so does every batch after it. Each kept batch is a `Frozen` with `carried` set, before the tip's first cut. Everything else is discarded as before: all item, vote, round, record, mark and sizing state; bodies in no kept batch enter `U`, and the tip's first cut takes only them; the epoch is one past the last kept batch. A tip that is off keeps nothing.

**The host's test (§1.5).** From facts that can't be stale: the tip mark carries the connected block itself (`TipMark::connected`) only when its section set the tip once, by connecting that block on the section's start, and the marks didn't coalesce; and the mempool at the mark, which the host's shadow is once the records the mark covers are applied. `k` is the `j` for which the block's transactions, its coinbase aside, are exactly the members of layers `1..j`, with none of them still in the mempool, and the old tip is the block's parent; else 0. So a block of layers `1..k` and anything more, or of part of a layer, gives 0, and so does a section that disconnected anything, however it ended. `kept_epochs` counts the layers after `k`, from the first, while every member is in the mempool with its body and the layers so far are minable on the new tip (`node::MinableOnTip`, which the miner's overlay step also calls): within the block size limit the tip gives and the signature-check and script-cost budgets that follow from it, and every member kept by the fee floor. The size limit counts the coinbase, whose payees, and so whose size, are the miner's; so the room left for the layers is the limit less the header, the transaction count and the largest coinbase consensus allows, `lotus::v2::MAX_COINBASE_BYTES`, framed. That one reservation (`node::BlockFitter::CoinbaseAndHeaderSize`) is the miner's too, for every template, so a kept layer is minable beside any coinbase and a block of it never fails the size limit. Only rules of the tip count. This node's own mining options (`-blockmaxsize`, `-blockmintxfee`, `prioritisetransaction`) don't enter, since what a node keeps must be what every node keeps; its miner applies them on its own, passing over a layer they exclude. Fees are the transactions' own, never a prioritised one. The mempool read here is the live one, not the shadow at the mark. That changes no outcome between nodes: a member the live pool has and the shadow doesn't is not in `surviving`, so the core stops there; a member the live pool lost after the mark is gone from this node's pool either way. Read inputs (input kind `05`) are not frozen conflicts: admission checks only spent inputs (`SpendsFrozenInputLocked`), so a transaction reading a coin that a frozen batch spends may enter and freeze in a later layer. When a connected block spends that coin without mining the reader, `CTxMemPool::removeReadersOfSpent` evicts the dead reader before the tip section ends and before `CarryAcross` runs, so carry-over sees it gone and stops at its layer, returning that layer and later layers to `U`. The host publishes the new tip's frozen view and frozen sets once, after the core's carried batches, so no reader sees the new tip with nothing frozen in between. Under `cs_main` and the mempool lock the carry only copies what the check reads (the tip's limits, and each kept layer's transactions, fees and signature checks); the check runs after they are let go, adding a layer at a time to one growing set, so its cost is linear in the kept members. The connected block is let go by the carry, and the chainstate holds it only until its tip section ends.

**Accepted: the window before the carried view.** The host thread resets the tip after `ConnectTip` returns, so for a short time the chain's tip is the new one while the frozen view is still the old tip's. A template built in that window has no overlay (the miner then uses ordinary selection, and its next template has the carried layers), and a sealed header on the new tip is fetched rather than rebuilt. `feature_snowstorm_layer_carry.py` measures it on the miner, from its own block connecting (`generate` returning) to the first `getsnowstorminfo` reply showing the new tip, so one RPC round trip is included: 0.6 to 1.4 ms in three regtest runs. No barrier is added.

| Item | Class | Change | Owner |
|---|---|---|---|
| Tip (§11.3) | Agreement semantics, local | `TipChanged::consumed_epochs` and `kept_epochs`; `kept_batches` and `carry_batches` in `node_journal.cpp`, `record_batch` shared with `freeze`; `Frozen::carried` | Node lane |
| Host (§1.5) | Host | `SnowstormHost::CarryAcross`; the tip mark's `connected` block (`snowstorm_journal.h`, `MempoolPolicy::EndTipSection`, `CChain::Changes`, `Chainstate::m_last_connected`); `node::MinableOnTip`; `getsnowstorminfo` `frozen.carried` counts carried batches, `frozen.batches` only voted ones | Daemon |
| Behind (§6.11) | Stated | A node that froze fewer batches than the block consumed plus kept keeps what its own chain allows (often nothing) and catches up by §6.11's first row; its item state is fresh at the tip, so no FINAL from the old tip holds it apart | None |
| FINAL-in outside the peers' batch (§§6.11, 8.4) | Decided by the owner, 2026-12-13 | An item FINAL-in here that the peers' batch for this epoch leaves out stays in `W`, so the node's root never matches theirs. It freezes the peers' batch by adoption (the freeze by adoption row below), as a node that went FINAL-out on a member of that batch in an honest race does; only where adoption's conditions fail does it stay apart until the tip. This row first stated the v5.36 outcome, apart until the tip | None |

**Tests:** `a_block_of_the_first_batches_keeps_the_rest_frozen`, `a_kept_batch_missing_a_member_starts_over_with_every_later_one`, `a_tip_that_is_off_keeps_nothing`, `a_node_behind_at_the_carry_converges_to_the_kept_chain`, `the_host_bounds_the_kept_batches_and_the_cut_takes_the_rest`, `a_kept_batch_holds_its_own_members_when_ids_collide_across_batches`, `a_kept_batch_with_two_members_of_one_id_on_the_new_tip_starts_over` and `historical_replies_bring_a_node_behind_to_the_batch_even_when_it_is_final_in_outside_it` in `test/v2_impl_node_tests.cpp`; the daemon's `snowstorm_host_order_tests.cpp` (a block of the first layer, a failed fork within a section and before the block, a fee floor that trims a kept layer, a reader of a coin spent by a frozen batch admitted and mined with it or evicted to stop carry-over at its layer), `feature_snowstorm_layer_carry.py` and `feature_snowstorm_reads.py`.

## What contract v5.44 changes for the node and tests

The owner's decisions of 2026-12-13: a node below its sample size polls every peer it has, provided it has at least the minimum, `Config::min_polled`; the minimum is K on every real network (37 on mainnet, 15 on testnet), so there no round polls fewer than K, and only a regtest test lowers it ("let's just not turn on snowstorm < 15 nodes on testnet, and <37 on mainnet. But we do need to test that it works somehow"). An earlier network-size gate is withdrawn: the estimate is reported only. **Where this section differs from the sections below, this section wins:** every statement below that a round opens only with `D>=K`, that a tip is on from `D>=K`, or that every round samples exactly K reads as: a round polls `n = polled_peers(D, K) = min(D, K)` peers and opens when `rounds_may_open(n, min_polled)` holds, and a tip is on when it holds at its `TipChanged`. With the default minimum that is the old `D>=K`. [DECISIONS.md](docs/DECISIONS.md) records the decisions.

| Item | Class | Change | Owner |
|---|---|---|---|
| Peers polled (§8.1) | Agreement semantics, local | `polled_peers` (`evidence.h`) is the one rule; the core and the host read it. K is still odd, 7 to 63, and the node's own | Node lane, daemon |
| Thresholds (§§8.2, 8.3) | Agreement semantics, local | Those of the number polled, `n`: from 7 up the existing derivation at `n`, even `n` included; at `n=K` nothing changes. Below 7, `a=n` and `t_in=n`, so a freeze, a FINAL and staying IN take every polled peer, and the root run and an item run alike qualify after `UNANIMOUS_RUN_LENGTH` = 3 unanimous rounds in a row (`evidence.h`; the owner's decision of 2026-12-13, superseding a length formula); `round_threshold`, `round_score`, `round_max_run_length` and `round_run_qualifies` are the lookups | Node lane |
| Minimum polled (§8.1) | Agreement semantics, local | `rounds_may_open(n, min_polled)` (`evidence.h`), beside `polled_peers`: yes when `n>=min_polled` and `n>0`, else no. `Config::min_polled` is 0 for K, and at most K; the daemon passes K, or `-snowstormminpolled` on regtest only, refused on mainnet and testnet. A round that may not open polls nothing, moves no preference and freezes nothing; the node still answers polls. At a tip's arrival it is the tip's on or off; within a tip it pauses rounds until it holds again, and exclusive relay with them. No network-size estimate enters it: the estimate (`src/net/netsize_gossip.h`) is reported by `getnetworkinfo`, `getsnowstorminfo` and the metrics, and nothing reads it to decide anything. **Not addressed:** at `n>=K` the rule is satisfied, so it does nothing for a group of K or more that freezes apart from the rest (clustered or partitioned topologies, a hostile share; on testnet, K=15, any group of 15 or more); in particular a testnet node with 16 of 38 nodes as peers, as in a join order, polls all 16 and freezes a skewed sample at a(16)=11. That limit is accepted on testnet only | Node lane, daemon |
| Freeze by adoption (§8.3, beside the freeze rule) | Agreement semantics, local | The owner's decision of 2026-12-13, "majority votes for a different overlay tip root should pull the node forward". Adoption never creates a freeze: it takes a batch at least `a` polled peers have already frozen, proven by their answering at its prefix. §8.4 is unchanged: no item's finality changes. A run of rounds, each with at least `a` replies reporting one root R other than this node's, each decoded in full and excluding nothing (as an answer from a frozen batch is, §5.6), scored and qualified by the root thresholds at one tip, epoch, cut and number polled, makes S: the set one of those replies reported, as this node's own active or retired bodies, when its overlay root is R, no two members spend one outpoint, none conflicts with an earlier batch and every tracked parent is frozen or in S. S is kept only from a round that can qualify the run, and only the first such set: no reported set is kept per reply. Then, once per qualifying run, the node sends each peer still connected that reported R that round one poll at epoch k+1 and prefix R, root R, whose one cell encodes B, this node's A_cap without S (near what a peer that froze S holds at k+1, so its answer is a small difference from B, or a fallback near the floor of 128 cells, about 3.7 KB, when its set is far from B). A peer that froze R answers it from that prefix with a vote; any other abstains (behind_epoch at k, prefix_mismatch on another prefix, resource_limited when off, tip_mismatch on another tip), and an abstention counts for nothing. An answer confirms only with the header as sent and consistent with the poll (a MATCH with the empty set's proof, from a peer idle on R; a difference from B whose set size and basis check follow from B, what it wants and what it reports missing; neither reporting R); each peer once. A vote inconsistent with the poll is misbehaviour (`inconsistent_reply`). When `a` (of the number polled) confirm, the next round end freezes S in place of W by `freeze()`, W's other members returning to open for the next epoch, FINAL-in ones too; a retired member returns to active and its HeldEvictable is withdrawn. A freeze's guards apply: not idle, no resync, no FINAL-in item Pending. The run, S and the proof polls end at every tip, epoch, cut, change of the number polled, and any round where R falls below `a`. Retry: proof polls that have not made `a` confirm by the round end after the one they went out at end the attempt, and the run starts afresh on R at length 0, so the next attempt comes after a whole qualifying run (peers that reported R before freezing it, a lost answer or a resource_limited abstention cost a run, not the adoption). No peer below `a` makes the node send a proof poll, and no number of peers more than one set (at most K) per qualifying run. It costs one round over the run, and a failed attempt one round plus a run. `Stats::counters` `adoption_retries` counts the attempts ended. `Stats::counters` `batches_adopted`, `adoption_proof_polls`, `adoption_proofs`; `Stats::adoption_run_length`; `getsnowstorminfo` reports them. `a` peers that lie (vote R and answer the proof without having frozen) can make the node freeze only a conflict-free, closed set of its own bodies whose root is R. Acceptance: `T27_a_node_that_retired_a_child_peers_froze_adopts_their_batch_before_the_tip` (`behind_tests.cpp`): a node that retired `B0` while its peers froze `{B,B0}` adopts `{B,B0}` one round after the run qualifies, with `B0` taken back from retired, no finality changed, nothing cut or fetched, each body frozen once, and its prefix theirs before the tip; the harness audits the proof poll (epoch k+1, prefix and root R, one cell encoding A_cap without S) and the adopted batch (S in place of W) | Node lane |
| Runs (§8.6) | Agreement semantics, local | A round that polls another `n` than the runs were scored at clears the root run and every item run | Node lane |
| Daemon default | Host | `-snowstormsamplesize` defaults to the network's `CChainParams::SnowstormSampleSize`: 15 on the testnet, 37 on mainnet and regtest | Daemon |

**Tests:** `rounds_may_open_needs_the_minimum`, `below_the_minimum_a_tip_is_off` and `within_a_tip_rounds_pause_below_the_minimum` in `test/v2_impl_node_tests.cpp`; `snowstorm_is_on_or_off_for_each_tip`, `below_the_sample_size_no_estimate_opens_rounds` and `the_minimum_is_the_sample_size_outside_regtest` in the daemon's `snowstorm_host_order_tests.cpp`; `a_round_polls_every_peer_below_the_sample_size`, `the_evidence_of_a_round_follows_the_number_polled` and `sample_size_is_the_networks_unless_set` in the daemon's `snowstorm_host_tests.cpp`; the T30 cases of `acceptance/onoff_tests.cpp` and the small-network cases of `test/v2_impl_node_tests.cpp`; the daemon's `p2p_snowstorm_small_networks.py`, `p2p_snowstorm_few_peers.py` and `p2p_snowstorm_sample_size.py`.

## Contract v5.43

No node change: §8.5.1 of the specification states the incumbency rules the node already runs, the code marked [v5.41], reconstructed from that code. [DECISIONS.md](docs/DECISIONS.md) points to it.

## What contract v5.42 changes for the node and tests

The owner's decision of 2026-12-12: the sample size is each node's own. **Where this section differs from the sections below, this section wins:** every statement below that K is 37, that `D>=37` turns a tip on, or that a network needs 38 nodes reads as K, `D>=K` and `K+1`, with K the node's `Config::sample_size`, 37 unless set. §8.1 of the v5.42 specification says the same, and its marker-inclusive span has SHA256 `19c3db1188c714e667703143f86548a611f613527d09ad74637a9e126d0e9a7f`. The number 5.41 is skipped: the node's code cites §8.5 rules as v5.41, and no v5.41 text was found. [DECISIONS.md](docs/DECISIONS.md) records the decision.

| Item | Class | Change | Owner |
|---|---|---|---|
| K (§§1.4, 6.9, 8.1, 8.2, 8.3, 12) | Agreement semantics, local | `Config::sample_size` (`node.h`) returns, default `SAMPLE_SIZE`, 37. It is fixed at construction and is the node's own: no message carries it, a responder never learns its poller's K, and nodes with different K poll each other. Every round samples exactly K, a round opens only with `D>=K`, and a tip is on from `D>=K` at its `TipChanged`. `derive_limits` (`limits.h`) takes K | Node lane |
| Allowed values (§8.1) | Agreement semantics, local | **K is odd, so that no round can be a tie.** K is at least 7 (`MIN_SAMPLE_SIZE`), since below that `t_in=a+1` exceeds `K-1` and one silent peer moves an item out, and at most the largest K the run table covers. `valid_sample_size` (`evidence.h`) is the rule, and construction refuses any other value. The daemon's hidden `-snowstormsamplesize` takes odd values from 7 to 63 under the built-in table, which covers K up to 64, and refuses any other at startup | Node lane, daemon |
| Thresholds (§§8.2, 8.3) | None | One derivation, unchanged: `a=success_threshold(K)`, `t_in=a+1`, `t_out=floor(K/2)+1`, `g(K)=max(a, ceil(5K/6))`, the plurality floor `K-floor(K/5)` and the run table's row for K. K=37 still gives 23, 24, 19 and 31, and the table's bytes and digest don't change | None |
| Not restored | Stated | v5.36's rules stay removed: K doesn't follow `D` down and isn't latched, there is no tie coin, and `t_in` isn't lowered to `a` at K=7. So at K=7 a stored-IN item needs 6 of 7 YES votes, and at K=9 it needs 7 of 9. The bound stays a flat 30 | None |
| What isn't known | Stated | Only K=37 has been simulated. For another K the per-run-start bound of §8.8 holds by the table's construction, and nothing else is claimed: `K-a` silent peers shed every item, which is 3 at K=9 and 5 at K=15 against 14 at K=37, and DECISIONS.md's D7 history has K=7 tolerating no hostile peer | None |

**Tests:** `thresholds_follow_the_sample_size`, `sample_size_is_odd_and_bounded`, `a_sample_size_of_nine_runs_rounds_and_reaches_final`, `a_sample_size_of_nine_is_off_with_eight_peers` and `a_mesh_of_ten_at_a_sample_size_of_nine_freezes_one_batch` in `test/v2_impl_node_tests.cpp`; the daemon's `p2p_snowstorm_sample_size.py`.

## What contract v5.40 changes for the node and tests

| Item | Class | Change | Owner |
|---|---|---|---|
| Row 2 twin and waiting (§§7.1, 7.5) | Implementation bug fix (unreachable rule removed) | A twin joins only a record with an expected hash, an `awaiting_admission` or `refused` one with §7.7 off, so no waiting record has a twin; drop any code or case for that. An active twin still doesn't lift an awaiting record's veto | Node lane, test lane |
| Row 2 and refused IDs (§7.1) | Agreement semantics, clarified | An open twin under a refused ID's `x` joins its item, as it joins a Pending one; when the record ends while a joined twin is active, the twin keeps the item | Node lane |
| Capacity exit (§§7.4, 7.5) | Implementation bug fix | An admission refused for capacity that ends a FINAL-in record is a veto exit and emits `final_in_wait_abandoned` | Node lane, test lane |

## What contract v5.39 changes for the node and tests

The core lane found that the interface never gives the core a refused record's txid. No mechanism is added. One conflict rule follows from carrying the txid: a refused ID shares its TxId's inputs.

| Item | Class | Change | Owner |
|---|---|---|---|
| Refused txid (§7.3) | Interface | Add `std::optional<TxId> body_txid` to `BodyOutcome` (`events.h`): required on `refused` rows, ignored on `not_found`, illegal on others, a `host_contract_error` otherwise. The daemon fills it from the parsed body | Node lane, daemon lane |
| Commitment over keys (§1.6) | Interface | `CommitmentFunction::apply(base, std::span<const TxKey> inserted, std::span<const TxKey> erased)` (`commitment.h`). The daemon's `snowstorm_root` already reads only txid and tx_hash | Node lane, daemon lane |
| Absent members in `Frozen` (§5.5) | Interface | `FrozenEntry{key, incarnation 0, tx null}` for a frozen absent member; `overlay_view` covers its key; no second `Frozen` at its admission. The host treats such an entry as item 9 says | Node lane, daemon lane |
| One key per TxId (§§3.1, 8.5) | Agreement semantics, clarified | A refused ID or absent member directly conflicts with every other key of its TxId: a refused ID takes the spent outpoints of the first tracked body of its TxId and is their spender for conflicts, clocks, marks and contested status; two key-only members of one TxId conflict with no clock; a variant of an absent member conflicts with `O_{k-1}`. So ρ never gets two keys with one TxId, and `snowstorm_root` may keep keying by txid | Node lane, tests |
| `Frozen.batch` consumers (§§1.5 items 3, 9, 12) | Host | Every consumer (winner drop, template layers, retained handles, body service) skips an entry with a null tx until the host admits that member | Daemon lane |
| Txid on `not_found`, repair records (§§6.12, 7.3) | Implementation bug fix | `body_txid` is ignored on `not_found`; a repair-bound record is separate, counts toward `P`, ends on any failure and never waits | Node lane |
| Waiting retries (§7.5) | Implementation bug fix | With §7.7 off, a waiting record has no expected hash; its retry `FetchBody` sends none | Node lane |
| Cut on an off tip (§§5.4, 8.1) | Implementation bug fix | A requested cut on a tip that's off returns `performed=false`, no error, no change | Node lane |

**Tests:** a missing or extra `body_txid` is a `host_contract_error`; a refused ID's key and root use that txid; an absent member is in `Frozen.batch` with incarnation 0 and a null handle; a requested cut on an off tip isn't performed. Remove cases that expect a §7.5 retry to carry an expected hash.

## What contract v5.38 changes for the node and tests

Clarifications of v5.37 asked by the test lane. No behaviour is added.

| Item | Class | Change | Owner |
|---|---|---|---|
| Off node and tip (§§6.4, 8.1) | Implementation bug fix (precedence) | Steps 1 and 2 of §6.4 run first, so a malformed poll is malformed and a poll with no tip or another `tip_context` draws `tip_mismatch`; only then does an off node answer `resource_limited`. A REPAIR_REQ to an off node runs structure and tip, then gets no reply (§6.12) | Node lane |
| Refetch failure (§7.3) | Agreement semantics, clarified | A refused ID's refetch ending in `not_found`, `invalid`/unbound or a disconnect with no alternate applies the usual donor charge and unavailable mark (none for a disconnect) but no probation, overriding the general `not_found` and `PeerDisconnected` rows, tries the next usable donor at the next round end, and with none returns the record to `refused`; never `final_in_waiting`, item unchanged | Node lane, test lane |
| Refusal past M (§7.3) | Implementation bug fix (observability) | No counter; the record ends | Node lane |
| Stats names (§10) | Implementation bug fix (observability) | `RecordState::refused`, `Stats::snowstorm_on`, `Stats::refused_ids`, `Stats::frozen_absent_members` | Node lane |

## What contract v5.37 changes for the node and tests

Three owner decisions: "a refusing node follows the majority", "silent peers are replaced", and connections and small networks. **Where this section differs from the sections below, this section wins:** every small-K, latch, tie-coin and refusal-to-`final_in_waiting` row below no longer applies.

| Item | Class | Change | Owner |
|---|---|---|---|
| Refused IDs (§§5.1, 7.3, 7.4, 7.5, 8.4, 8.5) | Agreement semantics | A `refused`/matched outcome on a live current-epoch record makes it `refused`: keep hash, donors and item state (FINAL-in included), move the ID from `P` to a new set `N` inside `A` and `Ref`, encode it in cells and `set_size`, vote on it, put its key in `W` when IN and in `X` otherwise. Its effective preference is its stored preference, with one body per bucket by key; closure counts it as its TxId's body. No veto. A dormant or idle record still ends. Refetch, with the expected hash, from the first known donor with no backoff, at a round end; a refusal returns it to `refused`; a locally rejected one isn't refetched. A matching `TxAdmitted` is §7.4 row 1. FINAL-out ends it. Refusal no longer enters `final_in_waiting` | Node lane |
| Frozen absent members (§§5.2, 5.5) | Agreement semantics | At freeze a refused ID in `E_k` stays in `O_k` as a key with no body and its record ends; refused IDs outside `E_k` end, marks and backoffs kept, and every performed cut ends them all at its return step (§5.4). A later `TxAdmitted` of that key is §5.2's archived body and becomes a tracked frozen body. The core counts refused IDs and absent members toward M; a refusal that would pass M ends the record, and a `TxAdmitted` that would pass it is a `capacity` admission, both counted. Every `RefusalReason` but `frozen_conflict` makes a record `refused`; `events.h`'s comment says so | Node lane |
| `stats.h` (§10) | Implementation bug fix (observability) | Add `RecordState::refused`, the refused IDs, frozen absent members and whether Snowstorm is on for the tip; remove `latched_k` | Node lane |
| Host use of an absent member (§1.5 items 9, 12) | Agreement semantics, host | Fetch it by the host's body requests, validate and admit under its own policy, then exempt it as frozen. Until then, or if that fails, use the highest overlay whose members are all usable, or ordinary selection. The drop of losers for it runs once it is admitted, and until then a fallback block can contain its rival. Holding limits may refuse it, leaving it absent until the tip. Apply the core's capacity answer for the extra M count | Daemon lane |
| K and small networks (§§1.4, 6.9, 8.1, 8.2, 8.3, 8.5, 11) | Agreement semantics | K is 37. Remove `Config::sample_size` (`node.h`), the latch, the lowering at `min(K,D)`, the `D<7` floor and the `k<=8` branch of `vote_thresholds` (`evidence.h`); `derive_limits` (`limits.h`) takes K=37. On or off per tip from `D>=37` at `TipChanged`, off from construction until then; off opens no round, performs no cut, freezes nothing and answers every poll REPLY_ABSTAIN(`resource_limited`), while tracking admissions into `U` and relaying. The daemon applies the same `D>=37` rule at the `TipChanged` it delivers and runs ordinary mempool policy and selection on a tip that's off. A round opens only with `D>=37`; a `PeerConnected` to 37 on a tip that's on returns a `ScheduleTimer`. `MAX_SAMPLE_SIZE` stays as the generator's limit, and the run table's bytes don't change. **Superseded in part by v5.42 above:** `Config::sample_size` returns as a static value, and 37 is its default | Node lane |
| Tie coin (§§1.4, 8.2) | Agreement semantics | Remove D19's `bounded(2)` draw, so the random stream's order changes and transcripts and goldens that drew it change | Node lane, test lane |
| Default bound (§8.5) | Tunable operating profile | `contested_bound=0` selects 30; remove `L(K)` | Node lane |
| Connections (§1.5 item 16) | Host and network rule | Limit 500, target 250 outbound, refuse inbound once inbound exceeds outbound plus 64, evict the lowest-value inbound while over. Mark `pollable` only on outbound Snowstorm peers. The per-peer memory at 500 peers is to be measured | Daemon lane |
| Silent peers (§1.5 item 17) | Host rule, tunable value | Count consecutive polls to an outbound peer with no reply before the next poll to it; any reply resets except REPLY_ABSTAIN(`resource_limited`), which counts as no reply, so an off peer is replaced. At `silent_poll_limit` (starting value 8, a daemon option) disconnect it and open a replacement outbound connection. No core change | Daemon lane |
| Consequences (§§8.2, 13) | Stated | A node with at most its sample size K of pollable peers (15 on the testnet, 37 on mainnet and regtest) polls every one of them each round when it has at least the minimum (`polled_peers` and `rounds_may_open`, v5.44 above; on mainnet and testnet the minimum is K), so a network where every node has at most K can lock at an exact half split until the block; an honest refuser can draw fault marks from peers that fetch an ID it can't serve; the simulator's replacement runs never finished | None |

**Tests and oracles** are listed in `docs/V2-TEST-RETIREMENT.md`.

## What contract v5.36 changes for the node and tests

The owner's decision: "query the previous epoch". **Where this section differs from the sections below, this section wins:** every catch-up and yield row below no longer applies.

| Item | Class | Change | Owner |
|---|---|---|---|
| Catch-up (§6.11) | Agreement semantics | A node behind keeps polling its own epoch, and peers answer from the batch they froze (§6.4 step 3's historical state), as the paper's simulator does. The trigger, `mode=2` poller and responder, probe, exit and standing interval are removed. Delete them in `node_round.cpp`, the catch-up flag, timer, counter and probe slot, and the cumulative sizing bank | Node lane |
| Yield (§§6.11, 8.4, 8.7, 8.8, 12) | Agreement semantics | Removed in full: candidates, in-rivals, followers, `W_y` and the fixpoint, pinning, the direction record and its cap, trials and the yield run, the counter rules, and `HeldEvictableWithdrawn` at a yield. Delete `node_yield.cpp` and its fields in `node_impl.h`, `node.cpp`, `node_round.cpp` and `node_journal.cpp`. `withdraw_evictable` stays for cuts and rollover | Node lane |
| Wire (§§6.1, 6.12) | Wire | `PollMode::cumulative` (2) and REPAIR_REQ `scope=1` are malformed; wire version 3 stays, with no negotiation. Remove them from `wire.h` and the codec, with their goldens | Node lane |
| Config (§§6.9, 6.11, 6.12) | Tunable operating profile | Remove `catchup_behind_wait`, `catchup_poll_interval` and `catchup_standing_interval` from `node.h`; rename `catchup_serve_interval` to `repair_serve_interval`, default 500 ms | Node lane, daemon lane |
| Stats and anomalies (§§7.3, 10) | Implementation bug fix (observability) | Remove `catchup_rounds`, `yield_trial_rounds`, `yields` and `yield_moves_refused` from `stats.h`, and `frozen_conflict_with_network` from `types.h` | Node lane, daemon lane |
| Consequences (§§6.11, 13) | Stated, accepted by the owner | A node that froze a different batch, and a FINAL-out reached in an honest timing race, stay apart until the tip. From v5.44 the second no longer holds when `a` polled peers froze the body: the node freezes their batch by adoption, taking the retired body back (see the freeze by adoption row) | None |

**Tests and oracles** are listed in `docs/V2-TEST-RETIREMENT.md`.

## What contract v5.35 changes for the node and tests

The owner rejected v5.34's count table. **No change to the core's agreement semantics and no wire change.** **Where this section differs from the v5.34 section below, this section wins:** its count table, `max_outpoint_counts`, saturation refusals and attribution rule no longer apply. Its `yield_lister` removal stands.

| Item | Class | Change | Owner |
|---|---|---|---|
| Outpoint limit (§1.5 item 11) | Owner decision, host policy | v5.18's persistence through the tip is removed: an outpoint's map entry lives exactly as long as some body in the pool spends it, charged with that body's usage. The limit is 3 bodies at once per outpoint, and a leaving spender frees its place | Daemon lane |
| Room event (§§1.5 item 11, 7.3) | Implementation bug fix (host) | A `hold_limit` for the outpoint limit is answered by `HoldSpaceAvailable` when a spender of a listed outpoint leaves the pool | Daemon lane |
| Variant stream (§13) | Stated cost | An outpoint's owner can replace evicted variants through a tip, paying relay and a donor-charged fetch each time; the core's contested clock and marks still bound the vote. Churning a spender also sends room events that clear every backoff at the node | None |
| `events.h` | Header comment | "the one-shot count" becomes "the outpoint limit" | Daemon lane |

**Tests and oracles** are listed in `docs/V2-TEST-RETIREMENT.md`. No core oracle changes.

## What contract v5.34 changes for the node and tests

From the daemon review's one-shot count finding and the node lane's `yield_lister` note. **No change to agreement semantics and no wire change.** The gap dates from the conflict map: v5.17 removed the separate outpoint table and v5.18 charged the count to holding's room.

| Item | Class | Change | Owner |
|---|---|---|---|
| One-shot count table (§1.5 item 11, §12) | Implementation bug fix | The count's entries live in their own table, kept until the tip; held-created entries live outside holding's room and the mempool part. Held-created entries are bounded by `max_outpoint_counts`; an entry belongs to the part whose admission first counted its outpoint, fixed until the tip; a held body needing a new held-created entry at the bound draws `hold_limit` listing shared outpoints, or `hold_budget` `node` sharing none, charging no donor, lasting until the tip with no space event for it. Mempool-created entries are charged to the mempool part's own use, in its memory accounting (`DynamicMemoryUsage`) and trim inputs, never to the bound and never refused by it; when they alone fill it, the mempool refuses bodies needing new entries as when full, until the tip | Daemon lane |
| `max_outpoint_counts` (§12) | Tunable operating profile | Host value, provisional default the entries fitting in 1/16 of the pool's memory budget | Daemon lane |
| Count-table denial (§13) | Stated cost | A full table denies new outpoints to holding until the tip | None |
| Mempool fill by entries (§13) | Stated cost, open for the owner | Churned mempool bodies' entries can fill the mempool part until the tip | Owner |
| `yield_lister` (§12) | Implementation bug fix (dead state) | Removed: the field in `node_impl.h`, its assignment and update in `node_yield.cpp`, its clears in `node_round.cpp` | Node lane |

**Tests and oracles** are listed in `docs/V2-TEST-RETIREMENT.md`. No core oracle changes.

## What contract v5.33 changes for the node and tests

By reading, from a test lane and node lane question on the yield fetch, removed with the yield in v5.36. **No behaviour change and no wire change.** Removing a retired item's last body ends the item (§§5.3, 8.4), and v5.32 keeps no marker, so every yield candidate has a tracked body and v5.29's yield fetch can't arise. **Where this section differs from the sections below, this section wins:** their yield-fetch clauses and `yield_fetches` no longer apply.

| Item | Class | Change | Owner |
|---|---|---|---|
| Yield fetch (§§6.11, 12) | Implementation bug fix (dead code) | Removed, with its §12 bound. Remove `settle_yield_candidates`'s fetch branch in `node_yield.cpp`, `yield_fetched_` (`node_impl.h`, `node.cpp`, the tip clear in `node_journal.cpp`), `RecoveryRecord::yield_fetch` and its naming at admission in `node_sets.cpp` | Node lane |
| `yield_fetches` (§10) | Implementation bug fix (observability) | Removed from `stats.h`, and from the test harness's `stats_v527.h` `YieldCounters` | Node lane, test lane |
| Withdrawal at a cut (§§5.4, 5.5) | Implementation bug fix (no behaviour change) | Names retired bodies only, the only ones that can be named. `withdraw_discarded_names` may keep its wider walk, which finds nothing more | Node lane |
| §5.3 retired row | Agreement semantics, restated | Removing the last body of a retired item ends the item, so its ID is no yield candidate; this is what §8.4 already said | None |

**Tests and oracles** are listed in `docs/V2-TEST-RETIREMENT.md`. `capture_model` loses the yield fetch. No other oracle changes.

## What contract v5.32 changes for the node and tests

By reading. **No wire change.** The owner corrected Q1: every epoch start sweeps in what the node holds. **Where this section differs from the v5.28 to v5.31 sections below, this section wins:** their markers, condition 4, C5, C7's epoch start and "retired or marker ID" candidates are withdrawn.

| Item | Class | Change | Owner |
|---|---|---|---|
| Return step (§5.4) | Agreement semantics | Restored from v5.27: every performed cut, idle or at rollover, returns active and retired bodies to `U`, discards item state including FINAL-out, makes live records dormant and ends `final_in_waiting`; selection takes eligible bodies IN. The epoch advances only at a freeze. `node_idle.cpp` returns to `items_.clear()` and retired-to-open | Node lane |
| Selection (§5.4) | Agreement semantics | Condition 4 and condition 1's kept-active clause removed | Node lane |
| `HeldEvictableWithdrawn` at a return (§§5.4, 5.5) | Agreement semantics | Every body named `HeldEvictable` whose item a cut or rollover discards, in `U`, active or retired, is withdrawn in key order; a drop's later end of the same record is a no-op | Node lane, daemon lane |
| FINAL-out markers (§§8.4, 10, 12) | Agreement semantics | Removed, with C5's removal markers, the donor slot clause and `final_out_markers_refused`; Pending FINAL-out ends its item and record as in v5.27 | Node lane |
| Yield (§6.11, §12) | Agreement semantics | Candidates are retired IDs only; pinning and the direction record are scoped to the last performed cut, and released at every performed cut, rollover and tip | Node lane |
| §§7.1, 7.4, 7.5, 8.1 | Agreement semantics | v5.27 text restored: records returned by an idle cut are dormant, §7.4 item 1 is for `W` nonempty, an idle cut ends a FINAL-in veto, K relatch clears nothing at an idle cut | Node lane |
| Repeat-cut pacing (§§5.4, 6.9, 13) | Tunable operating profile | Restored with `repeat_cut_hold` (default 4 s), which the node lane keeps in `node.h` | Node lane |
| Epoch stats (§10) | Implementation bug fix | v5.31's C7 reverted: measured from the last performed cut | Node lane |

**Tests and oracles** are listed in `docs/V2-TEST-RETIREMENT.md`. `cut_model` and `vote_model` return to the v5.27 rule. `set_class_model` loses markers, `capture_model` loses marker candidates, and `wire_model` is unchanged.

## What contract v5.31 changes for the node and tests

By reading, from the v5.28–v5.30 implementation review on `snowstorm/node-impl-v527` at `8939f4bd41`. **No wire change.**

| Item | Class | Change | Owner |
|---|---|---|---|
| Repeat-cut pacing (§§5.4, 6.9, 13) | Tunable operating profile | Removed with `repeat_cut_hold` (`include/snowstorm/v2/node.h`); kept bodies are polled at `idle_poll_interval` while `W` is empty; a stall cut would need its own pacing | Node lane |
| C1 pinning (§6.11) | Agreement semantics | Pinned only by a rival a yield moved IN that is now stored IN; pinned candidates are out of `W_y`; a trial needs a ready candidate | Node lane |
| C2 readiness fixpoint (§6.11) | Agreement semantics (liveness) | `W_y` over ready candidates only, iterated until no candidate drops | Node lane |
| C3 peel reruns (§12) | Implementation bug fix | Grow straight to the limit on the first miss; at most two attempts | Math lane |
| C4 `yield_moved_` (§12) | Implementation bug fix | At most M+P IDs per direction, one direction per ID; `yield_moves_refused` at the cap; released at the tip. A rival a yield moved IN, now stored OUT, gets no OUT entry (P1) | Node lane |
| C5 removal markers (§8.4) | Agreement semantics | A FINAL-out item losing its last retired body keeps a donorless marker; shares `P` and `final_out_markers_refused` | Node lane |
| C6 follower parents (§6.11) | Agreement semantics | Other in-tip parents in `O_{k-1} ∪ W_y` | Node lane |
| C7 epoch stats (§10) | Implementation bug fix | The epoch starts at its first performed cut; an idle cut doesn't reset `epoch_started` or `epoch_rounds` | Node lane |
| C8 transient state (§12) | Implementation bug fix | `yield_watch`, `yield_support`, `yield_lister` and `plan_yield` temporaries bounded at M+P | Node lane |
| B5 excluded IDs (§6.11) | Agreement semantics (clarification) | A reply whose exclusions name an ID doesn't support it | Node lane |
| B3 withdrawal order (§8.7 step 4) | Implementation bug fix | `HeldEvictableWithdrawn` in ascending key order | Node lane |
| B2 `plan_yield` quadratic, B8 `open_trial` stale conflict fields | Implementation bug fix | Code only; B2's bound is C8's | Node lane |

**Tests and oracles** are listed in `docs/V2-TEST-RETIREMENT.md`. `capture_model` changes for C1 and C2, `vote_model` doesn't, and `set_class_model` changes for C5. `cut_model` changes for the pacing removal. `wire_model` is unchanged.

## What contract v5.30 changes for the node and tests

By reading. **No wire change, and no new action.** One agreement-semantics change, the owner's decision that yielding is symmetric.

| Item | Class | Change | Owner |
|---|---|---|---|
| In-rival candidates (§6.11) | Agreement semantics | A supported ID whose tracked body directly conflicts with a live FINAL-in body here is a candidate; an untracked ID enters through §7.1 first | Node lane |
| FINAL-in rival in `W_y` (§6.11) | Agreement semantics | A FINAL-in direct rival of a candidate is taken nonfinal stored OUT; a body conflicting with a FINAL-in body that isn't a candidate's rival stays out | Node lane |
| Yield drops FINAL-in (§§6.11, 8.4, 8.7 step 4) | Agreement semantics | `X`: FINAL-in dropped, stored OUT, `count_in` kept, `count_out = count_in + cap`, run cleared. `Y`: stored IN, `count_out` kept, `count_in = count_out + cap`, FINAL-out dropped if any | Node lane |
| No reversal within a tip (§6.11, after review S1) | Agreement semantics | A yield never moves an ID against an earlier yield's direction in the tip; the same direction again needs a new qualifying run. A FINAL-in candidate keeps its FINAL-in (S2) | Node lane |
| Pending FINAL-in (§§6.11, 7.5) | Agreement semantics (clarification) | No body, so no rival; its waiting record keeps its veto until §7.5's exits | Node lane |
| Holding and drop (§§1.5 item 11, 6.11) | Agreement semantics (clarification) | `X` isn't named; the drop takes it as the outpoint's loser once `Y` freezes | Daemon lane |

**Tests.** The v5.29 row "FINAL-in rival: a candidate whose rival is FINAL-in here isn't ready" is replaced; new groups are in `docs/V2-TEST-RETIREMENT.md`. **Oracles:** `vote_model` (the FINAL-in drop and both counter rules), `set_class_model` (FINAL-in to nonfinal), `capture_model` (`W_y` with FINAL-in rivals OUT). `constraint_model` keeps §8.5's rule and is called with the yield's taken states. `cut_model` and `wire_model` are unchanged.

## What contract v5.29 changes for the node and tests

By reading. **No wire change:** trial polls are ordinary `mode=2` POLLs whose `root` field carries the yield root, and the responder's rule is unchanged. **One agreement-semantics change, the owner's decision on H1,** and one host-interface action.

| Item | Class | Change | Owner |
|---|---|---|---|
| Yield candidates (§§6.11, 7.1 row 1) | Agreement semantics | In catch-up, a retired or marker ID listed by at least `a` decoded `mode=2` replies of the latest ordinary round is a candidate, recomputed each round. Without a tracked body, one yield fetch per ID per tip from the discloser, charged as a claim; the delivered body enters `U` and is named `HeldEvictable` | Node lane |
| Trial rounds (§§6.11, 8.6) | Agreement semantics | In catch-up, with no live root run and a yield root other than the working root, a round polls the yield root `ρ(O_{k-1} ∪ W_y)`; a failure clears the yield run and the next round is ordinary | Node lane |
| Yield (§§6.11, 8.7 step 4) | Agreement semantics | A qualifying yield run (root table, `epsilon`) drops ready candidates' FINAL-out or marker; stored IN, `count_out` kept, `count_in = count_out + cap`; retired bodies to active; the yield run becomes the root run when §8.5 gives `W_y`; once per ID per tip | Node lane |
| `HeldEvictableWithdrawn{key,incarnation}` (§1.3) | Agreement semantics (host interface) | New action, declared in `events.h` and added to `Action` by the node lane; the host returns the named body's moved room as at a drop | Node lane, daemon lane |
| Yield set (§6.11, after review) | Agreement semantics | `W_y` takes candidates and supported stored-OUT descendants IN, a candidate's body in `U` and supported `U` children of candidates or followers, and unfrozen direct rivals OUT; rivals take the mirror counter rule; a FINAL-in rival or contested body blocks readiness | Node lane |
| Marker slots (§8.4) | Agreement semantics (clarification) | A donor's markers keep its live-record slots within `max(16, floor(P/8))` until the freeze, the tip or a yield | Node lane |
| Stats (§10) | Implementation bug fix (observability) | `yield_trial_rounds`, `yields`, `yield_fetches` in `stats.h` | Node lane |
| Bounds (§12) | Agreement semantics | Yield candidates at most M+P, one yield run | Node lane |

**Tests.** Replace `T27_a_node_that_retired_a_child_peers_froze_waits_for_its_own_root`. Revise `T19_row1_retired_and_frozen_ids_have_no_effect` (in catch-up a retired ID becomes a candidate) and `T43_final_out_works_in_catchup_as_elsewhere` (until a yield). New groups are listed in `docs/V2-TEST-RETIREMENT.md`. **Oracles:** `vote_model` (the yield's counter rule and once per tip), `set_class_model` (retired to active), `capture_model` (a trial's captured root and expected proof). `cut_model` needs no change: it reads FINAL-out, which a yield clears. `wire_model` is unchanged.

## What contract v5.28 changes for the node and tests

By reading. No wire change. **One agreement-semantics change, the owner's decision on Q1.**

| Item | Class | Change | Owner |
|---|---|---|---|
| Return step (§5.4) | Agreement semantics | An idle cut keeps every active and retired body's class and item state (counters, stored preference, runs, FINAL-out, FINAL-in), every live record's `recovery_epoch`, item state and `final_in_waiting`, until rollover or the tip. Only the root run clears. `node_idle.cpp` stops `items_.clear()` and retired-to-open | Node lane |
| Selection (§5.4) | Agreement semantics | New condition 4: skip an open body whose ID has a FINAL-out item this epoch. Condition 1 also tests kept active bodies; a body conflicting only with a selected or kept active body activates stored OUT | Node lane |
| §7.5 veto | Agreement semantics | An idle cut no longer ends a FINAL-in waiting veto; admission, disposition, resync, retries, `final_in_wait_limit` and the tip still do | Node lane |
| `min_cut_interval` | Agreement semantics (timing) | No return-step exception remains; the interval delays every automatic idle cut (default 0) | Node lane |
| Pending FINAL-out (§8.4) | Agreement semantics | Keep a per-ID FINAL-out marker until rollover or the tip, in its own table of at most `P`, each charged to its first donor's live-record limit; outside `P`, `Ref` and captures. A later body under it isn't selected and a later claim is treated as for a retired ID. At either cap no marker is kept (the item ends as before) and `final_out_markers_refused` counts it | Node lane |
| Admission row 1 (§7.4) | Agreement semantics | Row 1 applies whether `W` is empty or not: a kept current-epoch record carries its item state to the admitted body | Node lane |
| K relatch (§8.1) | Agreement semantics (stated) | A raise at an idle cut clears kept nonterminal runs, never counters; no rule change | Node lane |
| R4 every path | Implementation bug fix | A loser variant linked to a frozen mempool child is exempt on every eviction path, including `HeldEvictable`-first and reclaim, until relinked | Daemon lane |
| Disagreeing node (H1) | Before the owner | A node whose FINAL-out disagrees with a freeze can't recover at an idle cut; it freezes nothing more until the tip unless `a` peers share its root. From v5.44, when `a` polled peers froze that body, it freezes their batch by adoption | Owner |
| Claim reservation (Q40) | Implementation bug fix | Reserve about 2 claims per received cell plus 16 and grow on demand up to the claim limit (§12), instead of 4n+16. Invariant: the peel's result, committed claims and order equal those under a full reservation; a peel stops only for its limit. The floor stays 128, unclamped, and T12's strict-half check stays | Node and math lanes |
| Default model (Q38) | Tunable operating profile | The built-in uncalibrated model, zero digest, stays the default with no model configured; the daemon passes `calibrated_sizing_model(q)` through `Config`. Allowed as written | Math and daemon lanes |
| Host policy floor | Implementation bug fix (clarification) | The core enforces only the floor on a host-supplied policy; lower bounds clamp the built-in | Math lane |
| Censored report | Implementation bug fix (clarification) | Split open (`U`) and active not-yet-frozen bodies; "still-open" means open | Node lane, harness |
| Built-in model claim | Implementation bug fix | It claims q90 at most (short of q99 for d 17 to 166); the contract allows no more | Math lane |
| `epoch_elapsed` | Implementation bug fix (clarification) | Elapsed time runs to the last input applied, not wall-clock at `stats()` | Node lane |
| Decode counters | Implementation bug fix (clarification) | Count only replies that reach the peel; earlier refusals count in their discarded input class | Node lane |
| Oldest admission | Implementation bug fix (clarification) | A scan inside `stats()`'s pass over bodies is allowed; no index required | Node lane |
| R4 mempool child | Implementation bug fix | A loser variant linked to a frozen mempool child is exempt through that link until the drop relinks the child (the daemon's choice); no in-place swap at eviction | Daemon lane |

## What contract v5.27 changes for the node and tests

By reading. No wire or agreement change. Source: `docs/plans/snowstorm-node/paper-reconciliation.md`. Items 11 and 12 stay frozen; the three v5.26 Low items amend them. **Q1** (FINAL decisions at an idle cut) is open, and nothing here changes §5.4's return step or §8.4.

| Item | Class | Change | Owner |
|---|---|---|---|
| `fallback_floor_cells` | Tunable operating profile | Default 16 becomes **128** (owner's decision, provisional); `SizingConfig` in `include/snowstorm/v2/sizing.h` | Math lane |
| Calibrated `SizingModel` | Tunable operating profile | A generator over the core's own peeler (in-tree, with reproduce steps) producing `S_q(d)` at q 0.50, 0.75, 0.90, 0.95, 0.99; policy sends `max(floor, S_q(d_hat))` with q=0.90; embedded table pinned by a hash test | Math lane |
| Calibration identity | Implementation bug fix | Table identity names field polynomial, cell format, schedule version, peeler revision and claim limit, grid, trials, quantile convention, seed, generator commit, plus a contents digest; `digest()` returns it; use only on a matching identity; no version inference, no working-directory loading | Math lane |
| Built-in model claim | Implementation bug fix | The core's built-in model comment claims "at or above the ledger's q99 for d from 8 to 4096"; it is short at d=32 and d=64. Correct the claim (the core's `sizing.cpp` is outside this checkout's editable scope) | Math lane |
| Empty-cell clause | Implementation bug fix | Document in `occupancy_estimate.h` that an `empty` result isn't an upper bound or `d=0`; no policy lowers a reply below the floor and lower bounds on empty cells | Math lane |
| `Stats` | Implementation bug fix | Oldest open body's admitting-event time (a per-body admission time and ordered index, counted in §12, or computed by the host), open backlog size; unfinished epoch start, elapsed, rounds; per-batch epoch duration; fallback decode outcome counters (full, partial, none) and rescue completions; sizing digest | Node lane |
| Daemon | Tunable operating profile (arguments) and implementation bug fix (reporting) | `-snowstormfallbackfloor`, `-snowstormfallbackq`; `getsnowstorminfo` backlog age, epoch durations, decode counters, unfinished epochs reported as censored | Daemon lane |
| Fixed GF(2^64) and pair vectors | Implementation bug fix (tests) | A required independent oracle; each vector agreed by two independent implementations before adoption. The scratch draft is not adopted | Test lane |
| Holding floors (v5.26 Low 1) | Implementation bug fix | Borrowing's 7/8 and 1/8 and T1's floor hold except exempt bodies, until the tip | Daemon lane |
| Drop and a frozen descendant (Low 2) | Implementation bug fix | A drop may remove a frozen body whose ancestor lost a later freeze; item 9's fallback applies | Daemon lane |
| Substitution incarnation (Low 3) | Implementation bug fix | Record the winner's incarnation in the entry at registration and compare against it (the daemon's choice) | Daemon lane |
| Parked chunk | Implementation bug fix | A parked chunk's charge is lost if its progress is evicted while it waits | Daemon lane |
| R4, variant exemption | Implementation bug fix | A parent that's a variant (same ID, other hash) of a frozen body isn't exempt through a frozen child linked to it; losers go first (the daemon's implementation). **The drop worker registers the substitution entries in its first steps**, under the pool's lock, at most `loser_step_limit` frozen members a step, before removing anything; registration is idempotent across a rebuilt job, and an entry's charge never refuses or evicts. **Until an ID's entry exists**, trims, expiry and eviction read a frozen ID's other-hash body's children through the frozen view as the winner's and take that body alone | Daemon lane |
| R3, waking by need | Implementation bug fix | A space wait's need is its step's overrun, a refused body's its own size; only those whose need fits are woken, smallest first. No rule change: implements the existing condition | Daemon lane |
| R5, rolling minimum fee | Stated consequence | Exempt frozen fill trims arrivals, and the rolling minimum fee rate rises by the ordinary rule from the trimmed arrivals' rate; it can outlast the tip until it decays | Daemon lane, for operators |

## What contract v5.26 changes for the node and tests

By reading. No core, wire or header change. Items 11 and 12 stay frozen, amended by the confirmation review of v5.25. **Exactly what changes for a host built from v5.25:** these rows replace or add to v5.25's; every other row stands.

| Item | v5.25 | v5.26 |
|---|---|---|
| Frozen exemption | Mempool trimming and expiry; mempool ancestors | Every eviction path: trimming, expiry, holding's evictions, and either part's reclaim of borrowed room (which counts as trimming). Every ancestor of a frozen body, held or mempool. Test by exact (ID, hash), never through a substitution entry. Non-exempt bodies are trimmed first |
| Exemption bound | At most holding's room | The mempool part is over its limit only while nothing non-exempt is left to trim, by at most holding's current room (including room moved from FINAL-out bodies). The overflow is borrowed room holding can't reclaim until the tip, so the pool never exceeds its memory |
| Incarnation under substitution | Not stated | A parent link or set member naming the loser key is checked against the winner's current incarnation; substitution alone never triggers a commit redo. Lookups exclude own members by canonical key |
| Mempool-fall room event | Space waits only; "at most once per second" | Also outstanding `hold_limit` and `hold_budget` `node` refusals for full holding room (need = the body's size). The 1/s cap applies only to the wire `HoldSpaceAvailable`; the local wake is immediate |
| Parked chunk | Not stated | A chunk charged before a space wait parks it keeps its charge, runs on wake without a second charge, and is credited once it has run |

## What contract v5.25 changes for the node and tests

By reading. No core, wire or header change. Items 11 and 12 stay frozen for implementation, amended only by these four points from the independent review of the conflict-map steps 5 to 7b. **Exactly what changes for a host built from v5.24:** these rows replace or add to v5.24's; every other row stands.

| Item | v5.24 | v5.25 |
|---|---|---|
| D4, frozen exemption (owner's decision) | Holding's evictions never take a frozen body | Until the tip, frozen bodies, held or in the mempool part, and every mempool ancestor of a frozen body are exempt from mempool size trimming and expiry. The mempool may exceed its limit by that amount, at most holding's room as frozen winners move in. A trim or arrival finding only exempt bodies is refused as at a full mempool |
| D1, substitution entries | Removed after all swaps of sets and child links, or at the tip | Swaps are optional. A host may keep every entry until the tip and never swap (the daemon's choice). Entries are bounded by variant replacements per tip and charged to holding's room. A set may hold both keys; lookups canonicalize, so no false conflict. If a host does swap, it removes an entry only after the sets and child links are all swapped |
| D2, space wait | Woken by room events | Woken by room events only, no polling. A fall in the mempool part's own use is a room event when, at a removal, the borrowable room reaches the smallest outstanding space-wait need; at most once a second. Replace the 100 ms poll |
| D3, eviction credit | "This chunk included" | Excludes the chunk about to run, which is credited once it has run (the daemon's choice), and the input charge |

## What contract v5.24 changes for the node and tests

By reading. No core, wire or header change. **Items 11 and 12 of §1.5 are frozen for implementation at v5.24:** build the conflict map, holding, the drop and the relink against this text, and treat any later change to them as a reviewed contract revision. **Exactly what changes for a host built from v5.23:** this row replaces v5.23's "Progress eviction" row; every other row stands.

| Item | v5.23 | v5.24 |
|---|---|---|
| Progress eviction | Credit is all tokens charged for the body, less evictions spent; being evicted spends nothing | Credit is the tokens charged for the body's current progress since its last restart, this chunk included, **input charge excluded**, less what its evictions spent since then. Being evicted forfeits the credit (resets to zero with the progress). Evict progress only when unspent credit exceeds its tokens; subtract them on each eviction; least charged first |

## What contract v5.23 changes for the node and tests

By reading. No core, wire or header change. The review judges items 11 and 12 stable enough to implement; these rows are rule details. **Exactly what changes for a host built from v5.22:** these rows replace or add to v5.22's; every other row stands.

| Item | v5.22 | v5.23 |
|---|---|---|
| Progress eviction | Evictor's cumulative charged tokens exceed the progress's | Each body has an eviction credit: tokens charged for it, this chunk included, less what earlier evictions spent. Evict progress only when unspent credit exceeds its tokens; subtract them on each eviction. Being evicted spends nothing; evicted progress restarts at zero; credit ends with the body |
| Moved-room return | At the named body's drop or the tip | Also tip-only for a named body no drop removes (conflict never frozen here, frozen the other way, lone FINAL-out). A return never evicts held bodies: it lowers holding's room for new bodies only, and the mempool part regains room as held bodies leave or move |
| Double naming | Skipped if already moved | Moved once (flag per incarnation), recorded under each naming, returned at the later drop or the tip |
| Descendant visit | Stepwise | Also: discarded at a tip change; each popped body's incarnation revalidated, a gone body skipped; a descendant evicted by an arrival before the visit keeps its room with the mempool part (accepted leak) |
| Room event | Naming, each visit step | Also kept progress ending (completion, refusal, eviction) and a walk set or set node freed |
| Substitution entry | Removed after the last swap | Removed only after the sets and the map's child links are all swapped, or at the tip |

## What contract v5.22 changes for the node and tests

By reading. No core, wire or header change. **Exactly what changes for a host built from v5.21:** these rows replace v5.21's rows of the same name; every other row stands.

| Item | v5.21 | v5.22 |
|---|---|---|
| Room for sets and progress | Progress ordered with held bodies by fee rate | Each progress records tokens already charged. A held body or chunk evicts progress only if its own body's charged tokens, this chunk included, exceed the progress's; least charged first. Order: `HeldEvictable` bodies, then evictable progress, then non-frozen held bodies below the evictor's fee rate. No per-donor protected share |
| Room from FINAL-out bodies | Body and mempool descendants move at once | The body's own room moves at the naming; a queued descendant visit moves the rest in drop-style steps (stack, child index, a constant times `loser_step_limit` a step, locks released). Each body moves at most once (a flag). No kept descendant sizes. A lost visit leaves the remaining room with the mempool part until the tip |
| Room event | Naming of a mempool body | Also each step of a descendant visit that moves room |
| Moved-room accounting | Per conflict, keyed by contested outpoints | Per named body, keyed by (ID, hash): returned when a drop removes that ID as a loser, present or not, or at the tip. A lost drop job returns it at the next `Frozen`, as item 12 rebuilds, or the tip |
| Relink | Substitution for tests, lookups, walks, incarnation checks | Also every child-link traversal: eviction, expiry and the drop's cone search. A traversal from the loser finds no children, so evicting the loser mid-relink keeps its relinked children |

## What contract v5.21 changes for the node and tests

By reading. No core, wire or header change. **Exactly what changes for a host built from v5.20:** these rows replace v5.20's rows of the same name; every other row stands.

| Item | v5.20 | v5.21 |
|---|---|---|
| Room from FINAL-out bodies | Moves to holding when a held body evicts it | Moves when the core names a mempool body `HeldEvictable`, with its mempool descendants, whoever later evicts it. From then on it counts against holding's room; its eviction by any arrival frees holding's room |
| Room event | Held body leaves or becomes evictable | Also: a mempool body named `HeldEvictable`. Sends `HoldSpaceAvailable` for outstanding `hold_limit` and `hold_budget` `node` refusals on holding's room |
| Per-conflict accounting | Not stated | A record per conflict, keyed by its contested outpoints, of room moved. Returned to the mempool part when that conflict's freeze drops its losers, or at the tip. A drop job lost to a full queue returns it at that conflict's next `Frozen` or the tip |
| Relink | Pending marks, commits wait for the drop's swap | One loser-to-winner substitution entry, registered atomically under the pool's lock when the relink starts. Every membership test, lookup, walk and incarnation check reads sets through it. Swaps are background cleanup; the entry goes when the last swap is done or at the tip. No commit waits on the drop; remove the pending mark and its resume path |
| Room for sets and progress | Progress evicted ahead of every held body | Progress ordered with non-frozen held bodies by its body's fee rate, after `HeldEvictable` bodies; evicted only by a body or chunk with a higher rate; progress before a held body at an equal rate |

## What contract v5.20 changes for the node and tests

By reading. No core, wire or header change. **Exactly what changes for a host built from v5.19:** these rows add to or replace v5.19's; every other v5.19 row stands as written.

| Item | v5.19 | v5.20 |
|---|---|---|
| Room from FINAL-out bodies | "Joins holding's room" | Transferred to holding: the mempool part doesn't reclaim it by eviction. Its 7/8 floor is reduced by that room, and the room returns to the mempool part when that conflict's freeze drops its losers, or at the tip. Bodies in it aren't borrowers |
| Contested-body lookup | Test contested mempool bodies for membership in the added set | Also test each found body's held rivals (at most 3 per outpoint) for membership in the complete set. Refuse only if a rival is in it |
| Commit rechecks | Parents, incarnations, lookups, conflict, missing parents | Also: the token's tip (else drop progress and answer as at a tip change), retained frozen batches (`frozen_conflict`), holding's room with evictions, the per-donor share and the one-shot count; a missing parent goes to the waiting path; conversion meets the mempool part's minimum fee and reports as an ordinary admission |
| Progress lifetime | Until the tip or the body leaves | Until the tip, admission, or a refusal lasting until the tip; survives the deadline's `hold_budget`, so a refetch resumes. The wait takes a waiting place and counts toward the donor's waiting share; its space event is the bucket refill |
| Relink | Held sets of relinked children and held descendants | Also the walk sets of relinked mempool children and their mempool descendants. Unswapped sets are marked pending; a commit meeting one waits for the swap and then redoes that set's members |
| Room for sets and progress | Counted against holding's room | If it doesn't fit: evict kept progress first, lowest fee rate first, then as a held body; a set in use goes with its last user; otherwise wait, and at the deadline answer `hold_budget` `node`. Evicted progress is recharged |

## What contract v5.19 changes for the node and tests

By reading. No core, wire or header change. **These rows add to or replace v5.18's daemon list; v5.18's other rows stand.**

| Item | Rule | Change |
|---|---|---|
| Lookups | Inputs of the body and every newly added member, after the set is complete, tested against the complete set; or test contested mempool bodies against a mempool-only set, whichever is cheaper | Replace "held members only" |
| Walk sets | One walk set per mempool parent, shared by held siblings, kept while the parent lives and is used, counted against holding's room | New cache |
| Steps and progress | Fixed-size chunks charged before each runs; a dry bucket parks the body on the waiting path with progress kept by (ID, hash) until the tip or the body leaves; at the deadline answer `hold_budget` and resume on refetch | New |
| Commit | One lock hold rechecks parents' presence and incarnations, held parents still held, changed members redone, own lookups and conflict, no missing parent; else redo from progress; a body with no conflict left becomes an ordinary admission | New |
| Holding's room | A held body may evict mempool bodies named by `HeldEvictable`, and only those, taking their memory | Change |
| Borrowing | Each part uses the other's unused room; the owner reclaims by evicting borrowers, `HeldEvictable` first, then lowest fee rate | New |
| Relink | Replace the loser variant with the winner in relinked children's and their held descendants' sets, in the drop's steps | New |
| Drop | Push children one at a time with a child index per stacked body; remove leaves first | Change |
| Avalanche | Enforce at startup: with `-snowstorm=1`, pre-consensus is refused or forced off | Change from "turn off" to enforced |

## What contract v5.18 changes for the node and tests

By reading, against node `16c6d70147` and daemon `9f53949426`. No core, wire or header declaration change; the `HoldScope` comment changes. **This list replaces v5.17's daemon list.**

| Item | Rule | Change |
|---|---|---|
| The pool and map | One pool and one outpoint→spenders index with parent and child links, covering every mempool entry, tracked or not | Merge holding into one store; index untracked entries too |
| Variants | A child links one variant: the one in its ancestry, else the mempool part's, else the earliest held. A loser variant's children relink to the winner | Replace `FindByTxId`-based parent resolution |
| Entry | One decision under the lock. Static minimum relay fee for holding, not the mempool minimum. A missing parent goes to the waiting path | Remove the "nothing in the way" path; use the static floor; route missing parents to waiting |
| Validation | Chain UTXO plus the body's ancestors' outputs | Coin view from chain and map ancestry, replacing `ValidateForHolding`'s view |
| Ancestry | Persistent sets for held bodies only. Merge only when parents don't nest. Mempool ancestry by an uncapped visited-set walk. Look up inputs of held members and the body only | Replace `spends_again`, `HeldAncestors` and `HOLD_ANCESTOR_WALK`; remove depth |
| Charging | Merge and walk work in steps, sized and charged before each step, no step over a bucket, locks released between steps; set nodes count against holding's room | New |
| Holding's room | 1/8 of the memory budget and of M, reserved. Held evicts only held, `HeldEvictable` first, then by fee rate | Remove `H` count and 32 MiB; reserve the share; never evict mempool bodies for held ones |
| FINAL-out mempool eviction | **Decided.** A mempool body named by `HeldEvictable` is evicted first, with all descendants | Honour `HeldEvictable` for mempool bodies |
| Per donor | 1/8 of holding's room | Change from `max(4, H/16)` bodies |
| Script budget | Inputs charge capped at the bucket; merge and walk steps charged in full | Add step charges and the cap |
| One-shot count | In the map's entries, charged to holding's room | Move into the map; remove the separate table |
| Freeze | Winner per outpoint; cone found in steps with a stack revalidated each step; children added mid-drop are found | Incremental traversal |
| After a freeze | A winner refused by the mempool minimum fee stays held and is mined from its handle | Confirm the existing path |
| **Avalanche** | **Decided.** Pre-consensus (per-transaction mempool voting) off with Snowstorm; block-level parking and staking-reward voting stay | Turn pre-consensus off when `-snowstorm=1`; remove the finalized-conflict hold path or leave it unreachable |
| Space events | Per limit, minus depth and walk; full holding room's room is a held body leaving or becoming evictable | Remove the timer, add per-limit events, clear outstanding on send |

## What contract v5.17 changes for the node and tests

By reading, against node `16c6d70147` and daemon `9f53949426`. No core, wire or header declaration change; the `HoldScope` comment changes. **This list replaces v5.16's daemon list.** The map is decided; values are provisional.

| Item | Rule | Daemon now | Change |
|---|---|---|---|
| The pool | Mempool and held bodies in one pool under the mempool lock; the mempool part stays conflict-free | `SnowstormHolding` beside the mempool | Merge holding into one store with the mempool's entries |
| The map | Outpoint to every tracked spender, with parent and child links | Mempool's `mapNextTx` plus holding's own maps | One index across both parts |
| Entry | Decided once under the lock: ordinary admission or holding candidate | Ordinary refusal, then `TryHold` (a race) | One decision; remove the "nothing in the way" path |
| Validation | Chain UTXO plus the body's own tracked ancestors' outputs | `ValidateForHolding` against mempool ∪ holding without the conflict cone | A coin view from the chain and the map's ancestry |
| Ancestry consistency | No outpoint spent twice in the ancestry; persistent ancestry sets, O(inputs × log n) with one tracked parent, merges charged | `spends_again`, `HeldAncestors` three times, the 1,024 walk | Replace all three with the set test; remove `HOLD_ANCESTOR_WALK` |
| Depth | None | 3 | Remove |
| Memory | Shared with the mempool's budget and M; eviction by fee rate across both, `HeldEvictable` first; refusal `hold_limit` if conflicting, else `hold_budget` `node` | `H` count and 32 MiB | Remove `H`; evict across the pool; account held bodies in the mempool budget |
| Per donor | 1/8 of the memory budget per first donor | `max(4, H/16)` bodies | Change to a memory share |
| Script budget | Charge includes merged ancestry members; capped at the bucket | Inputs over fee multiple, not capped | Add the merge charge and the cap |
| One-shot count | Kept, in the map's entries, charged to memory | Separate table, `OutpointCountHasRoom` | Move into the map; remove the table's own limit |
| Freeze | Winner per outpoint; losers and descendants through child links | Drop job over conflicts | Use the map |
| Space events | Per limit, as v5.16, minus depth and walk; a full pool's room is a body leaving or becoming evictable | One every second (`snowstorm_host.cpp:1166`) | Remove the timer, add per-limit events, clear outstanding on send |
| Avalanche | Unreachable on a Snowstorm node | `REFUSED_CONTEXT` path | Confirm off, or state the interaction |
| Proposed: FINAL-out mempool eviction | **Not adopted** | | None |

## What contract v5.16 changes for the node and tests

By reading, against node `16c6d70147` and daemon `9f53949426`. All provisional. No threshold or wire byte changes; the only header change is the `HoldScope` comment. The core is unchanged. **This list replaces v5.15's daemon list.**

| Item | Rule | Daemon now | Change |
|---|---|---|---|
| Space events | Only when the refusing limit has room. An event answers every refusal outstanding when sent | One every second while any `hold_budget` is outstanding (`snowstorm_host.cpp:1166`, `b05528d411`); `m_hold_space_due` is set only for `hold_limit` (lines 2080, 2233) | **Remove the timer and add the events it stood in for,** which is new code: a donor's held body leaving holding, a waiting place freeing, a parent becoming tracked for a deadline refusal, a bucket reaching its refused (capped) charge at a time computed from its rate, a dropping job for the walk, a held body leaving for depth. At most once a second. Clear outstanding on send, as line 1170 does |
| Bucket charge | Capped at the bucket's size | A charge over 1,000 never fits a donor bucket | Cap the charge, and wait for a full bucket |
| Full outpoint table | `hold_limit` with outpoints shared with tracked bodies, **after validation** | `hold_budget` `node`, checked before `ValidateForHolding` (line 2492) | Move the check after validation, then return `hold_limit` with `conflict_outpoints` |
| Depth | `hold_budget`, `node`; room when a held body leaves | `REFUSED_CONTEXT` (line 2402) | Return `hold_budget` `node` and send the event. If the owner adopts proposal (a), remove the limit instead |
| Ancestor walk | `hold_budget`, `node`; room on a dropping job | `node`, no event | Send the event. If the owner adopts proposal (b), replace the walk with the direct-parent check |
| No conflict any more | Ordinary admission again, no charge | `REFUSED_CONTEXT`, donor charged | Retry ordinary admission and report its result |
| Coin spent twice in held ancestry, walk conflict, inputs over the bound | `context`, `context`, `resource` | Same | None |
| Avalanche-finalized conflict | `context`; unreachable on a Snowstorm node | `REFUSED_CONTEXT` | Confirm Avalanche is off with Snowstorm, or state the interaction |
| Proposals: no freeze-only limit, scoped clearing, stall cut | **Not adopted** | | None |

## What contract v5.15 changes for the node and tests

By reading, against node `16c6d70147` and daemon `9f53949426`. All provisional. No threshold, wire byte or header changes. The core is unchanged. **The daemon must change:**

| Item | Rule | Daemon now | Change |
|---|---|---|---|
| §1.5 item 11, space events | Sent only when the refusing limit has room again; a bucket has room once refilled to the refused charge; a clock alone isn't room | `snowstorm_host.cpp:1166` (`b05528d411`) sends one every second while any `hold_budget` is outstanding | Remove the timer. Keep each outstanding refusal's limit, and for a bucket its charge, and send the event when that limit has room, at most once a second |
| Ancestor walk | `hold_budget`, `node`. Room when a dropping job removes mempool bodies | `node` scope (as ruled); no event on a drop | Send a space event after a dropping job while a walk refusal is outstanding |
| Depth under a held parent | `hold_budget`, `node`. Room when a held body leaves holding | `REFUSED_CONTEXT` (line 2402) | Return `hold_budget`, `node`, and send a space event when a held body leaves while one is outstanding |
| Full outpoint table | `hold_limit` with the outpoints shared with tracked bodies | `hold_budget`, `node` (line 2492) | Return `hold_limit` with `conflict_outpoints` as for a full `H` |
| Inputs over the bound | `resource`, until the tip | `REFUSED_RESOURCE` (line 2401) | None |
| Conflict found in the walk | `context`, until the tip | `REFUSED_CONTEXT` | None |
| Scoped clearing, stall cut | **Proposed, not adopted** | | None |

## What contract v5.14 changes for the node and tests

By reading, against node `16c6d70147` and daemon `9f53949426`. All provisional. No threshold, wire byte or header changes.

| Item | Rule | Node code | Tests |
|---|---|---|---|
| §7.1 after a row 2 join | No donor can register while a twin keeps `x` advertised. Accepted | None | T27's case already shows it: 0 donors after the join. Add: a repair that finds the expected hash ends the record by admission |
| §1.5 item 11, other host limits | The ancestor walk and a full outpoint table are `node` scope | None. Host only | Daemon: see the retirement map |
| §7.3 scoped clearing | **Proposed, not adopted.** Would add `hold_scope` and a donor to `HoldSpaceAvailable` | None until adopted | None until adopted |
| §13 stall cut | **Proposed, not adopted** | None | None |

## What contract v5.13 changes for the node and tests

By reading, against node `cf682e9419`, its Q35 to Q37 and the daemon's notes. All provisional. No threshold or wire byte changes.

| Item | Rule | Node code | Tests |
|---|---|---|---|
| §7.3 `hold_scope` | `BodyOutcome::hold_scope`, required with `hold_budget` and illegal otherwise. `donor` backs off per (donor, ID), `node` per ID | **New.** Validate the field as `conflict_outpoints` is validated, then apply the ready per (donor, ID) patch to `donor` only | `donor`: a second donor fetches at once, the first waits for a space event. `node`: no donor fetches until a space event. A `hold_budget` without the field, and another outcome with it, are rejected as `conflict_outpoints` cases are |
| §7.5 joined twin | An active body under the ID, including a row 2 twin, neither ends a FINAL-in record nor exempts it from waiting | **Change** the five sites that test `finality == final_in && active_bodies == 0` (Q36) to enter `final_in_waiting` regardless of active bodies | After a row 2 join, a failed retry leaves the record waiting with its veto, until retries or `final_in_wait_limit` run out |
| §5.4 | Unchanged rule. Evidence is now the core's own run (Q35) | None | None |
| §1.5 items 5, 11, 13, 14 | Host only | None | Daemon: see the retirement map |

## What contract v5.12 changes for the node and tests

By reading, against node `310399f650` and the daemon's notes. All provisional. No threshold or wire byte changes.

| Item | Rule | Node code | Oracles | Tests |
|---|---|---|---|---|
| §5.4 cut interval | `min_cut_interval` delays only a cut that returns no body | **New.** `node.cpp:155` and `:180` test it only when the return step would return no active or retired body, as in the daemon's scratch `lotusd.k37` | `cut_model` | T18's spacing case and `arrival_tests.cpp`'s spacing loop change: a voted-down body re-selects at the next timer whatever the interval. Add: a first selection still waits for the interval |
| §7.3 backoff | `hold_budget` backs off per (donor, ID). `hold_limit` stays per ID. `HoldSpaceAvailable` clears both | **New.** Key the budget backoff on (donor, ID), as `scratch/daemon/q-backoff.py` does | Any backoff oracle | A disclosure by a second donor fetches after a first donor's `hold_budget`. The first donor's doesn't until a space event. `hold_limit` still stops every donor |
| §7.1 row 2 | A live Pending item under `x` is joined, not replaced | Already so (`try_emplace`) | | Probation-marked FINAL-in Pending, a mismatched body in `U`, a disclosure: the body shares FINAL-in, and the record and veto stay |
| §8.5 eligible | Active, not contested, no conflict with `O_{k-1}`. Blocking doesn't change it | Already so (`body_eligible`) | | T19's twin case: the higher twin doesn't contribute, and the ID is in `X` |
| §7.1 F4 | Text only | Q34's walk on an active child agrees with §8.5's closure, and no text change is needed | | |
| §1.5 items 5 and 13 | Host only | None | | Daemon: see the retirement map |

## What contract v5.11 changes for the node and tests

By reading. All provisional. No core constant, threshold or wire byte changes.

| Item | Rule | Node code | Oracles | Tests |
|---|---|---|---|---|
| §7.1 ascending order | A frame's IDs are tested in ascending ID order | **New.** `discover_all` takes them as given, and peel order isn't sorted. Sort first. Fetch order changes, so the kept comparison with the old path may need the same sort | Per-frame oracles sort too | Order, at a quota |
| §7.1, §8.6 commitment | The comparison is of `ρ` at the frame's two ends | Reading says it's right: it recomputes once and compares. Twin case not traced | | Bucket twin swap clears |
| §6.4 step 7 | Abstaining after a peel makes no frame | Already so at `02b16de939` | | New case |
| §7.1 two frames | Reply then rescue are separate | Already so | | New case |
| §1.5 item 11, §7.3 | Text only: another donor needs the backoff cleared | None | | Don't pin a refetch from another donor without a clear |
| §1.5 item 13 | Age rule, once per admission, class-blind | Core none. **Host:** relay is an event at admission, so this needs a scheduled pass and a per-body once. Age runs from admission and survives a cut, a rollover and a tip reset | | Daemon: see `docs/V2-TEST-RETIREMENT.md` |
| §8.5 | The 2 s stands | None | | Owed: an attacker cell with the floor on, on a model or scaled simulator |

## What contract v5.10 changes for the node and tests

By reading, against `712c768921`. All provisional. No core constant, threshold or wire byte changes.

| Item | Rule | Node code | Oracles | Tests |
|---|---|---|---|---|
| §§7.1, 8.6 | One frame reads "idle" once, and §§8.5 and 8.6 apply at its end | `discover_all` at `712c768921` is this rule. Check that each peel and each `missing` is one call | Any per-ID discovery oracle takes the frame form | See `docs/V2-TEST-RETIREMENT.md`. The kept comparison's 60 seeds don't reach the difference |
| "Denied a body" row | Wording only | None | None | Don't pin "most denied nodes freeze the rest" for more than one pair |
| §1.5 item 13 | Exclusive relay can't hold a body past `stalled_relay_after` | Core none. Host: not built, and a body's age is the simplest test | None | Daemon: `rel-floodstall` and `rel-burst` again, requiring unrelated transactions on all nodes. Don't pin the 30 s |
| §§0, 13 | N1 is open before the owner | None | None | Don't pin either outcome |

## What contract v5.9 changes for the node and tests

Against `0d3939519f` on `snowstorm/node-impl`, by reading, with the scratch form in `scratch/daemon/q-bound-floor.patch`. One rule is added. `a`, `g`, 24/19, the table, the digest and the bound's values don't change.

| Item | Rule | Node code | Oracles | Tests |
|---|---|---|---|---|
| `contested_min_time`, §§8.5, 8.7, 12 | A bound bit also needs this long since the set's clock first started. 2 s, and zero off. Read at round end. A lift's restart doesn't move it. No effect on a denial bit | `OutpointMark` gains the start time, set once. `advance_conflict_clocks` tests it. **The set's time is its earliest clock's,** where the patch tests each outpoint's own. Count each record's extra bytes under §12. Read `config_` in place of the patch's constant | `set_class_model.h` and `MarkStore::round_end` need Time and the value | Every case that reaches the bound by rounds in under 2 s of simulated time sets it to zero or advances time: chiefly T38 in `contested_tests.cpp`, and check T21, T41 and T45 there and the oracle self-tests. Not yet gone through case by case. Add: no mark before the time with rounds past the bound, a mark at the first round end after it, a lift's restart not moving it, and zero |
| Daemon | No new rule for the host | Remove the scratch patch's constant. `r4-rate9` needs a rerun, with both joins | | |
| Simulator | Can't test this without scaling its ticks. A fast-network attacker is the open question | | | |

## What contract v5.8 changes for the node and tests

Against `f9d43dac78` on `snowstorm/node-impl` and `3b021d931b` on `snowstorm/node-tests`, by reading. One rule changes, and the rest is text. `a`, `g`, 24/19, the table, the digest and K=37's bound don't change. `contested_min_time` isn't in this version: the K=8 cause is unconfirmed, and an instrumented run is under way.

| Item | Rule | Node code | Oracles | Tests |
|---|---|---|---|---|
| Third member, §8.5 | A body directly conflicting any live FINAL-in body, kept or not, is effectively OUT and blocked. A contested body keeps its exception | `node_sets.cpp` conflict step: `blocked` reads only `frozen` or `kept` conflicts, so also test for a conflicting active FINAL-in body. That covers stored-OUT members too | `constraint_model.cpp`: `ok` needs the same test, since `dropped` holds only the pair | `T27_three_way_chain_of_marks...` at `vote_rule_tests.cpp:892`: **the pin becomes 1, not 2,** C stays out of `W` and gains no IN run, and none of A, B and C freezes. Add C reaching FINAL-in before B, which gives 2 |
| Once per pair, §8.5 | `conflict_double_final_in` once per unordered pair. On A-B, C-D, then B-C, all FINAL-in, that's 3 | **The node differs:** `double_final_reported` is per item and skips a pair when both are already flagged, so it emits 2. Emit per pair: for instance, when a body newly reaches FINAL-in or is admitted FINAL-in, once for each conflicting live FINAL-in body, which needs no stored pairs | **The oracle is right:** `double_final_in` lists each pair once | Add the A-B, C-D, B-C case, asserting 3. By reading: neither side has run it |
| Bound, §8.5 | Text: it limits the sequential attack, and isn't raised casually | None | None | None |
| §8.2, §13 | Text: table, floor 30 recorded, sources, the sparse stall | None | None | None |
| Simulator | A trace of N=100 with 5 hostile at floor 30. §5.4's hold. Closure on against off. Host peer replacement. The simulator's own directory isn't touched here | | | |

## What contract v5.7 changes for the node and tests

Against `088a0c9ea8` on `snowstorm/node-impl`, by reading. `a`, `g`, 24/19, the table, the digest and K=37's bound don't change. **The floor and the hold are provisional. Expect the floor to change with the owner's decision on selective reply delay.**

| Item | Rule | Node code | Oracles | Tests |
|---|---|---|---|---|
| Plurality floor, §8.2 | The conflict rule's third branch reads `y+n >= floor`. `conflict_plurality_floor` zero selects `K-floor(K/5)`. A lower nonzero value is raised to `a`, and one above K turns it off | `update_majority` in `node_vote_rules.h`, and passing the Config value in. `default_plurality_floor` is in `evidence.h` | `vote_model.cpp`'s `update_counters`. The review's lock-step models already take a floor | T27, T37 and any case pinning the third branch at floor `a`. Add a case at K=37 with `y+n` of 29 and 30, one above K and one below `a` |
| Hold, §§5.4, 6.9 | Pace only once the run of repeats began at least `repeat_cut_hold` ago, 4 s by default. Zero is v5.6's form | `note_automatic_cut`: keep the time of the run's first cut. A changed `U`, freeze, rollover, tip and empty automatic cut restart it. A requested cut does nothing, and the node's `note_automatic_cut` already sees only automatic cuts | None expected | Tests of pacing need more than 4 s, or set the hold to zero. Add discovery while idle not ending it, and a requested cut neither counting nor ending it |
| Pending, §8.5 | No contributing body, so not blocked. At admission a nonterminal IN run clears and a FINAL-in stands | Check admission applies the closure test | `constraint_scenario.h` | T27: a Pending child of a parent out of `W` |
| Contested chains, §8.5 | `L` per level. The closure rule isn't changed | None | None | T27 can pin 3, 6, 9, 12 at K=37 with `y>=33` |
| Retired child, §6.11 | A hand trace, stated only. No rule changes | None | None | Worth one case, to see whether the trace is right |
| §8.8, §13, §12 | Text only. Q26 is measured. No budget is added | None for this revision. The first-peel optimization is its own work | None | None |
| Simulator | Still needs the fallback at the new floor, a sequential attacker, the hold and chains under flips. The simulator's own directory isn't touched here | | | |

**On a scratch node, not the tree,** the default floor changed nothing in these cells up to 20% silent, and at K=37 with 8 or 9 silent it took a pair from landing to contested at every node in 4 or 5 of 10 seeds (§8.2).

## What contract v5.6.1 changes for the node and tests

Against `bed2f95f91` on `snowstorm/node-impl`, and `5acfad269f` on `snowstorm/node-tests`. One reading in §8.5. `W`, `X`, votes, counters and the table don't change. **Both the node and the model kept the run, so neither is evidence for this reading.** It occurred 79 times in T27's random cases, by the test lane's count.

| Case | Rule | Node code | Oracles | Tests |
|---|---|---|---|---|
| Closure, §8.5 | An item is blocked when its contributing body has a parent TxId with no body in `O_{k-1} ∪ W`, kept or not, whatever its stored preference, contested or not. The nonterminal IN run clears at step 3, and the next step 2 gives none until the parent is back | `node_sets.cpp`: the closure pass only flags kept bodies, and `blocked` needs stored IN or `set_blocked` and skips contested IDs. Check non-kept active bodies against the final `W` too, and don't exempt a contested ID from this | `constraint_model.cpp`: `blocked_by_dependency` is set only from `kept`. Set it for every active non-kept child that violates | T27: pin a stored-OUT child in no set whose parent leaves `W`, a kept member removed at step 3, a child of a stored-OUT parent, and a contested child. `unpinned_in_success`'s comment in `constraint_scenario.h` goes |

## What contract v5.6 changes for the node and tests

Against `bed2f95f91` on `snowstorm/node-impl`. K=37's `a`, `g`, 24/19, bound, `T_r` and the digest don't change. **The floor is the large one, and it's the owner's decision.** The bound and pacing are provisional.

| Item | Rule | Node code | Oracles | Tests |
|---|---|---|---|---|
| Fallback, §8.2 | In a conflict set, after the two majorities: if `y+n>=a`, IN on `y>n`, OUT on `n>y`. The coin is evaluated first, as now | One branch in `update_majority`, `node_vote_rules.h:46` | The same branch in `vote_model.cpp`'s `update_counters` | Add it at K=8 and K=37, and `y=n` no move. Don't pin that no counter moves in the zone |
| Floor, §§1.4, 6.9, 8.1 | `7 <= sample_size`. `D<7` opens no round, responders answer, an open round finishes, marks and clocks stay. The table and digest keep K=3 up | `node.cpp` `validated()`, `limits.cpp:18`, `node_round.cpp:30`, `node_idle.cpp:23,27`. Leave `run_table.cpp`'s domain alone | Any oracle gate on 3. `vote_model.h:46`'s stale comment | See below: 148 of 350 acceptance cases, and `v2_impl_node_tests.cpp`'s 22 uses of `connected_node(3)` |
| Bound, §8.5 | `max(30, L+18)` with `L` at `y=K-floor(K/5)`. 69, 43, 38, 73, 47, 47, 37, 34, 50, 39 at K=7 to 16, 37, 32, 30, 38, 33, 31, 30, 30, 32 at K=17 to 25, and 30 from K=26. Provisional | `default_contested_bound` in `run_table.cpp`: two constants | `set_class_model.h:104` default | `derived_contested_bound_table` in `v2_impl_node_tests.cpp`, drop K=3 to 6 and take these values |
| Pacing, §§5.4, 6.9 | A repeated identical automatic idle cut opens its next round no sooner than `previous start + idle_poll_interval`. A changed `U`, a freeze, a rollover or a tip ends it. Provisional, not run | `node_idle.cpp`, `node_round.cpp`: one root and a flag | `cut_model` if it models round opening | T18. **Simulator: rerun variant B's spread cells before relying on it** |
| Cumulative sizing bank, §6.8 (removed in v5.36) | A host `SizingPolicy` held the normal bank only and couldn't choose a cumulative length. Moot since cumulative catch-up was removed | None | None | None |
| Q26, §12 | The estimate is marked unverified. No budget | None. Don't add one. A benchmark would settle it | None | None |
| §8.5 cases | The T27 three-way case. A relatch past the bound | None expected | `constraint_scenario.h` for the three-way | T27 |
| Simulator | **§13's cells need a rerun with the fallback.** The simulator's own directory isn't touched here | | | |

**Scratch evidence, not a build of the tree.** A standalone build of `bed2f95f91` in `lotus-snowstorm-wt/scratch/v56`, 350 acceptance cases, leaving out T7's 7000 trials and T18's large case. `v2_impl_node_tests.cpp`'s 68 cases didn't run.

| Patch | Result |
|---|---|
| None | 15 fail, from v5.5's fallout the oracle and test lanes haven't taken |
| Fallback only | The same 15, none new |
| Fallback and gate at 7 | **148 more.** `lotus-snowstorm-wt/scratch/v56/s/fgonly` lists them, and most are fixtures with too few nodes, not rule failures. Not triaged |
| Oracle's formula, K=8 pin and `Config{}` pin fixed, no fallback | 7 fail: T21, `T27_counter_cap`, three other T27 cases, T35, `T37_both_sides` |
| The same with the fallback and the new bound in node and oracle | **The same 7, none new, over all 350** |

Pacing has no run. K=3 to 6 are named in 15 lines of the acceptance tests, and T43 and T9's three-node case name K=3, so those need rewriting at K=7 or more. T35 as written has N1 at K=4 and needs a new shape, and v5.5's advice on its last line is moot. Q27's list in `src/CONTRACT-QUESTIONS.md` is answered by this table's floor row.

## What contract v5.5 changes for the node and tests

**Contract v5.6 supersedes this section's bound values,** and the `node_sets.cpp:439` warning is already handled at `bed2f95f91`.

Against `7cb02b243c` on `snowstorm/node-impl`. **Two rules change, both only at small K.** `t_in` changes at K=3, 7 and 8 against v5.4, and the bound's default below K=11. K=37, `a`, `g`, `T_r` and the digest don't change. The rest is text that states what the node already does, as far as reading it shows.

| Item | Rule | Node code | Oracles | Tests |
|---|---|---|---|---|
| `t_in` | **`a` at K of 8 or less, `a+1` from K=9:** 3, 3, 4, 5, 5, 6 at K=3 to 8. Replaces v5.4's `min(K-1, a+1)` | None: `vote_thresholds` is in `evidence.h` | `vote_model.cpp:59` `thresholds`, and the comments at `vote_model.h:46`, `constraint_scenario.h:276` and `self_tests.cpp:1155`. `self_tests.cpp:1150` becomes `thresholds_are(8, 6, 6, 5, 7)`, and K=3 stays at 3 | `evidence_tests.cpp:414` K=8 row becomes `Row{8, 6, 6, 5, 7}`, and K=3 stays. `T35_worked_case_completes_through_other_peers` line 629. The comment at `pooling_tests.cpp:308` |
| T35 | **The worked case completes, and its first batch can lack `x`.** The three other nodes are at K=3, so they shed `x` while N1 lacks it, and `x` freezes in a later batch. That's §8.1's bounded churn. Found by the failing line and reading, not traced | None | None | Line 629 looks across batches. `h.truth(0)` already holds `x` |
| Bound | **`contested_bound` zero selects `max(30, L(K)+17)`,** read at each round end for that round's K. 41, 398, 66, 43, 68, 42, 37, 31 at K=3 to 10, and 30 from K=11 up. Nonzero is explicit. Provisional, for the owner | `Config` default is now 0, and **`node_sets.cpp:439` must change with it, or every set is marked at once.** Define `default_contested_bound`, which `evidence.h` declares, and read it there | `set_class_model.h:104` default | `contested_tests.cpp:62` compares `Config{}.contested_bound` with 30. It should pin `default_contested_bound` at K=32, or set the field |
| §8.5 clarity | Blocking is read when step 2 starts, after every membership event. Step 2 doesn't see its own counter updates. A run is blocked per item, and an ID with no body isn't blocked. `node_sets.cpp:664` already has the per-item reading | None expected. Check the membership events list | `constraint_scenario.h` as v5.4 listed | T27 can pin the overtaking round: K=37, margin 8, overtakes in 9, FINAL-in in 12 |
| Q23 text | §7.3's and §8.5's Q23 readings state behaviour | None | None | Worth a test each, none exists to change |

**Scratch evidence, not a build of the tree.** Build `build-impl` at `7cb02b243c`, with the node's library alone rebuilt with v5.5's formula, 374 cases:

- **Formula only, tests and oracle unchanged:** 16 fail or time out. The 8 that failed before still fail, 6 are new, and `T7_static_reconciliation_7000_fresh_trials` and T18's large case time out at 240 s, as they did before.
- **The same with `vote_model.cpp`'s formula changed too:** T22's four failures, `T27_random_conflict_graphs_at_scale` and `T37_each_threshold` pass, so those were the oracle's K=8 pin. That includes `T22_capture_survives_live_set_change` and `T22_basis_immutable`, which v5.4 listed as needing another body. They can drop that change if the lane hasn't made it.
- **What still fails then:** `T13_derived_thresholds` on its pin at `evidence_tests.cpp:414`. `T35_worked_case_completes_through_other_peers`, above. The six v5.4 already listed: T21, three T27 cases, `T27_counter_cap` and `T37_both_sides`.
- **With the derived bound patched into `node_sets.cpp` as well:** the same failures as the formula alone, and no new one, leaving out the two long cases.

## What contract v5.4 changes for the node and tests

**Contract v5.5 supersedes this section's Q22 row:** `t_in` isn't `min(K-1, a+1)`, K=3 stays at 3, and T35's worked case still completes.

These answer Q15, Q20, Q22, Q23 and Q24 of `src/snowstorm/src/CONTRACT-QUESTIONS.md` at `7cb02b243c` on `snowstorm/node-impl`. **One rule changes, and it changes a value the tests pin at K=3.** K=37, `a`, `g`, `T_r` and the digest don't change.

| Q | Rule | Node code | Oracles | Tests |
|---|---|---|---|---|
| Q22 | **`t_in = min(K-1, a+1)`,** which differs only at K=3 to 6. K=3 goes from 3 to 2 in §8.2's table | None: `vote_thresholds` is in `evidence.h` | `vote_model` `thresholds` | K=3 rows of the threshold checks in `evidence_tests.cpp` and `self_tests.cpp`. T35's worked case and the T9 three-node case |
| Q20 | **The node's reading stands.** A stored-OUT member that isn't kept is blocked, with no IN run and no FINAL-in. `Scenario::is_blocked` is right | None | None | `T27_counter_cap`'s second arm is wrong: three unanimous rounds don't take that member to FINAL-in while it's behind |
| Q24, timing | **The node's reading stands.** Blocking is read after the round's reply-time disclosures, as §7.1 row 2 and §8.5 say | None | `constraint_scenario.h` must apply row 2 before evaluating blocking for step 2 | T27 mixed and large, seed 2723505 |
| Q24, others | Not contract gaps. `T37_both_sides` needs `ItemState` to model blocking. T21 and T22 need another body that stays in `W`, since §5.4's cut discards item state | None | Test lane's | T37, T21, T22 |
| Q23 | **All five readings stand.** §7.3 and §8.5 now say the first four. Refusing `evidence_gate=true` at construction is right for a node that hasn't built §7.7, and T54 then doesn't run | None | None | None |
| Q15 | **Superseded by v5.2.** §7.3 has no `conflicting_body` and names no body, so "a missing name" can't occur. `conflict_outpoints` may name outpoints with no tracked spender, and a mark waits for the body. The entry's text is stale, and the node lane should mark it | None | None | None |

## What contract v5.3.1 changes for the node and tests

**Text only, with no rule changes.** T39 fixes the order when a body is over the count and `H` is also full: count first.

## What contract v5.3 changes for the node and tests

**Pinned rules changed: none in meaning.** The review's v5.2 "build, don't pin yet" items are now settled as below.

| Rule | Change | Node code | Oracles | Tests |
|---|---|---|---|---|
| §1.5 count refusal | Lists only outpoints at the limit. Host sentence, and the core and its checks don't change | Host | None | T39, host case |
| §8.5 bound at one spender | A clock keeps running, and the bound still fires, once an outpoint is down to one spender | `node_sets.cpp` | `constraint_model` | T38 |
| §8.5 restart | **Reverses v5.2's "a lift leaves a running clock alone".** The first lift with a running clock restarts it, once per outpoint per tip, with a third bit. No bound bit is set on an outpoint carrying a denial bit | `node_sets.cpp`, `limits.cpp` | `constraint_model` | T38, T45 |
| §6.11 costs | Restores a sentence v5.1's edit cut. No rule changes | None | None | None |
| §7.7 evidence gate | **Optional, off by default, an owner decision.** `Config.evidence_gate`, `FetchBody.displace`, `gate_fetches`. Building it is optional, and with the flag off nothing may differ | `node_recovery.cpp`, `node_round.cpp` if built; host | None required | T54, only with the flag on |

**Settled from `v6n2`:** N2, N3 and N7 close, with no rule, and §6.11 says what the model shows, including a stall under loss. FINAL-out works in catch-up as it does elsewhere, so the retire step needn't stay switchable. **Owner decisions with no rule here:** a refuser majority vote, and a lone body's mark or clock at refusal (§13).

## What contract v5.2 changes for the node and tests

**The build-and-pin list in the v5.1 delta review is unchanged.** The additions below touch those rules only where shown, and each adds to the rule rather than changing it.

| Rule | Change | Pinned rule touched? | Node code | Tests |
|---|---|---|---|---|
| §7.3 `hold_limit` | The core marks a listed outpoint only with fewer than two tracked spenders | **Marks: yes, additive.** The review listed this as don't-pin. `conflict_outpoints` checks, including nonempty, don't change, since the core applies the test | `node_recovery.cpp` | T38, T39 |
| §1.5 item 11 | `hold_limit` only after validation, else `hold_budget` | No. Host only | Host | T39, host case |
| §8.5 limit | A conflict set with no room for a record is contested with no record | No. The review left this unspecified | `node_sets.cpp`, `limits.cpp` | T38 |
| §8.5 exit 2 | A lift doesn't restart a running clock, and the bound bit can follow | No. The review listed this as don't-pin. No new state | `node_sets.cpp` | T38, T45 |
| §6.11 probe | Sent after the round's polls | **Probe frame: additive order only** | `node_poller.cpp` | T43 |
| §§6.11, 6.12 timers | `mode=2` and REPAIR_REQ keep separate timers | **§6.12's limits: states what was open** | `node_responder.cpp` | T46, T50 |
| §6.8 | The "never returns to probing" sentence is limited to sizing | No | None | Sizing tests |
| §6.11 retained | Every overlay of the tip, at most M records, found by index | No. States §§5.6 and 12 | `node_responder.cpp`, if it scans | T46 |

**Held, with no rule:** FINAL-out during catch-up (keep the retire step switchable), and any claim about catch-up finishing under traffic. The review's N2, N3 and N7 came from a model without the retained-root comparison.

## What contract v5.1 changes for the node and tests

**Rules the v5 review listed as ready, changed here.** Everything else on that list is unchanged, byte for byte where this table doesn't name it.

| Ready rule | Change | Why |
|---|---|---|
| §5.4 selection, condition 3 | Reads "it isn't contested", since marks are by outpoint. A contested body still isn't selected, and stays open | B1 |
| §1.5 item 12 drop steps | Adds a `loser_step_pause` between steps, starting value 1 ms. Additive, host only | M3 |
| §7.3 event field | `conflicting_body` is replaced by `conflict_outpoints`, and `hold_budget` is added | B1, M2: the core can't derive an untracked body's outpoints |
| §6.9 late record | Adds the 82-byte length rule | L1 |
| §6.12 responder | Its interval is `catchup_serve_interval`, now 500 ms | B2 |
| §12 peel | The form is unchanged. Retries get a rate (§6.7), which the review made a condition of this rule | H3 |

**New or changed work.**

| Rule | Sections | Node code | Oracles | Tests |
|---|---|---|---|---|
| Marks by outpoint to the tip, clocks across rollover, FINAL-in and tracking lifts | §§5.5, 7.3, 8.5, 8.7, 11.3, 12 | `node_sets.cpp`, `node_round.cpp`, `limits.cpp` | `constraint_model`, `cut_model` | T27, T38 |
| A contested body activated by disclosure, in both columns | §7.1 row 2 | `node_recovery.cpp` | `set_class_model` | T19 |
| `hold_budget`, `conflict_outpoints`, recovery after `HoldSpaceAvailable` | §§1.5, 7.3 | `node_recovery.cpp`, `node.cpp`; host | `set_class_model` | T10, T31, T39 |
| K follows `D` down at each round start | §8.1 | `node_round.cpp` | `vote_model` | T30 |
| Catch-up: `> K-a` trigger, paced rounds, probe outside K, exit, serve interval | §§6.9, 6.11, 10, 12 | `node_round.cpp`, `node_poller.cpp`, `node_responder.cpp`, `limits.cpp` | `set_class_model`, `vote_model` | T32, T42-T46 |
| Retry rate | §§6.7, 12 | `node_poller.cpp` | Hand count | T12, T53 |

## Test-lane questions answered in v5

These answer `src/snowstorm/test/v2/CONTRACT-QUESTIONS.md` at `5ac464ff5a` on `snowstorm/node-tests`. C1 stays as §6.2 says, and C5 needs no contract text.

| Q | Rule | Sections | Effect |
|---|---|---|---|
| C2 | The test's reading is right. An even split sheds the pair through NO votes. With a common body, `W` becomes that body and it can freeze. With only the pair, nothing can | §13 | T33 is replaced for v5 (retirement map). Its `design_pending` tag can go when that case exists |
| C3 | `s`, first and last K and `a` are u32, and the tag is 21 bytes with no terminator. Both existing generators already do this, so **the digest doesn't change** | §8.3 | None |
| C4 | `stats()` makes no commitment call. `working_root` is the root as last computed, current at each POLL and `Frozen`. Calls at construction are allowed | §§1.6, 10 | T28 stands as read |
| C6 | The test's reading stands. A hash is required only on the named rows, and `not_found`/matched is legal. The `events.h` comment is corrected | §7.3 | `T8_body_result_ignored_hash_fields_do_not_become_contract_errors` stands |
| C7 | The test's reading stands, with `ghost_removals` and `stale_body_outcomes` named as well | §11.5 | None |
| C8 | A node still doesn't count its own preference. The tie coin of §8.2 is the tie-break, and §13 no longer permits this lock | §8.2 | T9 must pass at zero jitter |

## Implementation questions answered in v4.4 and v4.5

These answer Q1 to Q13 of `src/snowstorm/src/CONTRACT-QUESTIONS.md` at `78b6974c1b` on `snowstorm/node-impl`. "Stands" means the implementer's reading is now the rule, and needs no node change.

| Q | Rule | Sections | Node code | Tests |
|---|---|---|---|---|
| 1 | Stands. Only reply kinds 1 to 4 correlate. An unknown kind leaves the slot open and is counted | §6.5 | None | T23: add the case |
| 2 | Stands. A well-formed exclusion list that doesn't decode is terminal, no effects, no penalty | §§6.6, 6.10 | None | T23: pin it |
| 3 | Stands. §5.1 is right and §7.2 is corrected: a probation-marked Pending ID is in `P`, not `Ref` | §7.2 | None | T19 row 5 already covers it |
| 4 | Stands. The limit is 8 whatever `D` is | §§7.2, 12 | None | None |
| 5 | Stands. Field meanings are now stated | §12, `stats.h` | None | None |
| 6 | Stands. A probe above this node's M abstains | §§6.1, 12 | None | T23: pin it |
| 7 | **Changed.** A parent requirement is met by TxId: any one body with that TxId in `O_{k-1} ∪ W` satisfies it | §§3.1, 5.4, 8.5 | `node_sets.cpp`: both parent counts, and §8.5's closure | T18, T27: add a child with two tracked variants. `cut_model` and `constraint_model` require every tracked body and need this rule |
| 8 | **New in v4.5, replacing v4.4's sit-out.** At most one automatic idle cut between round ends. Selection doesn't depend on earlier votes, and a voted-off node re-selects at most once per round until the tip | §5.4 | `node.cpp` `idle_cut_ready`, `next_wakeup`, TimerFired handling; `node_sets.cpp` `perform_cut`; the empty-cut exception and round-end reset | T18: `T18_large_deferred_open_set_with_zero_interval_pins_cuts_per_message` changes, and add the limit's cases. T29 and `cut_model` stay as at v4.3 |
| 9 | Stands. The `set_size` limit is 262112 for every node | §6.1 | None | T23 already covers it |
| 10 | **Changed.** FINAL-in with stored OUT cannot exist: reaching FINAL-in sets stored IN | §8.4 | `node_round.cpp`, the staged FINAL-in step | T27 (seed 2730009), T13. `constraint_scenario.h` and `vote_model` share the old reading and need this rule |
| 11 | Stands. A peel over its claim limit commits nothing | §12 | None | T23: pin it |
| 12 | Stands in effect. A cut is due whenever `W` becomes empty, which removes the difference between §5.3 and §5.4 | §5.4 | None | T18: pin it |
| 13 | **Corrected text.** §13 now separates small populations from the binomial limit | §13 | None | `T33_stated_splits_stop_both_sides_and_the_next_tip_recovers` uses a population of 39, where the majority does freeze. It has to change its population or its expectation |

The acceptance tests are under version control like the rest of the source. No checksum manifest of them is kept, and no check compares them with one.

Existing acceptance sources still target v1 and have not been changed. [The retirement map](docs/V2-TEST-RETIREMENT.md) marks each of the 104 cases kept, adapted, changed or retired, with its node count. Build counts, trial results and link states below are v1 history, and are not evidence for v5.

### Contract changes to the sections below

These apply on top of the unchanged v1 text below:

- **Commitment.** The contract uses the pure `CommitmentFunction` of §1.6 with no tip input, in place of the caller-supplied RootFn.
- **Spec references.** Section numbers in the v1 obligation table refer to the archived v1 span in the parent repository, at `docs/plans/snowstorm-node/archive/snowstorm-core-v1-span.md`.
- **Spec root.** `SNOWSTORM_SPEC_ROOT` must name a tree carrying the marked span, in `docs/lotus/snowstorm-core.md`. A tree whose file has no markers fails closed.

### Acceptance obligations

These replace the v1 obligations when the new tests exist. Prescribed counts carry over unless the retirement map says otherwise, and every count remains a floor. Test authors must differ from both the implementer and the contract author.

| Test | Section | Status against v1 | Required coverage |
|---|---|---|---|
| T1–T5 | §2, §4 | Kept | All v1 workloads unchanged |
| T6 | None (implementation primitive) | Kept | `SetStore` primitive. No normative section requires it; re-map if the implementation stops using logs or pins |
| T7 | §6 | Adapted, two changed | 7,000 fresh poll-and-reply trials, on at least 4 nodes |
| T8 | §§5, 7 | Adapted, two changed, one retired | Consecutive rounds, all removal reasons, body and disconnect ordering, at `D>=3` |
| T9 | §§6.7, 7.1 | Two changed | 5/20/100 nodes; a 3-node case moves to at least 4 because `D<3` idles |
| T10 | §§7.1–7.4 | Adapted, one changed, one retired | Fake and real mixtures, probation, policy refusal, stale tokens |
| T11 | §6.1 | Adapted | 100,000 malformed inputs per message kind, goldens and every truncation |
| T12 | §12 | Adapted, three changed, three retired | Every limit, soak and fixed floors. Failure-table exhaustion by one peer is now an attack that stops at a per-tip quota |
| T13 | §8 | Adapted, four changed, six retired | Exact threshold and run vectors, votes and freeze predicate |
| T14 | §1, §9 | Unchanged guard | Test and oracle boundary checks |
| T15 | §9 | Adapted | Byte-identical transcripts in one process and across two |
| T16 | §6.9 | Adapted, one changed, two retired | Loss, RTT jumps and captured deadlines |
| T17–T28 | §§1.6, 5–8, 11, 12 | New | Listed in the retirement map, including ordinary arrival, cuts, recovery, frozen history, abstentions, captured references, hostile input, async validation, transitions, sizing, constraints and commitment deltas |
| T29–T36 | §§5.4, 5.7, 6.4, 7, 8.1, 11, 12, 13 | New | Staggered and idle arrival, peer churn during a run, Pending with no donors, prefix selection and isolation, host-refused variant, aggregate budget, failure-mark attack, reorg and journal order |

T17, T18, T19, T21, T22, T25 and T27 each name an independent oracle in the map, in addition to the existing ones.

## Contract v1 provenance (historical)

This directory contains the public contract, independent test oracles, deterministic host and acceptance suite for the new reconciliation core. Contract authoring does not implement the library. The implementation must be written by a different agent after the complete artifact review and freeze gate.

The authoritative specification is the uniquely marked section of the parent repository's `docs/lotus-v2/snowstorm.md`. Its marker-inclusive SHA256 for this user-authorized live-support correction is `a8bf64af0022f6f840c56160d55755c7b6b974cb44445f3c097dd1001cc1a238`. The suspension correction marker hash `71294dfcac0fad07ecc9fd0177ab9ad7b77e9c50d144333d75bd2e7bd947192c` remains historical provenance. The original frozen marker hash `1adfb6b9859ac6cd580aa968a98aae0773654023e0456ccbbc44e387fabc4927` is retained as historical provenance. The intermediate artifact-review clarification hash `1a503dc8f606e97c82ee1a70d2a59c45ec382983a575f6caa5b0ea7407073cd6` remains preserved in the review history; the subsequent reviewed delta qualifies mandatory full acceptance auditing versus explicit simulator observation and defines transport-hook scope. The earlier preauthoring proposal hash `7ff645de6a46d3ffb0246c56c161da83315ab35aa0af0f4e1625faeb216d1cd6` remains historical approval provenance; the independent artifact review approved the precise prefreeze clarification delta before this replacement. Do not copy that specification into this submodule. Historical miniblock, geometric-decimation, SnapBlock and previous simulator results are not evidence for this core.

The original frozen source commit `becda82213b59cf11527bcd4a2f38c871fb2cc05` and manifest `f4c5b1786d968320a44d70e00006e28797c02994b0bb7f510f48fcea84751e24` remain immutable historical evidence. A concrete suspension/awaiting-admission overlap defect required this explicitly authorized separate correction: an already host-admitted body awaiting its notification must retain its token/hash/generation, reserved capacity and existing eligible Pending/Lambda when speculative work is suspended. The independent host now preserves that state, and an added six-subcase T12 regression covers callback and tip endings under three failure outcomes. All 102 original cases, counts and limits remain; no production implementation or public signature is changed by the correction. Revision validation and the new manifest/commit trust anchor are recorded separately; this does not retroactively validate the original contradiction or permit silently changing frozen files to fit an implementation.

The subsequent suspension correction source `bc1107c390af91c790c51de566ce540f9219d0ea` remains immutable history. A further demonstrated defect required unbounded per-height positive-decode identity history despite bounded live-state limits. The user explicitly authorized replacing that rule with the union of live in-flight fetches, awaiting records and actual decoded-plus entries in open sessions, subject to the existing membership and failure filters. The harness removes its global historical set and distinguishes actual per-session decoded provenance from own-removal and copied assumptions. Done-only live fetches now supply Pending without a historical eligibility gate. All 103 preceding cases and prescribed counts remain unchanged; a separate paired-history regression tests the correction. No public signature, resource cap or production implementation is changed. This is an explicit new correction, not a retrospective claim that the previous frozen bytes already specified this rule.

## Ownership and implementation boundary

- `include/snowstorm/`: declarations and plain data types. No library function bodies beyond trivial plain-struct accessors. Every declaration cites the normative section it serves.
- `test/oracle/`: slow independent arithmetic, schedule, cell and operation-log models. These files must not include production public headers or implementation files. Their self-tests have hand-derived vectors and run before a library exists.
- `test/harness/`: reusable deterministic host owning real `SnowstormNode` instances. It supplies bytes, validated host outcomes, explicit time and public values. Ground truth stays here and in acceptance assertions, never inside a node.
- `test/acceptance/`: the `snowstorm_acceptance` Boost suite. It exercises the public contract, independent oracles and actual host model; it is not another protocol implementation.
- `test/CMakeLists.txt` and check scripts: protected registration, inventory, separation and cross-process checks.
- Future `src/`, `fuzz/`, `bench/` and `sim/`: implementation-stage work. No stub library may be introduced to make a preimplementation link succeed.

The core has one serialized owner. It cannot call IO, infer real time, inspect harness ground truth or identify adversaries through test labels. The caller-supplied RootFn is a pure canonical calculation only. Hot field/decode/peel/sketch-update methods must be implementable with preallocated workspace/output and no fresh heap allocation; allocating a value copy from `stats()` is outside those hot paths.

## Changes to the tests

The acceptance tests, oracles and harness are under version control like the rest of the source, and their history is the record of what changed. No checksum manifest of them is kept.

Nobody, including the contract author, may change a test to make an implementation pass. A demonstrated contract defect stops dependent work and is reported with evidence. Do not weaken a test or lower a trial count as an implementation workaround.

Use explicit `SNOWSTORM_SPEC_ROOT` for portable builds; Git-derived superproject/root discovery is a fallback. Scratch output of the checks belongs only under the parent worktree's ignored `.scratch/` directory.

## Acceptance obligations (v1, historical)

All tests retain their complete prescribed counts. Smoke runs are useful diagnostics but never acceptance evidence. Each randomized trial records a reproducible seed; fresh trials use distinct derived seeds. Failure output identifies the relevant trial, peer/session and observation.

| Test | Normative coverage | Required workload |
|---|---|---|
| T1 | §2 | Million multiply pairs, million inverses, million distinct pair solves, million trace-one rejections and million trace-zero roots; random batch inverse including size one; zero solve. |
| T2 | §4.1 | Exhaustive small 0/1/2-item sign/reference combinations; 100,000 each of 3/4/5-item random cells; million uniform random-cell postcondition checks. |
| T3 | §4.2 | 10,000 items over symbol positions 0–255; million items for frequencies at 1,2,4,8,16,64,256 within four standard deviations; independent exact integer schedule. |
| T4 | §4.3 | 10,000 random update sequences and random-range direct encodings. |
| T5 | §4.4 | Signed differences 0,1,2,3,10,100,1000,2000; 10,000 arbitrary residuals; grouped source-cell proof; operation bound 64*(difference+1)*symbols; constructive contradiction cycle. |
| T6 | §3/§5 | Interleaved logs, many pinned snapshots, release/expiry, rekey/reset, exact body-versus-ID collision semantics and every local boundary. |
| T7 | §5/§6 | 1,000 fresh trials each for differences 0,1,2,3,10,100,1000; 7,000 total; initial differences at most two require exactly one exchange. |
| T8 | §5/§6 | Ten consecutive changing-pool sessions with 0–5 changes per side before/during/between sessions; all eight removal reasons; callback-gap and no-double-update regressions. |
| T9 | §6/§7 | 5/20/100 nodes, 100 fully connected with rare repolls; invariant after every call; no-redecode and negative-assumption three-node cases. |
| T10 | §1/§3/§6/§7 | Real wire fake/real mixture; multiple failed donors, probation, wrong binding, local policy refusal, honest fallback after more than eight failures, stale callbacks and conservative rejection collision. |
| T11 | §4/§6 | 100,000 malformed/oversized/truncated inputs per wire message type; garbage/inconsistent cells, duplicates/reordering/unknown sessions, concurrent honest progress and exact terminal statuses. |
| T12 | §5/§6/§10 | Every allocation/cap boundary; honest headroom below 50%; 50-height 20-node soak with last-ten mean at most 1.1 times first-ten; 100-peer fixed-floor/complete-global-accounting check. |
| T13 | §8 | Exact 19/26/35/12 constants; six independently hand-computed finite values within 1e-9; full evidence/abstention/root-change/freeze semantics; support tails, small-population exhaustive checks and extreme valid epsilon. |
| T14 | §1/§9 | No core/API includes from tests, simulator, fuzz, benchmarks or archives; harness only passes public values and bytes. |
| T15 | §1/§9 | Complete byte-identical message/action transcripts twice in one process and across two independently launched processes. |
| T16 | §6/§8 | Two- and five-node 10%-loss runs; every captured wave deadline; underestimated RTT 1→3ms and larger jumps under zero/10% loss; late data without false vote freshness; expiry/resource recovery. |

Every actual Done is checked against its captured responder raw snapshot. Every honest RootMatched is checked against captured candidate ground truth and has no decode/continuation. The latter must never be called a raw-set proof. Honest excluded-extra and malicious root-echo fixtures enforce that distinction. Quiescent agreement and body validity are checked externally; the core never receives a ground-truth stopping condition.

The separately labelled same-session negative-to-positive adversarial trace establishes reachability and required malformed-session termination. It does not distinguish a correct peeler with a stale internal session minus entry when that model is immediately released. The implementation gate must independently inspect the postcommit Node reference transition and demonstrate that omitting minus erasure is caught by the postcommit reference invariant before cleanup. Passing the public trace alone is not that mutation proof.

A Two decode's audit preserves the original pair cell and membership bits. It is not checked as two fictitious singleton decodes. Per-call diagnostics include transient sessions closed before `stats()` and are bounded without silent truncation. Memory observations include retained capacities, padding, pins, Pending, donors, probation, unavailable/local-refused records, Actions and diagnostics; moving a peer-keyed map to a global owner does not exclude it from the node total.

## Build and evidence gates

The commands and gates below remain the procedure. Their recorded results are v1 history.

`ENABLE_SNOWSTORM` defaults OFF. OFF configuration/build must add no Snowstorm targets, sources, dependencies or flags; compare with the saved prechange baseline. An identical binary is not claimed without reproducible-build evidence.

The registered ON targets are `snowstorm-oracle-self-tests`, `snowstorm-acceptance-objects`, `test-snowstorm` and `check-snowstorm`. The last includes acceptance, oracle and guard/process checks.

With ON, build the oracle-only executable and the acceptance object target explicitly. All acceptance translation units must compile against the declarations. Before implementation, attempting to link `test-snowstorm` must fail for absent Snowstorm library definitions; a compiler error, missing third-party dependency or stub-produced success is not the expected proof. After implementation, real linking and the complete suite must pass.

Independent artifact review precedes freeze and implementation. It recomputes hashes, runs oracle self-tests, compiles acceptance sources, checks the expected link failure, tests freeze tampering/extra-file detection with exact restoration, verifies OFF preservation and inspects every normative statement against a meaningful test. Passing the earlier proposal review alone does not pass this artifact gate.

The independent OFF proof configured and built lotusd, lotus-cli and test_bitcoin successfully. Its 663 target source/dependency/compile/link projections and 961 compile-command entries matched the prechange baseline. The check-bitcoin dependency ordering changed but its multiset did not; that canonicalization is recorded rather than mistaken for new graph edges. Evidence is under the parent `.scratch/orchestration/baseline-off/contract-off-*`. This establishes OFF graph/build preservation, not identical binaries.

The ON configuration and oracle-only CMake build passed. The resulting independent oracle executable passed 66,493 checks; the direct include-boundary guard passed. All fifteen acceptance/harness translation units compiled through the configured CMake/Ninja target graph. After the targeted artifact-review repairs, linking failed for exactly 83 absent `snowstorm::` symbols, with no unrelated undefined dependency; no stub implementation was supplied. These are preimplementation compilation checks, not acceptance behavioral results. Evidence is under the parent `.scratch/orchestration/contract-on/`. The repaired aggregate build and repeated oracle check passed; `repair-r1-*` retains the intermediate proof and `final-r2-*` records the transport/source-provenance repair checkpoint, and `body-r3-*` records the bounded body-service/physical-outcome extension and `body-r4-*` records the final exactly-once admission-notification repair. Final independent review and freeze checks remain required.

Root coordinates build commands, logs, exit status, source dirty state and binary/config hashes. Do not compile while another owner is editing its source. Long runs require bounded timeout, heartbeat and a recorded PID; empty successful output is not evidence. Exact commands and resulting source/parent hashes are recorded in the parent `.scratch/orchestration/` handoff, not invented here before execution.

## Scientific and integration limits

The finite T=25 threshold calibration is not an unlimited-height error guarantee, and completion-selected/reused evidence is not an unconditional fresh hypergeometric sample. Root votes do not authenticate transaction bodies. A finite sketch is not an injective proof for arbitrary sets. Short-ID collision buckets do not ensure complete body dissemination. Conservative rejection may suppress a later valid colliding body, which must produce an explicit diagnostic. Host-local policy refusal is not peer fraud and must not bypass normal admission.

These limitations must remain visible in simulator and paper results. Main evaluation uses 600 nodes/500 peers, with the full 200/32 small-network check, 50 trials and ten heights for every required scenario. R11/R12 are explicitly fresh-seed replication cohorts under mandatory Pending, not pooling ablations; R14 has both adversary variants. No old simulator measurement establishes new behavior.

The reusable host defaults to full per-call acceptance observation. Its explicit simulation observation mode omits automatic diagnostic copies and deep invariant replay, while retaining the same actual core calls, returned Actions and independent host truth; it is not continuous correctness evidence. Supplemental same-seed fixtures compare complete actual transcripts and truth across both modes.

Transport policy callbacks receive endpoint identities, bytes and explicit delivery-ready time. Policy-enabled scripted replies wait for their service-ready event before reserving link serialization, then apply the returned network delay or drop. The absent-policy path retains its existing seeded draw order. `Traffic.sent` and `Traffic.bytes` count actual Node Send actions; reverse scripted WireReply deliveries also affect delivered/dropped counters but are not included in those sent/byte counters. These counters alone are not total bidirectional wire accounting. A simulator requiring full link totals must instrument both directions through the transport policy and separately define transaction-body traffic and BodyRule service-delay costs.

The optional body-service policy models bounded request and service-ready response packets through the same directed transport queues, jitter and loss as reconciliation. It looks up donor availability only after request arrival, charges the declared modeled framing/body bytes, and delivers exactly one terminal token result: a response strictly before its captured deadline, or timeout at the deadline. Late, disconnected and stale packets retain physical arrival accounting without creating a second result or admission. The host operational payload cap is 16MiB per phase; this is not a native transaction limit or native codec claim. The legacy reliable BodyRule path is preserved for default acceptance fixtures and cannot substitute for the main campaign network costs.

Delivery observers report actual event time, separate scheduled arrival, endpoint generations, traffic class, token identity, physical bytes and application disposition. They retain no unlimited history and cannot mutate or reenter the host. Policy callbacks own service decisions; read-only observers never install BodyRules. Body operations retain only finite scheduled phase references, release them after draining, and do not accumulate completed-token tombstones. Replacing either policy while body phases remain active is rejected. Supplemental fixtures cover phase loss, deadline ties, late arrivals, ownership cancellation, shared queues, physical accounting, boundary validation, observer noninterference and full/light equivalence; these additions do not reduce any prescribed workload.

Later integration must use the new core, actual peer messages, actual host admission/removal, tip/reorg hooks and isolated real nodes. Compilation, this in-memory host or legacy Snowstorm paths cannot substitute for that proof. Runtime/build defaults remain OFF and ordinary validation/block fallback remain intact.
