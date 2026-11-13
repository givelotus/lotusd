# Contract questions from the v2 test lane

Each entry names the section, the reading the tests take and where the reading is pinned. The tests take the most conservative reading and avoid pinning ambiguous behaviour where they can. Written against contract v4.1, and checked against v4.3 (span `91ad2e58…1c95`), which changes the default `sample_size` and no other rule. The readings were then judged again from the contract when a first node failed cases; no reading here was changed to suit that node. Reviewed again for contract v5 (daemon `35de4f007f`, span `66ac5626…b651`); that pass is at the top.

## Contract v5: readings taken and items held

The answers to C2, C3, C4, C6, C7 and C8 in `CONTRACT.md` are in force, and those entries below are history. C1 and C5 stand as they were.

**Not required, by the v5.3 delta's definite list.** Evidence only: catch-up converging under traffic or loss, a recovered node rejoining past the bound including case A, and any §13 figure. Owner decisions: §7.7 with the flag on, a refuser majority vote, a lone body's mark or clock at refusal, and a second lineage or batch-only match for a node that froze the loser. `T38_hold_limit_marks_a_lone_tracked_body_until_the_tip` and `T38_a_mark_on_an_untracked_outpoint_applies_when_the_body_arrives` are tagged `@design_pending` for the lone body. Restart case B stays pinned, as the delta lists it, and asserts nothing about the lone body before its lift.

**Readings taken from contract v5.1.**

- **§6.7: the first retry.** With no earlier retry, the first `apply` is read as eligible. Tests that need a retry to have run advance `rescue_interval` and fire a timer, so they accept either reading.
- **§6.7: counting attempts.** `Stats` has no attempt count. T53 counts falls in `retained_reply_cells`, which a full decode causes, so a retry that decodes nothing isn't seen. `rescues_deferred` is checked only to be nonzero.
- **§8.5 at `max_indexed_inputs`.** The limit counts outpoint records, each a mark, a clock or both (§12). T38 pins the exact drop count on a run with no clock, since a clock's limit behaviour isn't pinned.
- **§7.1 row 2, idle column.** A contested body's disclosure makes no cut due. Whether it counts in `idle_disclosures` isn't stated, and isn't pinned.
- **§8.5 and `contested_sets`.** Marks are by outpoint, so what this counter counts isn't stated. Tests check it only for zero before a bound and nonzero after. Behaviour is checked through the flags and the root.
- **§6.11 T42's 35% share.** Read as sampled slots at K=37, D=100: the trigger needs more than 14 of the 37 slots, so the case counts its own draw and expects entry on that round.
- **§8.5 and §10: `blocked_by_conflict` on a contested member.** §8.5 says a contested body isn't blocked by the conflict step, so T38's contested-member case expects the flag clear. It's the only T38 case that pins the flag.
- **§8.1: K below 8 under loss.** The text says K below 8 tolerates no fault, so T16's lossy arm runs at K=8 and its lossless arms at K=3 and 4. The lossy arm asserts exact sets and no exclusions, and a node may have frozen them by then.
- **§8.5: a body in a larger set with a clock on another outpoint down to one spender.** "A set of one" is read per outpoint: past the bound, that outpoint is marked, if the body isn't frozen or FINAL-in. No test reaches this combination.
- **§8.5: the frozen spender at the bound.** The oracle treats a frozen spender as a member, so its set takes no bound bit.
- **T39's order.** §1.5 doesn't state count before `H`. The delta asks for count first, and the coordinator confirmed that as intended. Only the core's half is reachable here: it marks what the list names.
- **T54's "identical".** Read as the review reads it: the same outcomes as the flag-off oracle, `displace` false and `gate_fetches` 0, since no build without the field exists.

**From contract v5.5.**

- **T37's exact half.** The even arm is removed, since the review's F1 changes what the conflict rule does there in v5.6. T38's `EvenPair` still answers K/2 on each member, as a way to hold a pair still until the bound, and will need other votes when F1 lands.
- **K below 7.** The owner set K>=7, and v5.6 makes lower K invalid. No new case pins behaviour there. T35 and T37's exact-half case moved to K>=7. The rest, which v5.5 still allows, are listed in the report for moving or retiring when the floor lands, and `SNOWSTORM_TEST_REPORT_K=1` prints each case's lowest K.
- **`constraint_scenario.h`'s bound.** The scenarios run at K=8, so their marks use §8.5's 42. `set_class_model` has no K, so it keeps the 30 of K=11 and up, and a caller at lower K sets it.
- **A kept member removed by closure.** §8.5's "activating either constraint clears the blocked item's nonterminal IN run" is read to include a stored-OUT member kept by the conflict step and then removed by dependency closure at step 3.

**Not reachable from the core's public API.** §1.5 item 12 with `loser_step_pause`, and §1.5's one-shot, per-donor, script-budget and `H` limits, are host behaviour. T39's host arms and T40 need the daemon boundary. T53's time per attempt at M=65536 is a measurement and has no case.

**Readings the tests take.**

- **§8.5 "eligible" in the one-body-per-bucket rule.** Read as active, not contested, and with no direct conflict with `O`.
- **§5.1 against §8.5 on a frozen member.** §5.1 builds conflict sets from non-frozen bodies, and §8.5 speaks of a set with a frozen member. Immunity with a frozen member isn't pinned. T38 pins immunity with a FINAL-in member.
- **§5.4 and `CutReport.deferred`.** Whether it counts an active-OUT body is unstated. The audit and T18 accept both counts. `selected` excludes it.
- **§5.4: a child of an active-OUT parent.** Rule 2 needs a body "already selected", and an active-OUT body wasn't selected, so the child stays in `U`. `T18_conflicts_deferred_children_and_parent_chains` pins this.
- **§6.1 `REPAIR_REPLY.range_count`.** The table has no limit for a reply's count. The oracle doesn't judge 0 or above 16, and a reply's count differing from the request's is left unpinned.
- **§6.12: a request inside `catchup_serve_interval`.** What it draws is unstated. T51 pins only that no `REPAIR_REPLY` comes back.
- **§8.5: a stored-OUT member once another member is retired.** It isn't a candidate, so it is "every other member" and so blocked. Read literally, it can't gain IN confidence until its counters put it stored IN. T27 pins only the end state.
- **§10 and `Stats`.** `Stats` doesn't report contested or adopted bodies per body, so when `contested_sets` is nonzero or a bucket holds two bodies, the audit checks §8.5's invariants, not an exact `W`. Hand cases check the exact `W` in those states.
- **§10: `blocked_by_conflict` for a stored-OUT member.** Settled by v5.5's `stats.h`: the flags say why a body, stored IN or OUT, is blocked. T27 compares them for every active body.
- **`contested_sets`, `held_bodies` and `hold_backoffs`.** Read as gauges or running counts: tests check 0, 1 and at least 1 in states where either reading gives the same value.
- **§6.9 and §11.5: a late reply and `stale_replies`.** One matching the late record counts in `late_replies`. T13 and T21 accept it in either counter, and T52 pins `late_replies`.
- **§5.7 at K=3.** `t_in` needs all three peers, and the table's "majority moves C IN" assumes the holders keep C. With N1 lacking it, the holders can shed C and AB can freeze first, which is the section's last paragraph. `T17_worked_case_end_state_on_four_live_nodes` accepts both.
- **§6.12: a refused repair request's reply.** The contract doesn't say whether it gets REPLY_ABSTAIN or nothing. The audit accepts an abstention echoing the request's header.

**Gaps in this lane.** T12's peel obligation "by operation count" has no public counter, so it is untested here: `T23_overcapacity_*` pin the limit and nothing committed above it. T39's host limits, T40 and T41's depth limit need a real mempool and belong to the daemon boundary, on both `-parallelmempool` settings.


## Most likely to matter

**C1. §6.2: "non-minimal" exclusion encodings.** The coordinator asked that non-minimal variants be rejected. §6.2 says: "A sender uses the shortest encoding, with ties to the lowest value. A receiver does not reject a longer valid one." Two things share the name:
- A noncanonical CompactSize, in any count or rank value, is malformed by §6.1. The tests reject it.
- A valid encoding longer than the shortest, such as raw where a rank list is smaller, is forbidden to a sender and required of a receiver. The tests accept it at the receiver, with identical votes, and the host audit fails a node that sends one.

This is the case the porting ledger's "802 vs 126 bytes" describes. If it should be rejected, §6.2 must change first, and `T22_exclusion_shapes_every_valid_encoding_votes_alike_at_a_node` changes with it.

**C2. §13 and T33: the even split with a common body.** The map says no side freezes. By §§6.6 and 8.2, about 49% YES makes nodes shed the variant through NO votes, so W becomes {c} everywhere, and {c} can freeze. §13's table assumes a stable root. The T33 cases use no common body, so shedding empties W and §8.7 cannot freeze. This may be a real gap in the "stops everyone" claim. T33 is tagged `design_pending`.

**C3. §8.3 canonical bytes.** The widths of `s`, of first and last K and of `a` are unstated. The second generator reads them all as u32, and the tag has no terminator. The table digest depends on this.

**C4. §1.6 against §10.** The commitment may be called only inside `apply`, yet `stats().working_root` must report a root and coalescing may be lazy. The host compares roots at each POLL and `Frozen`, not at every `stats()`. `T28_commitment_called_only_inside_apply_on_the_owner_thread` also requires that `stats()` makes no call, and tolerates calls during construction.

**C5. T28: no production commitment in the core.** T28 runs conformance against the harness `TestCommitment` and checks the node's call discipline. `commitment_conformance` needs moving to a header before a host can reuse it.

**C6. §7.3 and `events.h`.** The `body_tx_hash` comment says "Required with BodyBinding::matched", but §7.3's table requires a hash only on the admitted, invalid/matched and refused rows. Reading: not_found/matched with no hash is legal and is handled as not_found. `T8_body_result_ignored_hash_fields_do_not_become_contract_errors` pins this.

**C7. §11.5 counters.** "Ignored, counted" names no counter. Reading: stale journal inputs increment `stale_journal_events`, replies with no slot increment `stale_replies`, duplicates increment `duplicate_replies`, and incompatible peers increment `unknown_peer_messages`. Several cases pin these exactly.

**C8. §8.2: an exact even split at K=D with synchronised rounds never settles.** A node has no vote of its own, so at 20 nodes and K=19 an item held IN by exactly 10 gives each IN node 9 IN and 10 OUT, and each OUT node 10 IN and 9 OUT. Everyone counts the other side's majority, the counters tie and then pass, and the two groups swap every other round with no success on either side. No item reaches FINAL and no root run forms. Seen with a node in `T9_full_mesh_5_20_100_nodes_with_always_on_pooling`: counters reached 1005 and 1004 after 2 simulated seconds, with the two groups still 10 and 10. It takes identical link delays, so 100 microseconds of jitter ends it. §13 already says a roughly even split stops freezing for the tip, so the tests treat this as permitted and T9 now uses jitter. The contract author may want to state whether counting a node's own preference, or any tie-break, is intended here.

## Sets, cuts and discovery

- **§5.4 and §3.1.** Variant open bodies share a TxId. A child's "every in-tip parent", read literally, defers the child if one variant is deferred. The oracle is literal and the tests avoid the case.
- **§5.3 against §5.4.** §5.3 says a removal emptying W makes a cut due, while §5.4 requires active or retired bodies to be present. They differ when nothing is left tracked. Not pinned.
- **§5.4 and §7.1 row 1 while idle.** "Discovery runs while idle" makes a cut due, but row 1's idle column says no effect. Not pinned.
- **§7.1 row 7 idle against §7.2.** The record created while idle is read as `recovery_epoch` 0. Not pinned at nodes.
- **§7.1 row 7, "possibly fetch".** Reading: fetch from a new donor not marked unavailable, and never refetch an unavailable (peer, ID). Fetch counts of 1 in T10 and `T23_discovery_row_precedence` depend on this.
- **§7.1 row 7 with a record in `final_in_waiting`.** A late claim registers a donor, and the retry comes at round end (§7.5). Only one fetch by the end of that round is asserted.
- **§7.3 against §7.4 while suspended.** A disconnect or `not_found` retry of a known alternate counts as a new fetch, so none starts. `T12_suspension` pins this.
- **§7.3 and §12.** v1 cancelled in-flight unadmitted records at suspension. v4.1 says only that new claims and fetches stop. Pinned only as: the outcome is delivered once and no new fetch starts.
- **§7.3 against v1 asserts on marks.** v1 asserted no probation after success, and that independent admission clears `local_rejected`. §7.3 says marks last to tip reset. The tests assert the mark stays, and for `local_rejected` only that the body enters U and row 2 activates it.
- **§7.4 against §5.7's table.** Votes collected while Pending transfer on admission, so C can enter W in the admission call rather than a later row. The live T17 case accepts either.
- **§7.5.** `max_final_in_retries=0` does not say whether abandonment follows at once. Not tested.
- **§8.5.** A FINAL-in pair where one conflicts with O: read literally, keep neither and emit once. The oracle applies this across all stored-IN FINAL-in active bodies.
- **§10 `idle_disclosures`.** Read as counting any §7.1 discovery while idle (rows 2, 5 and 8), with `auto_cut` on or off. T18 and T29 pin this. It is the least certain reading here.
- **§11.2.** "A repeat while set has no further effect" is read as `journal_overflows` not incrementing on the repeat.
- **§1.4 and §11.5.** Whether an ignored stale event sets `ApiError::stale_event` or `ok`. Not pinned beyond "not `host_contract_error`".

## Constraints and voting (§8.5, T27)

- **§8.5 and §8.3: a blocked item's counters.** Read as: majority counters keep moving while blocked, since §8.2 is unconditional, and only the IN run and FINAL are blocked. Pinned in the T27 scenario model.
- **§8.5: "blocked" for a stored-OUT body.** A stored-OUT body gaining IN confidence against a FINAL-in conflict, or with a parent outside W: "effectively OUT" and the blocked set cover only stored IN. `T27_double_final_in_anomaly_keeps_neither_and_emits_once` relies on a stored-OUT body with no FINAL-in yet and no parent issue accumulating an IN run.
- **§8.5: an IN success on a blocked item with an OUT run.** Whether it ends the OUT run. Not pinned.
- **§8.5: several FINAL-in pairs, or a third body conflicting with a pair.** Not pinned, so scenarios stop there.
- **§7.5 against §11.2.** §7.5 names a "resync showing its body absent" exit for `final_in_waiting`, while §11.2 mentions only `awaiting_admission`. The test uses `awaiting_admission`.
- **§7.5: a refusing donor.** Whether it stays usable for retries after a refusal. Not pinned.
- **§§6.2 and 6.6: `basis_check` mismatch.** Whether §7.1 applies to `missing`. Read as terminal with no effect, but no test asserts the absence of the fetch.
- **§5.4 against §5.3.** "Conflict with O_{k-1}" is read as including a removed frozen body, because membership is unchanged. T20 pins this.

## Wire, replies and sizing

- **§6.5 against `peek_correlation`.** Whether a version-3 frame of at least 82 bytes with an unknown kind is counted or reported. §6.5 says "any other non-POLL frame", while the peek returns a value only for known kinds. Only the parse failure is asserted.
- **§6.7 and §6.5 against the map's `T11_inconsistent_raw_cells` row.** The map says terminal slot and no vote. §6.7 says only that a contradiction discards the attempt, and `TerminalCause` has no contradiction value. Asserted: the slot is not `unanswered`, no votes apply, `peel_contradictions` rises, and there is no fetch or report.
- **§§6.1, 6.7 and 12.** Which local limits apply to a reply's exclusion count or `set_size` at small M. At M=1, a `set_size` above M must be legal or the 2M+P peel boundary is unreachable, so it is allowed.
- **§6.4 step 4.** The contract does not list local limits for a poll. A poll with `set_size` above M might draw `resource_limited`, so claim polls keep it at or below M.
- **§6.8 `FallbackInput.residual_cells`.** Whether the list includes index 0. `zero_residuals` is defined only at nonzero indices. 7 or 8 entries are accepted for an 8-cell poll.
- **§6.8 and the T26 review item.** The built-in policy has no public factory, and a truly all-empty residual decodes completely, so it never reaches a fallback. The reachable extremes are indices 1..7 all empty or all nonempty with a stalled cell 0.
- **§6.8 `next_poll` clamping.** No rule covers a policy returning `{prefix,0}` or `{probe,n!=0}`. A valid frame with at least one cell is required.
- **Map T7 row against §5.4.** "Before the first freeze, each difference is outside W everywhere" cannot hold, because a holder's cut selects its own difference IN. Reading: non-holders never have it in W before their first freeze, and the holder's first batch excludes it.
- **Map T7 row against §6.8.** "One poll and reply for delta<=2 within the prefix bound" conflicts with an open sizing policy. Reading: exactly one reply per poll, with no pin on its kind.

## Limits and budget

- **§12: marks past Q.** The table caps marks per connection at Q, but outstanding records can still fail after that. The tests keep one failure outstanding per donor.
- **§12: a peel above its claim limit.** Whether a partial decode may commit before stopping. Bounds only are asserted.
- **§12: `state_bytes` and allocation.** A peer not in a slot is read as holding at most 1024 bytes. `total_requested_bytes` not growing on an abstention path is a reading of "no allocation", and a lazily reserved vector would fail it.
- **§12: the slot-table share.** v4.2 counts the slot table, but §12 and `DECISIONS.md` name no resource for it, and `resource` names are unspecified. Asserted: at least two per-ID resources grow, and some `maximum_records` equals `max_cached_cells`.
- **§12: mid-extension abstention.** The post-abstention balance is asserted to equal `reply_cell_room` exactly for a fresh connection holding exactly C, from "a balance stops at zero" plus the full refund.
- **§12: budget.** "A new connection starts at C" with an explicit `peer_burst_units` below C is undefined. The tests avoid it.

## Notes for whoever reviews this

- The map asks for the several-holders change to `T12_fifty` to be recorded before freeze. It is recorded only in the test comment, because `docs/` is off limits to this lane.
- CONTRACT-v1 `check_frozen` already fails by design. Registering v2 in `test/CMakeLists.txt` changes that frozen file, as the brief instructed.

**From contract v5.6.1.**

- **Closure for an unkept child.** `blocked_by_dependency` is set for a child whose parent is outside the prefix and W, whichever other flag it has, so an unkept stored-OUT member can carry both flags. The contract says "every active non-kept child that violates". The node agrees on every graph T27 ran.
- **A Pending child.** §8.5 now says it runs until admission, a nonterminal IN run clears there, and FINAL-in stands. T27 pins that, without the scenario model, which has no Pending items.
- **The plurality floor.** `RoundContext::plurality_floor` follows `conflict_plurality_floor`, and T37 pins 29 and 30 at K=37, above K and below `a`. It's provisional.
- **§6.11's retired child.** T27 runs the trace and carries the design-pending label, since the row is a hand trace.
- **Pacing.** T18 pins that the hold starts the pacing. Discovery while idle and a requested cut aren't pinned yet.
- **The third member of a chain.** Superseded by v5.8: T27 now has none of A, B and C freeze, with C gaining no IN run, since a body directly conflicting a live FINAL-in body, kept or not, is effectively OUT.
- **`T9_three_node_pending_reference_holder_and_absent_peer`** keeps its name, because the retirement map lists it. It runs at K=8.

## From contract v5.8

- **"C reaching FINAL-in before B".** §8.5 says this gives pairs A-B and B-C. On the chain as written it can't happen strictly: A's lift leaves B contested through `o2`, and C's FINAL-in lifts `o2`, so B then conflicts two live FINAL-in bodies with no mark, is blocked at step 3 and loses its run. T27 pins three arms from the text: C and B landing in one round give 2, because step 2 stages both. C landing a round earlier leaves B out with 0 anomalies, and A and C both in `W`. B contested through a third outpoint keeps its run after C lands, and gives 2.
- **A-B, C-D, then B-C.** The middle pair can't land last unless B and C land in one round, for the same reason, or both are held by other marks. T27's three arms land in one round, A and D then B and C, and A and B then C and D. All give 3.
- **Q23's fourth reading** is already `T38_a_set_with_no_record_...`, so three new cases cover the rest. The fifth, refusing `evidence_gate=true`, has no test here: the text allows either.
- **`expect_only_c_in_w` on D.** After B's FINAL-in lifts `o3`, D conflicts a live FINAL-in and is blocked, as C is in the three-way case. That's read from the same sentence and isn't stated for D.

## From contract v5.9

- **`contested_min_time` reads, oracle.** "A set's time is that of its earliest clock, as for its rounds" is read as the earliest first start among the set's shared outpoints, taken separately from the earliest round count. With a restart on one outpoint, the clock earliest by rounds and the one earliest by time can differ, and the text doesn't separate them. No case pins that difference. "Has passed" is read as at or after the time.
- **Fixtures.** `sample_32` and `sample(k)` set the time to zero, so the two T38 cases, the T38 table and the node's default are what exercise it.
- **Empty automatic cut ending pacing (§5.4).** No case can see this alone: after an empty cut, every way back to a body goes through `U`, and a change to `U` ends pacing by itself. So the review's H06 has no test, and is equivalent while the rule on `U` stands.

## From contract v5.10 and v5.11

- **The bucket-twin row (v5.11), settled by v5.12.** §8.5 now defines eligible, and the conflict step doesn't change it, so a blocked contributor stays the contributor. `T19_frame_blocking_a_contributing_bucket_twin_clears_the_root_run` asserts that the higher twin doesn't contribute and that the ID is in `X`. A swap through a frame is reachable only by row 2's join, and v5.12 drops the row's requirement before freeze. `T27_row_2_joins_a_live_pending_item` covers the join. It needs a body under the ID with another hash, so it uses the collision pair under its key. Its expected hash comes from a `policy` refusal, which makes a FINAL-in record wait with no backoff, and its probation from a later `not_found`.
- **Order "as given".** `wire read_ids` requires a REPLY_DIFF's `missing` to ascend, so one frame's two given orders are only reachable as the diff form and the peel form, and through which body has the lower ID. The order cases use both.
- **Abstaining after a peel.** Reached with a partial peel, a new connection's balance of C, and a policy asking for the whole `reply_cell_room`: the poll pays its cost and the fallback's extension can't be paid. The built-in policy's fallback didn't reach it in my tries. A charge that stays after the abstention is what tells it from step 4's.

## From contract v5.12

- **The interval cases.** `T18_min_cut_interval_spaces_automatic_cuts_and_not_requests` needed no change. Its first cut returns no body, so it still waits for the interval, and the request ignores it. The table's change is covered by `T18_a_body_voted_out_while_idle_is_reselected_at_the_next_timer`, which is the re-vote at 1 s, and by `T29_return_step_removes_stranding_and_reselects_without_waiting_the_interval`, renamed from `..._at_most_once_per_interval`. That one's interval is 1 s, so a returning cut held to it would give no cut in 400 ms.
- **Per-donor backoff and earlier cases.** Cases that disclosed again from every donor after a `hold_budget` refusal now disclose from the refusing donor only, through an inbound poll. That donor's poll comes after a 300 ms refill, so the responder budget doesn't refuse it.

## From contract v5.13 and v5.27

- **After a row 2 join, no new donor.** Once the twin is active, x is in `Ref` and advertised, so no poll can decode it and no `missing` can name it. The v5.14 map row agrees. `T27_after_a_row_2_join_a_failed_retry_waits_with_its_veto` registers the retry's donor under row 7 before the join, and raises `max_final_in_retries` so the failure isn't the last retry.
- **The floor's default.** §6.8's profile table says `fallback_floor_cells` defaults to 128. `include/snowstorm/v2/sizing.h` still has 16. `T26_default_fallback_floor_is_the_profile_value` follows the text and fails until the header changes. The other T26 cases take the floor from `Config`.
- **Lower bounds for a host policy.** §6.8's formula sends `min(room, max(floor, fallback_cells(...)))`. The core can enforce only the floor on a host-supplied policy. The lower bounds bind the policy, and they're bounds on `d`, not on cells: a policy turns them into cells through its model. So `T26_a_host_policy_reading_an_empty_residual_still_gets_the_floor` checks the floor only. `T26_an_empty_residual_never_takes_the_builtin_below_the_floor_and_lower_bounds` checks the built-in policy against `max(floor, S(299))`, using a model with a known `S`, so the built-in formula isn't pinned. If the map row means the core must clamp a host policy to `S(lower bound)`, please say so and name the model it should use.
- **Which root `solve` returns.** §2 doesn't say. The vectors list the least root, and the core may return it or that root xor 1.
- **Stats member names.** §10 names what is reported, not the members, and `stats.h` has none of them yet. `harness/stats_v527.h` reads them under proposed names (listed in its header comment), and the T55 cases fail with "not reported" until they exist. Adopting those names, or telling me the real ones, changes only that file.
- **The censored report, settled.** The harness reports open bodies (§10's "still-open bodies") and active bodies (selected, not yet frozen) separately, with their total. The core enforces only the floor on a host-supplied policy; the lower bounds clamp the built-in policy alone.

## From contract v5.28

- **Which oracles changed.** The owner changed the rule (Q1), so `cut_model` (Selection conditions 1 and 4, kept active bodies as parents), `vote_model`'s `Latch` (the relatch at the first round after a performed idle cut) and `set_class_model` change. `set_class_model` wasn't named in the retirement map, but its default return step and its §7.4 row 1 idle branch encoded the old rule. Its return step now keeps everything, row 1 applies with `W` empty or not, and it keeps FINAL-out markers.
- **"At either cap" for markers (§8.4).** A marker stays charged to its record's first donor, and the record it replaces was already charged, so I can't see how the per-donor live-record limit can bind at that moment. N1 says further markers from a donor at its limit aren't kept. Please say whether a marker is counted against that limit apart from the records, and when. The oracle models only the `P` cap, and no node case asserts the donor cap yet.
- **Later IDs with `auto_cut` off (§7.1).** The text says they "stay active stored OUT until a requested cut". From v5.28 that cut keeps them, so `T19_frame_later_ids_wait_for_a_request_with_auto_cut_off` now asserts that y is still active and stored OUT with its tally after the request. If the request should do something else, the sentence needs to say so.
- **Cases revised beyond the map's rows.** These asserted the old return step:
  - `T18_automatic_idle_cut_runs_only_from_timer_with_one_transcript` now expects `selected=0`.
  - `T29_return_step_removes_stranding_and_reselects_without_waiting_the_interval` is replaced by `T29_stranding_bound_a_final_out_body_waits_until_the_tip`.
  - `T18_a_body_voted_out_while_idle_is_reselected_at_the_next_timer` is replaced by `T18_a_final_out_body_is_not_reselected_at_an_idle_cut_until_the_freeze`.
  - `T29_arrival_spread_over_many_rounds_with_staggered_cuts` ended with a "no stranding" loop. It now checks that a tip leaves no node with a retired body.
  - The harness's §5.4 cut check now treats bodies active both before and after an idle cut as kept, and treats retired bodies as parents with FINAL-out IDs.
- **Q40 through the public interface.** The v1 `Peeler` reserves `max_claims` up front, and the v2 reply peel isn't public, so no case here can start a peel from a smaller reservation. A case needs a hook that runs one reply peel twice, once from `2*cells+16` claims and once with the full limit, so it can compare the result, the committed claims and their order. A test-only `initial_claims` capacity field on the v2 peel would be enough.
- **Repeat-cut pacing under kept evidence.** Three cases fail on the v5.28 node, and I haven't changed them:
  - `T18_a_repeated_idle_cut_is_paced_only_once_the_hold_has_passed`
  - `T18_discovery_while_idle_and_a_requested_cut_leave_pacing_alone`
  - `T18_a_u_change_and_a_tip_restart_the_hold_and_later_rounds_are_not_paced`

  Each got its unpaced rounds from a refused body that every idle cut selected again. From v5.28 that body stays active stored OUT and is polled no faster than `idle_poll_interval`. §5.4 calls the rule "close to moot" for that reason. So paced and unpaced rounds while `W` is empty can't be told apart, and I can't find a scenario that shows the rule. Should these three be retired, or rewritten to assert only that idle rounds stay at the idle rate? Either needs a map row.

## From contract v5.29 to v5.31

- **Repeat-cut pacing is retired.** v5.31 removes the rule and `repeat_cut_hold` (§5.4), so the three pacing cases above are deleted, not rewritten. `T18_while_w_is_empty_kept_bodies_are_polled_at_the_idle_interval` asserts the bound that replaces them: while `W` is empty, kept bodies are polled no faster than `idle_poll_interval` and a FINAL-out body isn't polled. W becoming empty makes one cut due, so the case allows one cut after it. `cut_model` never modelled pacing, so no oracle changed for this.
- **T52 under kept evidence: a mesh-wide all-OUT state lasts until the tip.** T52 passes on 16c6d70147 and 72c4c2e403, and on the node lane's commits through f8aea13f42. It fails from 9db9a5e00d, the v5.28 kept-evidence change, and still fails on 19b35d56ca and 8939f4bd41, at nodes=12 on trials 1 to 3. In the state dump, every node holds the contested body FINAL-out, so no node lists it. Idle cuts no longer reselect it (§5.4 condition 4). The state lasts until the tip, which is §8.4's stated stranding bound, and the case's bound is shorter. The case isn't loosened. Whether the contract accepts a mesh-wide stranding until the tip, or wants a way out of it, is for the owner.
- **N1 marker caps.** The two cases run at M=8, so `P=48` and a first donor's limit is 16. The per-donor refusal is read through `donor_quota_refusals`, which §12 counts "without a report".
- **The V2-TEST-RETIREMENT rows.** `docs/` is frozen to this lane, so the retirement rows for the pacing cases and the rows for v5.31's C3, C4, C7, C8, B2 and B8 come from the contract author. Of those, C5 and the B3 key order have cases here. C3's two peel attempts, C4's direction cap, C7's epoch stats and C8's transient bounds have no case yet.

## From contract v5.32

v5.32 supersedes the v5.28 to v5.31 entries above wherever they touch the return step, markers, condition 4, pacing or C7.

- **Restored and removed.** The v5.27 return-step cases and the three pacing cases are restored from their v5.27 text. Removed: `kept_evidence_tests.cpp` as a whole (the kept active conflict, the kept record, the Pending marker, the kept-run relatch and both N1 marker-cap cases), the idle polling bound, the marker yield-fetch case and the C5 removal-marker case.
- **Oracles.** `cut_model` and `vote_model`'s latch are back to their v5.27 rule. `set_class_model` restores the return step and §7.4 item 1 for `W` nonempty, and drops markers. `capture_model` never held marker state.
- **L7's drop no-op** is host behaviour. The core-side row checks one withdrawal at the freeze and none at a later cut.

## From contract v5.36

v5.36 records the owner's decision "query the previous epoch". It supersedes every entry above that touches catch-up or the yield.

- **Removed, as V2-TEST-RETIREMENT's v5.36 section lists.** The T27 yield cases, the D15 cases that use mode 2 (T32's subset case and T42 to T46), `set_class_model`'s yield plan, `capture_model`'s cumulative capture, `wire_model`'s mode 2 and REPAIR scope 1, the harness yield-root check and `YieldCounters`. Each removal was folded into the commit that wrote it, so no commit on this branch adds them. The three T18 cases that sat beside the catch-up cases never used it, and they now live in `reference_tests.cpp`.
- **New.** `behind_tests.cpp` holds the revised retired-child trace and the B/B0 race (T27), and the node three epochs behind, the responder without a record and the subset node (T32). `repair_tests.cpp` holds the mode 2 and scope 1 rows and the `repair_serve_interval` case. Each was first shown failing against a scripted wrong behaviour or a broken oracle copy, as its commit says.
- **Scripted historical state.** In the two T27 cases, scripted peers state §6.4 step 3's historical state by hand: raw and candidates IDs(E_e), root ρ(O_e), and no exclusions. The T32 cases use live responders instead.
- **"Recovers at the tip."** The subset case reads this as freezing the new tip's common set with its peers. It asserts the frozen root and a shared prefix. It doesn't assert a round count, since the text gives none.

## From contract v5.37

v5.37 records three owner decisions: "a refusing node follows the majority", "silent peers are replaced", and K=37 with Snowstorm off below 37 outbound peers. It supersedes every entry above that touches K, its floor, its latch, the tie coin or a refusal's record.

- **Host rules, not tested here.** Replacing a silent peer (§1.5 item 17) and the outbound connection limits belong to the host. The core suite doesn't test them. They're for the daemon lane.
- **When the harness delivers a tip.** §8.1 decides on or off at `TipChanged` from `D`, so `Host::add_node`'s first tip waits until the case has connected its peers: it goes at the first Host call that delivers an event, advances time or reads state. `id_of` and `key_of_tip` answer under the pending tip's key without delivering it. A case that reads stats before connecting gets a tip that's off, which the harness audit then holds it to.
- **Fillers.** Cases that used fewer peers get silent wire peers up to 37 (`top_up`), or abstaining ones where silent slots would double every round's duration (§6.9) through a long script (`top_up_abstaining`). Cases that disconnect a peer and still need rounds keep one peer above 37.
- **An off node and `tip_mismatch`, answered by v5.38.** §6.4 steps 1 (structure) and 2 (tip) come first. A poll while the node has no tip, or with another tip context, draws `tip_mismatch`, and only then does an off node answer `resource_limited`. A REPAIR_REQ to an off node runs the same two steps and gets no reply. The harness audit holds an off node to each of these, and fails any REPAIR_REPLY it sends. The requester's slot then ends at `max_round_duration` and doesn't count toward silent-peer replacement. That's a host rule, for the daemon lane.
- **A refused ID's refetch that fails, answered by v5.38.** `not_found`, `invalid`/unbound or a disconnect with no alternate applies the usual donor charge and unavailable mark (none for a disconnect) but no probation. The next usable donor is tried at the next round end, and with none the record returns to `refused`: the item is unchanged and the record never enters `final_in_waiting`. `T39_a_refused_ids_failed_refetch_returns_it_to_refused_with_no_probation` covers `not_found`.
  - **The T27 row 2 cases.** They used a refusal for the record's hash and a later `not_found` for its probation and wait, which v5.38 rules out. A record waiting in `final_in_waiting` with an expected hash is then unreachable: a refusal never waits, an accepted outcome awaits admission, and the other failures give no hash. Row 2 needs only a probation-marked FINAL-in Pending item with a hash, so `T27_row_2_joins_a_live_pending_item` now takes its probation from the first donor's `not_found` and its hash from the next donor's admitted outcome with the TxAdmitted withheld, which leaves the record awaiting admission. `T27_after_a_row_2_join_a_failed_retry_waits_with_its_veto` needs a failed retry after the join, and an awaiting record has no retry, so it was removed. **For the contract:** v5.13's §7.5 joined-twin rule, that a failed retry after a row 2 join waits with its veto, now has no reachable case.
  - **`T31_retries_are_bounded_and_the_last_failure_abandons`** checked each retry's expected hash, which came from v5.36's refusal. Its retries now follow `not_found` alone, which gives no hash, so the check was removed.
- **Refusal past M, answered by v5.38.** No counter: the record ends. The T39 capacity case checks the over-capacity counter doesn't move.
- **Stats names, fixed by v5.38.** `RecordState::refused`, `Stats::snowstorm_on`, `Stats::refused_ids` (the set N) and `Stats::frozen_absent_members` (the absent members not yet admitted, this tip). `stats_v537.h` reads them, and a case that needs one fails with "not reported" until the core has it.
- **Frozen absent members in `Frozen`.** §5.5 puts an absent member's key in `O_k` with no body. The T31 refusal exit expects that key in the `Frozen` batch.
- **Moved cases.** Each expectation changed for K=37 cites its section in the code. Cases that pinned small K, the K latch or the tie coin were removed as V2-TEST-RETIREMENT's v5.37 section says, each in the commit that wrote it.

## From contract v5.39

v5.39 gives the core a refused ID's key. Its two interface changes trail in the contract's headers (V2-FREEZE-PROCEDURE), so `harness/v539.h` detects each, like `stats_v537.h`: `BodyOutcome::body_txid`, and `CommitmentFunction::apply` over `TxKey` spans.

- **body_txid.** The harness fills it on `refused` rows from the refused body's TxId, as the daemon fills it from the parsed body, and never on other rows unless a case asks. `BodyRule::body_txid` and `omit_txid` let a case send another value or none. A case that needs the field fails with "not declared" until `BodyOutcome` has it. The audit keys a refused ID by the txid the refusal carried.
- **Commitment spans.** `TestCommitment` and T28's `GuardedCommitment` declare both overloads with no `override`, so they compile against either declaration, and `v539::apply_through` calls whichever `CommitmentFunction` declares. The discipline audit also flags a result holding one TxId under two keys, which §1.6 rules out and v5.39's one-key rule makes reachable.
- **Absent members in `Frozen`.** Once `body_txid` is declared, the audit holds a frozen absent member to incarnation 0, a null handle and an `overlay_view` holding its key, and fails any later batch naming it. Every POLL root has to match a subset of the refused IDs IN that holds no TxId twice.
- **New cases.** `T8_body_txid_is_required_on_refused_rows_ignored_on_not_found_and_illegal_elsewhere`, `T28_keys_commit_as_their_bodies_and_a_txid_twin_breaks_discipline`, `T30_a_requested_cut_on_a_tip_thats_off_isnt_performed_and_sets_no_error`, `T48_a_failed_repair_fetch_ends_its_record_which_never_waits_or_is_refused`, and six T39 cases for one key per TxId: a refused ID beside its active variant, a `hold_budget` variant contested after the bound and the time, a `hold_limit` beside a lone variant starting a clock, a refused variant lifting a denial bit (`@design_pending` with T38's lone-body mark), an admitted variant of an absent member staying out, and §13's two refused variants with no clock. The first T39 case and the T31 refusal exit check the absent member's `Frozen` entry.
- **Waiting retries.** No case expects a §7.5 retry to carry an expected hash. T31's retry-limit case dropped that check under v5.38.
- **The row 2 veto: answered by v5.40.** v5.39's DECISIONS keep the veto of a waiting FINAL-in record whose ID has a row 2 twin, and say it "needs only a short-ID collision and a failed fetch, no hash". §7.4 row 1 consumes a record at any `TxAdmitted` under its ID that "matches its expected hash when one is set", and row 2 keeps a record only when it's "bound to a different hash". So a record with no hash is consumed by the twin's admission, and the twin never sits in `U` beside it for a row 2 join. A twin in `U` before the record exists is activated by the disclosure itself (§7.1 row 2), with no record. On core d93b9b26b7 the restored `T27_after_a_row_2_join_a_failed_retry_waits_with_its_veto`, with the hash taken out, fails exactly there: the twin's admission ends the record, as row 1 says. The case stays removed. **For the contract:** either a waiting record keeps a hash in some path, or the veto rule and the "after a row 2 join" paragraph of §7.5 have no reachable case.

## From contract v5.40

v5.40 deletes v5.39's waiting-record row 2 veto as unreachable, the finding above. It keeps that an active twin doesn't lift an awaiting record's veto, says a row 2 twin joins a refused ID's item and keeps the item when the record ends, and has the capacity exit emit `final_in_wait_abandoned`.

- **New cases.** `T27_a_joined_twin_keeps_the_item_when_the_awaiting_record_ends` and `T27_a_capacity_refused_admission_ends_a_final_in_record_with_final_in_wait_abandoned` (both arms: twin joined and not). `T27_row_2_joins_a_live_pending_item` now cites v5.40's awaiting-record rule.
- **A row 2 twin of a refused ID: open.** v5.40 says a row 2 twin "joins a refused ID's item as it joins a Pending one". But §5.1 puts N in `A`, and `Ref = A ∪ (P \ probation)`, so a refused ID is always in `Ref`, with or without a mark. §7.1 tests row 1 ("In `Ref` ... None") before row 2, so no disclosure of the ID reaches row 2 while it is refused, in either column. An awaiting record can be joined only because its probation mark keeps it out of `Ref`, which N doesn't allow. A case built for it, `T39_a_row_2_twin_joins_a_refused_ids_item`, is removed. **For the contract:** either a refused ID takes row 2 before row 1, or the sentence has no reachable case.
- **Harness, §5.1.** `A` is the active bodies' IDs together with the refused IDs `N`, and `X` must hold the active IDs outside `W` and may hold `N`. With refused IDs or absent members, the §8.5 comparison checks only the invariants, since the model keys bodies, not keys alone. A refusal of a synthetic hash carries the hash bytes as its `body_txid`, so the refusal is well formed.
- **Core-lane findings on the v5.39 tests.** T17's ordinary arrival used 23 matching peers. §8.2's reversed hysteresis keeps a stored-IN item IN only at `y >= t_in = 24`, so the case now uses 24. T13's deadline statistic sent replies past the first round's deadline. §6.9 computes `N` at the next round's start, so a late reply is unmeasured then and takes the upper median. The case now keeps every reply inside the round.
- **What `contested_sets` counts: open.** §10 names it under §8.5 and says no more. On core 00adc8d8a5 a `hold_limit` denial bit on a lone body adds one, and lift 2 doesn't take it back. The idle-sim model (`scratch/idle-sim/sim.cpp`) does the same: `ctOuts++` at a denial mark and none at the lift. `T39_a_refused_variant_taking_a_denied_outpoint_lifts_the_bit` asserted 0 after the lift. It now asserts the lift adds none, and v's return to `W` and leaving `X` carry the "no contested set" rule (§8.5 lift 2: a fresh clock). It stays tagged `@design_pending` with T38's lone-body mark, which the owner hasn't decided.
- **Input limits as capacity for §7.4: open.** §7.4's capacity paragraph cites §1.5 item 4, which names M alone: "An admission beyond M sets `last_error()` to `capacity`". §12 says "An admission above a limit is a typed `capacity` error with no partial mutation", and its limits include `max_indexed_inputs` and `max_inputs_per_body`. A refused ID has no inputs at the core (§3.1), so it indexes none, and its own body can be past the input limits when it arrives, though not past M (§7.3 Bounds: its admission "replaces its count and never exceeds M"). `T39_an_input_capacity_refused_admission_ends_the_refused_record_and_its_item` reads §7.4's "refused for capacity" as §12's typed error, so the input-limit refusal ends the matching refused record and its item, with `final_in_wait_abandoned` on its FINAL-in arm. **For the contract:** §7.4, and §1.5 item 4, could say that any typed `capacity` admission counts, input limits included.

## From contract v5.41 (draft)

The v5.41 draft brings §8.5 back to the paper and the simulator: a stored-OUT member is never a candidate, candidates go by FINAL-in, margin, a per-set incumbent and then the lower incarnation, and `TxKey` orders only two refused IDs at the last step. The oracle (`constraint_model`'s `Incumbents`, `cut_model`'s incumbent-first order with a rival waiting for its incumbent) and the harness follow the draft text. The harness predicts W and the cut while it has tracked every incumbent from the tip. Where it checks only invariants (marks, buckets, refused IDs, absent members, relaxed audits), it stops predicting until the next tip. When the core's `Stats` has `BodyObservation::incumbent` (§10), the harness compares it with the model on every call.

- **The return step: pending for the owner.** The draft's return step drops incumbency for every body it returns, and the harness does the same, since that's the draft text. No case pins (C) or (A).
- **Cases updated from the draft.** `T27_effective_conflict_resolution_and_tiebreaks` keeps the selected member at a tie in both key orders, and a larger margin takes the incumbent's role. `T37_both_sides_of_a_split_at_ninety_sixty_five_and_even` models candidates as stored IN, then margin, then the incumbent. `T27_preferred_member_stored_out_and_none_once_a_member_is_retired` is now `T27_a_set_stored_out_on_every_member_has_none_in_w_before_and_after_a_member_retires`. `T27_a_kept_stored_out_member_closure_removes_at_step_3_loses_its_run_that_round` is now `T27_a_kept_member_closure_removes_at_step_3_loses_its_run_that_round`, with a stored-IN kept child. The second arm of `T27_a_child_of_a_stored_out_parent_is_blocked_unless_that_parent_is_kept` now has a stored-OUT incumbent parent, which is blocked.
- **New cases.** `T27_the_incumbent_keeps_a_level_tie_against_a_lower_incarnation_and_lower_txkey`, `T27_a_set_with_every_member_stored_out_has_none_in_w_whatever_the_margins`, `T27_a_disclosed_rival_at_zero_counters_does_not_displace_the_member_in_w`, `T27_the_incumbent_survives_the_freeze_and_the_rollover_cut_selects_it` and `T39_the_last_step_takes_a_body_before_a_refused_id_and_two_refused_ids_by_lower_txkey`.
- **§7.1's frame rules once a fresh item can't empty W: open.** §7.1's "One frame reads idle once" and its bullets describe frames whose earlier IDs empty or change `W`. Through v5.40, eight T19 cases did that with a fresh body at zero counters, kept over a member below zero or by lower `TxKey`. Under v5.41 row 2, "With a fresh item, `W` and the root do not change". The route left is "A body that joins a stored-IN or FINAL-in state". `JoinLater` in frame_tests builds it: a probation-marked FINAL-in Pending item under the collision ID, its open twin joined by the frame, and a FINAL-in member spending the twin's only input, so the double FINAL-in keeps neither and `W` empties. Five cases use it and pass on the core's v5.41 working tree. The other three now reach their state too, through two more ground pairs (`GROUND_PAIRS` in recovery_support.h, found by Pollard rho). `Restore` joins x to a stored-IN item that outranks c by margin and z to a FINAL-in item with an open parent, so a frame naming x and z leaves `W` as it was and x alone changes it: `T19_frame_restoring_w_keeps_the_runs_and_one_that_changes_it_clears_them` and the first arm of `T19_two_frames_in_one_apply_read_w_as_the_first_left_it` use it, the second arm uses `JoinLater`. `T19_frame_blocking_a_contributing_bucket_twin_clears_the_root_run` joins a FINAL-in x ahead of the bucket. None is design pending, and all pass on the core's v5.41 working tree. The rules stay reachable only through joins under colliding IDs, so the question of whether §7.1 should describe them that way stays open. Replacement wording for §7.1 went to the coordinator.
- **Harness, §5.1.** A dormant record may report `in_reference` while `A` holds its ID, since `Ref = A ∪ (P \ probation)`. A row 2 join followed by a cut reaches it.
- **A retired incumbent: core finding on the v5.41 working tree.** In `T27_random_conflict_graphs_at_scale`, `T27_random_mixed_graphs_at_scale` and `T27_random_large_graphs`, the core keeps a retired (FINAL-out) body as its set's incumbent while another member, stored IN, is kept in `W`. §5.1 builds conflict sets from tracked bodies that aren't frozen, so a retired body is a member. §8.5 moves the role when "the step keeps another member and ... the incumbent is stored OUT", and "A member with no item ... counts as stored OUT". The model moves it. The test's expectation stands until the draft says a retired body leaves its set or keeps the role.
- **New multi-node case.** `T27_a_member_no_node_voted_in_reaches_no_batch_on_thirty_eight_nodes`: on core 8e6bb68674 the W audit fails with a stored-OUT body at 0:0 in W; it passes on the v5.41 working tree.
