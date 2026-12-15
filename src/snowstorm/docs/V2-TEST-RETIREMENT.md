# Snowstorm test retirement map

This map marks all 104 existing acceptance cases against contract v5.40 in `docs/lotus/snowstorm-core.md`. The file keeps its V2 name so links stay stable. It is a plan: no test file has been changed, and none of the new cases exist yet. Stage B test authors do that work, under [the freeze procedure](V2-FREEZE-PROCEDURE.md).

| Disposition | Count | Meaning |
|---|---:|---|
| Kept | 22 | Runs unchanged |
| Adapted | 54 | Same obligation and same final assertions, on a new API or node count |
| Changed | 15 | Same subject, but a final assertion or path changes. The entry says how |
| Retired | 13 | Asserts something v5.6 actually contradicts |
| **Total** | **104** | |

A case is retired only on an actual semantic conflict, cited below, and each retirement names its replacement or says none is needed. Prescribed workload counts stay in force unless the entry says otherwise. "Five nodes" and similar counts are floors, not a licence to reduce an existing count. A list check confirmed these names and files match `BOOST_AUTO_TEST_CASE` in `test/acceptance/` one for one.

**Reading the Nodes column.** `4` means four live nodes. `1 + 3 scripted` means one live node with three scripted wire peers. An arrow gives the v1 fixture, then the required v3 fixture, and a single value means the fixture stands. A node with `D<3` opens no round [D7], so any case relying on polling needs a v3 fixture of at least `D=3`, which is why two-node and one-peer fixtures move. These counts come from reading each case's fixture, not from running it.

**Idle recipients.** Under §7.1's idle column, a recovering node with an empty `W` holds a dormant record outside `P` and `Ref`. So any case that waits on Pending state needs a common body, cut first, on the recovering node. The entries that need this say so, and a test author must not weaken the wait instead. Entries in the node-behaviour band now state what they assert. The 19 `Host_*` cases are harness ports, which a script found do not use the affected state.

The frozen v1 sources remain unchanged at their recorded commits, so retiring a case here does not remove it from history.

Other dispositions depend on simulation where marked: see the [SIM] rules in §§5.4 and 7.1, and the two affected `Changed` entries.

## Existing cases

### `adversarial_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T11_wire_goldens_and_every_truncation` | None (codec) | Adapted | The message set changed to wire v3 (§6.1). | Use the §6.1 goldens for all five kinds, including `REPLY_ABSTAIN` and all three exclusion encodings. Keep every truncation. |
| `T11_100000_malformed_messages_per_wire_type` | 2 + 1 scripted → 1 + 3 scripted | Adapted | Same grammar change. | Keep 100,000 per type, now for five kinds. |
| `T12_admission_capacity_is_atomic_and_removal_releases_space` | 1, no peers | Adapted | Capacity now counts U, A and archive together (§12). | Assert over-capacity `TxAdmitted` sets `last_error()` to `capacity` with no partial mutation, and archive stays counted after a frozen body is removed. |
| `T12_connection_capacity_and_fixed_floor` | 1 + 2 connects; no polling needed | Adapted | Fixed floors stay; session state goes. | Drive through `PeerConnected` with `PeerCaps`. |
| `T11_inconsistent_raw_cells_terminate_without_iteration_cap` | None (peeler) → add 1 + 3 scripted | Adapted | The rule stands, but termination now ends a decode attempt and resolves a slot. | Keep the peeler-level case. Add a node-level case asserting a terminal slot and no vote, in place of a session status. |
| `T12_fifty_heights_twenty_nodes_allocated_byte_soak` | 20 | Changed | Its setup admits one distinct body per node, and its final assertion requires every node `frozen`. v2 forbade this. Under v3, single-holder bodies still go OUT through votes once a mixed `W` exists, and the idle rules of §§5.4 and 7.1 are what could let it pass. That is subject to simulation. | Keep 50 heights, 20 nodes and the 1.1 ratio, with several freezes per height. Assert the byte ratio always. Assert every node `frozen` only if the simulation lane supports it; otherwise give each body several holders and record the change here before freeze. |
| `T12_height_failure_tables_exhaust_without_eviction_or_refetch` | 1 + 1 scripted → 1 + at least 9 scripted | Changed | v1 and v2 pin exhausting a table with one peer as a capability. §12 makes that an attack: one connection stops at its quota, and suspension is reachable only through many PeerIds. | Final assertions change. One peer reaches `Q`, gets `failure_quota` once and is refused further claims; others are unaffected, with no suspension. Exhaustion then needs at least `ceil(F/Q)` donors (9 at M=1) on the single-mark `invalid` path, and about twice that for the probation table on the two-mark `not_found` path, with no eviction, across at least one freeze. Size the fixture per path: exactly 9 donors would not reach suspension through `not_found`. |
| `T12_wire_vector_limit_boundaries` | None (codec) | Adapted | Caps are now the §6.1 and §12 values. | Test both sides of each structural cap and of `reply_cell_room`. |
| `T12_own_churn_expires_bounded_reference_before_authoritative_change` | v1: 1 + 1. Retired | Retired | Depended on a bounded churn log expiring a session reference. §6.5 captures an immutable reference per round, and §5.2 says ordinary churn does not touch it, so no such expiry exists. | T22: a captured reference survives live-set change. T12 keeps the dropped sub-obligation: state stays bounded through 256 admit and remove cycles. |
| `T12_derived_capacity_envelopes_follow_live_components` | 5 | Adapted | Envelope components changed (§12). | Check `derive_limits` against independently computed values, including `max_cached_cells` on both sides of M=131071, and the actual allocation against them. |
| `T12_pending_and_fetch_union_capacity` | 1 + 48 scripted | Adapted | The P union stands, and also covers dormant, idle-created and `final_in_waiting` records (§7.2). The fixture needs a nonempty `W`. | At M=1, node 0 holds `c`, its one tracked body, cut first. Asserts as v1: union of records never above literal 34, reaching exactly 34, then refusals counted, with no record above P. Each scripted peer's cells include `c`, so `W` stays nonempty, and each claims one ID, so `max_donor_claims=16` isn't hit. `A` is `{c}` rather than empty, and after `TipChanged` no records remain. Second run with an idle node: dormant idle-created records count toward the same 34, with none in `P`. |
| `T12_session_symbol_budget_exact_and_duplicate_free` | v1: 1 + 1. Retired | Retired | Tests the session symbol budget. §6 is one-shot: no sessions or continuations exist to budget. | T26: prefix sizing bounds, no repeated cell index within one message. |
| `T12_eight_simultaneous_donors_and_ninth_replacement` | 1 + 9 scripted | Adapted | The cap is now `min(D,8)` (§7.2). | Run with D above 8, with donors registered through §7.1 row 1. Assert the ninth replaces a failed donor only. |
| `T12_minus_capacity_rejects_sixty_ninth_distinct_claim` | v1: 1 + 1. Retired | Retired | Tests the session-level minus budget of 68 distinct claims. §12 bounds a peel by 2M and 2M+P, and that fixed number exists nowhere in v3. | T23: overcapacity decodes at the 2M and 2M+P boundaries. |
| `T11_literal_valid_version_malformed_fields` | 2 + 1 scripted → 1 + 3 scripted | Adapted | Field list changed (§6.1). | Add literal cases for exclusion payloads and enum domains; wrong version is ignored without penalty. |
| `T11_normal_response_order_identity_and_snapshot_binding` | 2 + 1 scripted → 1 + 3 scripted | Adapted | Binding is now to a round capture and a slot (§6.5). | Assert first-correlated-arrival-wins and header echo checks. |
| `T12_suspension_preserves_awaiting_admission_and_existing_confidence` | 1 + scripted loop → 1 + 18 scripted | Changed | The correction stands (§7.3), but one peer can no longer reach suspension (§12). | Setup and path change: reach suspension through 18 `not_found` donors at M=2 (F=144, Q=16, two marks per failure), where the v1 loop used one scripted peer. Keep all six subcases, plus a resync ending; a host admission during suspension still reaches U. |

### `cell_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T2_exhaustive_small_sign_reference_cells` | None (primitive) | Kept | Cell classification and the 28-byte cell in §4.1 are unchanged. | None |
| `T2_reject_million_scale_high_degree_and_random_cells` | None (primitive) | Kept | Cell classification and the 28-byte cell in §4.1 are unchanged. | None |
| `T2_schedule_integrity_overflow_and_wire` | None (primitive) | Kept | Cell classification and the 28-byte cell in §4.1 are unchanged. | None |

### `determinism_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T15_same_process_full_transcript` | 5 | Adapted | The obligation stands (§9); the transcript now uses v3 events and actions. | Byte-identical over `apply`, including a freeze and a recovery. |
| `T15_transcript_process` | 5 | Adapted | The obligation stands (§9); the transcript now uses v3 events and actions. | Same across two processes. |
| `Host_observation_mode_preserves_actual_actions_and_truth` | 3 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_fixed_transport_policy_preserves_default_delivery` | 3 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_transport_policy_directed_byte_queue_and_reverse_reply_loss` | 2 + wire → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_transport_rejects_negative_and_overflow_delays_in_both_directions` | 1 + wire → 1 + 3 scripted | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_default_seeded_nonzero_jitter_and_loss_matches_independent_draws` | 1 + wire → 1 + 3 scripted | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_reverse_queue_reserves_in_service_ready_order` | 1 + wire → 1 + 3 scripted | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_service_phase_loss_deadline_tie_and_late_once` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_cancellation_preserves_physical_arrivals_and_terminal_once` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_observer_noninterference_and_full_light_equivalence` | 3 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_and_reconciliation_share_service_ready_directed_queue` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_callback_guards_and_policy_install_boundaries` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_payload_and_time_boundaries` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_terminal_does_not_release_late_phase_policy_ownership` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_admitted_notification_survives_disconnect_but_not_tip` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_scheduled_reconciliation_disconnect_counts_both_honest_directions` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_scheduled_reconciliation_wire_disconnect_counts_outbound_and_reply` | 1 + wire → 1 + 3 scripted | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_request_and_serve_callbacks_reject_mutation` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_inventory_is_looked_up_at_request_arrival` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_removal_flushes_token_associated_admission_once_before_removal` | 2 → 4 | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |

### `field_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T1_field_million_pairs_and_inverses` | None (primitive) | Kept | Field primitives in §2 are unchanged. | None |
| `T1_runtime_backend_conformance` | None (primitive) | Kept | Field primitives in §2 are unchanged. | None |
| `T1_batch_inverse` | None (primitive) | Kept | Field primitives in §2 are unchanged. | None |
| `T1_million_distinct_pair_solves` | None (primitive) | Kept | Field primitives in §2 are unchanged. | None |
| `T1_million_each_trace_class` | None (primitive) | Kept | Field primitives in §2 are unchanged. | None |

### `peeler_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T5_exact_signed_differences` | None (primitive) | Kept | The peeler in §4.4 is unchanged. | None |
| `T5_ten_thousand_uniform_full_domain_residuals` | None (primitive) | Kept | The peeler in §4.4 is unchanged. | None |
| `T5_ten_thousand_focused_small_count_residuals` | None (primitive) | Kept | The peeler in §4.4 is unchanged. | None |
| `T5_invalid_count_rejects_entire_append_batch_atomically` | None (primitive) | Kept | The peeler in §4.4 is unchanged. | None |
| `T5_contradictory_singleton_zero_has_no_cycle` | None (primitive) | Kept | The peeler in §4.4 is unchanged. | None |
| `T5_singleton_before_pair_rechecks_stale_pair_source` | None (primitive) | Kept | The peeler in §4.4 is unchanged. | None |

### `pooling_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T9_full_mesh_5_20_100_nodes_with_always_on_pooling` | 5, 20, 100; 100-node fixture sets `sample_size=8` | Changed | Three parts conflict: v1 pins K=8 while the default is 37; `positively_decoded` forbids a second positive decode, yet a FINAL-out `x` leaves `Ref` as retired, so a peer holding it decodes `+x` again (§7.1 row 1); and a root-equal final state needs freezes accounted for. | Keep 5/20/100 nodes and 60 bodies with Bernoulli(2/3) holders. Asserts: at 100 nodes with `sample_size=8`, K is 8 and the rare-sample checks stand; at most one `FetchBody` per ID per node while no failure occurs, in place of one positive decode, which relies on the 500 µs default result delay making Pending FINAL-out unreachable here; a repeat `+x` is allowed only when `x` is retired, in `Ref` or in `O_{k-1}`, with no state change; on quiescence every node has the same cumulative root (`ρ(O_{k-1} ∪ W)`) and no record in flight; every candidate is in that node's truth; and the `Ref` audit holds on every call. |
| `T9_three_node_pending_reference_holder_and_absent_peer` | 3 → at least 4 live, plus 1 scripted | Changed | Three nodes have D=2 and idle [D7]. Node 0 has no body, so it has no Pending under §7.1. A `-x` peel can occur only on a fallback REPLY: a poll's cells exclude Pending, so a DIFF never mentions an absent peer's lack of `x`. | Common body `c` on every node, cut before `x` is disclosed, so the recovering node has a nonempty `W`; without it, §7.1's idle column gives a dormant record and no Pending. Asserts: `x` in P and `Ref` and not in truth while delayed. A holder lists `x` in `missing` and so votes present; an absent peer omits it and so votes absent (§6.6). `-x` is asserted only on a scripted fallback REPLY from the absent peer. |
| `T10_fake_failures_cleanup_all_references_and_repeated_sources` | 2 + scripted → 4 | Adapted | Stands (§7.3), but the fixture needs a nonempty `W`. | Common body `c` on every node, cut before `x` is disclosed, so the recovering node has a nonempty `W`; without it, §7.1's idle column gives a dormant record and no Pending. Asserts as v1: `fake` Pending, then a fetch, then a report against the malicious peer, with no failed reference; `real` reaches truth; `rejected` for invalid, `probation` for `not_found`. The second claim registers as an alternate (§7.1 row 1). On the `not_found` path it is fetched after the first fails. On `invalid`/matched the record ends at once (§7.3), so it is not fetched. The same final state holds on both. Probation shows in `Ref` audit. |
| `T10_done_honest_donor_survives_false_not_found` | 2 → 4 | Changed | `Done` is gone. Its last check, no probation mark, is contradicted: marks last to tip reset (§7.3), even when the body is later admitted (§5.1). | Common body `c` on every node, cut before `x` is disclosed, so the recovering node has a nonempty `W`; without it, §7.1's idle column gives a dormant record and no Pending. Asserts: the honest peer names `x` in a verified DIFF's `missing` and is registered (§7.1 row 1). After the bad donor's `not_found`, the honest donor is fetched at once. `x` becomes active, so it is in `Ref` while still carrying a probation mark. The bad donor gets `body_not_found`, and the honest one nothing. |
| `T10_failed_donor_slots_released_for_honest_ninth` | 2 + 9 scripted | Adapted | Stands (§7.2). | As v1, with donors registered through §7.1 row 1. |
| `T10_wrong_body_is_peer_local_and_policy_rejection_is_not_fraud` | 2 → 4 | Adapted | Stands (§7.3). | Add every `RefusalReason`, each nonpunitive and handled alike (§7.6). A refusal adds a refusal mark, and never `failure_quota`. |
| `T10_late_failed_token_cannot_poison_reconnected_honest_admission` | 2 → 4 | Adapted | Stands (§§7.3, 7.4, 11.5). | Same under exact incarnations. |
| `T10_matching_invalid_collision_rejects_late_valid_body_explicitly` | v1: 1. Retired | Retired | Asserts a rejected ID blocks later valid host admission. §5.2 and the owner rule say a host-admitted body is the same logical admission, and blocking lets a ground invalid body censor a valid one. | T23: a rejected ID suppresses fetches, the host-admitted body enters U, and `rejected_id_admissions` counts it explicitly. |

### `schedule_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T3_ten_thousand_schedules_exact_first_256_indices` | None (primitive) | Kept | The schedule in §4.2 is unchanged. | None |
| `T3_million_item_inclusion_frequencies` | None (primitive) | Kept | The schedule in §4.2 is unchanged. | None |
| `T3_exact_integer_boundaries_and_exhaustion` | None (primitive) | Kept | The schedule in §4.2 is unchanged. | None |

### `session_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T8_node_constructor_rejects_invalid_local_config_domains` | None (constructor) | Adapted | Config is now `v2::Config` with exact rationals (§1.4), a capped `sample_size`, `max_round_duration` and a run table. | Test each domain boundary before any allocation. Take over the Config domain checks from the retired `T13_explicit_infinities_saturation_and_stable_epsilon`, and include an uncovered run table. |
| `T8_live_body_result_validation_and_stale_precedence` | 1 + 1 → 1 + 3 scripted | Adapted | The precedence stands (§7.3). Event type renamed to `BodyOutcome`. | Every status, binding and missing-hash combination. |
| `T8_body_result_ignored_hash_fields_do_not_become_contract_errors` | 1 + 1 → 1 + 3 scripted | Adapted | Stands under `BodyOutcome`. | Same assertion on the new type. |
| `T7_static_reconciliation_7000_fresh_trials` | 2 → 4 | Changed | Reconciliation stands, but its final assertion changes. Until the first freeze, single-holder differences reach FINAL-out and candidates match on the 8 commons alone. Once the commons freeze, §5.5 returns the differences to `U`, every node now holds them, and they are selected IN and freeze too. | Keep 1,000 per difference and 7,000 total, each difference held by one node. Asserts: within the prefix bound, one poll and reply for `delta<=2`. Every node lacking a difference decodes or is told of it (`missing`), and issues exactly one `FetchBody` for it. Before the first freeze, each difference is outside `W` everywhere. On quiescence, every node has the same cumulative root and no record in flight, and every candidate is in truth. |
| `T8_ten_sessions_with_all_removal_reasons_and_live_churn` | 2 → 4 | Changed | It has 80 distinct bodies per node and no common ones, so it is the single-holder idle path, like `T12_fifty_heights`. Its final `candidates_equal` depends on §§5.4 and 7.1 [SIM]. Sessions become consecutive rounds. | Ten consecutive rounds, 0 to 5 changes per side and all eight reasons, covering each class in §5.3. Asserts each round: residuals and the `Ref` audit. The final assertion is chosen before freeze: if the simulation lane supports it, `candidates_equal`; otherwise add common bodies, and assert equality on them only. A frozen test cannot contain this condition. |
| `T8_awaiting_admission_survives_timer_and_transfers_score` | 2 → 4 | Adapted | Stands (§7.3, §7.4), but needs a nonempty `W` and nonzero item state. | Common body `c` on every node, cut before `x` is disclosed, so the recovering node has a nonempty `W`; without it, §7.1's idle column gives a dormant record and no Pending. All three peers hold `x`, so counters move above K/2. Asserts: record `awaiting_admission`, `x` in truth, not in `A` or `U`, in P and `Ref`, across `TimerFired`, with `admission_delay` below `awaiting_admission_limit`. On admission `x` is active, counters and run equal their prior nonzero values, the record is consumed once and there is no `U` entry. |
| `T8_tip_reset_cancels_awaiting_old_body_callback` | 2 → 4 | Adapted | Stands (§11.3), but needs a nonempty `W`, and `c` survives the tip. | Common body `c` on every node, cut before `x` is disclosed, so the recovering node has a nonempty `W`; without it, §7.1's idle column gives a dormant record and no Pending. Asserts after `TipChanged` with `surviving={c}`: no record, no item or Pending for `x`, and `A` holds `c` only. The late outcome is stale, and truth stays `{c}`. |
| `T7_honest_root_match_with_excluded_raw_extra` | 5 | Adapted | Excluded raw extras are the §6.2 exclusion model. | Candidates match with differing raw `A`; MATCH votes per §6.6. |
| `T7_echoed_root_never_authenticates_fake_raw_body` | 1 + 1 wire → 1 + 3 scripted | Changed | v1 ended this as `root_matched`. A REPLY whose `root_vote` equals the captured root is now attributable (§6.6). Node 0 had no body, so it had no root to score. | Node 0 holds common `c`, so `W` is nonempty. Case 1: a REPLY with `root_vote` equal to the captured root and cells encoding fake `x`: terminal as `inconsistent_reply`, reported, no decode, no record, no `FetchBody`. Case 2: a REPLY_MATCH with a wrong proof: terminal, reported, no root score. Afterwards `A` is `{c}`, and neither case scored the root. |
| `T8_real_collision_body_removal_updates_root_and_tip_rekeys` | 1 → 1 + 3 scripted | Adapted | Stands (§5.3, §3.2), per exact key and incarnation. | Include ghost removal and rekey at `TipChanged`. |
| `T8_same_peer_positive_after_negative_and_removed_readmitted_id` | 3 → 4, plus 1 scripted | Changed | Three nodes have D=2. `-x` from a DIFF does not exist (see `T9_three_node`), and there is no per-session minus set. | Common body `c` on every node, cut before `x` is disclosed, so the recovering node has a nonempty `W`; without it, §7.1's idle column gives a dormant record and no Pending. Asserts: a scripted fallback REPLY from the absent peer gives `-x` while Pending. After `x` is admitted, removed and held by that peer, its reply gives `+x`, creating a new record and new item lifetime (§7.1 row 8). A vote captured for the old lifetime is not applied, and `x` reaches `A` again. |
| `T8_disconnect_cancels_inflight_token_before_payload_validation` | 1 + 1 → 1 + 3 scripted | Adapted | Stands (§7.3, §7.4). | Use `PeerDisconnected`. |
| `T8_disconnect_retries_known_alternate_without_waiting_old_result` | 3 → 4 | Adapted | Stands (§7.4). | Same. |
| `T8_awaiting_admission_survives_donor_disconnect_until_callback_or_tip` | 2 → 4 | Adapted | Stands (§7.4), but needs a nonempty `W`. | Common body `c` on every node, cut before `x` is disclosed, so the recovering node has a nonempty `W`; without it, §7.1's idle column gives a dormant record and no Pending. Asserts as v1: `PeerDisconnected` leaves the same token, state and hash, and `x` in P across `TimerFired`. Ending at `TxAdmitted`: no record and `x` active. Ending at `TipChanged`: no record, `x` absent, truth `{c}`. |
| `T8_same_session_negative_then_positive_reachability_trace` | v1: 1 + 1. Retired | Retired | Needs a session whose minus state outlives one attempt. §6.7 retains only an invariant residual within a round. | T22: the −x then +x hazard across attempts, as a residual invariant proof under `Ref` changes, with the required independent mutation proof. |
| `T8_pending_depends_on_current_fetch_or_live_decode_provenance` | 2, and 1 + 1 → 4, and 1 + 3 scripted | Adapted | Pending now depends on a live current-epoch record only (§5.1, §7.2). | Drop the decoded-plus branch; add dormant records outside `Ref`. |

### `setstore_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T6_interleaved_logs_and_pinned_snapshots` | None (primitive) | Kept | Tests the `SetStore` primitive, not node behaviour. No v3 rule conflicts with it. | If the implementation stops using logs or pins, this needs a new map entry; the frozen test stays until then. |
| `T6_log_cap_expires_oldest_pin_without_retargeting` | None (primitive) | Kept | Tests the `SetStore` primitive, not node behaviour. No v3 rule conflicts with it. | If the implementation stops using logs or pins, this needs a new map entry; the frozen test stays until then. |
| `T6_real_short_id_vector_and_collision_bucket_snapshots` | None (primitive) | Kept | Tests the `SetStore` primitive, not node behaviour. No v3 rule conflicts with it. | If the implementation stops using logs or pins, this needs a new map entry; the frozen test stays until then. |

### `sketch_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T4_ten_thousand_random_incremental_sequences` | None (primitive) | Kept | The sketch in §4.3 is unchanged. | None |
| `T4_duplicate_capacity_and_clear_are_atomic` | None (primitive) | Kept | The sketch in §4.3 is unchanged. | None |

### `timing_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T16_no_peers_positive_rtt_and_monotonic_time` | 1 + 1 (deliberately below D=3) | Adapted | Stands (§1.4, §6.9, §11.6). | Below D=3: no round, no timer, responder still answers. |
| `T16_terminal_status_correlation_and_no_immediate_reopen` | 1 + 1 → 1 + 3 scripted | Adapted | Terminal now means REPLY_ABSTAIN and similar (§6.5). | Round ends when no slot is unanswered. No reentrant opening; an all-abstaining round waits for its duration. |
| `T16_loss_and_rtt_jump_eventual_exact_reconciliation` | 2, 5 → 4, 5 | Changed | Two nodes have D=1 and idle [D7]. Its final assertion requires exact convergence on bodies each held by one node, which is the single-holder case, subject to simulation (§§5.4, 7.1). | Replace the two-node run with four, and keep five. RTT 1 to 3 ms, 0 and 10% loss. Assert convergence only if the simulation lane supports it; otherwise give bodies several holders and record the change here before freeze. |
| `T16_late_timer_uses_captured_deadline_without_catchup` | 1 + 1 → 1 + 3 scripted | Adapted | Stands (§6.9). | Same. |
| `T16_forced_lost_continuations_and_live_edit` | v1: 2. Retired | Retired | Continuations are gone (§6). The test also proves that a full blackout then heal converges, and that obligation stands. | T21: blackout then heal, durations bounded by `max_round_duration` and decaying (§6.9); lost polls and replies with no retransmission; live edits do not alter a capture. |
| `T16_open_retry_keeps_logical_identity_across_own_edit` | v1: 1 + 1. Retired | Retired | Tests the logical-request retry identity. §6.3 makes each poll fresh, with no retry. | T22: captured reference survives live-set change. T21: nonce and poll ID freshness. |

### `voting_tests.cpp`

| Case | Nodes (v1 → v3) | Disposition | Reason | Replacement obligation |
|---|---|---|---|---|
| `T13_voting_math_exact_thresholds_and_hand_vectors` | None. Retired | Retired | Pins the v1 hypergeometric LLR and its constants 19/26/35/12. §8.3 replaces it with one binomial threshold and an integer score. | T13 (new): exact `success_threshold` values for K of 3, 4, 8, 16, 32, 37, 64 and 128 at beta 1/5, and K of 3 at beta 0; hand-computed `e'_K` and `T_r` vectors from §8.3. |
| `T13_exhaustive_small_supports_and_unanimous_populations` | None. Retired | Retired | Its point is exhaustiveness over small populations under the v1 LLR. §8.3 replaces the rule, and exhaustiveness stays. | T13 (new): exhaustive `run_qualifies` over all support paths for small K, against an independent exact-rational oracle. |
| `T13_explicit_infinities_saturation_and_stable_epsilon` | None. Retired | Retired | Exercises infinities and floating-point saturation. §8.3 decisions are integer lookups with none of these. | T13 (new): large K and extreme epsilon: `build_run_table` either equals the oracle or returns `infeasible`, and construction with an uncovered table throws. `run_qualifies` has no failure path. Config domain checks move to `T8_node_constructor_rejects_invalid_local_config_domains`. |
| `T13_predictable_prior_wave_estimator` | None. Retired | Retired | Tests the prior-wave support estimator. §6.9 and §8.3 use the selected sample, so no estimator exists. | None needed: no estimator exists. T21 covers durations from the derived threshold. |
| `T13_rootmatched_candidate_yes_and_abstainers_are_not_no_votes` | 1 + 32 scripted | Changed | Line 377 pins K shrinking with abstention, which §§6.5 and 8.2 forbid, so the final count changes. | The fixture sets `sample_size=32` explicitly. K stays latched for the full sample: terminal abstentions cast no vote and do not reduce K. |
| `T13_unfinished_mismatch_abstains_until_done` | 1 + 32 scripted | Adapted | `Done` no longer exists; partial decode rules are in §6.6. | Undecoded replies abstain, and rescue adds no vote. |
| `T13_rootmatched_excluded_item_is_no_while_candidate_is_yes` | 1 + 32 scripted | Adapted | Stands (§6.6). | Same under `REPLY_MATCH`. |
| `T13_pending_lambda_survives_result_timer_and_transfers_on_admission` | 1 + 32 scripted | Changed | A redesign. It replies from one peer per round, so v3's majority counters never move and a transfer assertion would be vacuous. Its log ratio constants no longer exist. | The fixture sets `sample_size=32` explicitly, and at least 17 scripted peers reply in each round. A first round discloses `x` and votes nothing on it, because `x` first appeared after capture (§6.6), so its counters are 0 and 0. A second votes it present (`count_in=1`), and a third votes it absent (`count_out=1`). Asserts those exact counters and runs while `in_flight`, after `result_delay` when `awaiting_admission`, and after `TimerFired`. On admission `x` is active with the same counters and run, the record is consumed once, and the root run is unchanged unless `W` changes. |
| `T13_frozen_requires_both_confidence_barriers_and_emits_once` | 1 + 32 scripted | Changed | Item FINAL is no longer a gate (§8.7). Its last lines assert that an admission un-freezes and clears confidence, which v3 inverts: a batch is immutable and admission leaves the run alone. | The predicate is the root run, nonempty W, no FINAL-in Pending, no resync. Emit once per batch. Invert the last lines: admission after freeze changes nothing frozen. |
| `T13_colliding_body_changes_reset_root_confidence_without_id_change` | 1 + 1 → 1 + 32 scripted | Changed | The ordinary-admission branch is inverted: a colliding open body has no effect (§5.2). | Ordinary case: run unchanged. An active-body change to W: run cleared (§8.6). With a differing collision body, `same_ids_different_root` increments. |
| `T13_unsampled_late_done_is_not_extra_item_evidence` | 1 + 32 scripted | Adapted | Stands; generalized to every unsampled or late reply (§6.5). | Include replies from past rounds. |
| `T13_admission_after_completion_invalidates_captured_root_and_evidence` | v1: 1 + 32 scripted. Retired | Retired | Requires admission to invalidate a captured root. §5.2 and the owner rule forbid that: ordinary admission leaves `W` and the run untouched. | T17: admission in both orders changes no root, cell, vote or run. T22: a `W` change invalidates root scoring. |
| `T13_node_estimator_uses_only_completed_previous_wave` | v1: 1 + wire. Retired | Retired | Same estimator as `T13_predictable_prior_wave_estimator`; it no longer exists. | None needed: no estimator exists. T21 covers durations from the derived threshold. |
| `T13_node_fresh_uniform_distinct_samples_seeded_observations` | 1 + population, as in v1 | Adapted | Stands (§8.1), now with an exact portable draw. | Add a known-seed sample vector. |

## New cases

Every case below is required. **Test authors must differ from both the implementer and the contract author.**

An **independent oracle** is written from the span alone, in `test/oracle/`. It must not include a production header, as for the existing oracles. Oracles named below do not exist yet, and Stage B writes them. The harness must not derive expected values from the node.

| Group | Section | Oracle | Required cases |
|---|---|---|---|
| T13 (replacement) | §8.3 | `run_table_model`: slow exact-rational recursion, and a second independent generator for the table digest | Exact thresholds and vectors listed above, and table bytes with separate root and item lists inclusive of each `R`. Also a test that no role uses a threshold other than `success_threshold`, that `run_qualifies` never allocates, and that clamping at `R` holds |
| T17 ordinary arrival | §5.2, §5.7 | `set_class_model`: classes and sets from the event sequence | `AB\|D` versus `ABC\|D` with ordinary E arriving before C's admission, and in the other order. Both end at `ABC\|DE` with fresh ABC confidence. E changes no root, cell, vote, capture or run. Also: if AB froze first, it is not rewritten |
| T18 cut | §5.4 | `cut_model`: selection by §5.4 over random DAGs and conflicts | Completeness, conflicts, deferred children, parent chains, empty cut, non-idle request declined, arrivals after a cut, `auto_cut` off, `min_cut_interval`, no assignment by admission itself, the unconditional return step with `recovery_epoch` 0, each idle-cut trigger, a declined cut staying due and rescheduled by the resync, an automatic idle cut run only from `TimerFired`, with one transcript whichever event ended the round, and a large permanently deferred `U` with `min_cut_interval=0`, where idle disclosures drive repeated cuts at `O(\|U\| log \|U\|)` each outside the responder budget: pin the cut count and work per received message. Also the cut rate: at most one automatic idle cut between round ends, an empty cut not holding back a later cut made due by `U` changing, and no limit for rollover, tip, requested cuts or `D<3`. A removal that empties `W` with nothing else tracked makes a cut due. A child is satisfied by either variant of its parent TxId |
| T19 recovery | §7.1, §7.4 | `set_class_model` | Every row of §7.1 in both idle and nonidle states, with its precedence (including rejected-with-open-body, suspended-with-open-body and over-quota-with-open-body). Row 1 registers an uncharged alternate for a live record. Row 5 with a probation mark and while suspended. Already-admitted recovery with no second admission; duplicates; removal then readmission; callback before and after result; body after its epoch froze goes to U and consumes a dormant record; stale token ignored |
| T20 frozen history | §5.5, §5.6 | Existing commitment oracle | Batches immutable under removal and later voting; cumulative and prefix roots equal an independent oracle; historical polls answer `E_e` read-only; memory excludes per-epoch copies; `Frozen` chain checks |
| T21 abstention and delay | §6.5, §6.9, §8.2 | `vote_model`: votes and durations from a transcript | Terminal abstentions versus delayed replies: no vote and no K change; no waiting after the last reply; old replies not admitted to later rounds; consumed evidence not upgraded by rescue; growth and decay, with decay using the next sample's normal duration; `max_round_duration`; all-abstain spacing; lost messages; full blackout then heal; `D<3` timers and restart at `D=3` |
| T22 captured references | §6.2, §6.5, §6.7 | `capture_model`: `B_j`, exclusions and residuals | Capture survives live-set change; `B_j` immutable; equal-sized sets with nonzero difference decode correctly and do not get a minimal reply; `basis_check` alias case; residual invariant under `Ref` changes with a mutation proof; −x then +x across attempts; correlation by fixed offsets |
| T23 hostile input | §6.1, §6.6, §7.1, §12 | Hand-written literal bytes | Malformed cells; grinding collisions on short IDs; overcapacity at 2M and 2M+P; hostile exclusions in each encoding (unknown ID, outside basis, oversize, wrong population, trailing bytes). Also each of: bitmap with `set_size=2^64-1` and `exclusion_bytes=0`; rank first 5 then gap `2^64-1`; rank gap `FD 01 00` (noncanonical); `exclusion_count` above `exclusion_bytes` under rank; more than 262123 ranks; POLL with `set_size=2^31-1` and equal cell 0 draws `resource_limited`; probe with `n!=0` or `m` above its list; aliased `wanted` nonpunitive; short and uncorrelated frames; an unknown kind with a matching `poll_id` leaves its slot open and is counted; a peel over its claim limit commits nothing; a probe above the node's M abstains. Rejected ID with host admission; §7.1 row precedence; and no assertion, unchecked allocation or overflow |
| T24 async validation | §7.3, §7.4, §11.5 | Script of expected token states | `BodyOutcome` after cancel, disconnect and reorg is stale. A real admission still arrives by the journal. A removed and readmitted body cannot be promoted by an old callback. Capacity-refused admission ends its record. Parent closure duty of §1.5 at the host fixture |
| T25 transitions | §11 | `journal_model`: live set from a journal with loss | Journal overflow and resync, including wrong context, over M after the diff and idempotence; freeze and cut withheld while pending; stale sequence numbers; connect, disconnect and coalesced reorg reset; surviving above M; restart convergence; all of the §11.5 table; `last_error()` after every local failure; an `admitted` outcome after a resync that omitted the body expires at `awaiting_admission_limit`, with its veto |
| T26 sizing | §6.8 | Bounds only, because the policy is open | Decoded versus censored samples; a failed peel is not an exact bound; rollover reset; bounded fallback with floor; malicious samples and short fallbacks cannot change what a decoded reply votes or any REPLY_MATCH, though they can leave a reply undecoded and so abstaining; bounded banks; probing stops after first prefix; no repeated cell index within one message; the pre-peel residual list and workspace are borrowed; all-empty and all-nonempty lists produce no unchecked float-to-integer conversion; and forged cells give the same `peeled+3` with no effect beyond sizing. Assert these rules, not numeric defaults |
| T27 constraints | §7.5, §8.5 | `constraint_model`: the §8.5 fixed point by brute force | Dependency closure on chains; effective conflict resolution and tiebreaks; double FINAL-in anomaly; run clearing and no fabricated FINAL-out; each entry to `final_in_waiting`; every veto exit; reaching FINAL-in with `count_out` larger sets stored IN and blocks a conflicting body, so the state of seed 2730009 can't arise; a child with two tracked variants of its parent. No override case: §7.6 |
| T28 commitment | §1.6 | Independent from-scratch commitment | `apply` equals the oracle across random insert and erase paths; path independence; empty root; cost counted against the delta; `noexcept`; view use from a second thread |
| T29 staggered and idle arrival | §§5.4, 7.1 [SIM] | `set_class_model`, multi-node | Arrival spread over many rounds, with staggered cuts and several nodes; a single holder; a disclosing peer causing early cuts changes timing but never content; return step and stranding removed. Bounds adjusted to the simulation result before freeze |
| T30 peer churn during a run | §8.1 | `vote_model` | Connect and disconnect toggling between rounds cannot clear a run while success remains reachable, for `D` at and below K=32 and the default K=37, and above. K lowered only when `D<success_threshold(K)`, and raised only at rollover, tip or performed idle cut. Scoring stays against latched K |
| T31 Pending with no donors | §§7.3–7.5, 8.4 | `set_class_model` | FINAL-out on Pending ends item and record, and a later body enters `U`. FINAL-in Pending after `not_found`, refusal or disconnect enters `final_in_waiting`. Disconnect with no alternate adds no mark. Late claim supplies a donor. Limit and retry exits, and the awaiting limit for final and nonfinal records |
| T32 prefix selection and isolation | §§5.7, 6.4, 13 | `set_class_model` | Identical overlays reached with different epoch numbers reconcile by prefix root. A node with a losing prefix draws `prefix_mismatch` from `ABC` peers until the next tip, with `prefix_isolated_rounds` counting. No rejoin. Abstention reason follows the epoch hint, and state selection does not |
| T33 host-refused split | §§7.6, 13 | `vote_model` | Pins the stated limitation on both sides of a variant or conflict split. With only the split pair in `W`, at an even split, and at 65/35 from `D=41` upward, no side freezes within a bounded number of rounds, each host refuses the other side's body, nothing invalid is produced, and the next tip recovers. At 65/35 with `D` from 37 to 40 and K=37, the majority freezes within 263 rounds and the minority does not, so a population of 39 is that case and not the stall. At an 80/20 split the majority freezes and the minority does not. The fixture must state whether other items are in `W`, because an even-split pair may drop out and let them freeze (§13). Round counts follow §13's two tables only after the simulation lane confirms them. Depends on open owner question D6: any override or replacement changes only this test and the §7.3 `refused` row |
| T34 aggregate budget | §§6.4, 12 | Arithmetic of §12 by hand | Charge before work; both buckets checked; refund after reply; distinct peers cannot exceed the node bucket; a new connection starts at `C`; reconnects buy one poll; a mid-extension abstention refunds the `reply_cell_room` part only; extension work charged as it runs within the stated bounds of one item or one publication past budget, not as exact balances, and resumed rather than repeated after an abstention; historical service stages nothing; byte accounting counts the item record, the schedule row and the slot table per ID; cached and staged cells reach `max_cells+1` from M=131071 and stay at `max_cells` below it |
| T35 failure-mark attack | §12 | Hand count | One peer fabricating IDs at full rate: stops at `Q`, gets `failure_quota` once, and the worked case still completes through other peers. Charges and the flag reset at tip reset, so an honest peer with occasional `not_found` is never permanently muted. Refusal marks alone reach `Q` and refuse claims with no `PeerMisbehaved`. `max_donor_claims` stops one peer filling `P`. The global ceiling needs at least `ceil(F/Q)` PeerIds |
| T36 reorg and journal order | §§1.5, 11.2, 11.3 | `journal_model` | Reorg with staggered re-admission and post-reorg trim yields one `TipChanged` with complete `surviving`; deep reorg coalesces. Overflow across a tip. Tip mark not lost. Marks on an empty or failed unwind and none for a reset with no tip change, at the host fixture. Removals before the first mark are not forwarded. Resync with entries in any order; `S` equal to last applied; later entries held and applied after; an awaiting record absent from `entries` ends |

No T-number above implies that the case can pass under [SIM] rules until the simulation lane reports.

## Changes for contract v5

Where this section differs from a row above, this section wins. Dispositions above haven't been recounted. The v5 rules are a provisional candidate, so these are obligations for that candidate. **Don't pin a simulated number as a required result.** Rules hold, numbers don't.

### Changed groups

| Group | Change |
|---|---|
| T7 | `T7_static_reconciliation_7000_fresh_trials` must pass at K=3 on the node review's seeds, including delta 100 at zero jitter, with no stuck trial. Also pin the two-latency-group cases at N=4, 8 and 16 |
| T9 | `T9_full_mesh_5_20_100_nodes_with_always_on_pooling` must also pass with **zero link jitter**, including K=D=19 at 20 nodes. The 100 µs of jitter added at `5ac464ff5a` is a workaround, and the test lane adds this case |
| T10 | Adds `held`, `hold_limit` and `frozen_conflict`, the last two charging no donor. The "every `RefusalReason` handled alike" statement ends |
| T11 | Adds `mode=2` and kinds 5 and 6, goldens and malformed cases. A kind at or above 7 is now the unknown kind |
| T12 | Adds repair bounds, late records in fixed peer bytes, and peel work without a `c × |Ref|` term, by operation count |
| T13 | The obligation that no role uses a threshold other than `success_threshold` ends. `t_in`, `t_out` and the gate are derived and pinned at K in 3, 8, 16, 32, 37, 64, with K=37 alone marked as simulated. **Table bytes, `e'_K`, `T_r`, `R` and the digest don't change** |
| T16 | Adds an RTT rise after connect, with a late reply raising the estimate |
| T18 | Adds the cut window (cleared at each round end and at tip reset, not counting cuts at `D<3`), an empty cut only when nothing is eligible, no empty cut ahead of a due real cut, a removal and a discovery-caused cut waiting, a body failing only conflict with a selected body becoming active OUT, and one cut per `U` change when `U` stays entirely deferred. Don't pin "doesn't freeze in that time" except while peers keep voting the node off |
| T19 | Row 2 excludes contested members. Row 4 adds hold backoff |
| T21 | Adds a late reply casting no vote, decoding nothing and never matching a later round's slot. "Silence alone cannot move a preference" has the narrow exception of §8.2 |
| T23 | Adds hostile `mode=2` and repair frames. Its grinding case expects §8.5 and §6.12 |
| T27 | Adds counters capped at 2 and 8, a preferred member stored OUT, no preferred member once a member is retired, contested members OUT, one body per bucket. **Preference follows the larger counter except for FINAL items,** which the map previously left out (§8.4) |
| T29 | Stays, for variant B. The cut rules above apply |
| T30 | K lowered only at `D<t_in(K)` |
| T31 | A `hold_limit` on a FINAL-in record enters waiting. `frozen_conflict` ends the record and emits `final_in_frozen_conflict` |
| T32 | Its prefix-selection half stays. Its isolation half inverts: catch-up follows, except for a node that froze the losing side of a real conflict |
| T33 | Replaced. It pinned the stall, and now asserts the flip, the contested exit, and that other items freeze |

### New groups

| Group | Section | Oracle | Required cases |
|---|---|---|---|
| T37 vote rules and flip | §§8.2, 8.3, 8.5 | `vote_model`, `constraint_model` | Each threshold both sides. Under `a` votes ignored. Cap of 2 needing 3 failing rounds from a full lead. The tie coin only at `n=D`, one draw per round, deterministic by seed, and exact half splits at K=D leaving the lock. Both sides of a split at 90/10, 65/35 and even; `W` and root follow preference; a flip clears the run |
| T38 contested state | §8.5 | `constraint_model` | The clock, merged sets, 30 rounds, immunity with a FINAL-in or frozen member, stickiness against votes, surviving an idle cut, clearing at rollover and tip, the pair waiting in `U`, and the rest of `W` freezing |
| T39 hold outcomes and bounds | §§1.5, 7.3 | `set_class_model`, host cases | `held` in both arrival orders, a dead token, row 2 reclassification, no double admission. Hold backoff stops a refetch and clears on `HoldSpaceAvailable`. `HeldEvictable` on FINAL-out only. Each host limit at its boundary, including the one-shot outpoint limit |
| T40 dropping the loser | §§1.5, 7.6 | Host cases | Journal order, steps at most `loser_step_limit`, no owner lock, a tip change discarding the job, a large descendant cone, unchanged batch and overlay, failed revalidation, miner selection during the drop |
| T41 chains | §§1.5, 8.5 | Host cases, `constraint_model` | A held child of a held parent, depth limit, flip and flip back |
| T42 catch-up trigger | §6.11 | `set_class_model` | Not fired by a minority of mismatches, one round, inbound polls or a merely ahead node. Time-based `behind_epoch` |
| T43 catch-up subset | §6.11 | `set_class_model` | Different epoch numbers, MATCH on a retained overlay, later freeze, a probe, exit only after both, earlier batches byte-identical |
| T44 catch-up, each has an extra | §6.11 | `set_class_model` | `X` spreads, or `X` is rejected and the node stays a superset |
| T45 minorities | §§6.11, 13 | `set_class_model`, multi-node | **At 75-80% holders, the minority that hasn't frozen takes the winner and freezes other traffic.** A denied minority. A node that froze the loser: anomaly, batch unchanged, other items appended, tip reset clears it |
| T46 catch-up cost | §§6.11, 12 | Hand count | Charge before proof, no state retained, the serve interval, no extra bytes or allocation on a normal run |
| T47 repair at no cost | §6.12 | Hand count | Zero frames and state on ordinary runs, including equal-ID rounds below the trigger |
| T48 narrowing | §6.12 | `wire_model` | One and several differing buckets, at small and maximum M |
| T49 buckets | §§6.12, 8.5 | `constraint_model` | One body in `W`, compatible or not. Adoption at `a` reports of `root_vote`. Lower `TxKey` otherwise. A minority follows |
| T50 hostile repair | §§6.10, 6.12 | Hand-written bytes | Forged XOR, a hash not mapping to its ID, an oversized bucket, a differing count, a fake trigger, a peer occupying repair capacity, an invalid twin not blocking the real body |
| T51 cumulative scope | §6.12 | `set_class_model` | A collision in a frozen batch appends a compatible body, and leaves the batch untouched |
| T52 late replies | §§6.5, 6.9, 11.5 | `vote_model` | The record's oldest-stands rule, reply time above two rounds, kind 4 not measuring, release on disconnect, and no vote. The node review's scenarios at K=D, with N=4, 8 and 16 and a ×16 RTT jump |

Tests must cover both `-parallelmempool` settings in the daemon boundary cases.

## Changes for contract v5.1

Where this section differs from an earlier one, this section wins. The same warning applies: don't pin a simulated number as a required result. **T45 and T38 as written for v5 can't pass and are replaced here.** No test should pin §13's refused-body stall as required behaviour: it is an open defect, and a fix is expected to change it.

| Group | Change |
|---|---|
| T10 | Adds `hold_budget`: nonpunitive, no mark, backoff |
| T12 | Adds retries at most one per `rescue_interval`, by operation count |
| T19 | Row 2 no longer excludes contested members. In the idle column, a contested open body becomes active and makes no cut due, and any other stays in `U` |
| T27 | A contested member keeps its IN run, and its stored preference has no effect until a lift |
| T30 | `K=min(K,D)` at each round start. No clear at `D>=K`, at most one clear per value of K per epoch below it, no unsampled places, majority counters kept. **Replaces "K lowered only at `D<t_in(K)`".** The review's case: K latched at 37, D falls to 24, one silent or always-NO peer, and every item stays in, with freezing |
| T31 | A `hold_budget` on a FINAL-in record enters waiting, and backoff doesn't stop its retries |
| T32 | Its catch-up half follows T42 and T45 below |
| T38 contested state | Clock per outpoint, running across rollovers, earliest for a merged set, 30 rounds, immunity with a FINAL-in or frozen member. **A mark survives rollover and idle cuts and clears at tip reset, replacing "clearing at rollover".** A later body spending the outpoint is marked, and a lone body keeps its mark. FINAL-in lifts the marks on the outpoints it spends. A denial bit lifts at a later `TxAdmitted` giving two tracked spenders, and a bound bit doesn't. The limit of `max_indexed_inputs`, with a count |
| T39 hold outcomes and bounds | `conflict_outpoints` required on `hold_limit` and illegal on anything else: unsorted, duplicate, empty, oversized. A mark on an outpoint no tracked body spends yet, applied when the body arrives, in both orders. `hold_budget` sets no mark. `HoldSpaceAvailable` clears backoff, then a disclosure refetches, in order, across a tip change too. The one-shot limit counts distinct bodies, and an over-limit body draws `hold_limit`. An over-donor-limit body draws `hold_budget` |
| T40 | Adds the pause between steps |
| T42 catch-up trigger | At `> K-a`, including the larger side of a split at a 35% other-prefix share. Not at `K-a` exactly, one round or inbound polls. `prefix_isolated_rounds` at the same count |
| T43 catch-up subset | At K=3, D=3 and at K=D=37, with every peer honest, on 200 ms links: a run reaches its length. Rounds no closer than the poll interval. A refused poll doesn't restart the responder's interval. The probe is outside K, casts no vote, and exit needs a non-abstaining probe plus a freeze, or `W` empty |
| T44 | A superset whose extra nobody selects freezes nothing more, and moves to the standing interval after the wait |
| T45 minorities | **At 75-80% holders, the minority that hasn't frozen takes the winner and freezes other traffic.** A denied node freezes nothing more while holders' roots differ, then recovers after `HoldSpaceAvailable`. A marked node holding the winner recovers on FINAL-in. A node that froze the loser: anomaly, batch unchanged, standing interval, **no later batch, replacing "other items appended"**, unless at least `a` peers share its root, and reset at the tip |
| T46 | Adds the probe's charge, and the interval at 500 ms |
| T50 | Adds a hostile share of reporters occupying repair capacity, not just one peer |
| T52 | A frame under 82 bytes sets no estimate |

| New group | Section | Oracle | Required cases |
|---|---|---|---|
| T53 hostile retained reply | §§6.7, 12 | Hand count, on the fixed peel form | A hostile retained `max_cells` reply under a stream of admissions: attempts bounded by `rescue_interval` whatever the rate, round robin across dirty replies, a dirty reply released at round end, no timer scheduled, deterministic across runs. Measure the time per attempt at M=65536. The measurement isn't a pass condition |

## Changes for contract v5.2

Where this section differs from an earlier one, this section wins. **Don't test completion of catch-up under traffic, or FINAL-out's behaviour in catch-up, as required.** Both are held (§6.11). Quiet-network cases stay.

| Group | Change |
|---|---|
| T38 | `hold_limit` listing an outpoint with two tracked spenders sets no bit. One with one spender sets it. A second spender's `TxAdmitted` after the outcome lifts it, in both arrival orders. A lift leaves a running clock alone, and past the bound the bound bit follows at the next round end. At the table's limit, a conflict set with an unrecorded outpoint is contested with no record, and a denied lone body isn't marked, counted |
| T39 | Host case: `hold_limit` only after validation, so a bad-signature body at a full `H` never lists an outpoint. With no budget to validate, `hold_budget` |
| T43 | The probe follows the round's polls. A one-poll budget serves `mode=2`, the probe abstains and nothing else changes. Quiet network only |
| T45 | Recovery after `HoldSpaceAvailable` applies when `H` was the limit. Over the count, the node stays apart until the tip. Quiet network only for the subset case |
| T46 | Retained overlay lookup by root with no scan, at M records. `mode=2` and REPAIR_REQ on separate timers |
| Sizing tests | "Never returns to probing" is about sizing only, and a catch-up probe gives no sample |

## Changes for contract v5.3

Where this section differs from an earlier one, this section wins. Don't pin any figure in §13's denial tables, the refused-body defect, or catch-up's figures under traffic or loss. **The hold on FINAL-out in catch-up ends: it works there as elsewhere.** A run of catch-up under traffic is worth having on a node, as evidence, not yet as a required result. **T38's "a lift leaves a running clock alone" is replaced.**

| Group | Change |
|---|---|
| T38 | The first lift with a running clock restarts it and sets the restart bit, once per outpoint per tip. A second denial and lift leaves the clock running, and past the bound the bound bit follows. The pair is in `W` at most 60 rounds on an outpoint. No bound bit while a denial bit is set. A clock runs on, and the bound fires, once an outpoint is down to one spender, including a removal still in the journal. A lift with no running clock starts one and doesn't use the restart |
| T39 | Host case: a count refusal for a two-input body lists only the outpoint at the limit, so a lone spender of the other is unmarked. When a body is over the count and `H` is also full, the host checks the count first, so the count's list applies |
| T45 | Over the count, the node stays apart until the tip with the gate off. A recovered node isn't past the bound on its first lift |
| T54 evidence gate, new | Only with `evidence_gate` true. **With it false, frames, state and actions are identical to a build without it.** `gate_waiting` collects votes and contributes nothing else. 3 consecutive rounds at `y>=a`, and a miss clears the count. One `displace` fetch per outpoint per tip, whatever its result. A second refused body on that outpoint gets none. Host: exceeds the count by one, displaces a held body first on a listed outpoint, never a mempool or frozen one |

## Changes for contract v5.4

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| §8.2 table | K=3 is `t_in=2`. K=4, 5 and 6 are 3, 4 and 5. Every other K is unchanged |
| T7, T9, T17 | At K=3 to 6, one silent or lacking peer leaves every stored-IN item IN. At K=3, a silent peer still prevents a freeze, with no churn. Two silent peers at K=7 and 8 still shed |
| T27 | **The second arm of `T27_counter_cap` is wrong.** A stored-OUT member that isn't kept is blocked and gets no IN run. Add its overtaking, or the bound, as how it reaches FINAL-in. The scenario model applies row 2 at reply time, before reading blocking for step 2 |
| T35 | The worked case completes with the new `t_in` |
| T37 | `T37_both_sides` models blocking in `ItemState` |
| T21, T22 | These need another body that stays in `W`, since §5.4's cut discards item state in the same `TimerFired` |

## Changes for contract v5.5

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| §8.2 table | `t_in` is 3, 3, 4, 5, 5 and 6 at K=3 to 8. K=3 stays at 3, undoing v5.4's row. K=8 goes from 7 to 6. `a+1` from K=9, so 12, 21, 24 and 40 at K=16, 32, 37 and 64 don't move |
| T7, T9, T17 | At K=3, one lagging peer sheds until it fetches, and a refuser sheds the body while other traffic freezes without it. A silent peer holds off a freeze with no churn. At K=4 to 8, one silent or lacking peer leaves a stored-IN item IN. At K=7 and 8, two silent peers leave it IN too, and the root qualifies in 111 and 42 rounds |
| T13 | K=8 row is `{8, 6, 6, 5, 7}`, and K=3 stays |
| T21, T22 | K=8's "6 replies of 8" now stays IN. The T22 cases passed on a scratch build with the oracle's formula changed, with no other edit |
| T35 | The worked case completes. Its first batch can lack `x`, since K=3 peers shed it while N1 lacks it |
| T33, T37 to T41 | `Config{}.contested_bound` is zero. A case at K of 10 or less using the default sees the derived bound. Explicit values and K of 11 or more are unchanged |
| T27 | Can pin the delay: at K=37 with margin 8 and `y>=33`, a member overtakes in round 9 and reaches FINAL-in in round 12, with no run for the overtaking round |

## Changes for contract v5.6

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| Fixtures, every group | `D<7` opens no round, so a mesh needs at least 8 nodes. With only the gate moved to 7, 148 of 350 acceptance cases fail on a scratch build, most because a small fixture no longer runs rounds: T19 20, Host 19, T23 14, T25 12, T8 11, T31 9, T26 8, T18 6, T10 5, T24 5, T7 4, T11 4, T16 4, T17 3, T32 3, T12 2, T15 2, T22 2, T28 2, T29 2, T9 2, and T13, T21, T34, T36, T37, T43, T47, T51 and T52 1 each. Not triaged case by case. Host cases that test the harness may only need a larger mesh |
| T21 | `T21_d_below_three_timers_and_restart_at_three` becomes `D<7` and 7. Add an open round finishing, and marks and clocks across a drop |
| T7, T9, T17, T35, T43 | K=3 to 6 are named in 15 lines of the acceptance tests. T43 and T9's three-node case name K=3, and T35 has N1 at K=4. All need rewriting at K of 7 or more, and T17's and T35's worked cases need at least 8 nodes |
| T13 | K=3's digest and check rows stay. `vote_thresholds` pins move to K=7 and up where they're behaviour |
| T37 | Conflict rule: add `y+n>=a` with a plurality at K=8 and K=37, and with `y=n` no move. Don't pin that the rule moves no counter in the zone |
| T38, T33, T39 to T41 | Bound defaults: 69, 43, 38, 73, 47, 47, 37, 34, 50, 39 at K=7 to 16, and 30 at K=37. Cases at K=32 and 37 don't move |
| T18 | Add §5.4's pacing: a repeated identical idle cut waits for `idle_poll_interval`, and a changed `U`, a freeze, a rollover or a tip ends that |
| T27 | Add the three-way case in §8.5: A-B on `o1`, B-C on `o2`, all marked, A then B reaching FINAL-in: `o1` alone lifts, `conflict_double_final_in` once, neither freezes. Add a relatch past the bound |

## Changes for contract v5.6.1

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| T27 | Closure blocks a child no conflict step kept. Add a stored-OUT child in no set whose parent leaves `W`: its run clears at step 3 and the next step 2 gives none. Add a child of a stored-OUT parent, and a contested child. The mixed and large random cases change where this occurs, 79 times by the test lane's count |

## Changes for contract v5.7

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| T27, T37 | The conflict rule's third branch reads the plurality floor, 30 at K=37. Cases written at floor `a` with `y+n` from 23 to 29 change. Add `y+n` of 29 and 30, a value above K, and a value below `a`. Add a Pending child of a parent out of `W`, and contested chains at `L` per level |
| Pacing cases | Pacing starts after `repeat_cut_hold`. A case that expects it from the first repeat sets the hold to zero. Add discovery while idle and a requested cut, neither ending it |
| New, one case | §6.11's retired child, to test the hand trace |

## Changes for contract v5.8

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| T27 three-way | C stays out of `W` after B's FINAL-in and gains no IN run. The anomaly pin becomes 1, and none of A, B and C freezes |
| T27, new | C reaching FINAL-in before B gives 2. A-B, C-D, then B-C, all FINAL-in, gives 3 on node and oracle. A body conflicting a FINAL-in member that closure removed stays out |

## Changes for contract v5.9

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| Bound cases, chiefly T38, and check T21, T41, T45 and the oracle self-tests | A bound reached in under 2 s of simulated time no longer marks. Set `contested_min_time` to zero, or advance time |
| New | No mark before the time with rounds past the bound. A mark at the first round end after it. A lift's restart not moving it. Zero turning it off |

## Changes for contract v5.10

Where this section differs from an earlier one, this section wins. Don't pin `stalled_relay_after`'s 30 s, or either outcome of N1.

| Group | Change |
|---|---|
| New: later IDs | A frame `[x, y]` where `x` empties `W` and `y` is open: `y` is active stored OUT at the frame's end, a cut is due, and after that cut `y` is back and IN |
| New: order | The same frame as `[y, x]` gives the same classes, `W`, root and due cut |
| New: idle frame | A frame starting idle keeps every ID in the idle column. An open non-contested body stays open, and a row 8 ID gets a dormant record |
| New: row 8 | In the later-IDs frame, a row 8 ID gets a targeted record and FetchBody, and the cut makes that record dormant |
| New: run survives | A frame that changes `W` and restores it leaves a root run and an IN run standing. A frame that leaves `W` changed clears the root run, as §8.6 says |
| New: `auto_cut` off | In the later-IDs frame, `y` stays active stored OUT until an `EpochCutRequest` |
| New: votes before the cut | With a nonzero `min_cut_interval`, votes gained by `y` before the cut are discarded by it |
| Daemon | `rel-floodstall` and `rel-burst` with item 13 built: unrelated transactions reach every node. No assertion on freezing |

## Changes for contract v5.11

Where this section differs from an earlier one, this section wins. Don't pin `stalled_relay_after`'s 30 s, the F4 figure, or either outcome of N1. **The review requires "run survives" and its opposite below before freeze.**

| Group | Change |
|---|---|
| v5.10's order case | Now holds at a quota too: rows 3 and 6 are read in ascending ID order. Add a frame that crosses a donor quota, in both given orders, with the same IDs refused |
| New: bucket twin | A frame that swaps a bucket twin's contributing body, with the same IDs, clears the root run. This is "run survives"'s opposite |
| New: poll abstains after peeling | A poll that decodes positives when the fallback prefix can't be paid for: REPLY_ABSTAIN(resource_limited), no `FetchBody`, no `Ref` change, no row 2 activation. With budget, the same poll does start the fetch |
| New: two frames | One `apply` where a reply's frame changes `W` and the rescue restores it: the root run stays cleared. If the reply's frame empties `W`, the rescue's IDs take the idle column |
| Host: `hold_budget` | A per-donor refusal has no mark, bit or clock for a lone spender, and no refetch from another donor until `HoldSpaceAvailable`. A case that assumes another donor delivers at once is wrong |
| Daemon, replacing v5.10's | With item 13 built: an open, an active and a retired body all relay once past the age. A cut, a rollover and a tip reset don't restart age, a new admission does, and a relay at admission uses the once. A held body doesn't relay, and a frozen one doesn't until a tip undoes it. `rel-floodstall` and `rel-burst` again: unrelated transactions on every node. Record frozen counts, with no assertion: freezing may change |
| N1 at a larger D | One run of about `D×64` pairs at D above 7, to test the hand ceiling. Records, not asserts |
| Notes, not cases | The tests tree's `CONTRACT-QUESTIONS.md` still says T27 expects C in W, and this file's T27 note says "neither freezes": v5.8 requires none of A, B and C freezes, with C gaining no IN run |

## Changes for contract v5.12

Where this section differs from an earlier one, this section wins. Don't pin the 30 s, the 2 s, a cut interval's latency, or any N1 rate.

| Group | Change |
|---|---|
| T18 cut interval | **Changed.** A cut that returns an active or retired body runs at the next `TimerFired` whatever `min_cut_interval` is. A cut that returns none still waits for it. `T18_min_cut_interval_spaces_automatic_cuts_and_not_requests` and the spacing cases in `arrival_tests.cpp` change to that |
| New: re-vote at a nonzero interval | A body voted out while idle is back and selected at the next timer, with the interval at 1 s |
| Backoff | **Changed.** After `hold_budget` from donor P, a disclosure by donor Q fetches at once, and P's doesn't until `HoldSpaceAvailable`. After `hold_limit`, no donor fetches until then |
| Row 2 joins a live item | Probation-marked FINAL-in Pending item, a body under the ID with another hash in `U`, then a disclosure: the body is active and shares FINAL-in, the record and its veto stay, and nothing resets |
| Eligible | T19's twin case also asserts the higher twin doesn't contribute and the ID is in `X`. The "bucket twin" row is no longer required before freeze. It's reachable only through the row-2 route above |
| Order at a limit | Add a frame that crosses `max_pending` in both given orders, with the same IDs refused. Row 6 needs no case |
| v5.11's daemon row | **Changed.** "Once" is per peer connection, counting only unsuppressed relays: a peer connecting after the age gets it once, a relay at admission that skipped a peer doesn't count, and a healed partition relays across. Frozen bodies aren't relayed |
| Daemon, waiting child | At the waiting deadline or a full waiting set, the answer is `hold_budget`, and a later disclosure by another donor fetches. `-snowstormwaittransient=0` restores the old answer for a control |
| Owed runs | An attacker with the 2 s floor. K=37 with floor 0 on fast rounds and the link-at-a-time join. K=8's shape at 0.5 s. Ordinary load with the new cut rule. N1 at K=37. One-ID frames since Q34 |

## Changes for contract v5.13

Where this section differs from an earlier one, this section wins. Don't pin the share's 1/8, the half-full point, `stall_cut_after` or any K=37 rate.

| Group | Change |
|---|---|
| Backoff | **Changed from v5.12.** After `hold_budget` with `hold_scope=donor` from donor P, a disclosure by donor Q fetches at once and P's waits for `HoldSpaceAvailable`. With `hold_scope=node`, no donor fetches until then. `hold_limit` as before |
| `hold_scope` validity | A `hold_budget` outcome without `hold_scope`, and any other outcome with it, are handled as the matching `conflict_outpoints` cases are |
| FINAL-in after a join | Row 2 joins a twin to a FINAL-in Pending item. A retry then fails: the record enters `final_in_waiting` and keeps its veto, and ends only through §7.5's exits |
| T18 cut interval | Unchanged from v5.12 |
| Daemon, waiting child | Deadline refusal: `hold_budget`, `donor`. Full set: `hold_budget`, `node`. Over the share, once the set is half full: `hold_budget`, `donor`. `-snowstormwaitshare=0` turns the share off. The unit cases `one_donor_can_fill_the_waiting_set`, `a_donor_share_leaves_room_for_others` and `a_pressure_share_lets_one_donor_use_the_empty_half` stand |
| Daemon, item 13 | A reconnecting peer is rescanned once per connection. Add a case that repeated reconnects are bounded by the host's limit |
| Daemon, item 14 | The owner thread doesn't write frames. Keep the starvation cell as a regression run, not a pinned test |
| Owed runs | The K=37 stall at loads without starvation, with per-item dumps of more nodes. An attacker against the scoped backoff and the share. The stall cut, if the owner wants it tried |

## Changes for contract v5.14

Where this section differs from an earlier one, this section wins. Don't pin `stall_cut_after`, `hold_backoff_limit`, the 1,024 walk or any K=37 rate.

| Group | Change |
|---|---|
| Row 2 join, donors | T27's case: after the join no disclosure registers a donor. Raising `max_final_in_retries` so the failed retry isn't the last is the right reading of §7.5, which ends the record after the last retry fails. Add: a §6.12 repair that finds the record's expected hash ends the record by admission |
| Daemon, other host limits | A body over the ancestor walk is refused `hold_budget`, `node`. A full outpoint table is `node` |
| Proposed rules | No tests for scoped clearing or the stall cut until adopted |
| Owed runs | More K=37 sequence A under CPU starvation on `hold_scope`, for a rate. The slow-call log if a long core call recurs |

## Changes for contract v5.15

Where this section differs from an earlier one, this section wins. v5.14's oracle row repeated v5.13's map and is removed. Don't pin the 1,024 walk, the depth of 3, the table size or any refill rate.

| Group | Change |
|---|---|
| Daemon, space-event conformance | With a `hold_budget` outstanding and its limit still full, no `HoldSpaceAvailable` is sent however long it waits. When the limit has room, one is sent within a second. For a donor bucket: refused, then sent once the bucket has refilled to the refused charge, and not before. The current daemon fails this |
| Daemon, walk refetch | A body refused by the ancestor walk (`hold_budget`, `node`) is refetched after a dropping job removes enough of its ancestors, through a space event, without a block |
| Daemon, depth | A body over depth 3 under a held parent is refused `hold_budget`, `node`, not a lasting refusal. When a held ancestor leaves holding, a space event comes and the body is refetched and held |
| Daemon, outpoint table | With the table full, a body is refused `hold_limit` with the outpoints it shares with tracked bodies, and those outpoints are marked at the core |
| Daemon, inputs and self-displacement | Over `max_inputs_per_body`: `resource`, a refusal mark, no refetch until the tip. A body whose ancestors include what it would displace: `context`, the same |
| Proposed rules | Still no tests for scoped clearing or the stall cut |
| Owed runs | K=37 sequence A, CPU-starved and unloaded, on a host whose space events follow item 11 |

## Changes for contract v5.16

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| Daemon, outpoint table | A bad-signature body refused for a full table marks nothing: validation runs first |
| Daemon, bucket cap | A body whose charge exceeds the donor bucket is refused `hold_budget` while the bucket isn't full, gets an event when it is, and is then held |
| Daemon, outstanding | One event answers all refusals outstanding when it's sent. With no new refusal, a limit gaining room later sends nothing more |
| Daemon, waiting deadline | **Changed from v5.15:** the deadline's event comes when the waited-for parent becomes tracked, not when the set has room. Update the conformance row to match |
| Daemon, no conflict any more | The race answer is ordinary admission's result, with no refusal mark |
| Daemon, coin spent twice in held ancestry | `context`, a refusal mark, no refetch until the tip |
| R1 attack | A regression run of the double spend with a chain of 5 at 38 nodes. It is expected to stop freezing until the block under the current rules. If proposal (a) or (b) is adopted, it should freeze before the block |

## Changes for contract v5.17

Where this section differs from an earlier one, this section wins. v5.15's and v5.16's daemon rows for depth, the walk and the outpoint table are **retired**. Don't pin the memory share, the bucket size or n.

| Group | Change |
|---|---|
| Daemon, map | Two held bodies on both sides of one outpoint and the mempool spender are all found by one lookup. A freeze removes every other spender and its descendants, held or in the mempool part |
| Daemon, chain | A double spend with a held chain of 1,100 descendants is held whole, with no depth or walk refusal, and the losing node freezes before the block |
| Daemon, ancestry | Refused `context`: a body spending a coin its own ancestor spends; a body whose parents conflict with each other; a body that would displace its own ancestor. Accepted: the same shapes on separate branches |
| Daemon, cost | Admitting a body with one held parent at depth 1,000 takes no more work than at depth 1, within a constant |
| Daemon, one-shot | A fourth variant of one outpoint in a tip is `hold_limit`, even after the first three were evicted |
| Daemon, entry | A body with no conflict and mempool parents is an ordinary admission, with no hold path and no race |
| R1 attack | The chain-of-5 run should freeze before the block. Add the full-pool variant as an owed run, expected to stall until a block unless the eviction proposal is adopted |

## Changes for contract v5.18

Where this section differs from an earlier one, this section wins. v5.17's "Daemon, memory" row described a held body evicting a mempool body, which is now forbidden, and is removed. Don't pin the 1/8 shares, step sizes or n.

| Group | Change |
|---|---|
| Daemon, holding's room | With holding's room full, a held body with a higher fee rate evicts the lowest held body, never a mempool body. A conflicting body that can't evict is `hold_limit` with its outpoints; a child sharing none is `hold_budget` `node`, with an event when a held body leaves |
| Daemon, congestion | With the mempool part full of honest bodies above the winner's fee rate and its minimum fee above the winner's, a double spend's winner is still held at the losing node, and that node freezes before the block |
| Daemon, FINAL-out eviction | A FINAL-out mempool body is evicted first when room is needed, with its descendants, including ones that aren't FINAL-out |
| Daemon, ladder DAG | A mempool ladder of 10,000 bodies, each spending the two before it, with a held child at the end: the child is admitted with work linear in the ladder, and a merge of nested parents is skipped |
| Daemon, variant-pair child | With variants V1 in the mempool part and V2 held, a child spending V:0 is accepted, linked to V1. When V2 wins, the child is relinked and stays |
| Daemon, child added mid-drop | During a drop of a large loser cone, a child admitted to a loser between steps is removed by the same job |
| Daemon, missing parent | A holding candidate with an input from an absent parent waits on item 5's path, with `hold_budget` at its deadline |
| Daemon, untracked entry | With M reached, a body conflicting only with an untracked mempool entry is a holding candidate, not an ordinary admission |
| Daemon, Avalanche | With `-snowstorm=1`, Avalanche pre-consensus doesn't run; block-level Avalanche does |
| Daemon, charging | A merge or walk step isn't run until its bucket can pay for it, and none is capped |

## Changes for contract v5.19

Where this section differs from an earlier one, this section wins. Don't pin chunk sizes, the 1/8, or n.

| Group | Change |
|---|---|
| U1, walk | Held h and mempool c spend one outpoint; x spends `h:0` and `c:0`: x is refused `context` |
| U1, merge | The same pair split across two held parents' sets whose union isn't nested: the child is refused `context` |
| U2, long chain | At a losing node, a winner chain longer than holding's room is held whole once the losing side's cone goes FINAL-out and its room is taken, and the node freezes before the block. At a congested node with a one-body losing side, a chain longer than holding's room plus that body stalls until the block, as §13 states |
| Eviction mid-walk | A mempool ancestor evicted between chunks: the commit finds it, redoes the affected work from kept progress, and doesn't charge completed chunks again |
| Dry bucket | A body whose walk outruns the donor's bucket waits with progress kept, finishes on refill, and at the waiting deadline is answered `hold_budget` and resumes on refetch |
| U5, relink | After a variant relink, a descendant double-spending the variants' shared input is refused `context` |
| Sibling cache | Two held children of one deep mempool parent: the second pays no walk, only its lookups |
| Borrowing | With holding idle, the mempool part uses holding's room; a held body then evicts only borrowed mempool bodies, lowest fee rate first, until the mempool part is back to 7/8. With the mempool idle, holding uses its room and gives it back on demand |
| Avalanche | `-snowstorm=1` with pre-consensus requested is refused or forced off at startup |

## Changes for contract v5.20

Where this section differs from an earlier one, this section wins. Don't pin chunk sizes, the 1/8, or n.

| Group | Change |
|---|---|
| Eviction mid-walk (replaces v5.19's row) | A mempool ancestor evicted between chunks takes its descendants, x's parent among them: the commit finds a missing parent and x goes to item 5's waiting path. It isn't refused, and its kept progress is reused, not recharged, when the parent returns |
| U2, long chain, congested | As v5.19's row, with ordinary arrivals following the losing cone's FINAL-out: the transferred room isn't reclaimed, and the held chain stays until the freeze |
| V2, honest descendant | At a losing node, C1' is in the mempool part and C1 held. A held x descending from a mempool child of C1', and conflicting elsewhere, is accepted under either lookup method |
| V3, frozen batch between chunks | A freeze retains a batch that x conflicts with while x's walk is in progress: the commit refuses x `frozen_conflict` |
| V3, one-shot fill between chunks | Other variants reach the one-shot count of 3 on x's outpoint mid-walk: the commit refuses x as the one-shot limit says |
| V3, progress after the deadline | x answered `hold_budget` at the waiting deadline; a refetch before the tip completes x without recharging its finished chunks |
| V4, relinked mempool child | A mempool child of a losing mempool variant has a walk set used by a held body. After the relink the set names the winner, and a commit during the relink waits for the swap |
| V5, progress eviction | Holding's room is full and progress is kept: a new held body evicts the progress, not a held body |

## Changes for contract v5.21

Where this section differs from an earlier one, this section wins. Don't pin chunk sizes, the 1/8, or n.

| Group | Change |
|---|---|
| U2, long chain, congested (replaces v5.20's row) | At a congested losing node, the winner chain fills holding's room and its tail is refused `hold_budget` `node`. The losing cone is named `HeldEvictable`, then ordinary arrivals evict that cone before any held body tries. `HoldSpaceAvailable` is sent at the naming, the arrivals don't gain the cone's room, the tail is refetched into it, and the node freezes before the block when the cone covers the chain's excess |
| W4, return of moved room | After the conflict's drop, the moved room is back in the mempool part. With the drop job lost to a full queue, it returns at that conflict's next `Frozen` or at the tip |
| V4, relinked mempool child (replaces v5.20's row) | A commit during a relink doesn't wait. It reads the unswapped walk set through the substitution entry and decides as it would on the swapped set |
| Commit during a relink | A held body's commit while the drop is still removing a large loser cone completes without waiting for any drop step, and gives the same result as after the swap |
| W3, progress eviction attack | An honest winner at a high fee rate needs several chunks; an attacker streams floor-fee held cone children into a full holding room. The winner's progress is never evicted, it's charged once, and it completes. The attacker's children evict only floor-fee bodies or are refused |
| V5, progress eviction (replaces v5.20's row) | Holding's room is full and progress is kept: a new held body with a higher fee rate than the progress's body evicts the progress before an equal-rate held body; a lower-rate one doesn't evict it |

## Changes for contract v5.22

Where this section differs from an earlier one, this section wins. Don't pin chunk sizes, the 1/8, or n.

| Group | Change |
|---|---|
| W3, progress eviction attack (replaces v5.21's row) | Holding's room is full, and an honest winner w needs several chunks. The attacker streams held cone children bidding above w. A child charged fewer tokens than w's progress doesn't evict that progress; one charged more does. Assert that each eviction of w's progress costs the attacker more charged tokens than w's recharge, and that w completes once the attacker's buckets can't pay for further evictions. Don't assert "never evicted" |
| V5, progress eviction (replaces v5.21's row) | A new held body with a higher fee rate but fewer charged tokens than kept progress evicts held bodies below its rate, not that progress |
| X2, eviction mid-relink | A FINAL-out loser variant with mempool and held children is evicted under room pressure after the relink entry is registered and before its swaps: the loser alone goes, and its children stay as the winner's. The same holds for expiry |
| X4, naming over a large cone | The core names a mempool body with a floor-fee cone of M/2 descendants. No step under the lock visits more than the step bound; the body's own room moves at once and the rest moves step by step, each step a room event; a body already moved by another naming isn't counted twice |
| X3, per-body return | Two named bodies on different outpoints of one conflict: each one's moved room returns when its own drop removes it, including one already evicted by an arrival. With the drop job lost, it returns at the next `Frozen` or the tip |

## Changes for contract v5.23

Where this section differs from an earlier one, this section wins. Don't pin chunk sizes, the 1/8, or n.

| Group | Change |
|---|---|
| Y1, one long attacker walk | One attacker held body A, under its own losing side, has been charged far more than an honest walk w. A's later chunks need room. Each eviction of w's progress spends credit from A equal to w's tokens; once A's unspent credit is below w's tokens, A's chunks can't evict w, and w completes. Assert that A's total evictions are bounded by its charged tokens over w's |
| Y1, honest against honest | Two honest walks of different sizes contend for full room: the larger is never evicted by the smaller, and both complete |
| Y2, return during a drop | A named loser's room returns while the winner chain it served is still held and holding is over its room: no held body is evicted, new held bodies see the lower room, and the mempool part regains room as the winners move |
| Y3, tip-only return | A named body whose conflict never freezes at this node keeps its moved room until the tip, and returns it there |
| Y4, tip change mid-visit | A tip change during a descendant visit discards it; no step runs after the tip |
| Y4, body gone before visit | A descendant evicted by an arrival before the visit reaches it is skipped, and its room stays with the mempool part |
| Y4, double naming | A descendant of two named bodies is moved once and returns at the later of their drops |
| Y5, progress ending | A body waiting on holding's room after losing to larger progress is sent `HoldSpaceAvailable` when that progress completes |

## Changes for contract v5.24

Where this section differs from an earlier one, this section wins. Don't pin chunk sizes, the 1/8, or n.

| Group | Change |
|---|---|
| Z1, input charge | Honest walk X has progress below honest walk M's, but X's progress plus its input charge exceeds M's progress. X's chunk doesn't evict M's progress, since the input charge isn't credit. M completes, then X |
| Z1, forfeit | A body whose progress was evicted has zero credit afterwards and can't evict its evictor's progress on its next chunk. Two walks contending for full room don't alternate, and both complete |

## Changes for contract v5.25

Where this section differs from an earlier one, this section wins. Don't pin chunk sizes, the 1/8, or n.

| Group | Change |
|---|---|
| D4, trimming a frozen winner's parent | A frozen held winner's mempool parent is the lowest fee rate in a full mempool. Ordinary arrivals don't trim it, and expiry doesn't take it before the tip. The winner stays templatable. After the tip, ordinary trimming applies |
| D4, over the limit | Frozen winners move from holding into a full mempool part: it exceeds its limit by at most holding's room until the tip, and arrivals that find only exempt bodies are refused as at a full mempool |
| D1, entries kept to the tip | With no cleanup swaps, a set built before a relink merged with one built after holds both keys: no false conflict, and the result matches the swapped case. Entries end at the tip |
| D2, mempool fall wakes a space wait | A space wait for holding's room is woken, with no poll, when a mempool removal makes borrowable room reach its need. No event is sent on a timer |
| D3, chunk excluded | A body's first chunk, before it runs, has zero credit and evicts no progress |

## Changes for contract v5.26

Where this section differs from an earlier one, this section wins. Don't pin chunk sizes, the 1/8, or n.

| Group | Change |
|---|---|
| D4, over the limit (replaces v5.25's row) | Frozen winners move from holding into a full mempool part. Non-exempt bodies are still trimmed first. Only once none remain does the part exceed its limit, by at most holding's current room until the tip. Holding doesn't reclaim that room before the tip, and arrivals that find only exempt bodies are refused as at a full mempool |
| Held ancestor of a frozen body | A frozen held winner's held, non-frozen parent has the lowest fee rate in a full holding room: no held arrival evicts it, and no reclaim of borrowed room evicts it, before the tip |
| Exact-hash exemption | A loser variant read through its substitution entry as a frozen winner isn't exempt, and is evicted first under room pressure |
| Incarnation under substitution | With entries kept to the tip, a commit whose parent link names the loser key passes the recheck against the winner and isn't redone |
| Mempool fall wakes a refusal | A new body refused `hold_budget` `node` for full holding room is sent `HoldSpaceAvailable` when a mempool removal makes borrowable room reach its size, within the once-per-second wire cap. A space wait is woken locally at once |
| Parked chunk | A chunk charged and then parked in a space wait runs on wake without a second charge |

## Changes for contract v5.27

Where this section differs from an earlier one, this section wins. Don't pin chunk sizes, the 1/8, or n. The fallback floor and `q` are profile values: tests take them from `Config` and don't hard-code 128.

| Group | Change |
|---|---|
| GF(2^64) known-answer vectors (new, independent oracle) | Fixed vectors: trace-0 inputs with their minimum roots, trace-1 inputs rejected, single-bit inputs including bits 58 and 63, pair cells at counts -2, 0 and +2 with their items, and negative opposite-sign cells that must be undecodable. Each must agree across two independent implementations before adoption, in `kept/field_tests.cpp` and `kept/cell_tests.cpp` or a vectors header. The scratch draft is not adopted |
| Historical fallback REPLY, poller side (new) | A poller receives a fallback REPLY from a historical-state responder whose epoch number differs from its own, and decodes it against the captured scope, set and dense-prefix indices, with the votes applied as §6.6 says |
| Empty cell (new) | A host-supplied policy's view of an all-empty lent residual, or an `empty` occupancy result, never sends below `max(fallback_floor_cells, lower bounds)` |
| Fallback floor (T26_* affected) | With the default `Config`, a responder's fallback is at least 128 cells, capped by room. Expectations that assumed 16 take the floor from `Config` |
| Calibration table (new) | The embedded table's digest matches its hash test, `SizingModel::digest()` returns it, and a table whose identity doesn't name the running decoder and schedule is refused |
| `Stats` fields (new; `check_map_coverage`) | The oldest open body's admitting-event time and the backlog size; the unfinished epoch's start, elapsed time and rounds; per-batch epoch duration; decode outcome counters for full, partial and none, and rescue completions; the sizing digest, all zero for the built-in |
| Censored reporting (harness) | Unfinished epochs and still-open bodies are reported beside completed latencies |
| v5.26 Low: holding floors | With frozen overflow, the owning part's shortfall lasts until the tip and is no more than the exempt room |
| v5.26 Low: drop and frozen descendant | A later freeze of a rival of a frozen body's ancestor: the drop may remove the frozen body, and the overlay then fails ordinary validation and falls back |
| v5.26 Low: incarnation at registration | A loser-keyed link is checked against the winner's incarnation recorded at registration. A later change of the winner is detected |
| Parked chunk evicted | A chunk parked in a space wait whose progress is evicted is lost, and its charge isn't refunded |
| Q1, if the owner changes the rule (no change now) | These would be affected: `T18_return_step_is_unconditional_with_recovery_epoch_zero`, `T27_veto_exit_by_idle_cut`, `T38_pair_alone_waits_in_u_through_an_idle_cut_and_a_tip_clears_it`, `T19_frame_votes_before_the_cut_are_discarded_by_it`, `T18_a_reply_after_a_return_step_that_selects_nothing_decodes_against_the_new_reference`, and the oracles `cut_model` and `vote_model` |
| R4, variant not exempt | A frozen child linked to its parent TxId's mempool loser variant: that variant isn't exempt, and is evicted first under room pressure; the frozen winner of that ID stays. With the drop job not yet started, or lost to a full queue, trimming or expiring the variant takes it alone, and the frozen child survives |
| R3, smallest need first | Two space waits and a refused body with different needs: a mempool removal wakes only those whose need fits the room, smallest first |
| R5, rolling minimum fee | With exempt frozen bodies filling the pool, an arrival is trimmed and the rolling minimum fee rate rises by the ordinary rule from the trimmed arrival's rate plus the increment, not to the exempt bodies' rate |
| Entry registration | Before the drop worker's first step, a trim of a frozen ID's loser variant takes it alone through the frozen view; after registration, through the entry. A rebuilt job registers no entry twice. A full holding room doesn't refuse registration |

## Changes for contract v5.28

Where this section differs from an earlier one, this section wins. **The oracles `cut_model` and `vote_model` change because the owner changed the rule (Q1),** not to match an implementation. Their v5.27 behaviour is preserved in the v5.27 archive.

| Group | Change |
|---|---|
| `T18_return_step_is_unconditional_with_recovery_epoch_zero` | Replaced: an idle cut keeps active and retired bodies and their item state, and live records keep their `recovery_epoch` and item state. Only the root run clears |
| `T27_veto_exit_by_idle_cut` | Replaced: an idle cut doesn't end a FINAL-in waiting veto. The veto ends at admission, retries, `final_in_wait_limit` or the tip |
| `T38_pair_alone_waits_in_u_through_an_idle_cut_and_a_tip_clears_it` | Revised: the pair's bodies keep their tallies across the idle cut, and the tip clears them |
| `T19_frame_votes_before_the_cut_are_discarded_by_it` | Replaced: votes before an idle cut are kept in the item's counters |
| `T18_a_reply_after_a_return_step_that_selects_nothing_decodes_against_the_new_reference` | Revised: with kept active bodies, the reference after the cut still contains them |
| Selection skips FINAL-out (new) | A body in `U` whose ID is FINAL-out this epoch isn't selected at an idle cut. After rollover or the tip it is |
| Kept active conflict (new) | A body in `U` conflicting with a kept active body activates stored OUT, and both are voted |
| Stranding bound (new) | With no other traffic, a FINAL-out body waits until the tip. An active stored-OUT body polled at `idle_poll_interval` moves IN when votes carry it. For a node that disagrees with a freeze, see H1 |
| Claim reservation (Q40) | `T12_fifty_heights_twenty_nodes_allocated_byte_soak` keeps its strict-half check at M=256 with the 128-cell floor. A peel whose claims outgrow the initial reservation grows to the limit, and its result, committed claims and order match a peel with the full limit reserved |
| Default model (Q38) | With no model configured, the digest is zero. With `calibrated_sizing_model(q)` passed, the digest is the table's |
| Host policy floor | A host-supplied policy returning less than the floor is raised to the floor. The lower bounds aren't enforced on it |
| Censored split | Open and active not-yet-frozen bodies are reported separately |
| R4 mempool child | A loser variant with a frozen mempool child isn't trimmed or expired until the drop relinks the child. Afterwards it goes first |
| `epoch_elapsed` | Elapsed time equals the last applied input's time minus the epoch's start, with no wall clock |
| Decode counters | A malformed, over-size or unsolicited reply changes no decode-outcome counter |
| H1, disagreeing node | `W` empty, a body this node retired as FINAL-out and peers froze: an idle cut keeps it retired, and the node freezes nothing more until the tip unless `a` peers share its root. A row for the owner's weighing, not a fix |
| M3, kept record admitted | A current-epoch record kept across an idle cut: admitting its body while `W` is empty activates it with the record's counters and stored preference |
| M4, Pending FINAL-out marker | A Pending item reaches FINAL-out. A later body under that ID enters `U` and isn't selected at an idle cut before rollover or the tip |
| M5, relatch across an idle cut | A kept run, K lowered by a disconnect and raised at the next idle cut: the raise clears the nonterminal run and keeps the counters |
| M6, every path | A loser variant linked to a frozen mempool child isn't evicted by `HeldEvictable`-first eviction or reclaim of borrowed room until the drop relinks the child |
| N1, marker caps | One donor discloses IDs that are voted out until its live-record limit binds: further markers from it aren't kept, `final_out_markers_refused` counts them, and honest claims and tracking are unaffected. At the table's cap `P` the same holds node-wide. A marker gets no votes and isn't in `Ref` or a capture |

## Changes for contract v5.29

Where this section differs from an earlier one, this section wins. **The oracles `vote_model`, `set_class_model` and `capture_model` change because the owner changed the rule (H1),** not to match an implementation. Their v5.28 behaviour is preserved in the v5.28 archive. `cut_model` and `wire_model` are unchanged.

| Group | Change |
|---|---|
| `T27_a_node_that_retired_a_child_peers_froze_waits_for_its_own_root` | Replaced: the node yields `B0` on a qualifying trial run and freezes `{B,B0}` at that round end |
| `T19_row1_retired_and_frozen_ids_have_no_effect` | Revised: outside catch-up unchanged; in catch-up a retired or marker ID becomes a yield candidate and nothing else changes |
| `T43_final_out_works_in_catchup_as_elsewhere` | Revised: FINAL-out holds in catch-up until a yield |
| One claim yields nothing (new) | A single listing, a single yield match, or a trial run that doesn't qualify leaves FINAL-out and the marker in place |
| Trial pacing (new) | With a live root run no trial opens; after a failed trial the next round captures the working root |
| Yield state (new) | After a yield: stored IN, `count_out` kept, `count_in = count_out + cap`, run cleared, nonfinal; a second FINAL-out in the tip isn't a candidate again |
| Marker yield (new) | A marker ID gets one yield fetch per tip from the discloser, charged as a claim; its body is named `HeldEvictable` on admission and yields with the marker's counters |
| Withdrawal (new) | A yielded body named `HeldEvictable` gets `HeldEvictableWithdrawn{key,incarnation}`, in the round end's action order |
| Contested and conflict (new) | A contested candidate, or one losing its conflict set under §8.5, isn't ready and keeps FINAL-out |
| FINAL-in veto (new) | A yield with a Pending FINAL-in item doesn't freeze; the carried root run saturates until the veto ends |
| Carried run (new) | When §8.5 gives `W_y`, the yield run becomes the root run and step 6 freezes; otherwise the run clears and the yield stands |
| Marker slots (new) | A donor's markers keep its live-record slots within `max(16, floor(P/8))` until the freeze, the tip or a yield |
| Daemon host (new) | On withdrawal, the per-named-body record's room returns to the mempool part as at a drop |
| Poisoned listing (new, review Y1) | One responder listing another FINAL-out ID makes it no candidate; a yield still follows the `a`-supported set |
| Two batches (new, review Y1) | A node behind by two peer batches with both in `W_y` matches the later overlay and freezes their union |
| Held rival (new, review Y2) | A node holding the rival IN yields the candidate; the rival takes stored OUT with `count_out = count_in + cap` |
| FINAL-in rival (new) | A candidate whose rival is FINAL-in here isn't ready |
| `U` body and followers (new, review Y3) | A marker's fetched body in `U` activates on the yield; a supported stored-OUT child of a candidate is taken IN with it |
| Candidate recompute (new, review Y4) | A candidate not supported in the next ordinary round is no longer one |
| `U` child (new, review Z1) | A relayed child in `U` of a retired candidate, which peers froze with it, is taken into `W_y` and activated at the yield |
| Undecoded round (new, review Z3) | A round with fewer than `a` decoded replies has no candidates and opens no trial |

## Changes for contract v5.30

Where this section differs from an earlier one, this section wins. The oracles `vote_model`, `set_class_model` and `capture_model` change because the owner changed the rule. Their v5.29 behaviour is preserved in the v5.29 archive.

| Group | Change |
|---|---|
| FINAL-in rival (v5.29 row) | Replaced: a node FINAL-in on `X` yields to a network that froze rival `Y` on a qualifying yield run, and freezes `Y` |
| `X` state (new) | After the yield: nonfinal, stored OUT, `count_in` kept, `count_out = count_in + cap`, run cleared |
| `Y` state (new) | Stored IN, `count_out` kept, `count_in = count_out + cap`; FINAL-out dropped if it had one |
| In-rival support (new) | `Y` listed by fewer than `a` decoded replies isn't a candidate, and `X` keeps FINAL-in |
| Not a rival (new) | A body conflicting with a FINAL-in body that isn't a candidate's direct rival stays out of `W_y` |
| Drop takes `X` (new) | `X` isn't named; after `Y` freezes, the drop takes `X` and its descendants |
| Pending FINAL-in veto (new) | A Pending FINAL-in item isn't dropped, and its veto holds the carried run until §7.5's exits |
| Marks (new) | Dropping `X`'s FINAL-in doesn't re-set the marks it lifted |
| No reversal (new, review S1) | A yield never moves `Y` OUT or `X` IN after a yield moved them the other way in the tip |
| Late Pending rival (new, review S1) | `Y` yields IN, a Pending FINAL-in `X'` vetoes, `X'`'s body arrives and takes `W`; a second qualifying run drops `X'`'s FINAL-in and moves `Y` IN again |
| FINAL-in candidate (new, review S2) | A candidate FINAL-in here keeps its FINAL-in when its FINAL-in rival is dropped |
| Reversal blocks readiness (new, re-check) | A candidate whose rival an earlier yield moved IN isn't ready, and the rival stays IN |

## Changes for contract v5.31

Where this section differs from an earlier one, this section wins.

**Harness limit, recorded by the test lane.** For trial polls, the harness accepts a `mode=2` root other than the working root only when no root run is live, and it doesn't recompute `W_y`. That is consistent with §6.11, where it's a necessary condition. It doesn't check that a trial needs catch-up and a ready candidate, or that after a failed trial the next round captures the working root. **These rows can't run until the harness recomputes `W_y`:** candidate recompute, poisoned listing, undecoded round, the `W_y` change that clears the yield run, late Pending rival, reversal blocking readiness, and C1, C2 and C6 below. If the same limit applies to the harness as a responder, it is stricter than §6.11, where a responder matches any retained overlay root whatever its own run.

| Group | Change |
|---|---|
| The three repeat-cut pacing cases | Retired: their premise can't arise under kept evidence, and the rule is removed |
| Idle polling bound (new) | With kept active bodies and `W` empty, rounds open no sooner than `idle_poll_interval`; a FINAL-out body isn't polled |
| C1 pinning (new) | A candidate whose rival a yield moved IN and is now stored IN is pinned and isn't in `W_y`; a rival stored OUT doesn't pin; with no ready candidate no trial opens and ordinary rounds continue |
| C2 fixpoint (new) | A candidate with no body in `W_y` is dropped and `W_y` recomputed; after the yield `W` equals `W_y` |
| C3 peel attempts (new) | A hostile catch-up or historical poll causes at most two attempts per peel |
| C4 direction cap (new) | Each ID holds one direction; at M+P IDs in a direction a yield needing a new entry isn't made; `yield_moves_refused` counts it |
| P1 rival moved IN, now OUT (new) | It gets no mirror move and no OUT entry, and a later yield can still move it IN |
| C7 empty first cut (new) | An empty performed cut after a freeze starts the epoch's stats |
| C5 removal marker (new) | Removing a FINAL-out item's last retired body keeps a donorless marker; at the `P` cap it is refused and counted |
| C6 follower parents (new) | A `U` body with one candidate parent and one parent in `W` is a follower |
| C7 epoch stats (new) | An idle cut leaves `epoch_started` and `epoch_rounds` unchanged; a freeze, rollover or tip restarts them at the next cut |
| C8 transient bounds (new) | `yield_watch`, `yield_support`, `yield_lister` stay within M+P and are released at round end |
| B2 `plan_yield` cost (new) | `plan_yield` at M+P candidates finishes within `O((M+P) log(M+P))` per pass |
| B3 withdrawal order (new) | `HeldEvictableWithdrawn` actions come in ascending key order |
| B5 excluded IDs (new) | A partial reply whose exclusions name an ID doesn't count toward its support |
| B8 trial conflict fields (new) | `open_trial` reads conflict-set state current at the trial's opening |

## Changes for contract v5.32

Where this section differs from an earlier one, this section wins. **`cut_model` and `vote_model` return to their v5.27 rule,** which is preserved in the v5.27 archive.

| Group | Change |
|---|---|
| `T18_return_step_is_unconditional_with_recovery_epoch_zero`, `T27_veto_exit_by_idle_cut`, `T38_pair_alone_waits_in_u_through_an_idle_cut_and_a_tip_clears_it`, `T19_frame_votes_before_the_cut_are_discarded_by_it`, `T18_a_reply_after_a_return_step_that_selects_nothing_decodes_against_the_new_reference` | Restored to v5.27 |
| The three repeat-cut pacing cases | Restored |
| `T52_rtt_jump_of_sixteen_times_settles_at_k_equals_d` | Expected to pass, as on v5.27 |
| Removed rows | v5.28's selection skips FINAL-out, kept active conflict (`T18_a_body_conflicting_with_a_kept_active_body_activates_stored_out`) and stranding bound; v5.31's idle polling bound; every marker row (Pending FINAL-out marker, marker slots, C5 removal marker, marker yield, yield fetch for markers) |
| C4 direction cap, P1 rival, no reversal, late Pending rival | Revised: directions are released at every performed cut |
| C7 epoch stats | Revised: an idle cut restarts `epoch_started` and `epoch_rounds` |
| FINAL-out re-selected (new) | A former FINAL-out body is selected IN at the next performed cut |
| Withdrawal at return (new) | Every body named `HeldEvictable` whose item a cut or rollover discards gets `HeldEvictableWithdrawn`, in key order |
| Withdrawal then drop (new, review L7) | At rollover a named loser is withdrawn, and the drop's end of its record is a no-op |

## Changes for contract v5.33

Where this section differs from an earlier one, this section wins. No behaviour changes.

| Group | Change |
|---|---|
| Removed rows | v5.32's yield-fetch body in `U` (review M1), deleted from the v5.32 table; any remaining yield-fetch case, which can't arise |
| `yield_fetches` | Removed from `YieldCounters` in `harness/stats_v527.h`; cases checking it drop that field |
| Withdrawal at return | Unchanged: a returned retired body named `HeldEvictable` gets `HeldEvictableWithdrawn`, in key order, at an idle cut and at rollover |
| Retired removal (new) | Removing the last body of a retired item ends the item: a later ordinary catch-up round listing its ID by `a` replies makes no candidate and starts no fetch |

## Changes for contract v5.34

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| C8 transient bounds | Drops `yield_lister` |
| Count table outlives evictions (new, daemon) | A held parent with many outputs and donated children spending fresh ones; after the children are evicted by fee, holding still admits a body whose outpoints already have entries, and holding's room is free |
| Count table bound (new, daemon) | At `max_outpoint_counts` held-created entries, a held body needing a new entry draws `hold_limit` listing the outpoints it shares with tracked bodies, or `hold_budget` `node` sharing none, charging no donor; the host sends no space event for it before the tip, and a space event for another refusal yields one refetch refused again; a tip clears the table |
| Mempool entries (new, daemon) | A mempool body creating entries at the bound is admitted; its entries count in the mempool part's use until the tip, not against the bound, and stay after the body is trimmed; with entries alone filling the mempool part, a body needing a new entry is refused as when full and one whose outpoints have entries is admitted |
| Entry attribution (new, daemon) | An outpoint first counted by a mempool body keeps a mempool-created entry when a held body later spends it, and the reverse |

## Changes for contract v5.35

Where this section differs from an earlier one, this section wins. The v5.34 C8 change (`yield_lister` dropped) stands.

| Group | Change |
|---|---|
| Removed rows | Every v5.34 count-table row: count table outlives evictions, count table bound, mempool entries, entry attribution |
| `one_shot_count_never_frees_and_lists_only_the_full_outpoint` (daemon, `snowstorm_holding_tests.cpp`) | Revised: a fourth spender while three are in the pool draws `hold_limit` listing only the full outpoint; once one leaves, a fourth is admitted |
| The one-shot charge comment in `snowstorm_holding_tests.cpp` ("the one-shot counts are holding's room") | Revised: map entries are charged with their spenders' usage |
| Outpoint-limit room event (new, daemon) | A `hold_limit` for the outpoint limit gets `HoldSpaceAvailable` when a spender of a listed outpoint leaves the pool |
| Entry lifetime (new, daemon) | An outpoint's map entry is gone once no body in the pool spends it, in either part |

## Changes for contract v5.36

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| Removed: yield | Every T27 yield case (P1, pinning, the C4 direction cap, the fixpoint, followers, in-rivals, no reversal, B3 withdrawal order, B5 exclusion-listed support, C1 trial gating, C3 trial peel, C8 transient bounds); `set_class_model`'s `plan_yield`; the harness yield-root check; `stats_v527.h`'s `YieldCounters` |
| Removed: cumulative catch-up | The D15 cases that test `mode=2`, the trigger, the probe, the exit or the intervals (T32, T42 to T46 as they do); `capture_model`'s cumulative capture; `wire_model`'s mode 2 and REPAIR scope 1 |
| Retired child (revised) | `T27` retired-child trace: a node that retired `B0` while peers froze `{B,B0}` stays apart until the tip |
| B/B0 race (new) | Peers freeze `{B,B0}` as epoch `e` while a lagging node has `W_e={B}` and `B0` reaches it late into `U`; its own-prefix polls draw historical replies listing `B0`, it fetches and activates `B0`, flips it IN and freezes `{B,B0}` at `ρ(O_e)`, never FINAL-out on `B0` |
| Several epochs behind (new) | A node behind `e`, `e+1`, `e+2` freezes each in order through historical service |
| No record (new) | A responder without the poll's prefix abstains `prefix_mismatch` or `behind_epoch`, and the slot gives no evidence |
| Subset apart (new) | A node that froze `AB` while peers froze `ABC` stays apart until the tip and recovers at the tip |
| Malformed (new) | A POLL with `mode=2` and a REPAIR_REQ with `scope=1` are malformed |
| `repair_serve_interval` (renamed) | The repair responder's per-connection interval cases use the new name |

## Changes for contract v5.37

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| Small networks (changed) | Every case that sets `sample_size` below 37 or runs fewer than 38 nodes or 37 scripted peers (T9's 5- and 20-node meshes and its `sample_size=8` fixture, T13's 32-peer fixtures, the K=7 to 9 floor cases and others) moves to K=37 with at least 37 pollable outbound peers, or asserts that Snowstorm is off |
| Removed: floor, latch, coin | Cases for the `D<7` floor, D13's latch and lowering, K-dependent bounds (`L(K)`), `t_in=a` at K=7 and 8, and D19's coin, including T9's zero-jitter `K=D=19` lock check; goldens that drew the coin |
| On and off (new) | A tip started with `D=36` opens no round, performs no cut, freezes nothing and answers every poll REPLY_ABSTAIN(`resource_limited`); `D=37` at the next `TipChanged` turns it on; a drop to 36 within a tip finishes the open round, pauses rounds, resumes on a `PeerConnected` to 37, and turns off at the next tip if still 36; construction starts off |
| Outbound sample (new, host) | Only outbound Snowstorm peers are `pollable`; inbound polls are answered; connection limit 500, outbound target 250, inbound refused past outbound plus 64 |
| Silent replacement (new, host) | An outbound peer with 8 consecutive unanswered polls is disconnected and replaced; any reply but REPLY_ABSTAIN(`resource_limited`) resets the count, so an off peer is replaced |
| Refused IDs (new) | `hold_limit`, `hold_budget` and a policy refusal on a live record each make it `refused` with its item; the ID is in `A`, cells and `set_size`, votes from stored OUT, enters `W` when IN and freezes as a frozen absent member; a dormant or idle record still ends; a FINAL-in refusal enters no `final_in_waiting` and vetoes nothing; refetch from a donor with no backoff; a later `TxAdmitted` is row 1, or frozen for an absent member; FINAL-out ends it; refused IDs outside a frozen batch end; every performed cut, idle included, ends them; at M a refusal ends the record and a `TxAdmitted` draws `capacity`; `context` and `resource` refusals also make a record `refused` |
| Refused-body stall (new) | The `vr` shape on nodes: a body refused independently by a share of honest nodes, with unrelated traffic, freezes everywhere, and refusers end with the body absent until fetched |
| Absent member (new, host) | The host fetches and admits an absent member; if the fetch fails it uses the highest usable overlay or ordinary selection; the drop of losers runs after admission; while it is absent, ordinary selection can mine its rival; holding full can refuse it |

## Changes for contract v5.38

| Group | Change |
|---|---|
| Off node and tip (clarified) | An off node with a tip answers `tip_mismatch` to a poll under another `tip_context`, and `resource_limited` only to polls that pass §6.4 step 2 |
| Refused refetch failure (clarified) | A refused ID's refetch ending in `not_found`, `invalid`/unbound or a disconnect with no alternate returns the record to `refused`, with the usual donor marks; it never enters `final_in_waiting`, and the ID keeps voting. T27 row 2 cases that expected `final_in_waiting` for a refused ID change to this |
| Stats names (fixed) | `RecordState::refused`, `Stats::snowstorm_on`, `Stats::refused_ids`, `Stats::frozen_absent_members` |

## Changes for contract v5.39

| Group | Change |
|---|---|
| Refused txid (new) | A `refused` outcome without `body_txid`, or an outcome other than `refused` or `not_found` with one, is a `host_contract_error`; a refused ID's key, root and `Frozen` entry use that txid |
| Commitment keys (changed) | Commitment cases call `apply` with `TxKey` spans; a refused ID in `W` changes the root as a body with that key would |
| Absent member (changed) | A frozen absent member is in `Frozen.batch` with incarnation 0 and a null handle, and in `overlay_view` by key; its admission emits no second `Frozen` |
| One key per TxId (new) | A refused ID and its active variant are never both in `W`; a variant refused for `hold_budget` beside a live variant shares its outpoints and is contested once the bound's rounds and `contested_min_time` have both passed; a refused variant counts as a tracked spender for the denial-bit rules; an admitted variant of an absent member is effectively OUT; `not_found` with a `body_txid` is legal and ignores it; a failed repair fetch ends its record |
| Waiting retry (changed) | A §7.5 retry carries no expected hash; cases expecting one are removed |
| Off-tip cut (new) | A requested cut on a tip that's off returns `performed=false`, with no error and no change |

## Changes for contract v5.40

| Group | Change |
|---|---|
| Row 2 twin (changed) | Remove any case of a waiting FINAL-in record with a row 2 twin; it's unreachable. A twin joins an `awaiting_admission` record, whose veto it doesn't lift until that record ends, or a refused ID's item, and keeps the item when that record ends. A capacity refusal that ends a FINAL-in record emits `final_in_wait_abandoned` |

## Changes for contract v5.44

Where this section differs from an earlier one, this section wins.

| Group | Change |
|---|---|
| Retired child (revised again) | `T27_a_node_that_retired_a_child_peers_froze_adopts_their_batch_before_the_tip` replaces v5.36's `T27_a_node_that_retired_a_child_peers_froze_stays_apart_until_the_tip`. A node that retired `B0` while peers froze `{B,B0}` freezes `{B,B0}` by adoption one round after the adoption run qualifies: proof polls at epoch 2, prefix and root `ρ({B,B0})`, the empty set's cell; `a` confirmations; `B0` taken back from retired; no finality changed, nothing cut in epoch 1 or fetched; each body frozen once and with its parent; prefix and epoch the peers' before the tip; at a tip that mines neither, both freeze again together once. Fails with adoption off |
| H1, disagreeing node (revised) | With `a` polled peers that froze the retired body, the node freezes their batch by adoption |
| Harness (changed) | A POLL at epoch k+1 is audited as a proof poll (counted, prefix and root R, not this node's own, one cell encoding a subset of A_cap); a freeze that adopts is audited as S in place of W (the node's own active or retired bodies, no shared outpoint, tracked parents frozen or in S, root equal to the proof polls' R) |
