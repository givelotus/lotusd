# Snowstorm test retirement map

This map marks all 104 existing acceptance cases against contract v3 in `docs/lotus-v2/snowstorm.md`. The file keeps its V2 name so links stay stable. It is a plan: no test file has been changed, and none of the new cases exist yet. Stage B test authors do that work, under [the freeze procedure](V2-FREEZE-PROCEDURE.md).

| Disposition | Count | Meaning |
|---|---:|---|
| Kept | 22 | Runs unchanged |
| Adapted | 62 | Same obligation and same final assertions, on a new API or node count |
| Changed | 7 | Same subject, but a final assertion or path changes. The entry says how |
| Retired | 13 | Asserts something v3 actually contradicts |
| **Total** | **104** | |

A case is retired only on an actual semantic conflict, cited below, and each retirement names its replacement or says none is needed. Prescribed workload counts stay in force unless the entry says otherwise. "Five nodes" and similar counts are floors, not a licence to reduce an existing count. A list check confirmed these names and files match `BOOST_AUTO_TEST_CASE` in `test/acceptance/` one for one.

**Reading the Nodes column.** `4` means four live nodes. `1 + 3 scripted` means one live node with three scripted wire peers. An arrow gives the v1 fixture, then the required v3 fixture, and a single value means the fixture stands. A node with `D<3` opens no round [D7], so any case relying on polling needs a v3 fixture of at least `D=3`, which is why two-node and one-peer fixtures move. These counts come from reading each case's fixture, not from running it.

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
| `T12_height_failure_tables_exhaust_without_eviction_or_refetch` | 1 + 1 scripted → 1 + at least 9 scripted | Changed | v1 and v2 pin exhausting a table with one peer as a capability. §12 makes that an attack: one connection stops at its quota, and suspension is reachable only through many PeerIds. | Final assertions change. One peer reaches `Q`, gets `failure_quota` once and is refused further claims, and others are unaffected with no suspension. Exhaustion then needs at least `ceil(F/Q)` donors (9 at M=1), with no eviction, across at least one freeze. |
| `T12_wire_vector_limit_boundaries` | None (codec) | Adapted | Caps are now the §6.1 and §12 values. | Test both sides of each structural cap and of `reply_cell_room`. |
| `T12_own_churn_expires_bounded_reference_before_authoritative_change` | v1: 1 + 1. Retired | Retired | Depended on a bounded churn log expiring a session reference. §6.5 captures an immutable reference per round, and §5.2 says ordinary churn does not touch it, so no such expiry exists. | T22: a captured reference survives live-set change. T12 keeps the dropped sub-obligation: state stays bounded through 256 admit and remove cycles. |
| `T12_derived_capacity_envelopes_follow_live_components` | 5 | Adapted | Envelope components changed (§12). | Check `derive_limits` against independently computed values, and the actual allocation against them. |
| `T12_pending_and_fetch_union_capacity` | 1 + 48 scripted | Adapted | The P union stands, and also now covers dormant records (§7.2). | Add dormant, idle-created and `final_in_waiting` records to the union, and the per-donor claim limit. |
| `T12_session_symbol_budget_exact_and_duplicate_free` | v1: 1 + 1. Retired | Retired | Tests the session symbol budget. §6 is one-shot: no sessions or continuations exist to budget. | T26: prefix sizing bounds, no repeated cell index within one message. |
| `T12_eight_simultaneous_donors_and_ninth_replacement` | 1 + 9 scripted | Adapted | The cap is now `min(D,8)` (§7.2). | Run with D above 8. Assert the ninth replaces a failed donor only. |
| `T12_minus_capacity_rejects_sixty_ninth_distinct_claim` | v1: 1 + 1. Retired | Retired | Tests the session-level minus budget of 68 distinct claims. §12 bounds a peel by 2M and 2M+P, and that fixed number exists nowhere in v3. | T23: overcapacity decodes at the 2M and 2M+P boundaries. |
| `T11_literal_valid_version_malformed_fields` | 2 + 1 scripted → 1 + 3 scripted | Adapted | Field list changed (§6.1). | Add literal cases for exclusion payloads and enum domains; wrong version is ignored without penalty. |
| `T11_normal_response_order_identity_and_snapshot_binding` | 2 + 1 scripted → 1 + 3 scripted | Adapted | Binding is now to a round capture and a slot (§6.5). | Assert first-correlated-arrival-wins and header echo checks. |
| `T12_suspension_preserves_awaiting_admission_and_existing_confidence` | 1 + scripted loop → 1 + at least 9 scripted | Changed | The correction stands (§7.3), but one peer can no longer reach suspension (§12). | Setup and path change: reach suspension through at least `ceil(F/Q)` donors, where the v1 loop used one scripted peer (146 failures at M=2). Keep all six subcases, plus a resync ending; a host admission during suspension still reaches U. |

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
| `T9_full_mesh_5_20_100_nodes_with_always_on_pooling` | 5, 20, 100 | Adapted | Stands (§6.7, §7.1), with cuts and rounds. | Keep the node counts and the per-call invariant; add the `Ref` audit. |
| `T9_three_node_pending_reference_holder_and_absent_peer` | 3 → at least 4 | Adapted | Three nodes have D=2 and idle [D7]. | Four or more nodes, same holder and absent-peer shape. |
| `T10_fake_failures_cleanup_all_references_and_repeated_sources` | 2 + scripted → 4 | Adapted | Stands (§7.3). | Use probation and `Ref` assertions. |
| `T10_done_honest_donor_survives_false_not_found` | 2 → 4 | Adapted | `Done` is gone; donor rules stand. | Honest donor from a verified DIFF. |
| `T10_failed_donor_slots_released_for_honest_ninth` | 2 + 9 scripted | Adapted | Stands (§7.2). | Same. |
| `T10_wrong_body_is_peer_local_and_policy_rejection_is_not_fraud` | 2 → 4 | Adapted | Stands (§7.3). | Add every `RefusalReason`, each nonpunitive, each handled alike (§7.6). |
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
| `T7_static_reconciliation_7000_fresh_trials` | 2 → 4 | Adapted | Reconciliation stands; the exchange is now a poll and reply over a cut set, not a session. | Keep 1,000 per difference and 7,000 total. "Exactly one exchange" becomes one poll and reply within the prefix bound. |
| `T8_ten_sessions_with_all_removal_reasons_and_live_churn` | 2 → 4 | Adapted | Sessions become consecutive rounds (§6); removal rules stand (§5.3). | Ten consecutive rounds with 0 to 5 changes per side and all eight reasons, exercising each class in §5.3. |
| `T8_awaiting_admission_survives_timer_and_transfers_score` | 2 → 4 | Adapted | Stands (§7.3, §7.4). | Add that the transfer happens once, with no `U` entry. |
| `T8_tip_reset_cancels_awaiting_old_body_callback` | 2 → 4 | Adapted | Stands (§11.3). | Use `TipChanged`; the late outcome is stale. |
| `T7_honest_root_match_with_excluded_raw_extra` | 5 | Adapted | Excluded raw extras are the §6.2 exclusion model. | Candidates match with differing raw `A`; MATCH votes per §6.6. |
| `T7_echoed_root_never_authenticates_fake_raw_body` | 1 + 1 wire → 1 + 3 scripted | Adapted | Stands (§6.3); wording now describes correlation and consistency. | A proof mismatch gives a terminal slot, no root score. |
| `T8_real_collision_body_removal_updates_root_and_tip_rekeys` | 1 → 1 + 3 scripted | Adapted | Stands (§5.3, §3.2), per exact key and incarnation. | Include ghost removal and rekey at `TipChanged`. |
| `T8_same_peer_positive_after_negative_and_removed_readmitted_id` | 3 → 4 | Adapted | A new incarnation is a new item lifetime (§3.1, §6.6). | Removal and readmission: a captured vote for the old lifetime is not applied. |
| `T8_disconnect_cancels_inflight_token_before_payload_validation` | 1 + 1 → 1 + 3 scripted | Adapted | Stands (§7.3, §7.4). | Use `PeerDisconnected`. |
| `T8_disconnect_retries_known_alternate_without_waiting_old_result` | 3 → 4 | Adapted | Stands (§7.4). | Same. |
| `T8_awaiting_admission_survives_donor_disconnect_until_callback_or_tip` | 2 → 4 | Adapted | Stands (§7.4). | Same, ending at `TxAdmitted` or `TipChanged`. |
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
| `T13_voting_math_exact_thresholds_and_hand_vectors` | None. Retired | Retired | Pins the v1 hypergeometric LLR and its constants 19/26/35/12. §8.3 replaces it with one binomial threshold and an integer score. | T13 (new): exact `success_threshold` values for K of 3, 4, 8, 16, 32, 64 and 128 at beta 1/5, and K of 3 at beta 0; hand-computed `e'_K` and `T_r` vectors from §8.3. |
| `T13_exhaustive_small_supports_and_unanimous_populations` | None. Retired | Retired | Its point is exhaustiveness over small populations under the v1 LLR. §8.3 replaces the rule, and exhaustiveness stays. | T13 (new): exhaustive `run_qualifies` over all support paths for small K, against an independent exact-rational oracle. |
| `T13_explicit_infinities_saturation_and_stable_epsilon` | None. Retired | Retired | Exercises infinities and floating-point saturation. §8.3 decisions are integer lookups with none of these. | T13 (new): large K and extreme epsilon: `build_run_table` either equals the oracle or returns `infeasible`, and construction with an uncovered table throws. `run_qualifies` has no failure path. Config domain checks move to `T8_node_constructor_rejects_invalid_local_config_domains`. |
| `T13_predictable_prior_wave_estimator` | None. Retired | Retired | Tests the prior-wave support estimator. §6.9 and §8.3 use the selected sample, so no estimator exists. | None needed: no estimator exists. T21 covers durations from the derived threshold. |
| `T13_rootmatched_candidate_yes_and_abstainers_are_not_no_votes` | 1 + 32 scripted | Changed | Line 377 pins K shrinking with abstention, which §§6.5 and 8.2 forbid, so the final count changes. | K stays latched for the full sample: terminal abstentions cast no vote and do not reduce K. |
| `T13_unfinished_mismatch_abstains_until_done` | 1 + 32 scripted | Adapted | `Done` no longer exists; partial decode rules are in §6.6. | Undecoded replies abstain, and rescue adds no vote. |
| `T13_rootmatched_excluded_item_is_no_while_candidate_is_yes` | 1 + 32 scripted | Adapted | Stands (§6.6). | Same under `REPLY_MATCH`. |
| `T13_pending_lambda_survives_result_timer_and_transfers_on_admission` | 1 + 32 scripted | Adapted | Stands (§7.2, §7.4). Lambda becomes majority counters and runs. | Assert transfer of both. |
| `T13_frozen_requires_both_confidence_barriers_and_emits_once` | 1 + 32 scripted | Changed | Item FINAL is no longer a gate (§8.7). Its last lines assert that an admission un-freezes and clears confidence, which v3 inverts: a batch is immutable and admission leaves the run alone. | The predicate is the root run, nonempty W, no FINAL-in Pending, no resync. Emit once per batch. Invert the last lines: admission after freeze changes nothing frozen. |
| `T13_colliding_body_changes_reset_root_confidence_without_id_change` | 1 + 1 → 1 + 32 scripted | Changed | The ordinary-admission branch is inverted: a colliding open body has no effect (§5.2). | Ordinary case: run unchanged. An active-body change to W: run cleared (§8.6). With a differing collision body, `same_ids_different_root` increments. |
| `T13_unsampled_late_done_is_not_extra_item_evidence` | 1 + 32 scripted | Adapted | Stands; generalized to every unsampled or late reply (§6.5). | Include replies from past rounds. |
| `T13_admission_after_completion_invalidates_captured_root_and_evidence` | v1: 1 + 32 scripted. Retired | Retired | Requires admission to invalidate a captured root. §5.2 and the owner rule forbid that: ordinary admission leaves `W` and the run untouched. | T17: admission in both orders changes no root, cell, vote or run. T22: a `W` change invalidates root scoring. |
| `T13_node_estimator_uses_only_completed_previous_wave` | v1: 1 + wire. Retired | Retired | Same estimator as `T13_predictable_prior_wave_estimator`; it no longer exists. | None needed: no estimator exists. T21 covers durations from the derived threshold. |
| `T13_node_fresh_uniform_distinct_samples_seeded_observations` | 1 + population, as in v1 | Adapted | Stands (§8.1), now with an exact portable draw. | Add a known-seed sample vector. |

## New cases

Every case below is required before a v3 manifest can be generated. **Test authors must differ from both the implementer and the contract author.**

An **independent oracle** is written from the span alone, in `test/oracle/`. It must not include a production header, as for the existing oracles. Oracles named below do not exist yet, and Stage B writes them. The harness must not derive expected values from the node.

| Group | Section | Oracle | Required cases |
|---|---|---|---|
| T13 (replacement) | §8.3 | `run_table_model`: slow exact-rational recursion, and a second independent generator for the table digest | Exact thresholds and vectors listed above. Also a test that no role uses a threshold other than `success_threshold`, that `run_qualifies` never allocates, and that clamping at `R` holds |
| T17 ordinary arrival | §5.2, §5.7 | `set_class_model`: classes and sets from the event sequence | `AB\|D` versus `ABC\|D` with ordinary E arriving before C's admission, and in the other order. Both end at `ABC\|DE` with fresh ABC confidence. E changes no root, cell, vote, capture or run. Also: if AB froze first, it is not rewritten |
| T18 cut | §5.4 | `cut_model`: selection by §5.4 over random DAGs and conflicts | Completeness, conflicts, deferred children, parent chains, empty cut, non-idle request declined, arrivals after a cut, `auto_cut` off, `min_cut_interval`, no assignment by admission itself, the return step, and each idle-cut trigger |
| T19 recovery | §7.1, §7.4 | `set_class_model` | Every row of §7.1 in both idle and nonidle states, with its precedence (including rejected-with-open-body and suspended-with-open-body). Already-admitted recovery with no second admission; duplicates; removal then readmission; callback before and after result; body after its epoch froze goes to U and consumes a dormant record; stale token ignored |
| T20 frozen history | §5.5, §5.6 | Existing commitment oracle | Batches immutable under removal and later voting; cumulative and prefix roots equal an independent oracle; historical polls answer `E_e` read-only; memory excludes per-epoch copies; `Frozen` chain checks |
| T21 abstention and delay | §6.5, §6.9, §8.2 | `vote_model`: votes and durations from a transcript | Terminal abstentions versus delayed replies: no vote and no K change; no waiting after the last reply; old replies not admitted to later rounds; consumed evidence not upgraded by rescue; growth and decay; `max_round_duration`; all-abstain spacing; lost messages; full blackout then heal; `D<3` timers and restart at `D=3` |
| T22 captured references | §6.2, §6.5, §6.7 | `capture_model`: `B_j`, exclusions and residuals | Capture survives live-set change; `B_j` immutable; equal-sized sets with nonzero difference decode correctly and do not get a minimal reply; `basis_check` alias case; residual invariant under `Ref` changes with a mutation proof; −x then +x across attempts; correlation by fixed offsets |
| T23 hostile input | §6.1, §6.6, §7.1, §12 | Hand-written literal bytes | Malformed cells; grinding collisions on short IDs; overcapacity at 2M and 2M+P; hostile exclusions in each encoding (unknown ID, outside basis, oversize, wrong population, trailing bytes). Also each of: bitmap with `set_size=2^64-1` and `exclusion_bytes=0`; rank first 5 then gap `2^64-1`; rank gap `FD 01 00` (noncanonical); `exclusion_count` above `exclusion_bytes` under rank; more than 262123 ranks; POLL with `set_size=2^31-1` and equal cell 0 draws `resource_limited`; probe with `n!=0` or `m` above its list; aliased `wanted` nonpunitive; short and uncorrelated frames. Rejected ID with host admission; §7.1 row precedence; and no assertion, unchecked allocation or overflow |
| T24 async validation | §7.3, §7.4, §11.5 | Script of expected token states | `BodyOutcome` after cancel, disconnect and reorg is stale. A real admission still arrives by the journal. A removed and readmitted body cannot be promoted by an old callback. Capacity-refused admission ends its record. Parent closure duty of §1.5 at the host fixture |
| T25 transitions | §11 | `journal_model`: live set from a journal with loss | Journal overflow and resync, including wrong context, over M after the diff and idempotence; freeze and cut withheld while pending; stale sequence numbers; connect, disconnect and coalesced reorg reset; surviving above M; restart convergence; all of the §11.5 table; `last_error()` after every local failure |
| T26 sizing | §6.8 | Bounds only, because the policy is open | Decoded versus censored samples; a failed peel is not an exact bound; rollover reset; bounded fallback with floor; malicious samples cannot change votes; bounded banks; probing stops after first prefix; no repeated cell index within one message. Assert these rules, not numeric defaults |
| T27 constraints | §7.5, §8.5 | `constraint_model`: the §8.5 fixed point by brute force | Dependency closure on chains; effective conflict resolution and tiebreaks; double FINAL-in anomaly; run clearing and no fabricated FINAL-out; each entry to `final_in_waiting`; every veto exit. No override case: §7.6 |
| T28 commitment | §1.6 | Independent from-scratch commitment | `apply` equals the oracle across random insert and erase paths; path independence; empty root; cost counted against the delta; `noexcept`; view use from a second thread |
| T29 staggered and idle arrival | §§5.4, 7.1 [SIM] | `set_class_model`, multi-node | Arrival spread over many rounds, with staggered cuts and several nodes; a single holder; a disclosing peer causing early cuts changes timing but never content; return step and stranding removed. Bounds adjusted to the simulation result before freeze |
| T30 peer churn during a run | §8.1 | `vote_model` | Connect and disconnect toggling between rounds cannot clear a run while success remains reachable, for `D<=32` and above. K lowered only when `D<success_threshold(K)`, and raised only at rollover, tip or performed idle cut. Scoring stays against latched K |
| T31 Pending with no donors | §§7.3–7.5, 8.4 | `set_class_model` | FINAL-out on Pending ends item and record, and a later body enters `U`. FINAL-in Pending after `not_found`, refusal or disconnect enters `final_in_waiting`. Disconnect with no alternate adds no mark. Late claim supplies a donor. Limit and retry exits |
| T32 prefix selection and isolation | §§5.7, 6.4, 13 | `set_class_model` | Identical overlays reached with different epoch numbers reconcile by prefix root. A node with a losing prefix draws `prefix_mismatch` from `ABC` peers until the next tip, with `prefix_isolated_rounds` counting. No rejoin. Abstention reason follows the epoch hint, and state selection does not |
| T33 host-refused variant | §13 | `vote_model` | Pins the stated limitation: 65/35 variant or conflict split, minority refused by its host, no minority freeze for the rest of the tip, and normal recovery at the next tip. A later version with override changes this test |
| T34 aggregate budget | §§6.4, 12 | Arithmetic of §12 by hand | Charge before work; both buckets checked; refund after reply; distinct peers cannot exceed the node bucket; a new connection starts at `C`; reconnects buy one poll |
| T35 failure-mark attack | §12 | Hand count | One peer fabricating IDs at full rate: stops at `Q`, gets `failure_quota` once, and the worked case still completes through other peers. `max_donor_claims` stops one peer filling `P`. The global ceiling needs at least `ceil(F/Q)` PeerIds |
| T36 reorg and journal order | §§1.5, 11.2, 11.3 | `journal_model` | Reorg with staggered re-admission and post-reorg trim yields one `TipChanged` with complete `surviving`; deep reorg coalesces. Overflow across a tip. Tip mark not lost. Resync with entries in any order; `S` equal to last applied; later entries held and applied after; an awaiting record absent from `entries` ends |

No T-number above implies that the case can pass under [SIM] rules until the simulation lane reports.
