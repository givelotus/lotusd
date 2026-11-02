# Snowstorm v2 test retirement map

This map marks all 104 existing acceptance cases against contract v2 in `docs/lotus-v2/snowstorm.md`. It is a plan: no test file has been changed, and none of the new cases exist yet. Stage B test authors do that work, under [the freeze procedure](V2-FREEZE-PROCEDURE.md).

| Disposition | Count | Meaning |
|---|---:|---|
| Kept | 22 | Runs unchanged |
| Adapted | 69 | Same obligation, new API or changed detail |
| Retired | 13 | Asserts something v2 actually contradicts |
| **Total** | **104** | |

A case is retired only on an actual semantic conflict, cited below, and each retirement names its replacement. Prescribed workload counts stay in force unless the entry says otherwise. "Five nodes" and similar counts are floors, not a licence to reduce an existing count. A list check confirmed these names and files match `BOOST_AUTO_TEST_CASE` in `test/acceptance/` one for one.

The frozen v1 sources remain unchanged at their recorded commits, so retiring a case here does not remove it from history.

## Existing cases

### `adversarial_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T11_wire_goldens_and_every_truncation` | Adapted | The message set changed to wire v3 (§6.1). | Use the §6.1 goldens for all five kinds, including `REPLY_ABSTAIN` and all three exclusion encodings. Keep every truncation. |
| `T11_100000_malformed_messages_per_wire_type` | Adapted | Same grammar change. | Keep 100,000 per type, now for five kinds. |
| `T12_admission_capacity_is_atomic_and_removal_releases_space` | Adapted | Capacity now counts U, A and archive together (§12). | Assert over-capacity `TxAdmitted` returns `capacity` with no partial mutation, and archive stays counted after a frozen body is removed. |
| `T12_connection_capacity_and_fixed_floor` | Adapted | Fixed floors stay; session state goes. | Drive through `PeerConnected` with `PeerCaps`. |
| `T11_inconsistent_raw_cells_terminate_without_iteration_cap` | Adapted | The rule stands, but termination now ends a decode attempt and resolves a slot. | Assert a terminal slot and no vote, in place of a session status. |
| `T12_fifty_heights_twenty_nodes_allocated_byte_soak` | Adapted | Workload stands; retained state now includes overlays. | Keep 50 heights, 20 nodes and the 1.1 ratio, with several freezes per height. |
| `T12_height_failure_tables_exhaust_without_eviction_or_refetch` | Adapted | Marks now last across rollover (§7.3). | Exhaust each table within one tip across at least one freeze, with no eviction. |
| `T12_wire_vector_limit_boundaries` | Adapted | Caps are now the §6.1 and §12 values. | Test both sides of each structural cap and of `reply_cell_room`. |
| `T12_own_churn_expires_bounded_reference_before_authoritative_change` | Retired | Depended on a bounded churn log expiring a session reference. §6.5 captures an immutable reference per round, and §5.2 says ordinary churn does not touch it, so no such expiry exists. | T22: a captured reference survives live-set change. |
| `T12_derived_capacity_envelopes_follow_live_components` | Adapted | Envelope components changed (§12). | Check `derive_limits` against independently computed values, and the actual allocation against them. |
| `T12_pending_and_fetch_union_capacity` | Adapted | The P union stands, and also now covers dormant records (§7.2). | Add dormant and policy-waiting records to the union. |
| `T12_session_symbol_budget_exact_and_duplicate_free` | Retired | Tests the session symbol budget. §6 is one-shot: no sessions or continuations exist to budget. | T26: prefix sizing bounds, no repeated cell index within one message. |
| `T12_eight_simultaneous_donors_and_ninth_replacement` | Adapted | The cap is now `min(D,8)` (§7.2). | Run with D above 8. Assert the ninth replaces a failed donor only. |
| `T12_minus_capacity_rejects_sixty_ninth_distinct_claim` | Retired | Tests the session-level minus budget of 68 distinct claims. §12 bounds a peel by 2M and 2M+P, and that fixed number exists nowhere in v2. | T23: overcapacity decodes at the 2M and 2M+P boundaries. |
| `T11_literal_valid_version_malformed_fields` | Adapted | Field list changed (§6.1). | Add literal cases for exclusion payloads and enum domains; wrong version is ignored without penalty. |
| `T11_normal_response_order_identity_and_snapshot_binding` | Adapted | Binding is now to a round capture and a slot (§6.5). | Assert first-correlated-arrival-wins and header echo checks. |
| `T12_suspension_preserves_awaiting_admission_and_existing_confidence` | Adapted | The correction stands (§7.3). | Keep all six subcases, plus a resync ending; a host admission during suspension still reaches U. |

### `cell_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T2_exhaustive_small_sign_reference_cells` | Kept | Cell classification and the 28-byte cell in §4.1 are unchanged. | None |
| `T2_reject_million_scale_high_degree_and_random_cells` | Kept | Cell classification and the 28-byte cell in §4.1 are unchanged. | None |
| `T2_schedule_integrity_overflow_and_wire` | Kept | Cell classification and the 28-byte cell in §4.1 are unchanged. | None |

### `determinism_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T15_same_process_full_transcript` | Adapted | The obligation stands (§9); the transcript now uses v2 events and actions. | Byte-identical over `apply`, including a freeze and a recovery. |
| `T15_transcript_process` | Adapted | The obligation stands (§9); the transcript now uses v2 events and actions. | Same across two processes. |
| `Host_observation_mode_preserves_actual_actions_and_truth` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_fixed_transport_policy_preserves_default_delivery` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_transport_policy_directed_byte_queue_and_reverse_reply_loss` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_transport_rejects_negative_and_overflow_delays_in_both_directions` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_default_seeded_nonzero_jitter_and_loss_matches_independent_draws` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_reverse_queue_reserves_in_service_ready_order` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_service_phase_loss_deadline_tie_and_late_once` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_cancellation_preserves_physical_arrivals_and_terminal_once` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_observer_noninterference_and_full_light_equivalence` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_and_reconciliation_share_service_ready_directed_queue` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_callback_guards_and_policy_install_boundaries` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_payload_and_time_boundaries` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_terminal_does_not_release_late_phase_policy_ownership` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_admitted_notification_survives_disconnect_but_not_tip` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_scheduled_reconciliation_disconnect_counts_both_honest_directions` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_scheduled_reconciliation_wire_disconnect_counts_outbound_and_reply` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_request_and_serve_callbacks_reject_mutation` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_body_inventory_is_looked_up_at_request_arrival` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |
| `Host_removal_flushes_token_associated_admission_once_before_removal` | Adapted | Harness transport or body-service behaviour stands. The harness must drive `v2::SnowstormNode`. | Port the harness calls, and keep the same transport or body assertions. |

### `field_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T1_field_million_pairs_and_inverses` | Kept | Field primitives in §2 are unchanged. | None |
| `T1_runtime_backend_conformance` | Kept | Field primitives in §2 are unchanged. | None |
| `T1_batch_inverse` | Kept | Field primitives in §2 are unchanged. | None |
| `T1_million_distinct_pair_solves` | Kept | Field primitives in §2 are unchanged. | None |
| `T1_million_each_trace_class` | Kept | Field primitives in §2 are unchanged. | None |

### `peeler_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T5_exact_signed_differences` | Kept | The peeler in §4.4 is unchanged. | None |
| `T5_ten_thousand_uniform_full_domain_residuals` | Kept | The peeler in §4.4 is unchanged. | None |
| `T5_ten_thousand_focused_small_count_residuals` | Kept | The peeler in §4.4 is unchanged. | None |
| `T5_invalid_count_rejects_entire_append_batch_atomically` | Kept | The peeler in §4.4 is unchanged. | None |
| `T5_contradictory_singleton_zero_has_no_cycle` | Kept | The peeler in §4.4 is unchanged. | None |
| `T5_singleton_before_pair_rechecks_stale_pair_source` | Kept | The peeler in §4.4 is unchanged. | None |

### `pooling_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T9_full_mesh_5_20_100_nodes_with_always_on_pooling` | Adapted | Stands (§6.7, §7.1), with cuts and rounds. | Keep the node counts and the per-call invariant; add the `Ref` audit. |
| `T9_three_node_pending_reference_holder_and_absent_peer` | Adapted | Three nodes have D=2 and idle [D7]. | Four or more nodes, same holder and absent-peer shape. |
| `T10_fake_failures_cleanup_all_references_and_repeated_sources` | Adapted | Stands (§7.3). | Use probation and `Ref` assertions. |
| `T10_done_honest_donor_survives_false_not_found` | Adapted | `Done` is gone; donor rules stand. | Honest donor from a verified DIFF. |
| `T10_failed_donor_slots_released_for_honest_ninth` | Adapted | Stands (§7.2). | Same. |
| `T10_wrong_body_is_peer_local_and_policy_rejection_is_not_fraud` | Adapted | Stands (§7.3). | Add `refused` reasons, with `policy_override` off and on. |
| `T10_late_failed_token_cannot_poison_reconnected_honest_admission` | Adapted | Stands (§§7.3, 7.4, 11.5). | Same under exact incarnations. |
| `T10_matching_invalid_collision_rejects_late_valid_body_explicitly` | Retired | Asserts a rejected ID blocks later valid host admission. §5.2 and the owner rule say a host-admitted body is the same logical admission, and blocking lets a ground invalid body censor a valid one. | T23: a rejected ID suppresses fetches, but the host-admitted body enters U. |

### `schedule_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T3_ten_thousand_schedules_exact_first_256_indices` | Kept | The schedule in §4.2 is unchanged. | None |
| `T3_million_item_inclusion_frequencies` | Kept | The schedule in §4.2 is unchanged. | None |
| `T3_exact_integer_boundaries_and_exhaustion` | Kept | The schedule in §4.2 is unchanged. | None |

### `session_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T8_node_constructor_rejects_invalid_local_config_domains` | Adapted | Config is now `v2::Config` with exact rationals (§1.4). | Test each new domain boundary before any allocation. |
| `T8_live_body_result_validation_and_stale_precedence` | Adapted | The precedence stands (§7.3). Event type renamed to `BodyOutcome`. | Every status, binding and missing-hash combination. |
| `T8_body_result_ignored_hash_fields_do_not_become_contract_errors` | Adapted | Stands under `BodyOutcome`. | Same assertion on the new type. |
| `T7_static_reconciliation_7000_fresh_trials` | Adapted | Reconciliation stands; the exchange is now a poll and reply over a cut set, not a session. | Keep 1,000 per difference and 7,000 total. "Exactly one exchange" becomes one poll and reply within the prefix bound. |
| `T8_ten_sessions_with_all_removal_reasons_and_live_churn` | Adapted | Sessions become consecutive rounds (§6); removal rules stand (§5.3). | Ten consecutive rounds with 0 to 5 changes per side and all eight reasons, exercising each class in §5.3. |
| `T8_awaiting_admission_survives_timer_and_transfers_score` | Adapted | Stands (§7.3, §7.4). | Add that the transfer happens once, with no `U` entry. |
| `T8_tip_reset_cancels_awaiting_old_body_callback` | Adapted | Stands (§11.3). | Use `TipChanged`; the late outcome is stale. |
| `T7_honest_root_match_with_excluded_raw_extra` | Adapted | Excluded raw extras are the §6.2 exclusion model. | Candidates match with differing raw `A`; MATCH votes per §6.6. |
| `T7_echoed_root_never_authenticates_fake_raw_body` | Adapted | Stands (§6.3); wording now describes correlation and consistency. | A proof mismatch gives a terminal slot, no root score. |
| `T8_real_collision_body_removal_updates_root_and_tip_rekeys` | Adapted | Stands (§5.3, §3.2), per exact key and incarnation. | Include ghost removal and rekey at `TipChanged`. |
| `T8_same_peer_positive_after_negative_and_removed_readmitted_id` | Adapted | A new incarnation is a new item lifetime (§3.1, §6.6). | Removal and readmission: a captured vote for the old lifetime is not applied. |
| `T8_disconnect_cancels_inflight_token_before_payload_validation` | Adapted | Stands (§7.3, §7.4). | Use `PeerDisconnected`. |
| `T8_disconnect_retries_known_alternate_without_waiting_old_result` | Adapted | Stands (§7.4). | Same. |
| `T8_awaiting_admission_survives_donor_disconnect_until_callback_or_tip` | Adapted | Stands (§7.4). | Same, ending at `TxAdmitted` or `TipChanged`. |
| `T8_same_session_negative_then_positive_reachability_trace` | Retired | Needs a session whose minus state outlives one attempt. §6.7 retains only an invariant residual within a round. | T22: residual invariant proof under `Ref` changes, with an independent mutation. |
| `T8_pending_depends_on_current_fetch_or_live_decode_provenance` | Adapted | Pending now depends on a live current-epoch record only (§5.1, §7.2). | Drop the decoded-plus branch; add dormant records outside `Ref`. |

### `setstore_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T6_interleaved_logs_and_pinned_snapshots` | Kept | Tests the `SetStore` primitive, not node behaviour. No v2 rule conflicts with it. | If the implementation stops using logs or pins, this needs a new map entry; the frozen test stays until then. |
| `T6_log_cap_expires_oldest_pin_without_retargeting` | Kept | Tests the `SetStore` primitive, not node behaviour. No v2 rule conflicts with it. | If the implementation stops using logs or pins, this needs a new map entry; the frozen test stays until then. |
| `T6_real_short_id_vector_and_collision_bucket_snapshots` | Kept | Tests the `SetStore` primitive, not node behaviour. No v2 rule conflicts with it. | If the implementation stops using logs or pins, this needs a new map entry; the frozen test stays until then. |

### `sketch_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T4_ten_thousand_random_incremental_sequences` | Kept | The sketch in §4.3 is unchanged. | None |
| `T4_duplicate_capacity_and_clear_are_atomic` | Kept | The sketch in §4.3 is unchanged. | None |

### `timing_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T16_no_peers_positive_rtt_and_monotonic_time` | Adapted | Stands (§1.4, §6.9, §11.6). | Below D=3: no round, no timer, responder still answers. |
| `T16_terminal_status_correlation_and_no_immediate_reopen` | Adapted | Terminal now means REPLY_ABSTAIN and similar (§6.5). | Round ends when no slot is unanswered. No reentrant opening; an all-abstaining round waits for its duration. |
| `T16_loss_and_rtt_jump_eventual_exact_reconciliation` | Adapted | Stands (§6.9), but two nodes have D=1 and idle [D7]. | Five nodes; replace the two-node run with four. RTT 1 to 3 ms, 0 and 10% loss. |
| `T16_late_timer_uses_captured_deadline_without_catchup` | Adapted | Stands (§6.9). | Same. |
| `T16_forced_lost_continuations_and_live_edit` | Retired | Tests continuations, which §6 removes. | T21: lost polls and replies with no retransmission, and live edits do not alter a capture. |
| `T16_open_retry_keeps_logical_identity_across_own_edit` | Retired | Tests the logical-request retry identity. §6.3 makes each poll fresh, with no retry. | T22: captured reference survives live-set change. T21: nonce and poll ID freshness. |

### `voting_tests.cpp`

| Case | Disposition | Reason | Replacement obligation |
|---|---|---|---|
| `T13_voting_math_exact_thresholds_and_hand_vectors` | Retired | Pins the v1 confidence model: constants 19/26/35/12, a continuous tail and infinities. §8.3 replaces it with one exact binomial threshold, and the brief forbids those constants. | T13 (new): exact `success_threshold` values for K of 3, 4, 8, 16, 32, 64 and 128 at beta 1/5, and K of 3 at beta 0; hand-computed `e_K` and run-threshold vectors. |
| `T13_exhaustive_small_supports_and_unanimous_populations` | Retired | Pins the v1 confidence model: constants 19/26/35/12, a continuous tail and infinities. §8.3 replaces it with one exact binomial threshold, and the brief forbids those constants. | T13 (new): exhaustive `run_qualifies` for small K against an independent rational oracle. |
| `T13_explicit_infinities_saturation_and_stable_epsilon` | Retired | Exercises infinities and floating-point saturation. §8.3 decisions are exact rationals with none of these. | T13 (new): large K and extreme epsilon, equal to exact arithmetic or fail typed. |
| `T13_predictable_prior_wave_estimator` | Retired | Tests the prior-wave support estimator. §6.9 and §8.3 use the selected sample, so no estimator exists. | T21: durations from the derived threshold. |
| `T13_rootmatched_candidate_yes_and_abstainers_are_not_no_votes` | Adapted | Stands, but line 377 pins K shrinking with abstention, which §8.2 forbids. | K stays the full sample: terminal abstentions cast no vote and do not reduce K. |
| `T13_unfinished_mismatch_abstains_until_done` | Adapted | `Done` no longer exists; partial decode rules are in §6.6. | Undecoded replies abstain, and rescue adds no vote. |
| `T13_rootmatched_excluded_item_is_no_while_candidate_is_yes` | Adapted | Stands (§6.6). | Same under `REPLY_MATCH`. |
| `T13_pending_lambda_survives_result_timer_and_transfers_on_admission` | Adapted | Stands (§7.2, §7.4). Lambda becomes majority counters and runs. | Assert transfer of both. |
| `T13_frozen_requires_both_confidence_barriers_and_emits_once` | Adapted | Item FINAL is no longer a gate (§8.7). | The predicate is the root run, nonempty W, no FINAL-in Pending, no resync. Emit once per batch. |
| `T13_colliding_body_changes_reset_root_confidence_without_id_change` | Adapted | Branch inverted for ordinary admission: a colliding open body has no effect (§5.2). | Ordinary case: run unchanged. An active-body change to W: run cleared (§8.6). |
| `T13_unsampled_late_done_is_not_extra_item_evidence` | Adapted | Stands; generalized to every unsampled or late reply (§6.5). | Include replies from past rounds. |
| `T13_admission_after_completion_invalidates_captured_root_and_evidence` | Retired | Requires admission to invalidate a captured root. §5.2 and the owner rule forbid that: ordinary admission leaves `W` and the run untouched. | T17: admission in both orders changes no root, cell, vote or run. T22: a `W` change invalidates root scoring. |
| `T13_node_estimator_uses_only_completed_previous_wave` | Retired | Same estimator as `T13_predictable_prior_wave_estimator`; it no longer exists. | T21. |
| `T13_node_fresh_uniform_distinct_samples_seeded_observations` | Adapted | Stands (§8.1), now with an exact portable draw. | Add a known-seed sample vector. |

## New cases

Every case below is required before a v2 manifest can be generated.

| Group | Section | Required cases |
|---|---|---|
| T13 (replacement) | §8.3 | Exact thresholds and vectors listed above, against an independent rational oracle. Also a test that no role uses a threshold other than `success_threshold` |
| T17 ordinary arrival | §5.2, §5.7 | `AB\|D` versus `ABC\|D` with ordinary E arriving before C's admission, and in the other order. Both end at `ABC\|DE` with fresh ABC confidence. E changes no root, cell, vote, capture or run. Also: if AB froze first, it is not rewritten |
| T18 cut | §5.4 | Completeness, conflicts, deferred children, parent chains, empty cut, non-idle request declined, arrivals after a cut, `auto_cut` off, `min_cut_interval`, no assignment by admission itself |
| T19 recovery | §7.1, §7.4 | Already-admitted recovery with no second admission; duplicates; removal then readmission; callback before and after result; body after its epoch froze goes to U and consumes a dormant record; stale token ignored |
| T20 frozen history | §5.5, §5.6 | Batches immutable under removal and later voting; cumulative and prefix roots equal an independent oracle; historical polls answer `E_e` read-only; memory excludes per-epoch copies; `Frozen` chain checks |
| T21 abstention and delay | §6.5, §6.9, §8.2 | Terminal abstentions versus delayed replies: no vote and no K change; no waiting after the last reply; old replies not admitted to later rounds; consumed evidence not upgraded by rescue; doubling predicate; all-abstain spacing; lost messages |
| T22 captured references | §6.2, §6.5, §6.7 | Capture survives live-set change; `B_j` immutable; equal-sized sets with nonzero difference decode correctly and do not get a minimal reply; `basis_check` alias case; residual invariant under `Ref` changes |
| T23 hostile input | §6.1, §6.6, §12 | Malformed cells, grinding collisions on short IDs, overcapacity at 2M and 2M+P, hostile exclusions in each encoding (unknown ID, outside basis, oversize, wrong population, trailing bytes), rejected ID with host admission, responder budget exhaustion, and no assertion, unchecked allocation or overflow |
| T24 async validation | §7.3, §7.4, §11.5 | `BodyOutcome` after cancel, disconnect and reorg is stale. A real admission still arrives by the journal. A removed and readmitted body cannot be promoted by an old callback |
| T25 transitions | §11 | Journal overflow and resync, including wrong context, over M and idempotence; freeze and cut withheld while pending; stale sequence numbers; connect, disconnect and coalesced reorg reset; surviving above M; restart convergence; all of the §11.5 table |
| T26 sizing | §6.8 | Decoded versus censored samples; a failed peel is not an exact bound; rollover reset; bounded fallback with floor; malicious samples cannot change votes; bounded banks; probing stops after first prefix |
| T27 constraints and override | §7.5, §8.5 | Dependency closure on chains; effective conflict resolution and tiebreaks; double FINAL-in anomaly; run clearing and no fabricated FINAL-out; each override trigger; `override_declined`; freeze veto exits, with `policy_override` both off and on |
| T28 commitment | §1.6 | `apply` equals an independent from-scratch oracle across random insert and erase paths; path independence; empty root; cost counted against the delta |
