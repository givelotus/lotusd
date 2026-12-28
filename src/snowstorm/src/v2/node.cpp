// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// The single typed entry point (§1.2), configuration (§1.4), peers (§11.6), timers (§6.9) and
// observation (§10). No clock, randomness, global or thread: the same events give the same
// transcript.
#include "node_impl.h"
#include "sizing_builtin.h"
#include "sizing_calibration.h"
#include "node_vote_rules.h"
#include <algorithm>
#include <stdexcept>
namespace snowstorm::v2 {
TxBody::~TxBody() = default;
CommitmentView::~CommitmentView() = default;
CommitmentFunction::~CommitmentFunction() = default;
namespace {
constexpr unsigned __int128 MICRO = 1000000;
bool same_rational(Rational a, Rational b) noexcept {
    return static_cast<unsigned __int128>(a.num) * b.den == static_cast<unsigned __int128>(b.num) * a.den;
}
/** §1.4: runs before any member that allocates, so a bad Config allocates no protocol state. */
Config validated(Config config) {
    const auto bad = [](const char *what) { throw std::invalid_argument(what); };
    if (config.beta_max.den == 0 || static_cast<unsigned __int128>(config.beta_max.num) * 3 >= config.beta_max.den) bad("beta_max must be in [0,1/3)");
    if (config.epsilon.den == 0 || config.epsilon.num == 0 || config.epsilon.num >= config.epsilon.den) bad("epsilon must be in (0,1)");
    if (config.deadline_factor == 0) bad("deadline_factor must be positive");
    if (config.max_round_duration <= 0 || config.final_in_wait_limit <= 0 || config.awaiting_admission_limit <= 0) bad("durations must be positive");
    if (config.min_cut_interval < 0 || config.idle_poll_interval < 0 || config.repeat_cut_hold < 0 || config.contested_min_time < 0) bad("intervals must not be negative");
    if (!config.commitment) bad("commitment is required");
    // §7.7: an owner decision, and this build has only the flag-off path. Refusing is clearer than ignoring it.
    if (config.evidence_gate) bad("evidence_gate isn't built");
    // §8.1: odd, so that no round can be a tie, and at least MIN_SAMPLE_SIZE.
    if (!valid_sample_size(config.sample_size)) bad("sample_size must be odd and in [7,128]");
    if (config.min_polled > config.sample_size) bad("min_polled must be at most sample_size");
    if (config.min_polled == 0) config.min_polled = config.sample_size;
    Limits limits;
    if (derive_limits(config.max_set_size, 1024, config.max_indexed_inputs, config.max_inputs_per_body, limits, config.sample_size) != ApiError::ok) bad("invalid resource limits");
    if (config.sizing.fallback_floor_cells == 0 || config.sizing.poll_floor_cells == 0 ||
        config.sizing.max_samples_per_bank == 0 || config.sizing.max_samples_per_bank > 1024 ||
        detail::calibration_column(config.sizing.fallback_quantile) == detail::CALIBRATION_COLUMNS) bad("invalid sizing configuration");
    if (!config.run_table) config.run_table = std::make_shared<const RunTable>(default_run_table());
    if (config.run_table->max_k() < config.sample_size || !same_rational(config.run_table->beta(), config.beta_max) ||
        !same_rational(config.run_table->epsilon(), config.epsilon)) bad("run table does not cover this configuration");
    // §6.8: the built-in model is the uncalibrated profile, with a zero digest and no q. A host
    // selects the calibration with calibrated_sizing_model(config.sizing.fallback_quantile).
    if (!config.sizing_model) config.sizing_model = detail::make_builtin_sizing_model();
    // §6.8: a calibration read at another q than the policy's is a contradictory Config. Only the
    // core's own calibrated model carries a q; a host's model can't be checked, and the uncalibrated
    // one has none.
    if (const auto column = detail::calibrated_column(*config.sizing_model);
        column != detail::CALIBRATION_COLUMNS && column != detail::calibration_column(config.sizing.fallback_quantile)) {
        bad("sizing_model is a calibration at another quantile than fallback_quantile");
    }
    if (!config.sizing_policy) config.sizing_policy = detail::make_builtin_sizing_policy(config.sizing_model, config.sizing);
    return config;
}
Limits limits_of(const Config &config) {
    Limits limits;
    (void)derive_limits(config.max_set_size, 1024, config.max_indexed_inputs, config.max_inputs_per_body, limits, config.sample_size);
    return limits;
}
PeelerCapacity peeler_limits(const Limits &limits) {
    PeelerCapacity capacity;
    // The reference, plus the positive claims that join it during one attempt.
    capacity.max_reference_items = static_cast<std::size_t>(limits.max_item_records + limits.max_outbound_claims);
    capacity.max_symbols = static_cast<std::size_t>(limits.max_cells);
    capacity.max_claims = static_cast<std::size_t>(limits.max_outbound_claims);
    capacity.max_symbol_index = limits.max_symbol_index;
    return capacity;
}
PeelerCapacity peeler_start(const Limits &limits) {
    PeelerCapacity capacity;
    capacity.max_symbol_index = limits.max_symbol_index;
    return capacity;
}
template <typename Vector> std::uint64_t vector_bytes(const Vector &v) noexcept { return v.capacity() * sizeof(typename Vector::value_type); }
} // namespace

SnowstormNode::Impl::Impl(Config config)
    : config_(validated(std::move(config))),
      limits_(limits_of(config_)),
      table_(config_.run_table),
      commitment_(config_.commitment),
      sizing_model_(config_.sizing_model),
      sizing_policy_(config_.sizing_policy),
      candidate_policy_(detail::make_builtin_sizing_policy(config_.sizing_model, config_.sizing)),
      rng_state_(config_.rng_seed),
      bodies_(detail::BodyLess{}, detail::TrackedAlloc<detail::BodyRec>(resources_[detail::R_BODIES])),
      by_id_(detail::TrackedAlloc<std::pair<const ShortId, BodyPtr>>(resources_[detail::R_BY_ID])),
      spent_(detail::TrackedAlloc<std::pair<const OutPointKey, BodyPtr>>(resources_[detail::R_SPENT])),
      items_(detail::TrackedAlloc<std::pair<const ShortId, detail::Item>>(resources_[detail::R_ITEMS])),
      records_(detail::TrackedAlloc<std::pair<const ShortId, Record>>(resources_[detail::R_RECORDS])),
      hashes_(detail::TrackedAlloc<std::pair<const ShortId, TxHash>>(resources_[detail::R_HASHES])),
      tokens_(detail::TrackedAlloc<std::pair<const FetchId, ShortId>>(resources_[detail::R_TOKENS])),
      deadlines_(detail::TrackedAlloc<std::pair<Time, ShortId>>(resources_[detail::R_DEADLINES])),
      probation_(detail::TrackedAlloc<ShortId>(resources_[detail::R_PROBATION])),
      rejected_(detail::TrackedAlloc<ShortId>(resources_[detail::R_REJECTED])),
      local_rejected_(detail::TrackedAlloc<ShortId>(resources_[detail::R_LOCAL_REJECTED])),
      hold_backoff_(detail::TrackedAlloc<ShortId>(resources_[detail::R_LOCAL_REJECTED])),
      budget_backoff_(detail::TrackedAlloc<std::pair<PeerId, ShortId>>(resources_[detail::R_LOCAL_REJECTED])),
      marks_(detail::TrackedAlloc<std::pair<const OutPointKey, detail::OutpointMark>>(resources_[detail::R_MARKS])),
      unavailable_(detail::TrackedAlloc<std::pair<PeerId, ShortId>>(resources_[detail::R_UNAVAILABLE])),
      prefix_index_(detail::TrackedAlloc<std::pair<const Root, EpochNumber>>(resources_[detail::R_PREFIX_INDEX])),
      peers_(detail::TrackedAlloc<std::pair<const PeerId, detail::PeerState>>(resources_[detail::R_PEERS])),
      peer_timing_(detail::TrackedAlloc<std::pair<const PeerId, detail::PeerTiming>>(resources_[detail::R_PEER_TIMING])),
      sketch_(static_cast<std::size_t>(limits_.max_set_size), 0, limits_.max_symbol_index),
      peeler_limits_(peeler_limits(limits_)),
      peeler_start_(peeler_start(limits_)),
      peeler_(peeler_limits_, peeler_start_) {
    // §12: zero selects each derived default.
    poll_base_ = config_.responder_budget.poll_base_units != 0 ? config_.responder_budget.poll_base_units : 64;
    scale_budgets();
    node_budget_.micro = static_cast<unsigned __int128>(node_burst_) * MICRO;
    prefix_view_ = commitment_->empty();
    working_view_ = prefix_view_;
    prefix_root_ = prefix_view_->root();
    working_root_ = prefix_root_;
}

/** §1.2. A backward time changes nothing. A round whose deadline has passed ends first, at its
 * logical deadline, so which event happened to arrive next cannot affect its result. */
Actions SnowstormNode::Impl::apply(const Event &event, Time now) {
    if (now < 0 || now < now_) {
        error_ = ApiError::nonmonotonic_time;
        return {};
    }
    now_ = now;
    error_ = ApiError::ok;
    last_call_ = CallObservation{};
    last_call_.call_sequence = ++call_sequence_;
    out_.clear();
    try {
        if (round_.open && now_ > round_.deadline) end_round(round_.deadline);
        std::visit([&](const auto &value) { handle(value); }, event);
        if (round_.open && std::none_of(round_.slots.begin(), round_.slots.end(), [](const auto &slot) { return slot.state == SlotState::unanswered; })) {
            end_round(now_);
        }
        if (round_.open) run_rescue();  // §6.7: at the end of an apply.
        schedule_timer();
        // §1.6: the commitment runs only inside apply, so stats() always finds the root ready.
        ensure_working_view();
    } catch (const std::bad_alloc &) {
        error_ = ApiError::capacity;
        // A walk cut short, or a round's changes never walked, leaves W and the sets behind what the region
        // walks assume. The next walk is a full one, and no deferral outlives the call.
        walk_stale_ = true;
        defer_recompute_ = discovering_ = recompute_requested_ = deferred_full_ = false;
    }
    Actions result;
    result.swap(out_);
    return result;
}
std::uint32_t SnowstormNode::Impl::pollable_peers() const noexcept {
    std::uint32_t count{};
    for (const auto &[peer, state] : peers_) count += state.version != 0 && state.pollable;
    return count;
}
std::uint32_t SnowstormNode::Impl::polled() const noexcept {
    return polled_peers(pollable_peers(), config_.sample_size);
}
bool SnowstormNode::Impl::gate_open() const noexcept {
    return rounds_may_open(polled(), config_.min_polled);
}
bool SnowstormNode::Impl::idle_cut_ready() const noexcept {
    return has_tip_ && on_ && is_idle() && cut_due_ && config_.auto_cut && !resync_pending_ && cut_rate_allows();
}
/** §5.4: `min_cut_interval` delays only a cut that returns no body. The return step returns every
 * active and retired body, so with any of them the cut runs at the next timer and never delays a re-vote. */
Time SnowstormNode::Impl::idle_cut_interval() const noexcept {
    return active_bodies_ == 0 && retired_bodies_ == 0 ? config_.min_cut_interval : 0;
}
std::optional<Time> SnowstormNode::Impl::next_wakeup() const {
    std::optional<Time> at;
    const auto consider = [&](Time t) { if (!at || t < *at) at = t; };
    if (round_.open) consider(round_.deadline);
    else if (can_open_round()) consider(earliest_round_open());
    if (idle_cut_ready()) {
        const auto interval = idle_cut_interval();
        const auto earliest = !last_cut_ ? 0 : (*last_cut_ > INT64_MAX - interval ? INT64_MAX : *last_cut_ + interval);
        consider(earliest);
    }
    if (!deadlines_.empty()) consider(deadlines_.begin()->first);
    for (const auto &session : repairs_) consider(session.deadline);
    for (const auto &fetch : repair_fetches_) consider(fetch.deadline);
    return at;
}
/** §6.9: earliest future time the host should fire. An obsolete timer is harmless. */
void SnowstormNode::Impl::schedule_timer() {
    const auto wakeup = next_wakeup();
    if (!wakeup) return;
    const auto at = std::max(*wakeup, now_);
    if (scheduled_at_ && *scheduled_at_ >= now_ && *scheduled_at_ <= at) return;
    scheduled_at_ = at;
    out_.emplace_back(ScheduleTimer{at});
}
/** §8.7: an overdue timer has already ended the round in apply. Then the wait limits, any due
 * cut, and the next round. Nothing here depends on how late the timer is. */
void SnowstormNode::Impl::handle(const TimerFired &) {
    if (scheduled_at_ && *scheduled_at_ <= now_) scheduled_at_.reset();
    if (!has_tip_) return;
    if (round_.open && now_ >= round_.deadline) end_round(round_.deadline);
    expire_records();
    expire_repairs();
    if (idle_cut_ready() && (!last_cut_ || now_ - *last_cut_ >= idle_cut_interval())) perform_automatic_cut();
    if (can_open_round() && now_ >= earliest_round_open()) open_round();
}
void SnowstormNode::Impl::handle(const EpochCutRequest &) {
    if (!has_tip_) { error_ = ApiError::no_tip; return; }
    // §§5.4, 8.1: an off tip performs no cut. The request is answered, and nothing else changes.
    if (!on_) {
        out_.emplace_back(CutReport{epoch_, false, 0, 0});
        return;
    }
    perform_cut();
}
void SnowstormNode::Impl::handle(const PeerConnected &event) {
    if (event.peer == 0 || event.caps.rtt <= 0) { error_ = ApiError::invalid_argument; return; }
    if (peers_.count(event.peer) != 0) { error_ = ApiError::host_contract_error; return; }
    if (peers_.size() >= limits_.max_peers) { error_ = ApiError::capacity; return; }
    peer_timing_[event.peer];
    auto &state = peers_[event.peer];
    state.version = speaks(event.caps.protocol_version) ? event.caps.protocol_version : 0;
    state.pollable = event.caps.pollable;
    state.rtt = event.caps.rtt;
    state.budget.micro = static_cast<unsigned __int128>(peer_start_) * MICRO;
    state.budget.updated = now_;
}
void SnowstormNode::Impl::handle(const PeerDisconnected &event) {
    const auto found = peers_.find(event.peer);
    if (found == peers_.end()) { error_ = ApiError::unknown_peer; return; }
    for (std::size_t i = 0; i < round_.slots.size(); ++i) {
        auto &slot = round_.slots[i];
        if (slot.peer != event.peer) continue;
        if (round_.open && slot.state == SlotState::unanswered) resolve_terminal(slot, TerminalCause::disconnected);
        drop_retained(i);
        std::erase_if(round_.progress, [&](const auto &reply) { return reply.slot == i; });
    }
    forget_donor(event.peer);
    forget_repair_peer(event.peer);
    peer_timing_.erase(event.peer);
    peers_.erase(found);
}
/** §6.5: the framing checks, in their stated order. */
void SnowstormNode::Impl::handle(const WireMessage &event) {
    const auto found = peers_.find(event.peer);
    if (found == peers_.end()) {
        ++counters_.unknown_peer_messages;
        error_ = ApiError::unknown_peer;
        return;
    }
    if (found->second.version == 0) {
        ++counters_.unknown_peer_messages;
        return;
    }
    const auto bytes = event.bytes;
    if (bytes.empty()) { misbehaved(event.peer, Misbehavior::malformed_message); return; }
    // §6.1: a peer polls in the highest version both speak, and is answered in the poll's.
    if (!speaks(bytes[0]) || bytes[0] > found->second.version) return;
    if (bytes.size() < COMMON_HEADER_BYTES) { misbehaved(event.peer, Misbehavior::malformed_message); return; }
    if (bytes[1] == static_cast<Byte>(Kind::poll)) {
        handle_poll(event.peer, found->second, bytes);
        return;
    }
    // §6.12: repair frames are correlated apart from a round's slots.
    if (bytes[1] == static_cast<Byte>(Kind::repair_req)) {
        handle_repair_request(event.peer, found->second, bytes);
        return;
    }
    if (bytes[1] == static_cast<Byte>(Kind::repair_reply)) {
        handle_repair_reply(event.peer, bytes);
        return;
    }
    const auto correlation = peek_correlation(bytes);
    if (!correlation) {
        // An unknown kind. See CONTRACT-QUESTIONS.md, Q1.
        ++counters_.stale_replies;
        return;
    }
    handle_reply(event.peer, found->second, *correlation, bytes);
}
Stats SnowstormNode::Impl::stats() const {
    Stats s;
    s.limits = limits_;
    s.last_error = error_;
    s.tip_context = tip_;
    s.tip_generation = generation_;
    s.epoch = has_tip_ ? epoch_ : 0;
    s.prefix_root = prefix_root_;
    s.working_root = working_root();
    s.idle = is_idle();
    s.snowstorm_on = on_;
    s.resync_pending = resync_pending_;
    s.suspended_unadmitted = suspended_;
    s.last_journal_seq = last_seq_;
    s.root_run_length = root_run_length_;
    s.root_run_score = root_run_score_;
    s.adoption_run_length = adoption_run_.length;
    s.run_table_digest = table_->digest();
    s.sizing_digest = sizing_model_->digest();
    s.epoch_started = epoch_started_.value_or(0);
    s.epoch_has_started = epoch_started_.has_value();
    s.epoch_elapsed = epoch_started_ ? now_ - *epoch_started_ : 0;
    s.epoch_rounds = epoch_rounds_;
    s.node_responder_budget = static_cast<std::uint64_t>(std::min<unsigned __int128>(topped_up(node_budget_, node_rate_, node_burst_) / MICRO, UINT64_MAX));
    for (const auto &body : bodies_) {
        // §10: a refused ID's key-only member has no body, so it shows only as a refused or absent member.
        if (body.key_only()) {
            if (body.cls == BodyClass::frozen) s.frozen_absent_members.push_back(body.key());
            continue;
        }
        s.bodies.push_back({body.key(), body.id, body.incarnation, body.cls, body.live, body.in_w, body.blocked_conflict, body.blocked_dependency,
                             body.incumbent && contests_role(&body)});
        if (body.cls == BodyClass::open && body.live) {
            ++s.open_backlog;
            if (!s.oldest_open_admitted || body.admitted < *s.oldest_open_admitted) s.oldest_open_admitted = body.admitted;
        }
    }
    collect_advertised(s.advertised_ids);
    collect_exclusions(s.exclusions);
    collect_reference(s.reference);
    for (const auto &[id, item] : items_) {
        ItemObservation o;
        o.item = id;
        o.preference = item.preference;
        o.count_in = item.count_in;
        o.count_out = item.count_out;
        if (item.run_side != detail::RunSide::none) o.run_side = item.run_side == detail::RunSide::in ? Preference::in : Preference::out;
        o.run_length = item.run_length;
        o.run_score = item.run_score;
        o.finality = item.finality;
        s.items.push_back(o);
    }
    std::uint64_t donor_records{}, donor_capacity{};
    for (const auto &[id, record] : records_) {
        RecordObservation o;
        o.item = id;
        o.state = record.state;
        o.recovery_epoch = record.recovery_epoch;
        o.in_reference = in_ref(id);
        if (record.has_token) o.fetch_id = record.token;
        if (const auto hash = hashes_.find(id); hash != hashes_.end()) o.expected_tx_hash = hash->second;
        o.donors = record.donors;
        o.retries = record.retries;
        if (record.refused) s.refused_ids.push_back(id);
        s.records.push_back(std::move(o));
        donor_records += record.donors.size();
        donor_capacity += record.donors.capacity();
    }
    s.probation.assign(probation_.begin(), probation_.end());
    s.rejected.assign(rejected_.begin(), rejected_.end());
    s.local_rejected.assign(local_rejected_.begin(), local_rejected_.end());
    std::uint64_t batch_id_bytes{};
    for (const auto &batch : batches_) {
        s.batches.push_back({batch.epoch, batch.overlay_root, batch.prefix_root, batch.size, batch.cut, batch.frozen, batch.frozen - batch.cut});
        batch_id_bytes += vector_bytes(batch.ids);
    }
    s.round.open = round_.open;
    s.round.population = round_.population;
    s.round.k = round_.k;
    s.round.threshold = round_.threshold;
    s.round.start = round_.start;
    s.round.deadline = round_.deadline;
    s.round.duration = round_.duration;
    s.round.captured_root = round_.root;
    s.round.captured_records = round_.capture.size();
    std::uint64_t retained_cells{}, retained_bytes{};
    for (const auto &slot : round_.slots) s.round.slots.push_back({slot.peer, slot.poll_id, slot.state, slot.cause, slot.root_match});
    for (const auto &reply : round_.retained) {
        retained_cells += reply.residual.size();
        retained_bytes += vector_bytes(reply.residual);
    }
    s.round.retained_reply_cells = retained_cells;
    for (const auto &[peer, state] : peers_) {
        PeerObservation o;
        o.peer = peer;
        o.compatible = state.version != 0;
        o.pollable = state.pollable;
        o.reply_estimate = state.estimate.value_or(state.rtt);
        o.responder_budget = static_cast<std::uint64_t>(std::min<unsigned __int128>(topped_up(state.budget, peer_rate_, peer_burst_) / MICRO, UINT64_MAX));
        o.fault_marks_charged = state.fault_marks;
        o.refusal_marks_charged = state.refusal_marks;
        o.claims_charged = state.claims;
        o.over_quota = state.over_mark_quota;
        o.state_bytes = sizeof(detail::PeerState) + sizeof(detail::PeerTiming);
        s.peers.push_back(o);
    }
    // §12: every allocation belongs to fixed bytes, one record capacity, or a named variable payload.
    const auto node_based = [&](std::string_view name, detail::Resource resource, std::uint64_t maximum) {
        const auto &counter = resources_[resource];
        s.allocations.push_back({name, counter.records, counter.records, counter.records == 0 ? 0 : counter.bytes / counter.records, 0, maximum});
    };
    const auto bounded_vector = [&](std::string_view name, std::uint64_t live, std::uint64_t capacity, std::uint64_t record_bytes, std::uint64_t maximum) {
        s.allocations.push_back({name, live, capacity, record_bytes, 0, maximum});
    };
    const auto variable = [&](std::string_view name, std::uint64_t bytes) {
        s.allocations.push_back({name, 0, 0, 0, bytes, 0});
    };
    const auto &l = limits_;
    node_based("bodies", detail::R_BODIES, l.max_set_size);
    node_based("bodies_by_id", detail::R_BY_ID, l.max_set_size);
    node_based("spent_inputs", detail::R_SPENT, l.max_indexed_inputs);
    node_based("items", detail::R_ITEMS, l.max_item_records);
    node_based("records", detail::R_RECORDS, l.max_pending);
    node_based("record_hashes", detail::R_HASHES, l.max_pending);
    node_based("record_tokens", detail::R_TOKENS, l.max_pending);
    node_based("record_deadlines", detail::R_DEADLINES, l.max_pending);
    node_based("probation", detail::R_PROBATION, l.max_failure_marks);
    node_based("rejected", detail::R_REJECTED, l.max_failure_marks);
    node_based("local_rejected", detail::R_LOCAL_REJECTED, l.max_failure_marks);
    node_based("unavailable", detail::R_UNAVAILABLE, l.max_failure_marks);
    node_based("batch_index", detail::R_PREFIX_INDEX, l.max_batches);
    node_based("peers", detail::R_PEERS, l.max_peers);
    node_based("peer_timing", detail::R_PEER_TIMING, l.max_peers);
    node_based("outpoint_marks", detail::R_MARKS, l.max_indexed_inputs);
    {
        std::uint64_t repair_bytes = vector_bytes(repairs_) + vector_bytes(repair_fetches_) + vector_bytes(repair_failed_);
        for (const auto &session : repairs_) repair_bytes += vector_bytes(session.ranges);
        variable("repair", repair_bytes);
    }
    bounded_vector("donors", donor_records, donor_capacity, sizeof(PeerId), l.max_donor_records);
    bounded_vector("batches", batches_.size(), batches_.capacity(), sizeof(detail::BatchRecord), l.max_batches);
    variable("batch_ids", batch_id_bytes);
    bounded_vector("capture", round_.capture.size(), round_.capture.capacity(), sizeof(detail::CaptureRecord), l.max_capture_records);
    variable("capture_ids", vector_bytes(round_.advertised) + vector_bytes(round_.candidates));
    bounded_vector("slots", round_.slots.size(), round_.slots.capacity(), sizeof(detail::Slot), MAX_SAMPLE_SIZE);
    {
        // §8.3 [v5.44]: the run's one S (at most M keys) and its proof polls (at most K).
        variable("adoption", vector_bytes(adoption_run_.members) + vector_bytes(adoption_run_.proofs));
    }
    bounded_vector("retained_replies", round_.retained.size(), round_.retained.capacity(), sizeof(detail::RetainedReply), MAX_SAMPLE_SIZE);
    bounded_vector("retained_cells", retained_cells, retained_bytes / sizeof(IndexedCell), sizeof(IndexedCell), l.max_retained_cells);
    bounded_vector("view_members", view_members_.size(), view_members_.capacity(), sizeof(TxKey), l.max_set_size);
    const auto sketch = sketch_.memory();
    bounded_vector("sketch_items", sketch_.size(), sketch.powers_capacity, sketch.item_record_bytes, l.max_set_size);
    bounded_vector("sketch_index", sketch_.size(), sketch.index_capacity, sketch.index_record_bytes, 2 * l.max_set_size + 2);
    variable("sketch_rows", sketch.schedule_row_bytes);
    bounded_vector("sketch_symbols", cached_cells_ + (sparse_probe_cached_ ? 1 : 0), sketch.symbol_capacity, sizeof(SymbolIndex) + sizeof(std::int32_t) + 3 * sizeof(std::uint64_t), l.max_cached_cells);
    variable("peeler", peeler_.allocated_bytes());
    variable("reference_cache", vector_bytes(reference_ids_) + vector_bytes(reference_cells_) + vector_bytes(reference_part_) + candidate_ranges_.bytes() + advertised_ranges_.bytes() + reference_ranges_.bytes());
    {
        std::uint64_t progress_bytes = vector_bytes(round_.progress);
        for (const auto &reply : round_.progress) {
            progress_bytes += vector_bytes(reply.absent) + vector_bytes(reply.extra) + reply.ranges.size() * (sizeof(std::pair<ShortId, ShortId>) + 4 * sizeof(void *));
        }
        variable("reply_progress", progress_bytes);
    }
    bounded_vector("peel_output", peeler_.storage().max_claims, peel_items_.capacity(), sizeof(SignedItem), l.max_outbound_claims);
    bounded_vector("peel_audit", peeler_.storage().max_claims, peel_audits_.capacity(), sizeof(DecodeAudit), l.max_outbound_claims);
    bounded_vector("sizing_workspace", sizing_cells_.size(), sizing_cells_.capacity(), sizeof(ResidualCell) + sizeof(ResidualTerm), l.max_cells);
    variable("last_call", vector_bytes(last_call_.decodes) + vector_bytes(last_call_.reclassified_open_to_active) +
                              vector_bytes(last_call_.associated_on_admission) + vector_bytes(last_call_.round_votes_applied));
    variable("fixed_node", sizeof(Impl));  // §12 fixed node bytes: not a record type.
    for (const auto &a : s.allocations) s.total_requested_bytes += a.capacity_records * a.record_bytes + a.variable_bytes;
    s.counters = counters_;
    s.last_call = last_call_;
    return s;
}

SnowstormNode::SnowstormNode(Config config) : impl_(std::make_unique<Impl>(std::move(config))) {}
SnowstormNode::~SnowstormNode() = default;
SnowstormNode::SnowstormNode(SnowstormNode &&) noexcept = default;
SnowstormNode &SnowstormNode::operator=(SnowstormNode &&) noexcept = default;
Actions SnowstormNode::apply(const Event &event, Time now) { return impl_->apply(event, now); }
ApiError SnowstormNode::last_error() const noexcept { return impl_->last_error(); }
Stats SnowstormNode::stats() const { return impl_->stats(); }
const Counters &SnowstormNode::counters() const noexcept { return impl_->counters(); }
} // namespace snowstorm::v2
