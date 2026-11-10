// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §§5,7: classes and sets from an event sequence, with the §7.1 rows, §7.3 outcomes, §7.4
// association and the §5.5 freeze. Everything specific to the idle rules [D9,D10][SIM] goes
// through one replaceable function, `IdleBehaviour`, so that a simulation result changes one
// function and not the model. Round evidence is supplied by the caller (vote_model).
#pragma once
#include "constraint_model.h"
#include "cut_model.h"
#include "vote_model.h"
#include <functional>
#include <map>
#include <optional>
#include <span>

namespace snowstorm_v2_oracle::set_class {
using constraint::Final;
using IdSet = std::set<u64>;
enum class Class : u8 { open, active, retired, frozen };
enum class RecordState : u8 { in_flight, awaiting, final_wait };
struct Item {
    bool stored_in{};
    u64 count_in{}, count_out{};
    Final finality{Final::none};
};
struct Record {
    RecordState state{RecordState::in_flight};
    u64 recovery_epoch{};          ///< 0 when dormant from an idle path.
    std::optional<Hash32> expected;
    std::vector<u64> donors;       ///< Discovery order.
    u64 retries{};
    std::optional<Item> item;      ///< Only when targeted at an epoch.
    u64 fetch_from{};              ///< Peer of the in-flight operation; 0 when none.
};
struct Tracked {
    Body body;
    Class cls{Class::open};
    bool live{true};
};
/** §7.1's first matching row. */
enum class Row : u8 { one = 1, two, three, four, five, six, seven, eight };
struct Discovery {
    Row row{Row::one};
    bool registered{};       ///< Donor added to the record.
    bool fetch{};            ///< A FetchBody must follow, from this donor.
    bool refused{};          ///< Counted: over quota or P exhausted.
};
enum class Outcome : u8 { admitted_matched, held_matched, not_found, invalid_unbound, invalid_matched, refused_matched, refused_hold_limit, refused_hold_budget, refused_frozen_conflict,
                          /** §7.3 v5.13: hold_budget with hold_scope donor. refused_hold_budget is hold_scope node. */
                          refused_hold_budget_donor };
struct OutcomeEffect {
    bool punished{};         ///< A PeerMisbehaved follows.
    std::optional<u64> retry_from;
    bool record_ended{};
    bool entered_final_wait{};
    bool final_in_consensus_invalid{};
    bool final_in_frozen_conflict{};  ///< §7.3: frozen_conflict on a FINAL-in record.
    bool entered_hold_backoff{};      ///< §7.3: hold_limit or hold_budget.
};
struct AdmitEffect {
    bool ignored{};              ///< Exact duplicate, or archived readmission.
    bool contract_error{};       ///< A live key at another incarnation.
    bool entered_u{};
    bool activated{};            ///< §7.4 row 1.
    bool record_consumed{};
    bool frozen_conflict_anomaly{};
    bool rejected_id_counted{};
};
struct CutEffect {
    bool performed{};
    u64 selected{};
    u64 active_out{};  ///< §5.4: failing only condition 1, through a selected or kept active body.
    u64 deferred{};
};
struct FreezeEffect {
    std::vector<Key> batch;      ///< Ascending.
    u64 epoch{};
    CutEffect cut;
};

/** §6.11 (v5.29, v5.30): one yield's plan, from the latest ordinary catch-up round's support. */
struct YieldPlan {
    IdSet candidates;              ///< Supported and eligible.
    IdSet ready;                   ///< Candidates with a body in W_y.
    IdSet followers;               ///< Supported descendants taken IN.
    std::set<Key> yield_working;   ///< W_y.
    std::set<Key> rivals;          ///< Direct rivals of ready candidates' bodies, taken OUT.
    /** §12 (v5.31, C4): candidates left not ready because the IN direction was at the cap. */
    IdSet refused;
    /** §12: the yield would add an entry past the cap other than a candidate's own at a full IN record, or fill the
     * record part-way; the text doesn't say which entries go first, so the plan isn't the contract's there. */
    bool cap_unmodelled{};
};
/** §6.11: what a yield plan reads. A Model gives its own; a harness builds one from an observed
 * state, with `contested` unset where no mark can apply. */
struct YieldState {
    std::map<Key, Tracked> bodies;
    std::map<u64, Item> items;
    std::map<u64, Item> final_out_items;  ///< FINAL-out items of retired IDs, where `items` lacks them.
    std::map<u64, vote::yield::Direction> directions;  ///< S1: earlier yields since the last performed cut (v5.32).
    /** §12 (v5.31, C4): at most this many IDs per direction, M+P; unset, no cap. */
    std::optional<u64> direction_cap;
    std::function<bool(const Key &)> contested;
};
/** §8.2: an item in a conflict set has the larger cap. */
u64 yield_cap(const YieldState &state, u64 id);
/** §6.11: FINAL-out here and retired, or an in-rival of a live FINAL-in body (v5.30). v5.32 has no markers. */
IdSet yield_eligible(const YieldState &state);
/** §6.11: candidates, followers, rivals and W_y for `supported`. */
YieldPlan plan_yield(const YieldState &state, const IdSet &supported);
class Model;
/** The one replaceable idle seam. */
enum class IdleEvent : u8 {
    discovery_open_body,      ///< Row 2 while W is empty.
    discovery_dormant,        ///< Row 5 while W is empty.
    discovery_new,            ///< Row 8 while W is empty.
    admission_current_target, ///< §7.4 item 2: a record targeting this epoch, W empty.
    return_step,              ///< §5.4: before selection on every performed cut (v5.32, restored from v5.27).
};
struct IdleArgs {
    u64 id{};
    u64 donor{};
    Discovery *discovery{};
};
using IdleBehaviour = std::function<void(Model &, IdleEvent, const IdleArgs &)>;
/** §§5.4,7.1,7.4 as written [D9,D10]. */
void default_idle_behaviour(Model &model, IdleEvent event, const IdleArgs &args);

class Model {
public:
    struct Config {
        bool auto_cut{true};
        u64 max_donors{8};
        u64 max_records{UINT64_MAX};
        u64 max_set_size{UINT64_MAX};
        u32 contested_bound{30}; ///< §8.5's default from K=26 up. This model has no K, so a caller at lower K sets it.
        u64 contested_min_time{2000000}; ///< §8.5's default. Zero turns it off.
        u64 max_mark_records{UINT64_MAX}; ///< §12: max_indexed_inputs.
    };
    explicit Model(Config config, IdleBehaviour idle = default_idle_behaviour);

    // Events.
    AdmitEffect admit(const Body &body);
    void admit_refused_for_capacity(const Body &body);
    /** Returns false on a ghost removal. */
    bool remove(const Key &key, u64 incarnation);
    Discovery discover(u64 id, u64 donor, bool donor_over_quota = false);
    /** `conflict_outpoints` is hold_limit's list (§7.3). */
    OutcomeEffect outcome(u64 id, u64 donor, Outcome result, const std::optional<Hash32> &hash = std::nullopt,
                          std::span<const Outpoint> conflict_outpoints = {});
    /** §7.4: a disconnect of `peer`: returns the IDs refetched, each with a new donor. */
    std::map<u64, u64> disconnect(u64 peer);
    CutEffect cut();
    /** §5.5, when the caller's evidence says the predicate holds. */
    FreezeEffect freeze();
    void tip(std::span<const Body> surviving);
    void set_resync_pending(bool value) { resync_pending_ = value; }
    /** §7.3: HoldSpaceAvailable clears hold backoff. */
    void hold_space_available() {
        hold_backoff_.clear();
        donor_backoff_.clear();
    }
    /** §8.7 step 3: one round ended, for the contested clocks. Exit 1 happens in final_in(). */
    /** §8.7 step 3 at time `now`, which clocks starting afterwards read too. */
    void round_ended(u64 now);
    /** Time for clocks that start before the next round end. */
    void advance_time(u64 now);

    // Evidence, supplied by vote_model or a test script.
    Item *item(u64 id);
    /** §8.4: FINAL-out: bodies retire, or a Pending item and record end. */
    void final_out(u64 id);
    void final_in(u64 id);
    /** §7.5: at round end: a retry if one is due, else nullopt. */
    std::optional<u64> final_wait_retry(u64 id, u64 max_retries);
    /** §7.5: the two wait limits expiring. */
    void end_record(u64 id);

    // Sets.
    std::set<Key> open_set() const;
    IdSet advertised() const;             ///< A.
    std::set<Key> working() const;        ///< W.
    IdSet working_ids() const;
    IdSet exclusions() const;             ///< X.
    IdSet pending() const;                ///< P.
    IdSet reference() const;              ///< Ref.
    std::set<Key> retired() const;
    std::set<Key> frozen_set() const;     ///< O_{k-1}.
    const std::vector<std::vector<Key>> &batches() const { return batches_; }
    std::optional<Class> class_of(const Key &key) const;
    bool idle() const { return working().empty(); }
    bool cut_due() const { return due_; }
    u64 epoch() const { return epoch_; }
    const std::map<u64, Record> &records() const { return records_; }
    const IdSet &probation() const { return probation_; }
    const IdSet &rejected() const { return rejected_; }
    const IdSet &local_rejected() const { return local_rejected_; }
    const IdSet &hold_backoff() const { return hold_backoff_; }
    /** §7.3 v5.13: (ID, donor) pairs backed off by hold_budget with hold_scope donor. */
    const std::set<std::pair<u64, u64>> &donor_backoff() const { return donor_backoff_; }
    bool suspended() const { return suspended_; }
    /** §8.5: marks and clocks, which only a tip resets. */
    const constraint::MarkStore &marks() const { return marks_; }
    bool contested(const Key &key) const;
    void set_suspended(bool value) { suspended_ = value; }
    const std::map<u64, Item> &items() const { return items_; }
    u64 idle_disclosures() const { return idle_disclosures_; }
    /** §6.11: IDs that can be candidates: retired, or an in-rival of a live FINAL-in body (v5.30). */
    IdSet yield_eligible() const;
    /** §6.11: candidates, followers, rivals and W_y for `supported`, the IDs at least `a` decoded
     * replies of the latest ordinary catch-up round listed. Nothing changes. */
    YieldPlan plan_yield(const IdSet &supported) const;
    /** §6.11: the yield at a qualifying run's round end: drops FINAL-out and FINAL-in
     * rivals' FINAL-in, applies the counter rules and activates candidates' and followers' bodies. */
    void apply_yield(const YieldPlan &plan);
    const std::map<u64, vote::yield::Direction> &yield_directions() const { return yield_directions_; }
    YieldState yield_state() const;
    bool dependency_closed() const;
    bool veto() const;

    // Used only by the idle behaviour.
    std::map<u64, Record> &mutable_records() { return records_; }
    std::map<u64, Item> &mutable_items() { return items_; }
    std::map<Key, Tracked> &mutable_bodies() { return bodies_; }
    void note_due(bool discovery);
    bool auto_cut() const { return config_.auto_cut; }
    void note_idle_disclosure() { ++idle_disclosures_; }

private:
    AdmitEffect admit_body(const Body &body);
    std::vector<const Tracked *> open_bodies_under(u64 id) const;
    bool id_in_prefix(u64 id) const;
    bool id_retired(u64 id) const;
    void register_donor(Record &record, u64 donor);
    constraint::Result evaluate() const;
    std::vector<Body> tracked_not_frozen() const;
    std::vector<Body> live_final_in() const;
    std::vector<Body> all_tracked() const;
    std::set<Key> final_or_frozen() const;
    Config config_;
    IdleBehaviour idle_;
    std::map<Key, Tracked> bodies_;
    std::map<u64, Item> items_;
    std::map<u64, Record> records_;
    IdSet probation_, rejected_, local_rejected_, hold_backoff_;
    constraint::MarkStore marks_;
    std::set<std::pair<u64, u64>> unavailable_;
    std::set<std::pair<u64, u64>> donor_backoff_;
    std::vector<std::vector<Key>> batches_;
    u64 epoch_{1};
    bool due_{};
    bool resync_pending_{};
    bool suspended_{};
    u64 idle_disclosures_{};
    std::map<u64, Item> final_out_items_;  ///< FINAL-out items of retired IDs, until the next performed cut.
    std::map<u64, vote::yield::Direction> yield_directions_;
    u64 yield_cap(u64 id) const;
};
} // namespace snowstorm_v2_oracle::set_class
