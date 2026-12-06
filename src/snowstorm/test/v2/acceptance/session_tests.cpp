// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Retirement map, `session_tests.cpp`: T7 and T8 on the typed v2 API.
#include "fixture_v2.h"
#include "recovery_support.h"
#include <random>

namespace {
using snowstorm::Bytes;
using snowstorm::FetchId;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::RemovalReason;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Sign;
using snowstorm::Time;
using snowstorm::TxHash;
using snowstorm::TxId;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::recovery;
namespace wire = snowstorm_v2_oracle::wire;

Config valid_config() { return default_config(32); }
void rejects(const std::function<void(Config &)> &change) {
    auto config = valid_config();
    change(config);
    BOOST_CHECK_THROW(SnowstormNode{std::move(config)}, std::invalid_argument);
}
/** A run table for exactly these parameters, small enough to build at once. */
std::shared_ptr<const RunTable> table_for(Rational beta, Rational epsilon, std::uint32_t max_k) {
    RunTable table;
    BOOST_REQUIRE(build_run_table(beta, epsilon, max_k, table) == ApiError::ok);
    return std::make_shared<const RunTable>(std::move(table));
}
void accepts(Rational beta, Rational epsilon) {
    auto config = valid_config();
    config.beta_max = beta;
    config.epsilon = epsilon;
    config.run_table = table_for(beta, epsilon, 37);
    BOOST_CHECK_NO_THROW(SnowstormNode{std::move(config)});
}
BodyOutcome outcome_of(FetchId token, BodyStatus status, BodyBinding binding, std::optional<TxHash> hash) {
    BodyOutcome result;
    result.fetch_id = token;
    result.status = status;
    result.binding = binding;
    result.body_tx_hash = hash;
    // §7.3 (v5.39): a refused row carries its body's txid, so a malformed one is malformed for its other field.
    if (status == BodyStatus::refused && hash) v539::set_body_txid(result, refusal_txid(*hash));
    return result;
}
/** The bodies in W at this observation. */
bool in_working(const Stats &stats, ShortId item) {
    return std::any_of(stats.bodies.begin(), stats.bodies.end(), [&](const auto &b) { return b.item == item && b.effective_in; });
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

BOOST_AUTO_TEST_CASE(T8_node_constructor_rejects_invalid_local_config_domains) {
    // Mutation: comparing beta through a double, or multiplying 3*num in 64 bits, accepts exactly
    // 1/3 written as (2^64-1)/3 over 2^64-1, and fails this case.
    constexpr std::uint64_t top = std::numeric_limits<std::uint64_t>::max();
    for (const Rational beta : {Rational{1, 3}, Rational{2, 6}, Rational{2, 3}, Rational{1, 1}, Rational{top / 3, top}, Rational{top, top},
                                Rational{1, 0}, Rational{0, 0}}) {
        rejects([&](Config &c) { c.beta_max = beta; });
    }
    for (const Rational epsilon : {Rational{0, 1}, Rational{1, 1}, Rational{2, 1}, Rational{5, 5}, Rational{top, top}, Rational{1, 0}, Rational{0, 0}}) {
        rejects([&](Config &c) { c.epsilon = epsilon; });
    }
    constexpr std::uint64_t largest = ((std::uint64_t{1} << 21) - 256) / 8;
    for (const std::uint64_t size : {std::uint64_t{0}, largest + 1, top}) {
        rejects([&](Config &c) { c.max_set_size = size; });
    }
    rejects([](Config &c) { c.deadline_factor = 0; });
    for (const Time limit : {Time{0}, Time{-1}}) {
        rejects([&](Config &c) { c.max_round_duration = limit; });
        rejects([&](Config &c) { c.final_in_wait_limit = limit; });
        rejects([&](Config &c) { c.awaiting_admission_limit = limit; });
    }
    rejects([](Config &c) { c.commitment = {}; });
    // A run table's K range must include 37 for exactly this beta_max and epsilon (§1.4, v5.37). Taken over from
    // the retired T13_explicit_infinities_saturation_and_stable_epsilon.
    rejects([](Config &c) { c.run_table = std::make_shared<const RunTable>(); });
    const Rational default_beta{1, 5}, default_epsilon{1, 1000000000};
    const auto small = table_for(default_beta, default_epsilon, 36);
    rejects([&](Config &c) { c.run_table = small; });
    const auto other_beta = table_for(Rational{1, 4}, default_epsilon, 37);
    rejects([&](Config &c) { c.run_table = other_beta; });
    const auto other_epsilon = table_for(default_beta, Rational{1, 1000}, 37);
    rejects([&](Config &c) { c.run_table = other_epsilon; });
    // A non-default parameter with a null table selects a table that does not match it.
    rejects([](Config &c) { c.beta_max = Rational{1, 4}; });
    rejects([](Config &c) { c.epsilon = Rational{1, 1000}; });

    // Each domain's last valid value.
    accepts(Rational{0, 1}, default_epsilon);
    accepts(Rational{top / 3 - 1, top}, default_epsilon);
    accepts(default_beta, Rational{1, top});
    accepts(default_beta, Rational{top - 1, top});
    {
        auto config = default_config(1);
        BOOST_CHECK_NO_THROW(SnowstormNode{std::move(config)});
    }
    {
        auto config = default_config(largest);
        BOOST_CHECK_NO_THROW(SnowstormNode{std::move(config)});
    }
    {
        auto config = valid_config();
        config.deadline_factor = 1;
        config.max_round_duration = 1;
        config.final_in_wait_limit = 1;
        config.awaiting_admission_limit = 1;
        BOOST_CHECK_NO_THROW(SnowstormNode{std::move(config)});
    }
}

BOOST_AUTO_TEST_CASE(T8_live_body_result_validation_and_stale_precedence) {
    // Mutation: validating enums or hashes before classifying the token turns a stale garbage
    // outcome into host_contract_error, and fails the stale phases below.
    Rig r(0x7438626f6479ULL);
    const auto x = make_body(0x626f647972657375ULL);
    const auto fetch = r.disclose(r.peer(0), x);
    BOOST_REQUIRE_EQUAL(fetch.short_id, r.id(x));
    const auto wrong_hash = hash_from_seed(0x77726f6e67ULL);
    BOOST_REQUIRE(r.host.id_of(r.node, wrong_hash) != fetch.short_id);
    const auto correct_hash = x->tx_hash();
    std::vector<BodyOutcome> malformed;
    const auto add = [&](BodyStatus status, BodyBinding binding, std::optional<TxHash> hash) {
        malformed.push_back(outcome_of(fetch.fetch_id, status, binding, hash));
    };
    add(static_cast<BodyStatus>(255), BodyBinding::matched, correct_hash);
    add(BodyStatus::admitted, static_cast<BodyBinding>(255), correct_hash);
    add(BodyStatus::invalid, static_cast<BodyBinding>(255), correct_hash);
    add(BodyStatus::refused, static_cast<BodyBinding>(255), correct_hash);
    add(BodyStatus::not_found, static_cast<BodyBinding>(255), correct_hash);
    for (const auto status : {BodyStatus::admitted, BodyStatus::invalid, BodyStatus::refused}) {
        add(status, BodyBinding::matched, std::nullopt);
        add(status, BodyBinding::matched, wrong_hash);
    }
    for (const auto status : {BodyStatus::admitted, BodyStatus::refused}) {
        add(status, BodyBinding::unbound, correct_hash);
        add(status, BodyBinding::unbound, std::nullopt);
    }
    BOOST_REQUIRE_EQUAL(malformed.size(), 15U);
    for (const auto &result : malformed) {
        const auto before = r.st();
        const auto actions = r.host.apply(r.node, Event{result});
        BOOST_CHECK(actions.empty());
        BOOST_CHECK(r.host.last_error(r.node) == ApiError::host_contract_error);
        check_state_unchanged(before, r.st());
    }
    // Unknown tokens are classified before even illegal enums.
    auto garbage = malformed.front();
    garbage.binding = static_cast<BodyBinding>(255);
    for (const FetchId token : {std::numeric_limits<FetchId>::max(), fetch.fetch_id + 1}) {
        auto result = garbage;
        result.fetch_id = token;
        const auto before = r.st();
        BOOST_CHECK(r.host.apply(r.node, Event{result}).empty());
        BOOST_CHECK(r.host.last_error(r.node) != ApiError::host_contract_error);
        check_state_unchanged(before, r.st());
        BOOST_CHECK_EQUAL(r.st().counters.stale_body_outcomes, before.counters.stale_body_outcomes + 1);
    }
    r.admitted(fetch, x);
    {
        const auto stats = r.st();
        const auto *record = find_record(stats, fetch.short_id);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK(record->state == RecordState::awaiting_admission);
        BOOST_CHECK(record->expected_tx_hash == correct_hash);
    }
    // A result token is complete even while its separate admission is pending, after that
    // admission, and after a tip.
    for (unsigned phase = 0; phase < 3; ++phase) {
        BOOST_TEST_CONTEXT("phase " << phase) {
            for (const auto &result : malformed) {
                const auto before = r.st();
                BOOST_CHECK(r.host.apply(r.node, Event{result}).empty());
                BOOST_CHECK(r.host.last_error(r.node) != ApiError::host_contract_error);
                check_state_unchanged(before, r.st());
                BOOST_CHECK_EQUAL(r.st().counters.stale_body_outcomes, before.counters.stale_body_outcomes + 1);
            }
            if (phase == 0) r.host.admit(r.node, x);
            if (phase == 1) r.host.change_tip(r.node, tip_with({r.c, x}, 1));
        }
    }
    r.host.audit();
}

// v5.39 §7.3: "A txid, the refused body's TxId, is required on the `refused` rows, ignored on `not_found` with its other
// fields, and illegal on all others", each breach "a `host_contract_error`" (events.h) with no change, like T8's
// other malformed outcomes. So a refused/matched row with the right hash and no txid, and an admitted, held or
// invalid/matched row with the right hash and a txid, each leave the live record as it was, while a not_found row
// with a txid is the ordinary donor failure: probation, not an error.
// Mutation: a core that ignores the field accepts all four malformed rows. Requiring it on not_found turns that
// failure into a contract error, and checking it before the token is classified fails T8's stale phases.
BOOST_AUTO_TEST_CASE(T8_body_txid_is_required_on_refused_rows_ignored_on_not_found_and_illegal_elsewhere) {
    v539::require_body_txid();
    Rig r(0x7438747869ULL);
    const auto x = make_body(0x743874786978ULL);
    const auto fetch = r.disclose(r.peer(0), x);
    BOOST_REQUIRE_EQUAL(fetch.short_id, r.id(x));
    std::vector<std::pair<std::string, BodyOutcome>> malformed;
    {
        auto refused = outcome_of(fetch.fetch_id, BodyStatus::refused, BodyBinding::matched, x->tx_hash());
        refused.refusal = RefusalReason::policy;
        v539::set_body_txid(refused, std::nullopt);
        malformed.emplace_back("refused with no txid", refused);
    }
    for (const auto status : {BodyStatus::admitted, BodyStatus::held, BodyStatus::invalid}) {
        auto extra = outcome_of(fetch.fetch_id, status, BodyBinding::matched, x->tx_hash());
        v539::set_body_txid(extra, x->txid());
        malformed.emplace_back("status " + std::to_string(static_cast<int>(status)) + " with a txid", extra);
    }
    for (const auto &[name, result] : malformed) {
        BOOST_TEST_CONTEXT(name) {
            const auto before = r.st();
            BOOST_CHECK(r.host.apply(r.node, Event{result}).empty());
            BOOST_CHECK(r.host.last_error(r.node) == ApiError::host_contract_error);
            check_state_unchanged(before, r.st());
            const auto now = r.st();
            const auto *record = find_record(now, fetch.short_id);
            BOOST_REQUIRE(record != nullptr);
            BOOST_CHECK(record->fetch_id == fetch.fetch_id);
        }
    }
    auto failed = outcome_of(fetch.fetch_id, BodyStatus::not_found, BodyBinding::unbound, std::nullopt);
    v539::set_body_txid(failed, make_body(0x743874786979ULL)->txid());
    r.host.apply(r.node, Event{failed});
    BOOST_CHECK(r.host.last_error(r.node) != ApiError::host_contract_error);
    BOOST_CHECK(holds(r.st().probation, fetch.short_id));
    r.host.audit();
}

BOOST_AUTO_TEST_CASE(T8_body_result_ignored_hash_fields_do_not_become_contract_errors) {
    // Mutation: requiring a hash on not_found or invalid/unbound turns a donor failure into a
    // contract error, and neither reports the donor nor marks the ID.
    std::uint64_t seed = 0x7438696767ULL;
    for (const auto status : {BodyStatus::not_found, BodyStatus::invalid}) {
        for (const auto binding : {BodyBinding::unbound, BodyBinding::matched}) {
            if (status == BodyStatus::invalid && binding == BodyBinding::matched) continue;
            for (unsigned hash_case = 0; hash_case < 3; ++hash_case) {
                BOOST_TEST_CONTEXT("status " << static_cast<int>(status) << " binding " << static_cast<int>(binding) << " hash " << hash_case) {
                    Rig r(++seed);
                    const auto x = make_body(seed ^ 0x626f6479ULL);
                    const auto fetch = r.disclose(r.peer(0), x);
                    std::optional<TxHash> hash;
                    if (hash_case == 1) hash = x->tx_hash();
                    if (hash_case == 2) hash = hash_from_seed(0x69676e6f726564ULL);
                    const auto actions = r.host.apply(r.node, Event{outcome_of(fetch.fetch_id, status, binding, hash)});
                    BOOST_CHECK(r.host.last_error(r.node) != ApiError::host_contract_error);
                    const auto stats = r.st();
                    BOOST_CHECK(holds(stats.probation, fetch.short_id));
                    BOOST_CHECK(!holds(stats.rejected, fetch.short_id));
                    const auto reports = actions_of<PeerMisbehaved>(actions);
                    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
                    BOOST_CHECK_EQUAL(reports.front().peer, fetch.peer);
                    BOOST_CHECK(reports.front().reason ==
                                (status == BodyStatus::not_found ? Misbehavior::body_not_found : Misbehavior::wrong_body_binding));
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(T7_static_reconciliation_7000_fresh_trials) {
    // Mutation: fetching on every disclosure issues several FetchBody for one difference; letting a
    // single-holder difference into the first batch breaks the batch and W assertions.
    constexpr std::array<std::size_t, 7> deltas{0, 1, 2, 3, 10, 100, 1000};
    std::mt19937_64 seeds(0x7437737461746963ULL);
    std::size_t trials = 0;
    for (const auto delta : deltas) {
        for (std::size_t trial = 0; trial < 1000; ++trial) {
            const auto seed = seeds();
            BOOST_TEST_CONTEXT("T7 delta=" << delta << " trial=" << trial << " seed=" << seed) {
                // The every-call audit recomputes all sets, which is what makes the large differences
                // costly. All trials run; each large difference audits its first five in full.
                HostOptions options;
                options.retain_observations = false;
                options.retain_transcript = false;
                const bool full = delta <= 10 || trial < 5;
                if (!full) options.observation_mode = ObservationMode::simulation_observation;
                std::mt19937_64 bodies(seed);
                std::vector<TxHandle> commons;
                for (unsigned i = 0; i < 8; ++i) commons.push_back(make_body(bodies()));
                std::vector<std::vector<TxHandle>> held(MIN_NODES, commons);
                std::vector<std::pair<NodeId, TxHandle>> differences;
                for (std::size_t i = 0; i < delta; ++i) {
                    auto body = make_body(bodies());
                    const NodeId holder = (i + trial) % MIN_NODES;
                    held[holder].push_back(body);
                    differences.emplace_back(holder, std::move(body));
                }
                Held mesh(seed, held, 2048, options);
                auto &host = mesh.host;
                std::map<ShortId, NodeId> difference_holder;
                for (const auto &[holder, body] : differences) difference_holder[host.id_of(holder, body)] = holder;
                std::map<std::pair<NodeId, ShortId>, unsigned> fetches;
                std::array<bool, MIN_NODES> frozen_once{};
                std::map<std::tuple<NodeId, PeerId, PollId>, unsigned> replies;
                host.observe_actions([&](NodeId n, Time, std::string_view, std::span<const Action> actions) {
                    for (const auto &action : actions) {
                        if (const auto *fetch = std::get_if<FetchBody>(&action)) ++fetches[{n, fetch->short_id}];
                        if (const auto *frozen = std::get_if<Frozen>(&action)) {
                            if (!frozen_once[n]) {
                                // The first batch is the commons alone.
                                BOOST_CHECK_EQUAL(frozen->batch.size(), 8U);
                                for (const auto &member : frozen->batch) {
                                    BOOST_CHECK(!difference_holder.contains(host.id_of(n, member.key.tx_hash)));
                                }
                                frozen_once[n] = true;
                            }
                        }
                        if (delta > 2) continue;
                        if (const auto *send = std::get_if<Send>(&action)) {
                            const auto parsed = wire::parse(send->bytes);
                            if (parsed.verdict != wire::Verdict::ok || std::holds_alternative<wire::Poll>(*parsed.message)) continue;
                            ++replies[{n, send->peer, *wire::poll_id_of(send->bytes)}];
                        }
                    }
                });
                if (full) {
                    host.observe([&](const Observation &o) {
                        if (frozen_once[o.node]) return;
                        // §5.5 step 6: the freezing call's own rollover cuts, so its post-call W is
                        // already that of the next epoch, where every node holds the differences.
                        for (const auto &action : o.actions) {
                            if (std::holds_alternative<Frozen>(action)) return;
                        }
                        // A node lacking a difference never has it in W before its first freeze. The
                        // holder cuts it IN, so the holder's first batch is what shows it left.
                        for (const auto &[id, holder] : difference_holder) {
                            if (holder != o.node) BOOST_CHECK(!in_working(o.after, id));
                        }
                    });
                }
                const auto quiet = [&](const Host &h) {
                    // Reads the ledger first, so a large trial does not copy Stats at every event.
                    for (NodeId n = 0; n < MIN_NODES; ++n) {
                        std::size_t batched = 0;
                        for (const auto &batch : h.ledger(n).frozen) batched += batch.batch.size();
                        if (batched != 8 + delta) return false;
                    }
                    const auto first = h.stats(0);
                    for (NodeId n = 0; n < MIN_NODES; ++n) {
                        const auto stats = h.stats(n);
                        if (stats.batches.empty() || stats.prefix_root != first.prefix_root || !stats.records.empty()) return false;
                        if (stats.bodies.size() != 8 + delta) return false;
                        for (const auto &b : stats.bodies) {
                            if (b.body_class != BodyClass::frozen) return false;
                        }
                    }
                    return true;
                };
                BOOST_REQUIRE(host.run_until(quiet, 60000000, 20000000));
                for (const auto &[id, holder] : difference_holder) {
                    for (NodeId n = 0; n < MIN_NODES; ++n) {
                        const auto found = fetches.find({n, id});
                        BOOST_CHECK_EQUAL(found == fetches.end() ? 0U : found->second, n == holder ? 0U : 1U);
                    }
                }
                // §6.8 leaves the prefix open, so this asserts one reply per poll, not which kind.
                for (const auto &[slot, count] : replies) BOOST_CHECK_EQUAL(count, 1U);
                if (delta <= 2) BOOST_CHECK(!replies.empty());
                for (NodeId n = 0; n < MIN_NODES; ++n) {
                    const auto stats = host.stats(n);
                    const auto truth = host.truth(n);
                    std::set<ShortId> candidates(stats.advertised_ids.begin(), stats.advertised_ids.end());
                    for (const auto id : stats.exclusions) candidates.erase(id);
                    for (const auto id : candidates) BOOST_CHECK(truth.contains(id));
                }
                host.observe_actions({});
                if (full) {
                    host.observe({});
                    host.audit();
                }
                ++trials;
            }
        }
    }
    BOOST_CHECK_EQUAL(trials, 7000U);
}

BOOST_AUTO_TEST_CASE(T8_ten_sessions_with_all_removal_reasons_and_live_churn, SNOWSTORM_SIM) {
    // Mutation: a removal that branches on its reason, or that treats a frozen body like an active
    // one, breaks the audits in this churn or the batch check at the end.
    //
    // The final assertion is the map's conservative branch, chosen before freeze: the bodies shared
    // by all nodes, on which equality does not depend on §§5.4 and 7.1 [SIM]. See CONTRACT-QUESTIONS.
    std::mt19937_64 rng(0x743872656d6f7665ULL);
    std::vector<TxHandle> commons;
    for (unsigned i = 0; i < 8; ++i) commons.push_back(make_body(rng()));
    std::array<std::vector<TxHandle>, MIN_NODES> inventory;
    std::vector<std::vector<TxHandle>> held;
    for (NodeId n = 0; n < MIN_NODES; ++n) {
        auto bodies = commons;
        for (unsigned i = 0; i < 80; ++i) {
            auto body = make_body(rng());
            inventory[n].push_back(body);
            bodies.push_back(std::move(body));
        }
        held.push_back(std::move(bodies));
    }
    HostOptions options;
    options.retain_observations = false;
    Held mesh(0x7438636875726eULL, held, 1024, options);
    auto &host = mesh.host;
    std::array<bool, 8> reasons{};
    std::array<bool, 6> counts{};
    std::array<bool, 4> classes{};
    unsigned mutation = 0;
    const auto class_index = [](BodyClass value) { return static_cast<std::size_t>(value); };
    const auto churn = [&](unsigned round, unsigned phase) {
        for (NodeId n = 0; n < MIN_NODES; ++n) {
            const auto count = (round + phase + n) % 6;
            counts[count] = true;
            for (unsigned j = 0; j < count; ++j) {
                const auto stats = host.stats(n);
                // Prefer a class no removal has covered yet.
                auto chosen = inventory[n].size() - 1;
                for (std::size_t i = inventory[n].size(); i-- > 0;) {
                    const auto *found = find_body(stats, key_of(inventory[n][i]));
                    if (found && !classes[class_index(found->body_class)]) {
                        chosen = i;
                        break;
                    }
                }
                auto removed = inventory[n][chosen];
                inventory[n].erase(inventory[n].begin() + static_cast<std::ptrdiff_t>(chosen));
                const auto *found = find_body(stats, key_of(removed));
                if (found) classes[class_index(found->body_class)] = true;
                const unsigned reason = mutation++ % 8;
                reasons[reason] = true;
                host.remove(n, key_of(removed), static_cast<RemovalReason>(reason));
                // Readmission exercises one identity after removal; the rest are new entries.
                auto added = j == 0 ? removed : make_body(rng());
                inventory[n].insert(inventory[n].begin(), added);
                host.admit(n, added);
            }
        }
    };
    const auto largest_slot = [&] {
        PollId largest{};
        for (const auto &slot : host.stats(0).round.slots) largest = std::max(largest, slot.poll_id);
        return largest;
    };
    for (unsigned round = 0; round < 10; ++round) {
        churn(round, 0); // Before the round.
        const auto last = largest_slot();
        BOOST_REQUIRE(host.run_until(
            [&](const Host &h) {
                const auto stats = h.stats(0);
                return stats.round.open && !stats.round.slots.empty() && stats.round.slots.front().poll_id > last;
            },
            host.now() + 20000000));
        churn(round, 1); // While its polls are in flight.
        BOOST_REQUIRE(host.run_until([&](const Host &h) { return !h.stats(0).round.open; }, host.now() + 20000000));
        churn(round, 2); // Between rounds.
    }
    for (const bool covered : reasons) BOOST_CHECK(covered);
    for (const bool covered : counts) BOOST_CHECK(covered);
    BOOST_CHECK(classes[class_index(BodyClass::open)]);
    BOOST_CHECK(classes[class_index(BodyClass::active)]);

    // The shared bodies freeze at every node, the same at each.
    BOOST_REQUIRE(host.run_until([](const Host &h) { return converged_frozen(h, 1); }, host.now() + 60000000));
    std::set<TxKey> common_keys;
    for (const auto &body : commons) common_keys.insert(key_of(body));
    for (NodeId n = 0; n < MIN_NODES; ++n) {
        const auto stats = host.stats(n);
        for (const auto &key : common_keys) {
            const auto *found = find_body(stats, key);
            BOOST_REQUIRE(found != nullptr);
            BOOST_CHECK(found->body_class == BodyClass::frozen || found->effective_in);
        }
    }
    // A frozen removal changes no batch (§5.3). The first of the shared bodies is the sacrifice.
    const auto batches_before = host.stats(0).batches;
    host.remove(0, key_of(commons.front()), RemovalReason::trim);
    {
        const auto stats = host.stats(0);
        const auto *found = find_body(stats, key_of(commons.front()));
        BOOST_REQUIRE(found != nullptr);
        BOOST_CHECK(found->body_class == BodyClass::frozen);
        BOOST_CHECK(!found->live);
        BOOST_REQUIRE_EQUAL(stats.batches.size(), batches_before.size());
        for (std::size_t i = 0; i < stats.batches.size(); ++i) BOOST_CHECK(stats.batches[i].overlay_root == batches_before[i].overlay_root);
    }
    BOOST_CHECK_GT(host.traffic().decode_checks, 0U);
    BOOST_CHECK_GT(host.traffic().audits, 0U);
    host.audit();

    // Retired doesn't arise with certainty in a short mesh run. This scripted
    // node reaches it directly, so the case covers every class of §5.3.
    Rig r(0x743872657469ULL);
    const auto z = make_body(0x7a7a7a7a7aULL);
    r.host.change_tip(r.node, tip_with({r.c, z}, 1));
    const auto zid = r.id(z);
    const IdSet only_c{r.cid()};
    BOOST_REQUIRE(r.rounds_until(
        [&] {
            const auto stats = r.st();
            const auto *found = find_body(stats, key_of(z));
            return found && found->body_class == BodyClass::retired;
        },
        [&] { r.round_saying(only_c); }));
    const auto before_retired = r.st();
    BOOST_CHECK(!holds(before_retired.advertised_ids, zid));
    r.host.remove(r.node, key_of(z), RemovalReason::other);
    const auto after_retired = r.st();
    BOOST_CHECK(find_body(after_retired, key_of(z)) == nullptr);
    BOOST_CHECK(after_retired.advertised_ids == before_retired.advertised_ids);
    BOOST_CHECK_EQUAL(after_retired.epoch, before_retired.epoch);
}

BOOST_AUTO_TEST_CASE(T8_awaiting_admission_survives_timer_and_transfers_score) {
    // Mutation: dropping the record or zeroing the item at the timer, or starting a fresh item at
    // admission, loses the counters this case compares across the admission.
    const auto c = make_body(0x63ULL);
    const auto x = make_body(0x123876ULL);
    Held mesh(0x74386177616974ULL, with_bystanders({{c}}, {c, x}), 32);
    auto &host = mesh.host;
    const auto id = host.id_of(0, x);
    for (NodeId donor = 1; donor < MIN_NODES; ++donor) {
        BodyRule rule;
        rule.body = x;
        rule.result_delay = 500;
        rule.admission_delay = 20000; // Below awaiting_admission_limit.
        host.body_rule(0, mesh.peer_at(0, donor), id, rule);
    }
    BOOST_REQUIRE(host.run_until(
        [&](const Host &h) {
            const auto stats = h.stats(0);
            const auto *record = find_record(stats, id);
            const auto *item = find_item(stats, id);
            return record && record->state == RecordState::awaiting_admission && item && item->count_in > 0;
        },
        1000000));
    const auto check_waiting = [&] {
        const auto stats = host.stats(0);
        BOOST_CHECK(host.truth(0).contains(id));
        BOOST_CHECK(!holds(stats.advertised_ids, id));
        BOOST_CHECK(find_body(stats, key_of(x)) == nullptr); // In neither A nor U.
        const auto *record = find_record(stats, id);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK(record->state == RecordState::awaiting_admission);
        BOOST_CHECK_EQUAL(record->recovery_epoch, stats.epoch);
        BOOST_CHECK(holds(stats.reference, id));
    };
    check_waiting();
    host.timer(0);
    check_waiting();
    bool saw_transfer = false;
    host.observe([&](const Observation &o) {
        if (o.node != 0 || find_body(o.before, key_of(x)) != nullptr || find_body(o.after, key_of(x)) == nullptr) return;
        const auto *before = find_item(o.before, id);
        const auto *after = find_item(o.after, id);
        BOOST_REQUIRE(before != nullptr);
        BOOST_REQUIRE(after != nullptr);
        BOOST_CHECK_GT(before->count_in, 0U);
        BOOST_CHECK_GT(before->run_length, 0U);
        BOOST_CHECK_EQUAL(before->count_in, after->count_in);
        BOOST_CHECK_EQUAL(before->count_out, after->count_out);
        BOOST_CHECK(before->preference == after->preference);
        BOOST_CHECK_EQUAL(before->run_length, after->run_length);
        BOOST_CHECK_EQUAL(before->run_score, after->run_score);
        BOOST_CHECK(before->finality == after->finality);
        BOOST_CHECK(find_record(o.after, id) == nullptr); // Consumed once.
        BOOST_CHECK(holds(o.after.last_call.associated_on_admission, id));
        BOOST_CHECK(find_body(o.after, key_of(x))->body_class == BodyClass::active); // Not U.
        saw_transfer = true;
    });
    BOOST_REQUIRE(host.run_until([&](const Host &) { return saw_transfer; }, host.now() + 100000));
    host.observe({});
    BOOST_CHECK(find_record(host.stats(0), id) == nullptr);
    host.audit();
}

BOOST_AUTO_TEST_CASE(T8_tip_reset_cancels_awaiting_old_body_callback) {
    // Mutation: keeping records across a tip lets the old admission or token promote `x`.
    const auto c = make_body(0x63ULL);
    const auto x = make_body(1234);
    const auto y = make_body(1235);
    Held mesh(0x7438616261ULL, with_bystanders({{c}, {c, x, y}, {c, x, y}, {c, x, y}}, {c}), 32);
    auto &host = mesh.host;
    const auto id = host.id_of(0, x);
    const auto yid = host.id_of(0, y);
    for (const NodeId donor : {1U, 2U, 3U}) {
        BodyRule awaiting;
        awaiting.body = x;
        awaiting.admission_delay = 20000;
        host.body_rule(0, mesh.peer_at(0, donor), id, awaiting);
        BodyRule late; // In flight at the tip: its outcome is the late one.
        late.body = y;
        late.result_delay = 5000;
        host.body_rule(0, mesh.peer_at(0, donor), yid, late);
    }
    BOOST_REQUIRE(mesh.wait_record(0, id, RecordState::awaiting_admission));
    const auto waiting = host.stats(0);
    const auto *in_flight = find_record(waiting, yid);
    BOOST_REQUIRE(in_flight != nullptr);
    BOOST_REQUIRE(in_flight->state == RecordState::in_flight);
    const auto stale_before = waiting.counters.stale_body_outcomes;
    host.change_tip(0, tip_with({c}, 1));
    const auto after = host.stats(0);
    const auto new_cid = host.id_of(0, c);
    BOOST_CHECK(after.records.empty());
    BOOST_CHECK(find_body(after, key_of(x)) == nullptr);
    BOOST_REQUIRE_EQUAL(after.items.size(), 1U);
    BOOST_CHECK_EQUAL(after.items.front().item, new_cid);
    BOOST_REQUIRE_EQUAL(after.advertised_ids.size(), 1U);
    BOOST_CHECK_EQUAL(after.advertised_ids.front(), new_cid);
    for (const NodeId donor : {1U, 2U, 3U}) host.disconnect_peer(0, mesh.peer_at(0, donor));
    host.run_for(30000);
    const auto settled = host.stats(0);
    BOOST_CHECK_GT(settled.counters.stale_body_outcomes, stale_before);
    BOOST_CHECK((host.truth(0) == std::set<ShortId>{new_cid}));
    BOOST_REQUIRE_EQUAL(settled.advertised_ids.size(), 1U);
    BOOST_CHECK_EQUAL(settled.advertised_ids.front(), new_cid);
    BOOST_CHECK(settled.records.empty());
    host.audit();
}

BOOST_AUTO_TEST_CASE(T7_honest_root_match_with_excluded_raw_extra) {
    // Mutation: a MATCH voting YES on all of A, rather than NO on non-candidates, gives `extra` no
    // NO votes and leaves its counters wrong. Peeling a matching poll would disclose raw differences.
    const auto common = make_body(7720), extra = make_body(7721);
    Held mesh(0x74376578636cULL, with_bystanders({{common, extra}, {common}, {common}, {common}, {common}}, {common}), 32);
    auto &host = mesh.host;
    const auto id = host.id_of(0, extra);
    const auto common_id = host.id_of(0, common);
    for (NodeId b = 1; b < MIN_NODES; ++b) {
        BodyRule delayed;
        delayed.body = extra;
        delayed.result_delay = 1000000;
        host.body_rule(b, mesh.peer_at(b, 0), id, delayed);
    }
    BOOST_REQUIRE(host.run_until(
        [&](const Host &h) {
            const auto stats = h.stats(0);
            return holds(stats.advertised_ids, id) && holds(stats.exclusions, id) && stats.root_run_length >= 1;
        },
        900000));
    const auto stats = host.stats(0);
    // Candidates match on {common}, while raw A differs: the peers do not hold the extra yet.
    BOOST_CHECK(host.truth(0).contains(id));
    for (NodeId b = 1; b < MIN_NODES; ++b) {
        BOOST_CHECK(!holds(host.stats(b).advertised_ids, id));
        BOOST_CHECK(!host.truth(b).contains(id));
    }
    const auto *voted_out = find_item(stats, id);
    BOOST_REQUIRE(voted_out != nullptr);
    BOOST_CHECK_GE(voted_out->count_out, 2U);
    BOOST_CHECK_EQUAL(voted_out->count_in, 0U);
    BOOST_CHECK(voted_out->preference == Preference::out);
    const auto *voted_in = find_item(stats, common_id);
    BOOST_REQUIRE(voted_in != nullptr);
    BOOST_CHECK_GE(voted_in->count_in, 2U);
    host.audit();
}

BOOST_AUTO_TEST_CASE(T7_echoed_root_never_authenticates_fake_raw_body) {
    // Mutation: peeling before the root_vote check starts a fetch for the fake; scoring an echoed
    // root as a match gives the fake peer root confidence.
    Rig r(0x74376563686fULL);
    const auto fake = make_body(7878);
    const auto id = r.id(fake);
    r.ensure_open();
    r.tick();
    const IdSet with_fake{r.cid(), id};
    // Case 1: a REPLY whose root_vote is the captured root, with cells encoding the fake.
    {
        const auto poll = r.poll_of(r.peer(0));
        PeerClaim claim;
        claim.raw = with_fake;
        claim.candidates = with_fake;
        const auto actions = [&] {
            r.host.inject(r.node, r.peer(0), fallback_reply(poll.poll, claim, 16, poll.poll.root));
            return r.host.last_actions(r.node);
        }();
        const auto reports = actions_of<PeerMisbehaved>(actions);
        BOOST_REQUIRE_EQUAL(reports.size(), 1U);
        BOOST_CHECK_EQUAL(reports.front().peer, r.peer(0));
        BOOST_CHECK(reports.front().reason == Misbehavior::inconsistent_reply);
        BOOST_CHECK(actions_of<FetchBody>(actions).empty());
        const auto stats = r.st();
        const auto *slot = slot_of(stats, r.peer(0));
        BOOST_REQUIRE(slot != nullptr);
        BOOST_CHECK(slot->state == SlotState::terminal);
        BOOST_CHECK(slot->cause == TerminalCause::inconsistent_reply);
        BOOST_CHECK(!slot->root_match);
        BOOST_CHECK(stats.last_call.decodes.empty());
        BOOST_CHECK(find_record(stats, id) == nullptr);
    }
    // Case 2: a REPLY_MATCH with a wrong proof.
    {
        const auto poll = r.poll_of(r.peer(1));
        r.host.inject(r.node, r.peer(1), wrong_match_reply(poll.poll));
        const auto reports = actions_of<PeerMisbehaved>(r.host.last_actions(r.node));
        BOOST_REQUIRE_EQUAL(reports.size(), 1U);
        BOOST_CHECK_EQUAL(reports.front().peer, r.peer(1));
        const auto stats = r.st();
        const auto *slot = slot_of(stats, r.peer(1));
        BOOST_REQUIRE(slot != nullptr);
        BOOST_CHECK(slot->state == SlotState::terminal);
        BOOST_CHECK(slot->cause == TerminalCause::invalid_proof);
        BOOST_CHECK(!slot->root_match);
    }
    r.next_round();
    const auto stats = r.st();
    BOOST_REQUIRE_EQUAL(stats.advertised_ids.size(), 1U);
    BOOST_CHECK_EQUAL(stats.advertised_ids.front(), r.cid());
    BOOST_CHECK_EQUAL(stats.root_run_length, 0U);
    BOOST_CHECK_EQUAL(stats.root_run_score, 0U);
    BOOST_CHECK(stats.records.empty());
    BOOST_CHECK(r.host.ledger(r.node).fetches.empty());
    r.host.audit();
}

BOOST_AUTO_TEST_CASE(T8_real_collision_body_removal_updates_root_and_tip_rekeys) {
    // Mutation: a bucket-wide removal drops both bodies under the ID, and fails the surviving-body
    // checks. Keeping IDs across a tip fails the rekey assertion.
    Rig r(0x7438636f6c6cULL, MIN_PEERS, 32, {}, /*idle=*/true);
    const auto bodies = collision_bodies();
    for (const auto &body : bodies) {
        BOOST_REQUIRE_EQUAL(snowstorm_v2_oracle::short_id(COLLISION_KEY.k0, COLLISION_KEY.k1, body->tx_hash()), COLLISION_ID);
    }
    auto tip = default_tip();
    tip.key = COLLISION_KEY;
    tip.surviving = std::vector<TxHandle>{bodies[0], bodies[1]};
    r.host.change_tip(r.node, tip);
    const auto before = r.st();
    BOOST_REQUIRE_EQUAL(before.advertised_ids.size(), 1U);
    BOOST_CHECK_EQUAL(before.advertised_ids.front(), COLLISION_ID);
    BOOST_REQUIRE_EQUAL(before.bodies.size(), 2U);
    r.ensure_open();
    // §8.5: one body per bucket contributes, the lower TxKey. The other stays active.
    BOOST_CHECK(r.poll_of(r.peer(0)).poll.root == oracle_root({std::min(key_of(bodies[0]), key_of(bodies[1]))}));

    r.host.remove(r.node, key_of(bodies[0]), RemovalReason::variant);
    const auto after = r.st();
    BOOST_REQUIRE_EQUAL(after.advertised_ids.size(), 1U);
    BOOST_CHECK_EQUAL(after.advertised_ids.front(), COLLISION_ID);
    BOOST_REQUIRE_EQUAL(after.bodies.size(), 1U);
    BOOST_CHECK(after.bodies.front().key == key_of(bodies[1]));
    r.next_round();
    BOOST_CHECK(r.poll_of(r.peer(0)).poll.root == oracle_root({key_of(bodies[1])}));

    // Ghost removals: the removed key, and the live key at another incarnation.
    const auto incarnation = *r.host.incarnation_of(r.node, key_of(bodies[1]));
    const auto ghosts_before = r.st();
    r.host.apply(r.node, Event{TxRemoved{key_of(bodies[0]), incarnation, RemovalReason::other, r.host.next_seq(r.node)}});
    r.host.apply(r.node, Event{TxRemoved{key_of(bodies[1]), incarnation + 999, RemovalReason::other, r.host.next_seq(r.node)}});
    const auto ghosts_after = r.st();
    BOOST_CHECK_EQUAL(ghosts_after.counters.ghost_removals, ghosts_before.counters.ghost_removals + 2);
    check_state_unchanged(ghosts_before, ghosts_after);

    for (const bool disconnected : {false, true}) {
        auto next = default_tip(disconnected ? 2 : 1);
        next.kind = disconnected ? TipChangeKind::disconnected : TipChangeKind::connected;
        next.surviving = std::vector<TxHandle>{bodies[1]};
        r.host.change_tip(r.node, next);
        const auto stats = r.st();
        BOOST_REQUIRE_EQUAL(stats.advertised_ids.size(), 1U);
        BOOST_CHECK_EQUAL(stats.advertised_ids.front(), snowstorm_v2_oracle::short_id(next.key.k0, next.key.k1, bodies[1]->tx_hash()));
        for (const auto &item : stats.items) {
            BOOST_CHECK_EQUAL(item.count_in, 0U);
            BOOST_CHECK_EQUAL(item.count_out, 0U);
            BOOST_CHECK_EQUAL(item.run_length, 0U);
        }
    }
    r.host.audit();
}

BOOST_AUTO_TEST_CASE(T8_same_peer_positive_after_negative_and_removed_readmitted_id) {
    // Mutation: votes keyed by ID rather than lifetime apply the old round's votes to the new item,
    // and leave its counters nonzero at that round's end. A sticky minus set suppresses the +x.
    const auto c = make_body(0x63ULL);
    const auto x = make_body(8301);
    Held mesh(0x74387369676eULL, with_bystanders({{c}, {c, x}, {c}, {c}}, {c}), 32);
    auto &host = mesh.host;
    const auto id = host.id_of(0, x);
    const auto cid = host.id_of(0, c);
    const auto later = make_body(8302);
    // Node 1's other peers stay out of this body, so only the scripted peer can disclose it later.
    for (NodeId other = 2; other < MIN_NODES; ++other) {
        BodyRule refuse;
        refuse.status = BodyStatus::refused;
        refuse.body = x;
        refuse.deliver_admission = false;
        host.body_rule(other, mesh.peer_at(other, 1), id, refuse);
    }
    BodyRule delayed;
    delayed.body = x;
    delayed.result_delay = 30000;
    host.body_rule(0, mesh.peer_at(0, 1), id, delayed);
    auto holds_x = std::make_shared<bool>(false);
    const Root other_root = Rig::other_root();
    const auto scripted = host.connect_wire(0, [=](const WireInput &input) -> std::vector<WireReply> {
        if (input.poll == nullptr) return {};
        PeerClaim claim;
        claim.raw = *holds_x ? IdSet{cid, id} : IdSet{cid};
        claim.candidates = claim.raw;
        return {{fallback_reply(input.poll->poll, claim, 32, other_root), 100}};
    });
    BodyRule second;
    second.body = x;
    second.result_delay = 5000;
    host.body_rule(0, scripted, id, second);
    bool saw_negative = false, saw_positive = false;
    host.observe([&](const Observation &o) {
        if (o.node != 0) return;
        for (const auto &decode : o.after.last_call.decodes) {
            if (decode.peer != scripted) continue;
            for (unsigned i = 0; i < decode.decode.decoded.size; ++i) {
                const auto &item = decode.decode.decoded.items[i];
                if (item.item != id) continue;
                if (item.sign == Sign::negative) {
                    // -x while Pending: x is in Ref, and only through its record.
                    const auto *record = find_record(o.before, id);
                    if (record) {
                        BOOST_CHECK(decode.decode.in_reference_before[i]);
                        saw_negative = true;
                    }
                } else {
                    BOOST_CHECK(!decode.decode.in_reference_before[i]);
                    saw_positive = true;
                }
            }
        }
    });
    BOOST_REQUIRE(host.run_until([&](const Host &) { return saw_negative; }, 1000000));
    // A second common body, in the same cut as x, keeps W nonempty once x is removed, so the later +x takes
    // §7.1 row 8's targeted column.
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return find_body(h.stats(0), key_of(x)) != nullptr; }, host.now() + 1000000));
    for (NodeId n = 0; n < MIN_NODES; ++n) host.admit(n, later);
    BOOST_REQUIRE(host.run_until(
        [&](const Host &h) {
            const auto stats = h.stats(0);
            return holds(stats.advertised_ids, id) && find_record(stats, id) == nullptr;
        },
        host.now() + 1000000));
    const auto first_incarnation = *host.incarnation_of(0, key_of(x));
    // K=37 freezes in three unanimous rounds, so a journal overflow's veto now holds node 0's epoch still.
    host.overflow_journal(0);
    // A round whose capture holds this lifetime of x, at the instant it opens.
    BOOST_REQUIRE(host.run_until(
        [&](const Host &h) {
            const auto stats = h.stats(0);
            if (!stats.round.open) return false;
            const auto *slot = slot_of(stats, scripted);
            if (!slot) return false;
            const auto poll = h.poll_record(0, scripted, slot->poll_id);
            return poll && poll->sent == h.now() && poll->a_cap.contains(id);
        },
        host.now() + 1000000));
    const auto captured_round = host.stats(0);
    *holds_x = true;
    host.disconnect_peer(0, mesh.peer_at(0, 1));
    host.disconnect_peer(1, mesh.peer_at(1, 0));
    host.remove(0, key_of(x), RemovalReason::expiry);
    BOOST_CHECK(find_item(host.stats(0), id) == nullptr);
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return !h.stats(0).round.open; }, host.now() + 1000000));
    {
        const auto stats = host.stats(0);
        BOOST_CHECK(saw_positive);
        const auto *record = find_record(stats, id);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK_EQUAL(record->recovery_epoch, stats.epoch);
        BOOST_CHECK(record->state == RecordState::in_flight);
        BOOST_REQUIRE(!record->donors.empty());
        BOOST_CHECK_EQUAL(record->donors.front(), scripted);
        const auto *item = find_item(stats, id);
        BOOST_REQUIRE(item != nullptr);
        // Fresh, with no vote from the round captured for the old lifetime.
        BOOST_CHECK_EQUAL(item->count_in, 0U);
        BOOST_CHECK_EQUAL(item->count_out, 0U);
        BOOST_CHECK(item->preference == Preference::out);
        BOOST_CHECK_EQUAL(stats.epoch, captured_round.epoch);
    }
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return holds(h.stats(0).advertised_ids, id); }, host.now() + 1000000));
    BOOST_CHECK_GT(*host.incarnation_of(0, key_of(x)), first_incarnation);
    host.observe({});
    host.audit();
}

BOOST_AUTO_TEST_CASE(T8_disconnect_cancels_inflight_token_before_payload_validation) {
    // Mutation: keeping a disconnected peer's token live, or validating its payload first, makes
    // this garbage outcome a contract error.
    Rig r(0x743864697363ULL);
    const auto x = make_body(0x6469736331ULL);
    const auto fetch = r.disclose(r.peer(0), x);
    r.host.disconnect_peer(r.node, fetch.peer);
    {
        const auto stats = r.st();
        BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr); // No alternate, and not FINAL-in.
        BOOST_CHECK(!holds(stats.probation, fetch.short_id));       // §7.4: no mark for a disconnect.
    }
    // A reconnection has its own identity, and the old token cannot be rebound to it.
    r.host.connect_wire(r.node, silent_peer());
    const auto before = r.st();
    const auto garbage = outcome_of(fetch.fetch_id, static_cast<BodyStatus>(255), static_cast<BodyBinding>(255), std::nullopt);
    BOOST_CHECK(r.host.apply(r.node, Event{garbage}).empty());
    BOOST_CHECK(r.host.last_error(r.node) != ApiError::host_contract_error);
    check_state_unchanged(before, r.st());
    BOOST_CHECK_EQUAL(r.st().counters.stale_body_outcomes, before.counters.stale_body_outcomes + 1);
}

BOOST_AUTO_TEST_CASE(T8_disconnect_retries_known_alternate_without_waiting_old_result) {
    // Mutation: waiting for the disconnected donor's result delays the retry, and honouring that late
    // invalid result would reject a body the host has genuinely admitted.
    const auto c = make_body(0x63ULL);
    const auto x = make_body(0x646973636f6eULL);
    Held mesh(0x743864697372ULL, with_bystanders({{c}, {c, x}, {c, x}, {c}}, {c}), 32);
    auto &host = mesh.host;
    const auto id = host.id_of(0, x);
    BodyRule stalled;
    stalled.status = BodyStatus::invalid;
    stalled.binding = BodyBinding::matched;
    stalled.body_tx_hash = x->tx_hash();
    stalled.result_delay = 50000;
    stalled.deliver_admission = false;
    const auto peer_a = mesh.peer_at(0, 1), peer_b = mesh.peer_at(0, 2);
    host.body_rule(0, peer_a, id, stalled);
    host.body_rule(0, peer_b, id, stalled);
    BOOST_REQUIRE(host.run_until(
        [&](const Host &h) {
            const auto stats = h.stats(0);
            const auto *record = find_record(stats, id);
            return record && record->state == RecordState::in_flight && donor_known(*record, peer_a) && donor_known(*record, peer_b);
        },
        1000000));
    const auto old_fetch = host.ledger(0).fetches.back();
    BOOST_REQUIRE_EQUAL(old_fetch.short_id, id);
    const auto first = old_fetch.peer;
    const auto alternate = first == peer_a ? peer_b : peer_a;
    host.clear_body_rule(0, alternate, id);
    const auto reports_before = host.ledger(0).reports.size();
    host.disconnect_peer(0, first);
    const auto retries = actions_of<FetchBody>(host.last_actions(0));
    BOOST_REQUIRE_EQUAL(retries.size(), 1U);
    BOOST_CHECK_EQUAL(retries.front().peer, alternate);
    BOOST_CHECK_EQUAL(retries.front().short_id, id);
    BOOST_CHECK_GT(retries.front().fetch_id, old_fetch.fetch_id);
    BOOST_CHECK(actions_of<PeerMisbehaved>(host.last_actions(0)).empty());
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return holds(h.stats(0).advertised_ids, id); }, host.now() + 10000));
    // The cancelled donor's matching-invalid result still arrives, stale.
    const auto stale_before = host.stats(0).counters.stale_body_outcomes;
    host.run_for(60000);
    const auto stats = host.stats(0);
    BOOST_CHECK_EQUAL(stats.counters.stale_body_outcomes, stale_before + 1);
    BOOST_CHECK(!holds(stats.rejected, id));
    BOOST_CHECK(holds(stats.advertised_ids, id));
    BOOST_CHECK_EQUAL(host.ledger(0).reports.size(), reports_before);
    host.audit();
}

BOOST_AUTO_TEST_CASE(T8_awaiting_admission_survives_donor_disconnect_until_callback_or_tip) {
    // Mutation: a disconnect cancelling an awaiting record loses the admission the host still owes.
    for (const bool end_by_tip : {false, true}) {
        BOOST_TEST_CONTEXT("end by tip " << end_by_tip) {
            const auto c = make_body(0x63ULL);
            const auto x = make_body(0x617761697464ULL);
            Held mesh(0x743861776469ULL + end_by_tip, with_bystanders({{c}, {c, x}, {c}, {c}}, {c}), 32);
            auto &host = mesh.host;
            const auto id = host.id_of(0, x);
            BodyRule rule;
            rule.body = x;
            rule.admission_delay = 20000;
            host.body_rule(0, mesh.peer_at(0, 1), id, rule);
            BOOST_REQUIRE(mesh.wait_record(0, id, RecordState::awaiting_admission));
            BOOST_CHECK(host.truth(0).contains(id));
            const auto waiting = host.stats(0);
            const auto token = find_record(waiting, id)->fetch_id;
            host.disconnect_peer(0, mesh.peer_at(0, 1));
            const auto check_same = [&] {
                const auto stats = host.stats(0);
                const auto *record = find_record(stats, id);
                BOOST_REQUIRE(record != nullptr);
                BOOST_CHECK(record->fetch_id == token);
                BOOST_CHECK(record->state == RecordState::awaiting_admission);
                BOOST_CHECK(record->expected_tx_hash == x->tx_hash());
                BOOST_CHECK(holds(stats.reference, id));
            };
            check_same();
            host.timer(0);
            check_same();
            if (end_by_tip) {
                host.change_tip(0, tip_with({c}, 1));
                const auto stats = host.stats(0);
                BOOST_CHECK(stats.records.empty());
                host.run_for(30000);
                const auto settled = host.stats(0);
                BOOST_CHECK(find_body(settled, key_of(x)) == nullptr);
                BOOST_CHECK((host.truth(0) == std::set<ShortId>{host.id_of(0, c)}));
            } else {
                BOOST_REQUIRE(host.run_until([&](const Host &h) { return find_record(h.stats(0), id) == nullptr; }, host.now() + 30000));
                const auto stats = host.stats(0);
                const auto *body = find_body(stats, key_of(x));
                BOOST_REQUIRE(body != nullptr);
                BOOST_CHECK(body->body_class == BodyClass::active);
                BOOST_CHECK(holds(stats.advertised_ids, id));
            }
            host.audit();
        }
    }
}

BOOST_AUTO_TEST_CASE(T8_pending_depends_on_current_fetch_or_live_decode_provenance) {
    // Mutation: deriving Pending from decode history keeps a removed ID in Pending; putting a dormant
    // record in Ref makes this node decode against an ID it holds no claim on in this epoch.

    // Four live nodes: an old recovery of x neither keeps nor prevents the current record.
    for (const bool ancient : {false, true}) {
        BOOST_TEST_CONTEXT("ancient recovery " << ancient) {
            const auto c = make_body(0x63ULL);
            const auto x = make_body(0x70656e646974656dULL);
            Held mesh(0x70656e646c697665ULL + ancient, with_bystanders({{c}, {c, x}, {c}, {c}}, {c}), 32);
            auto &host = mesh.host;
            const auto id = host.id_of(0, x);
            const auto donor = mesh.peer_at(0, 1);
            BodyRule delayed;
            delayed.body = x;
            delayed.result_delay = 50000;
            if (ancient) {
                // Node 1 votes x OUT once the others do, which drops it from its root, so it next
                // discloses x in epoch 2. A body cut there keeps node 0's W nonempty at that point,
                // and §7.1 row 8's targeted column applies. The idle column is checked below.
                const auto later = make_body(0x70656e646c617465ULL);
                for (const NodeId n : {0U, 1U, 2U, 3U}) host.admit(n, later);
                BOOST_REQUIRE(host.run_until([&](const Host &h) { return holds(h.stats(0).advertised_ids, id); }, 1000000));
                host.body_rule(0, donor, id, delayed);
                host.remove(0, key_of(x), RemovalReason::expiry);
                const auto stats = host.stats(0);
                BOOST_CHECK(find_record(stats, id) == nullptr);
                BOOST_CHECK(find_item(stats, id) == nullptr);
                BOOST_CHECK(!holds(stats.reference, id));
            } else {
                host.body_rule(0, donor, id, delayed);
            }
            BOOST_REQUIRE(mesh.wait_record(0, id, RecordState::in_flight));
            {
                const auto stats = host.stats(0);
                const auto *record = find_record(stats, id);
                BOOST_CHECK_EQUAL(record->recovery_epoch, stats.epoch);
                BOOST_CHECK(holds(stats.reference, id));
                BOOST_CHECK(!holds(stats.advertised_ids, id));
                BOOST_CHECK(!host.truth(0).contains(id));
            }
            // §7.4: each disconnect retries a known alternate, and at 38 nodes others may have recovered x and
            // registered, so every donor goes. The last finds no alternate, and the record ends.
            const auto donors = find_record(host.stats(0), id)->donors;
            for (const auto peer : donors) host.disconnect_peer(0, peer);
            const auto stats = host.stats(0);
            BOOST_CHECK(find_record(stats, id) == nullptr);
            BOOST_CHECK(!holds(stats.reference, id));
            host.audit();
        }
    }

    // One live node and scripted peers: Pending follows only a live current-epoch record.
    {
        Rig r(0x70656e6466726573ULL);
        const auto x = make_body(0x70656e6431ULL);
        const auto fetch = r.disclose(r.peer(0), x);
        {
            const auto stats = r.st();
            BOOST_CHECK(holds(stats.reference, fetch.short_id));
            BOOST_REQUIRE(find_record(stats, fetch.short_id) != nullptr);
        }
        r.host.admit(r.node, x);
        {
            const auto stats = r.st();
            BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr);
            BOOST_CHECK(holds(stats.advertised_ids, fetch.short_id));
        }
        // No decode history brings it back: removal ends the item and there is no record.
        r.host.remove(r.node, key_of(x), RemovalReason::expiry);
        {
            const auto stats = r.st();
            BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr);
            BOOST_CHECK(!holds(stats.reference, fetch.short_id));
        }
    }

    // A dormant record, created while idle, holds a fetch and stays out of P and Ref.
    {
        Rig r(0x70656e64646f726dULL, MIN_PEERS, 32, {}, /*idle=*/true);
        const auto x = make_body(0x70656e6432ULL);
        const auto fetch = r.disclose(r.peer(0), x);
        BOOST_CHECK_EQUAL(fetch.peer, r.peer(0));
        const auto stats = r.st();
        const auto *record = find_record(stats, fetch.short_id);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK_EQUAL(record->recovery_epoch, 0U);
        BOOST_CHECK(!record->in_reference);
        BOOST_CHECK(record->fetch_id.has_value());
        BOOST_CHECK(!holds(stats.reference, fetch.short_id));
        BOOST_CHECK(find_item(stats, fetch.short_id) == nullptr);
        r.host.audit();
    }
}

BOOST_AUTO_TEST_SUITE_END()
