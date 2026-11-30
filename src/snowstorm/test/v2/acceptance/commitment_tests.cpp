// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T28: §1.6. The core ships no production commitment, so `commitment_conformance` is written to
// be reusable: a host passes its own CommitmentFunction, a from-scratch evaluator and a hash
// counter. Here it runs against the harness's TestCommitment and the separate oracle_root. The
// remaining cases check how the node calls whatever commitment it is given.
#include "fixture_v2.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <functional>
#include <random>
#include <thread>
#include <type_traits>

namespace {
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using snowstorm::Root;
using snowstorm::Time;
using snowstorm::TipContext;

using KeyOrder = std::map<TxKey, TxHandle>;
std::vector<TxHandle> ascending(const std::vector<TxHandle> &bodies) {
    KeyOrder ordered;
    for (const auto &body : bodies) ordered.emplace(key_of(body), body);
    std::vector<TxHandle> out;
    for (const auto &[key, body] : ordered) out.push_back(body);
    return out;
}
std::set<TxKey> keys_of(const std::map<TxKey, TxHandle> &bodies) {
    std::set<TxKey> out;
    for (const auto &[key, body] : bodies) out.insert(key);
    return out;
}
struct ConformanceOptions {
    std::uint64_t seed{1};
    std::uint32_t bodies{512};
    std::uint32_t paths{32};
    std::uint32_t steps{256};
    /** Allowed hashes per changed body, on top of the log factor. */
    double cost_constant{8};
};
/** §1.6, for any commitment: equal to `from_scratch` on every step of random insert and erase
 * paths, path independent, immutable views, an exact empty root, and cost against the delta.
 * `hash_operations` may be null for an implementation that does not count. */
void commitment_conformance(const CommitmentFunction &f, const std::function<Root(const std::set<TxKey> &)> &from_scratch,
                            const std::function<std::uint64_t()> &hash_operations, const ConformanceOptions &options) {
    static_assert(noexcept(std::declval<const CommitmentFunction &>().empty()));
    static_assert(noexcept(std::declval<const CommitmentFunction &>().apply(std::declval<const CommitmentViewRef &>(),
                                                                           std::declval<std::span<const TxHandle>>(),
                                                                           std::declval<std::span<const TxHandle>>())));
    static_assert(noexcept(std::declval<const CommitmentView &>().root()));
    static_assert(noexcept(std::declval<const CommitmentView &>().size()));
    const auto empty = f.empty();
    BOOST_REQUIRE(empty != nullptr);
    BOOST_CHECK(empty->root() == from_scratch({}));
    BOOST_CHECK_EQUAL(empty->size(), 0U);
    std::vector<TxHandle> pool;
    for (std::uint32_t i = 0; i < options.bodies; ++i) pool.push_back(make_body(options.seed * 1000003 + i));
    std::mt19937_64 rng(options.seed);
    for (std::uint32_t path = 0; path < options.paths; ++path) {
        std::map<TxKey, TxHandle> current;
        auto view = f.empty();
        std::vector<std::pair<CommitmentViewRef, Root>> pinned;
        for (std::uint32_t step = 0; step < options.steps; ++step) {
            std::vector<TxHandle> inserted, erased;
            const auto insert_count = rng() % 9;
            for (std::uint64_t i = 0; i < insert_count; ++i) {
                const auto &body = pool[rng() % pool.size()];
                const auto key = key_of(body);
                if (current.contains(key)) continue;
                if (std::none_of(inserted.begin(), inserted.end(), [&](const TxHandle &b) { return key_of(b) == key; })) inserted.push_back(body);
            }
            const auto erase_count = rng() % 9;
            for (std::uint64_t i = 0; i < erase_count && !current.empty(); ++i) {
                auto it = current.begin();
                std::advance(it, static_cast<std::ptrdiff_t>(rng() % current.size()));
                if (std::none_of(erased.begin(), erased.end(), [&](const TxHandle &b) { return key_of(b) == it->first; })) erased.push_back(it->second);
            }
            inserted = ascending(inserted);
            erased = ascending(erased);
            const auto base_size = current.size();
            const auto ops_before = hash_operations ? hash_operations() : 0;
            const auto next = f.apply(view, inserted, erased);
            BOOST_REQUIRE(next != nullptr);
            if (hash_operations) {
                const auto delta = inserted.size() + erased.size();
                const double log_base = std::log2(static_cast<double>(base_size) + 2.0);
                BOOST_CHECK_LE(static_cast<double>(hash_operations() - ops_before), options.cost_constant * static_cast<double>(delta) * log_base + options.cost_constant);
            }
            for (const auto &body : erased) current.erase(key_of(body));
            for (const auto &body : inserted) current.emplace(key_of(body), body);
            BOOST_CHECK(next->root() == from_scratch(keys_of(current)));
            BOOST_CHECK_EQUAL(next->size(), current.size());
            if (step % 32 == 0) pinned.emplace_back(next, next->root());
            view = next;
        }
        // Views are immutable: a pinned one still answers its own set.
        for (const auto &[pinned_view, root] : pinned) BOOST_CHECK(pinned_view->root() == root);
        // Path independence against the single whole-set application, and a reverse teardown.
        std::vector<TxHandle> whole;
        for (const auto &[key, body] : current) whole.push_back(body);
        const auto rebuilt = f.apply(f.empty(), whole, {});
        BOOST_CHECK(rebuilt->root() == view->root());
        BOOST_CHECK_EQUAL(rebuilt->size(), view->size());
        auto stepwise = f.empty();
        for (auto it = whole.rbegin(); it != whole.rend(); ++it) {
            const TxHandle single[1]{*it};
            stepwise = f.apply(stepwise, single, {});
        }
        BOOST_CHECK(stepwise->root() == view->root());
        const auto emptied = f.apply(view, {}, whole);
        BOOST_CHECK(emptied->root() == from_scratch({}));
        BOOST_CHECK_EQUAL(emptied->size(), 0U);
    }
}
/** Delegates to TestCommitment, and flags any call the owner did not expect. */
class GuardedCommitment final : public CommitmentFunction {
public:
    CommitmentViewRef empty() const noexcept override {
        note();
        return inner.empty();
    }
    CommitmentViewRef apply(const CommitmentViewRef &base, std::span<const TxHandle> inserted, std::span<const TxHandle> erased) const noexcept override {
        note();
        return inner.apply(base, inserted, erased);
    }
    void note() const noexcept {
        ++calls;
        if (!inside.load() || std::this_thread::get_id() != owner) outside_apply.store(true);
    }
    TestCommitment inner;
    mutable std::atomic<std::uint64_t> calls{};
    mutable std::atomic<bool> outside_apply{};
    std::atomic<bool> inside{};
    std::thread::id owner{std::this_thread::get_id()};
};
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

BOOST_AUTO_TEST_CASE(T28_apply_equals_oracle_on_random_paths_and_is_path_independent) {
    TestCommitment commitment;
    ConformanceOptions options;
    commitment_conformance(commitment, oracle_root, [&] { return commitment.hash_operations(); }, options);
    BOOST_CHECK(!commitment.discipline_broken());
}
BOOST_AUTO_TEST_CASE(T28_empty_root_and_views_from_a_second_thread) {
    TestCommitment commitment;
    BOOST_CHECK(commitment.empty()->root() == oracle_root({}));
    std::vector<TxHandle> bodies;
    std::set<TxKey> keys;
    for (std::uint64_t i = 0; i < 256; ++i) {
        bodies.push_back(make_body(728000 + i));
        keys.insert(key_of(bodies.back()));
    }
    const auto ordered = ascending(bodies);
    auto view = commitment.apply(commitment.empty(), ordered, {});
    const auto expected = oracle_root(keys);
    std::atomic<bool> stop{};
    std::atomic<std::uint64_t> failures{}, reads{};
    // A view may be pinned past the call and handed to a miner thread, while the owner moves on.
    std::thread reader([view, expected, &stop, &failures, &reads] {
        while (!stop.load()) {
            if (view->root() != expected || view->size() != 256) ++failures;
            ++reads;
        }
    });
    auto moving = view;
    for (const auto &body : ordered) {
        const TxHandle single[1]{body};
        moving = commitment.apply(moving, {}, single);
    }
    while (reads.load() == 0) std::this_thread::yield();
    stop.store(true);
    reader.join();
    BOOST_CHECK_EQUAL(failures.load(), 0U);
    BOOST_CHECK(moving->root() == oracle_root({}));
    BOOST_CHECK(view->root() == expected);
}
// Mutation: recomputing the working root over the whole set per change costs its size, not its delta.
BOOST_AUTO_TEST_CASE(T28_node_cost_is_counted_against_the_delta) {
    std::vector<TxHandle> bodies;
    for (std::uint64_t i = 0; i < 512; ++i) bodies.push_back(make_body(728500 + i));
    Scripted s(0x7280, MIN_PEERS, 1024, bodies);
    s.open_round();
    const auto &commitment = s.host.commitment(s.node);
    // One removal changes W by one body. The node must compute the root before the next poll
    // sends it, so run on past that poll. Far fewer hashes than the set's 512 are the rule.
    const auto before = commitment.hash_operations();
    const auto poll_before = s.last_poll(s.peers[0])->poll.header.poll_id;
    s.host.remove(s.node, key_of(bodies[7]));
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) {
        const auto poll = last_poll_of(h, s.node, s.peers[0]);
        return poll && poll->poll.header.poll_id > poll_before;
    }, s.host.now() + 60000000));
    BOOST_CHECK_LE(commitment.hash_operations() - before, 16U);
    BOOST_CHECK(!commitment.discipline_broken());
}
// Mutation: an unsorted delta, an erase of an absent body or a stale base trips TestCommitment's discipline check.
BOOST_AUTO_TEST_CASE(T28_node_keeps_the_call_discipline_through_recovery_rollover_and_tip) {
    const auto c = make_body(728901), d = make_body(728902), x = make_body(728903);
    Host h(0x7281);
    h.add_node(default_config(128, 1), tip_with({c, d}));
    for (NodeId n = 1; n < MIN_NODES; ++n) h.add_node(default_config(128, 1 + n), tip_with({c, d, x}));
    for (NodeId a = 0; a < MIN_NODES; ++a) {
        for (NodeId b = a + 1; b < MIN_NODES; ++b) h.connect(a, b);
    }
    BOOST_REQUIRE(h.run_until([](const Host &host) { return converged_frozen(host); }, 120000000, 4000000));
    const auto e = make_body(728904);
    for (NodeId n = 0; n < MIN_NODES; ++n) h.admit(n, e);
    h.remove(1, key_of(e));
    h.admit(1, e);
    for (NodeId n = 0; n < MIN_NODES; ++n) h.change_tip(n, tip_with({c, x, e}, 1));
    h.run_for(5000000, 4000000);
    for (NodeId n = 0; n < MIN_NODES; ++n) {
        const auto &commitment = h.commitment(n);
        BOOST_CHECK(!commitment.discipline_broken());
        BOOST_CHECK_GT(commitment.apply_calls(), 0U);
        BOOST_CHECK_LE(commitment.largest_delta(), 128U);
    }
    h.audit();
}
// Mutation: lazy root evaluation inside stats(), or a helper thread hashing, is a call outside apply.
BOOST_AUTO_TEST_CASE(T28_commitment_called_only_inside_apply_on_the_owner_thread) {
    auto guarded = std::make_shared<GuardedCommitment>();
    auto config = default_config(128, 0x7282);
    config.commitment = guarded;
    // Construction may hold the empty view. §1.6 names apply as the only calling context, so a
    // call during construction is tolerated and forgotten; everything afterwards is checked.
    guarded->inside.store(true);
    SnowstormNode node(config);
    guarded->inside.store(false);
    guarded->outside_apply.store(false);
    const auto call = [&](const Event &event, Time at) {
        guarded->inside.store(true);
        auto actions = node.apply(event, at);
        guarded->inside.store(false);
        (void)node.stats();
        return actions;
    };
    const auto c = make_body(729001), z = make_body(729002);
    const auto tip = default_tip();
    TipChanged event;
    event.context = tip.context;
    event.key = tip.key;
    event.seq = 1;
    event.surviving.push_back({c, 1});
    call(event, 0);
    for (snowstorm::PeerId p = 1; p <= 3; ++p) call(PeerConnected{p, PeerCaps{WIRE_VERSION, 1000, true}}, 0);
    call(TimerFired{}, 1);
    call(TxAdmitted{AdmittedEntry{z, 2}, 2}, 2);
    call(TxRemoved{key_of(c), 1, snowstorm::RemovalReason::other, 3}, 3);
    call(TimerFired{}, 100000);
    BOOST_CHECK_GT(guarded->calls.load(), 0U);
    BOOST_CHECK(!guarded->outside_apply.load());
    BOOST_CHECK(!guarded->inner.discipline_broken());
}
BOOST_AUTO_TEST_SUITE_END()
