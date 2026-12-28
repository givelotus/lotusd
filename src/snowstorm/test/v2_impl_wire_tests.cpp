// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Golden vectors of §§6.1 and 6.3, and the built-in run table against the §8.3 check values.
#include <boost/test/unit_test.hpp>
#include <snowstorm/v2/evidence.h>
#include <snowstorm/v2/limits.h>
#include <snowstorm/v2/wire.h>
#include "../src/store_engine.h"
#include <algorithm>
#include <cstdio>
#include <string>
namespace snowstorm::v2 {
namespace {
std::string hex(std::span<const Byte> bytes) {
    std::string out;
    char buffer[3];
    for (const auto byte : bytes) {
        std::snprintf(buffer, sizeof(buffer), "%02x", byte);
        out += buffer;
    }
    return out;
}
Header golden_header() {
    Header header;
    header.tip_context.fill(0xaa);
    header.epoch = 2;
    header.prefix_root.fill(0xbb);
    header.poll_id = 7;
    return header;
}
std::string repeat(const char *pair, int count) {
    std::string out;
    for (int i = 0; i < count; ++i) out += pair;
    return out;
}
Bytes to_bytes(const Message &message) {
    std::size_t size{};
    BOOST_REQUIRE(serialized_size(message, size));
    Bytes bytes(size);
    std::size_t written{};
    BOOST_REQUIRE(serialize(message, bytes, written));
    BOOST_REQUIRE_EQUAL(written, size);
    return bytes;
}
Nonce vector_nonce() {
    Nonce nonce;
    for (std::size_t i = 0; i < nonce.size(); ++i) nonce[i] = static_cast<Byte>(i);
    return nonce;
}
} // namespace
BOOST_AUTO_TEST_SUITE(snowstorm_impl_wire)
BOOST_AUTO_TEST_CASE(golden_abstain_and_poll) {
    const auto abstain = to_bytes(ReplyAbstain{golden_header(), AbstainReason::behind_epoch});
    const auto common = repeat("aa", 32) + "0200000000000000" + repeat("bb", 32) + "0700000000000000";
    BOOST_CHECK_EQUAL(hex(abstain), "0304" + common + "00");
    Poll poll;
    poll.header = golden_header();
    poll.nonce = vector_nonce();
    poll.root.fill(0xcc);
    poll.n = 1;
    poll.cells.resize(1);
    const auto bytes = to_bytes(poll);
    BOOST_CHECK_EQUAL(hex(bytes), "0300" + common + "000102030405060708090a0b0c0d0e0f" + repeat("cc", 32) +
                                      "0000000000000000" "00" "0100000000000000" "01" "00000000" + repeat("00", 24));
    const auto parsed = parse(bytes);
    BOOST_REQUIRE(parsed.error == ParseError::ok);
    BOOST_CHECK(std::get<Poll>(*parsed.message).mode == PollMode::prefix);
}
/** §6.1 [v5.46]: version 4. The kinds both versions share differ in the version byte and nothing else. */
BOOST_AUTO_TEST_CASE(golden_version_4) {
    const auto common = repeat("aa", 32) + "0200000000000000" + repeat("bb", 32) + "0700000000000000";
    const auto fixed = "000102030405060708090a0b0c0d0e0f" + repeat("cc", 32);
    const auto cell = std::string("01000000") + repeat("00", 24);
    auto header = golden_header();
    header.version = WIRE_VERSION_DIFFERENCES;
    BOOST_CHECK_EQUAL(hex(to_bytes(ReplyAbstain{header, AbstainReason::behind_epoch})), "0404" + common + "00");
    BOOST_CHECK_EQUAL(hex(to_bytes(ReplyMatch{header, {}})), "0401" + common + repeat("00", 16));
    Poll poll;
    poll.header = header;
    poll.nonce = vector_nonce();
    poll.root.fill(0xcc);
    poll.set_size = 1;
    poll.n = 1;
    poll.cells.resize(1);
    poll.cells[0].count = 1;
    const auto shared = "0400" + common + fixed + "0100000000000000" "00" "0100000000000000" "01" + cell;
    poll.candidate_count = 1;
    BOOST_CHECK_EQUAL(hex(to_bytes(poll)), shared + "0100000000000000" "00");
    poll.candidate_count = 0;
    poll.candidate_cells.resize(1);
    const auto bytes = to_bytes(poll);
    BOOST_CHECK_EQUAL(hex(bytes), shared + "0000000000000000" "01" "00000000" + repeat("00", 24));
    auto parsed = parse(bytes);
    BOOST_REQUIRE(parsed.error == ParseError::ok);
    const auto &read = std::get<Poll>(*parsed.message);
    BOOST_CHECK_EQUAL(read.header.version, WIRE_VERSION_DIFFERENCES);
    BOOST_CHECK_EQUAL(read.candidate_count, 0U);
    BOOST_CHECK_EQUAL(read.candidate_cells.size(), 1U);
    // Cells exactly when the candidates aren't the whole set, and no more of them than it holds.
    auto bad = poll;
    bad.candidate_cells.clear();
    BOOST_CHECK(parse(to_bytes(bad)).error == ParseError::invalid_field);
    bad = poll;
    bad.candidate_count = 1;
    BOOST_CHECK(parse(to_bytes(bad)).error == ParseError::invalid_field);
    bad = poll;
    bad.candidate_count = 2;
    BOOST_CHECK(parse(to_bytes(bad)).error == ParseError::invalid_field);

    SetReply reply;
    reply.header = header;
    reply.root_vote.fill(0xcc);
    reply.set.size = 2;
    reply.set.check = 9;
    reply.set.added = {0x0102};
    reply.set.removed = {5, 6};
    reply.candidates.size = 1;
    reply.candidates.form = SectionForm::list;
    reply.candidates.added = {7};
    const auto set = "0200000000000000" "00" "0900000000000000" "01" "0201000000000000" "02" "0500000000000000" "0600000000000000";
    const std::string whole_reply = "00" "0000000000000000";
    const auto golden = to_bytes(reply);
    BOOST_CHECK_EQUAL(hex(golden), "0402" + common + repeat("cc", 32) + whole_reply + set + "0100000000000000" "02" "01" "0700000000000000");
    parsed = parse(golden);
    BOOST_REQUIRE(parsed.error == ParseError::ok);
    BOOST_CHECK(to_bytes(*parsed.message) == golden);
    const auto correlation = peek_correlation(golden);
    BOOST_REQUIRE(correlation);
    BOOST_CHECK_EQUAL(correlation->poll_id, 7U);
    auto sketched = reply;
    sketched.candidates = {};
    sketched.candidates.size = 1;
    sketched.candidates.form = SectionForm::sketch;
    sketched.candidates.cells = poll.cells;
    BOOST_CHECK_EQUAL(hex(to_bytes(sketched)), "0402" + common + repeat("cc", 32) + whole_reply + set + "0100000000000000" "01" "01" + cell);
    auto whole = reply;
    whole.candidates = {};
    whole.candidates.size = 2;
    whole.candidates.form = SectionForm::same;
    BOOST_CHECK_EQUAL(hex(to_bytes(whole)), "0402" + common + repeat("cc", 32) + whole_reply + set + "0200000000000000" "03");
    // One of eight messages, for the IDs from 0xa000000000000000 to 0xbfffffffffffffff.
    auto one = reply;
    one.split = 3;
    one.part = 5;
    BOOST_CHECK(id_range(3, 5) == (IdRange{0xa000000000000000, 0xbfffffffffffffff}));
    BOOST_CHECK(id_range(0, 0) == (IdRange{0, UINT64_MAX}));
    BOOST_CHECK(id_range(63, UINT64_MAX >> 1) == (IdRange{UINT64_MAX - 1, UINT64_MAX}));
    one.set.added = {0xa000000000000000};
    one.set.removed = {0xbfffffffffffffff};
    one.candidates = {1, SectionForm::list, 0, {0xa000000000000000}, {}, {}};
    BOOST_CHECK_EQUAL(hex(to_bytes(one)), "0402" + common + repeat("cc", 32) + "03" "0500000000000000" + "0200000000000000" "00" "0900000000000000" "01" "00000000000000a0" "01" "ffffffffffffffbf" + "0100000000000000" "02" "01" "00000000000000a0");
    BOOST_CHECK(to_bytes(*parse(to_bytes(one)).message) == to_bytes(one));

    const auto refused = [&](SetReply changed) { return parse(to_bytes(changed)).error == ParseError::invalid_field; };
    auto other = reply;
    other.candidates.size = 2;  // A list as long as it says.
    BOOST_CHECK(refused(other));
    other = whole;
    other.candidates.size = 1;  // The whole set, and not as many.
    BOOST_CHECK(refused(other));
    other = reply;
    other.set.size = 0;  // More candidates than the set holds.
    BOOST_CHECK(refused(other));
    other = reply;
    other.set.removed = {0x0102};  // Both added and removed.
    BOOST_CHECK(refused(other));
    other = one;
    other.set.added = {0x9fffffffffffffff};  // An ID of another range.
    BOOST_CHECK(refused(other));
    other = one;
    other.candidates.added = {0xc000000000000000};
    BOOST_CHECK(refused(other));
    other = one;
    other.part = 8;  // The eighth of eight is 7.
    BOOST_CHECK(refused(other));
    other = one;
    other.split = 64;
    BOOST_CHECK(refused(other));
    other = reply;
    other.part = 1;  // A whole reply is part 0.
    BOOST_CHECK(refused(other));
    other = reply;
    other.set = {1, SectionForm::same, 0, {}, {}, {}};  // The same as what?
    BOOST_CHECK(refused(other));
    auto kind = golden;
    kind[1] = 3;
    BOOST_CHECK(parse(kind).error == ParseError::unknown_kind);
    // Neither version carries the other's replies.
    std::size_t size{};
    Reply old;
    old.header = header;
    old.cells.resize(1);
    BOOST_CHECK(!serialized_size(old, size));
    reply.header.version = WIRE_VERSION;
    BOOST_CHECK(!serialized_size(reply, size));
    for (const Byte version : {0, 2, 5}) {
        kind = golden;
        kind[0] = version;
        BOOST_CHECK(parse(kind).error == ParseError::unsupported_version);
        BOOST_CHECK(!peek_correlation(kind));
    }
}
BOOST_AUTO_TEST_CASE(proof_vectors) {
    const ShortId ids[] = {1, 2, 3};
    const auto proof = candidate_proof(vector_nonce(), ids);
    BOOST_CHECK_EQUAL(hex(proof), "eaedab5597f7fe77ebe808c0694d2469");
    const auto check = basis_check(vector_nonce(), ids);
    Byte bytes[8];
    for (int i = 0; i < 8; ++i) bytes[i] = static_cast<Byte>(check >> (8 * i));
    BOOST_CHECK_EQUAL(hex(bytes), "0b50b5d3b656b416");
    BOOST_CHECK_EQUAL(hex(candidate_proof(vector_nonce(), std::span(ids, 1))), "5f474d7e4bb14a7549d5902a5f42bb00");
}
/** A local-limit case is not malformed: the parser accepts it (§6.1). */
BOOST_AUTO_TEST_CASE(huge_set_size_parses) {
    Poll poll;
    poll.header = golden_header();
    poll.set_size = 2147483647;
    poll.n = 1;
    poll.cells.resize(1);
    poll.cells[0].count = 2147483647;
    BOOST_CHECK(parse(to_bytes(poll)).error == ParseError::ok);
}
BOOST_AUTO_TEST_CASE(limits_values) {
    Limits limits;
    BOOST_REQUIRE(derive_limits(1, 1024, 0, 0, limits) == ApiError::ok);
    BOOST_CHECK_EQUAL(limits.max_pending, 34U);
    BOOST_CHECK_EQUAL(limits.max_failure_marks, 136U);
    BOOST_CHECK_EQUAL(limits.max_donor_failure_marks, 16U);
    BOOST_CHECK_EQUAL(limits.max_symbol_index, 4160U);
    BOOST_CHECK_EQUAL(limits.max_cells, 4161U);
    BOOST_CHECK_EQUAL(limits.max_retained_cells, 37U * 4161U);  // K=37 retained replies.
    BOOST_CHECK(derive_limits(0, 1024, 0, 0, limits) == ApiError::invalid_argument);
    BOOST_CHECK(derive_limits(MAX_SET_SIZE + 1, 1024, 0, 0, limits) == ApiError::invalid_argument);
    // The limits on what a peer may claim stop growing at w. The set does not.
    BOOST_REQUIRE(derive_limits(MAX_SET_SIZE, 1024, 0, 0, limits) == ApiError::ok);
    BOOST_CHECK_EQUAL(limits.max_set_size, std::uint64_t{1} << 30);
    BOOST_CHECK_EQUAL(limits.max_pending, 2U * 262112U + 32U);
    BOOST_CHECK_EQUAL(limits.max_failure_marks, 8U * 262112U + 128U);
    BOOST_CHECK_EQUAL(limits.max_inbound_claims, 2U * 262112U);
    BOOST_CHECK_EQUAL(limits.max_outbound_claims, 4U * 262112U + 32U);
    BOOST_CHECK_EQUAL(limits.max_probe_index, 262112U);
    BOOST_CHECK_EQUAL(limits.max_cached_cells, limits.max_cells + 1);
}
/** §8.3's check values, on the shipped table. The second generator is the test lane's. */
BOOST_AUTO_TEST_CASE(builtin_table_check_values) {
    const auto &table = default_run_table();
    BOOST_REQUIRE_EQUAL(table.max_k(), 64U);
    struct Row { std::uint32_t k, a; std::uint64_t ea, ek; std::uint32_t r_root, r_item; };
    const Row rows[] = {{3, 3, 35, 35, 24, 24}, {8, 6, 26, 94, 42, 44}, {16, 11, 25, 188, 47, 48}, {32, 20, 17, 377, 244, 253}, {64, 39, 16, 754, 1423, 1474}};
    for (const auto &row : rows) {
        BOOST_CHECK_EQUAL(table.threshold(row.k), row.a);
        BOOST_CHECK_EQUAL(table.score(row.k, row.a), row.ea);
        BOOST_CHECK_EQUAL(table.score(row.k, row.k), row.ek);
        BOOST_CHECK_EQUAL(table.max_run_length(row.k, RunScope::root), row.r_root);
        BOOST_CHECK_EQUAL(table.max_run_length(row.k, RunScope::item_side), row.r_item);
    }
    // T_3 and T_4 at K=32: 572/585 and 635/649.
    BOOST_CHECK(!run_qualifies(table, 32, RunScope::root, 3, 571));
    BOOST_CHECK(run_qualifies(table, 32, RunScope::root, 3, 572));
    BOOST_CHECK(!run_qualifies(table, 32, RunScope::item_side, 3, 584));
    BOOST_CHECK(run_qualifies(table, 32, RunScope::item_side, 3, 585));
    BOOST_CHECK(!run_qualifies(table, 32, RunScope::root, 4, 634));
    BOOST_CHECK(run_qualifies(table, 32, RunScope::root, 4, 635));
    // No length 1 or 2, nothing outside the table, and K=3 has no T_3.
    BOOST_CHECK(!run_qualifies(table, 32, RunScope::root, 2, 100000));
    BOOST_CHECK(!run_qualifies(table, 65, RunScope::root, 4, 100000));
    BOOST_CHECK(!run_qualifies(table, 3, RunScope::root, 3, 100000));
    BOOST_TEST_MESSAGE("built-in run table digest " << hex(table.digest()));
    std::fprintf(stderr, "built-in run table digest %s\n", hex(table.digest()).c_str());
}
/** M3: at N=262112 the probe cell above the prefix and the whole prefix fit in either order. */
namespace {
class StoreBody final : public snowstorm::TxBody {
public:
    ShortId id;
    explicit StoreBody(ShortId value) : id(value) {}
    TxId txid() const noexcept override { TxId out{}; for (int i = 0; i < 8; ++i) out[i] = static_cast<Byte>(id >> (8 * i)); return out; }
    TxHash tx_hash() const noexcept override { return txid(); }
    ShortId short_id() const noexcept override { return id; }
};
void fill(snowstorm::detail::StoreEngine &store, std::uint64_t count) {
    for (std::uint64_t i = 1; i <= count; ++i) BOOST_REQUIRE(store.admit(i, std::make_shared<StoreBody>(i)) == Error::ok);
}
} // namespace
BOOST_AUTO_TEST_CASE(store_holds_probe_and_prefix_in_either_order) {
    const std::uint64_t n = 262112;
    snowstorm::Limits limits;
    BOOST_REQUIRE(snowstorm::derive_limits(n, 0, limits) == Error::ok);
    BOOST_REQUIRE_GT(131071U, limits.max_cells);
    BOOST_REQUIRE_EQUAL(snowstorm::detail::cached_cell_limit(limits.max_cells, n), limits.max_cells + 1);
    const Range probe{131071, 131072}, prefix{0, limits.max_cells};
    {
        snowstorm::detail::StoreEngine store(n);
        fill(store, n);
        BOOST_CHECK(store.cache_range(probe) == Error::ok);
        BOOST_CHECK(store.cache_range(prefix) == Error::ok);
        // The limit has no room left for a range nobody may name.
        BOOST_CHECK(store.cache_range(Range{131072, 131073}) == Error::capacity);
    }
    {
        snowstorm::detail::StoreEngine store(n);
        fill(store, n);
        BOOST_CHECK(store.cache_range(prefix) == Error::ok);
        BOOST_CHECK(store.cache_range(probe) == Error::ok);
    }
}
/** M2: the budgeted store path yields, and growth moves cells a logarithmic number of times. */
BOOST_AUTO_TEST_CASE(store_budgeted_extension_yields) {
    snowstorm::detail::StoreEngine store(2000);
    fill(store, 2000);
    BOOST_REQUIRE(store.begin_extension(Range{0, 512}) == Error::ok);
    int calls = 0;
    std::uint64_t work = 0;
    for (;;) {
        const auto step = store.continue_extension(100);
        BOOST_REQUIRE(step.error == Error::ok);
        work += step.work;
        ++calls;
        if (step.done) break;
    }
    BOOST_CHECK_GT(calls, 10);
    BOOST_CHECK_GE(work, 2000U + 512U);
    std::size_t capacity_changes = 0, previous = store.memory().cache.symbol_capacity;
    for (std::uint64_t end = 513; end <= 2000; ++end) {
        BOOST_REQUIRE(store.cache_range(Range{end - 1, end}) == Error::ok);
        const auto capacity = store.memory().cache.symbol_capacity;
        capacity_changes += capacity != previous;
        previous = capacity;
    }
    BOOST_CHECK_LE(capacity_changes, 3U);
}
BOOST_AUTO_TEST_SUITE_END()
} // namespace snowstorm::v2
