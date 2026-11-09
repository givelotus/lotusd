// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Hand-derived checks for the v2 oracles. This executable links no node code and no
// Snowstorm library. Vectors come from the normative span or public references (FIPS 180-4,
// the SipHash paper, SplitMix64's reference output), or were worked by hand from the rule.
#include "../../oracle/model.h"
#include "../../oracle/schedule.h"
#include "../../v2_math_exact_reference.h"
#include "../harness/scheduler.h"
#include "capture_model.h"
#include "common.h"
#include "constraint_model.h"
#include "constraint_scenario.h"
#include "exclusion_shapes.h"
#include "cut_model.h"
#include "journal_model.h"
#include "run_table_model.h"
#include "set_class_model.h"
#include "vote_model.h"
#include "wire_model.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>

namespace o = snowstorm_v2_oracle;
using o::u32;
using o::u64;
using o::u8;
namespace {
u64 checks = 0, failures = 0;
void check(bool ok, const char *what, int line) {
    ++checks;
    if (!ok) {
        ++failures;
        std::printf("FAIL line %d: %s\n", line, what);
    }
}
#define CHECK(x) check(static_cast<bool>(x), #x, __LINE__)
std::string hexs(o::ByteView b) { return o::run_table::hex(b); }
o::Hash32 fill(u8 v) {
    o::Hash32 h;
    h.fill(v);
    return h;
}

void primitives() {
    const std::string abc = "abc";
    CHECK(hexs(o::sha256(o::ByteView(reinterpret_cast<const u8 *>(abc.data()), 3))) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(hexs(o::sha256({})) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const std::string longer(119, 'a'); // Crosses the two-block padding path.
    CHECK(o::sha256(o::ByteView(reinterpret_cast<const u8 *>(longer.data()), longer.size())) !=
          o::sha256(o::ByteView(reinterpret_cast<const u8 *>(longer.data()), longer.size() - 1)));
    const std::string m56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    CHECK(hexs(o::sha256(o::ByteView(reinterpret_cast<const u8 *>(m56.data()), m56.size()))) ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    // SipHash-2-4 reference vector, key 00..0f, empty input.
    CHECK(o::siphash24(0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL, {}) == 0x726fdb47dd0e0e31ULL);
    const u8 one[1] = {0};
    CHECK(o::siphash24(0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL, o::ByteView(one, 1)) == 0x74f839c593dc67fdULL);
    o::SplitMix64 rng{0};
    CHECK(rng.next() == 0xe220a8397b1dcdafULL);
    CHECK(rng.next() == 0x6e789e6aa1b965f4ULL);
    CHECK(rng.next() == 0x06c45d188009454fULL);
    // §1.4 bounded: at n=3 with seed 0, 2^64 mod 3 is 1, so no draw below is rejected.
    o::SplitMix64 b{0};
    CHECK(b.bounded(3) == 0xe220a8397b1dcdafULL % 3);
    // Powers of two reject nothing and take the low bits.
    o::SplitMix64 c{0};
    CHECK(c.bounded(8) == (0xe220a8397b1dcdafULL & 7));
    // §8.1: draws of k of D: swap i with i+bounded(D-i). Worked with the three outputs above.
    o::SplitMix64 d{0};
    const u32 r0 = static_cast<u32>(0xe220a8397b1dcdafULL % 5), r1 = static_cast<u32>(0x6e789e6aa1b965f4ULL % 4);
    std::vector<u32> pos{0, 1, 2, 3, 4};
    std::swap(pos[0], pos[r0]);
    std::swap(pos[1], pos[1 + r1]);
    const auto drawn = o::draw_sample(d, 5, 2);
    CHECK(drawn.size() == 2 && drawn[0] == pos[0] && drawn[1] == pos[1]);
    // §6.3 test vectors.
    o::Nonce16 nonce;
    for (int i = 0; i < 16; ++i) nonce[i] = static_cast<u8>(i);
    const u64 ids[] = {1, 2, 3};
    CHECK(hexs(o::candidate_proof(nonce, ids)) == "eaedab5597f7fe77ebe808c0694d2469");
    const u64 basis = o::basis_check(nonce, ids);
    u8 basis_bytes[8];
    for (int i = 0; i < 8; ++i) basis_bytes[i] = static_cast<u8>(basis >> (8 * i));
    CHECK(hexs(o::ByteView(basis_bytes, 8)) == "0b50b5d3b656b416");
    const u64 single[] = {1};
    CHECK(hexs(o::candidate_proof(nonce, single)) == "5f474d7e4bb14a7549d5902a5f42bb00");
    CHECK(hexs(o::candidate_proof(nonce, {})) == "00000000000000000000000000000000");
    // Nonce: two consecutive outputs, little-endian.
    o::SplitMix64 n{0};
    const auto drawn_nonce = o::draw_nonce(n);
    CHECK(drawn_nonce[0] == 0xaf && drawn_nonce[7] == 0xe2 && drawn_nonce[8] == 0xf4 && drawn_nonce[15] == 0x6e);
}

void wire_cases() {
    namespace w = o::wire;
    w::Header h{fill(0xaa), 2, fill(0xbb), 7};
    {
        // §6.1: kinds 5 and 6, written out byte by byte, since the contract has no goldens for them.
        o::Bytes expected{3, 5};
        const auto append = [&](std::initializer_list<int> pattern, int repeat) {
            for (int i = 0; i < repeat; ++i) {
                for (const int value : pattern) expected.push_back(static_cast<u8>(value));
            }
        };
        append({0xaa}, 32);
        append({2, 0, 0, 0, 0, 0, 0, 0}, 1);
        append({0xbb}, 32);
        append({7, 0, 0, 0, 0, 0, 0, 0}, 1);
        const o::Bytes header_only = expected;
        for (int i = 0; i < 16; ++i) expected.push_back(static_cast<u8>(i));
        append({0xcc}, 32);
        append({1, 2}, 1);                      // scope 1, two ranges.
        append({5, 0, 0, 0, 0, 0, 0, 0}, 1);
        append({5, 0, 0, 0, 0, 0, 0, 0}, 1);
        append({9, 0, 0, 0, 0, 0, 0, 0}, 1);
        append({255, 255, 255, 255, 255, 255, 255, 255}, 1);
        w::RepairReq request{h, {}, fill(0xcc), 1, {{5, 5}, {9, UINT64_MAX}}};
        for (u8 i = 0; i < 16; ++i) request.nonce[i] = i;
        CHECK(w::encode(request) == expected);
        const auto parsed_request = w::parse(expected);
        CHECK(parsed_request.verdict == w::Verdict::ok && std::get<w::RepairReq>(*parsed_request.message) == request);
        const auto repair_rejected = [](w::RepairReq value) { return w::parse(w::encode(value)).verdict == w::Verdict::malformed; };
        auto hostile = request;
        hostile.scope = 2;
        CHECK(repair_rejected(hostile));
        hostile = request;
        hostile.ranges.clear();
        CHECK(repair_rejected(hostile));
        hostile = request;
        hostile.ranges = {{9, 5}};
        CHECK(repair_rejected(hostile));
        hostile.ranges = {{5, 9}, {9, 12}}; // Not disjoint.
        CHECK(repair_rejected(hostile));
        hostile.ranges = {{9, 12}, {5, 6}}; // Not ascending.
        CHECK(repair_rejected(hostile));
        hostile.ranges.clear();
        for (u64 i = 0; i < 17; ++i) hostile.ranges.push_back({2 * i, 2 * i});
        CHECK(repair_rejected(hostile));
        hostile.ranges.pop_back();
        CHECK(w::parse(w::encode(hostile)).verdict == w::Verdict::ok);
        w::RepairReply reply{h, fill(0xdd), {{2, {}, {}}, {1, {}, {fill(1), fill(2), fill(3), fill(4)}}}};
        o::Bytes reply_bytes = header_only;
        reply_bytes[1] = 6;
        for (int i = 0; i < 32; ++i) reply_bytes.push_back(0xdd);
        reply_bytes.push_back(2);
        reply_bytes.push_back(2);
        for (int i = 0; i < 7 + 16; ++i) reply_bytes.push_back(0);
        reply_bytes.push_back(0);
        reply_bytes.push_back(1);
        for (int i = 0; i < 7 + 16; ++i) reply_bytes.push_back(0);
        reply_bytes.push_back(4);
        for (u8 v = 1; v <= 4; ++v) {
            const auto hash = fill(v);
            reply_bytes.insert(reply_bytes.end(), hash.begin(), hash.end());
        }
        CHECK(w::encode(reply) == reply_bytes);
        const auto parsed_reply = w::parse(reply_bytes);
        CHECK(parsed_reply.verdict == w::Verdict::ok && std::get<w::RepairReply>(*parsed_reply.message) == reply);
        reply.ranges[1].hashes.push_back(fill(5));
        CHECK(w::parse(w::encode(reply)).verdict == w::Verdict::malformed);
        // A range count the remaining bytes can't hold is refused before any allocation.
        auto huge = header_only;
        huge[1] = 6;
        for (int i = 0; i < 32; ++i) huge.push_back(0xdd);
        huge.push_back(0xfe);
        huge.insert(huge.end(), {0xff, 0xff, 0xff, 0x7f});
        CHECK(w::parse(huge).verdict == w::Verdict::malformed);
        // A kind at or above 7 is unknown.
        auto unknown = header_only;
        unknown[1] = 7;
        CHECK(w::parse(unknown).verdict == w::Verdict::malformed);
        // Mode 2: n>=1 and m=n, like prefix mode, and a probe's n=0 is malformed there.
        w::Poll cumulative{h, {}, fill(0xcc), 0, 2, 1, {snowstorm_oracle::Cell{}}};
        CHECK(w::parse(w::encode(cumulative)).verdict == w::Verdict::ok);
        cumulative.n = 0;
        CHECK(w::parse(w::encode(cumulative)).verdict == w::Verdict::malformed);
        cumulative.n = 1;
        cumulative.mode = 3;
        CHECK(w::parse(w::encode(cumulative)).verdict == w::Verdict::malformed);
    }
    // §6.1 goldens.
    std::string header = "aa";
    std::string golden = "0304";
    for (int i = 0; i < 32; ++i) golden += "aa";
    golden += "0200000000000000";
    for (int i = 0; i < 32; ++i) golden += "bb";
    golden += "0700000000000000" "00";
    const auto abstain = w::encode(w::Abstain{h, w::BEHIND_EPOCH});
    CHECK(hexs(abstain) == golden);
    CHECK(abstain.size() == 83);
    auto parsed = w::parse(abstain);
    CHECK(parsed.verdict == w::Verdict::ok && std::holds_alternative<w::Abstain>(*parsed.message));
    w::Poll p;
    p.header = h;
    for (int i = 0; i < 16; ++i) p.nonce[i] = static_cast<u8>(i);
    p.root = fill(0xcc);
    p.set_size = 0;
    p.mode = 0;
    p.n = 1;
    p.cells.push_back({});
    std::string poll = "0300";
    for (int i = 0; i < 32; ++i) poll += "aa";
    poll += "0200000000000000";
    for (int i = 0; i < 32; ++i) poll += "bb";
    poll += "0700000000000000";
    poll += "000102030405060708090a0b0c0d0e0f";
    for (int i = 0; i < 32; ++i) poll += "cc";
    poll += "0000000000000000" "00" "0100000000000000" "01" "00000000";
    for (int i = 0; i < 24; ++i) poll += "00";
    const auto encoded_poll = w::encode(p);
    CHECK(hexs(encoded_poll) == poll);
    parsed = w::parse(encoded_poll);
    CHECK(parsed.verdict == w::Verdict::ok && std::get<w::Poll>(*parsed.message) == p);
    // Every truncation of a valid frame is malformed, and an extra byte too.
    for (std::size_t cut = 0; cut < encoded_poll.size(); ++cut) {
        CHECK(w::parse(o::ByteView(encoded_poll.data(), cut)).verdict == w::Verdict::malformed);
    }
    auto extended = encoded_poll;
    extended.push_back(0);
    CHECK(w::parse(extended).verdict == w::Verdict::malformed);
    // Wrong version is its own class.
    auto wrong = abstain;
    wrong[0] = 2;
    CHECK(w::parse(wrong).verdict == w::Verdict::wrong_version);
    // Epoch and poll_id minimums.
    w::Header zero = h;
    zero.epoch = 0;
    CHECK(w::parse(w::encode(w::Abstain{zero, 0})).verdict == w::Verdict::malformed);
    zero = h;
    zero.poll_id = 0;
    CHECK(w::parse(w::encode(w::Abstain{zero, 0})).verdict == w::Verdict::malformed);
    CHECK(w::parse(w::encode(w::Abstain{h, 4})).verdict == w::Verdict::malformed);
    // Cell 0 equals set_size; every cell within 0..set_size.
    w::Reply r;
    r.header = h;
    r.set_size = 3;
    r.cells = {{3, 1, 1, 1}, {2, 1, 1, 1}};
    CHECK(w::parse(w::encode(r)).verdict == w::Verdict::ok);
    r.cells[0].count = 2;
    CHECK(w::parse(w::encode(r)).verdict == w::Verdict::malformed);
    r.cells = {{3, 1, 1, 1}, {4, 1, 1, 1}};
    CHECK(w::parse(w::encode(r)).verdict == w::Verdict::malformed);
    r.cells = {{3, 1, 1, 1}, {-1, 1, 1, 1}};
    CHECK(w::parse(w::encode(r)).verdict == w::Verdict::malformed);
    r.cells = {{3, 1, 1, 1}, {INT32_MIN, 1, 1, 1}};
    CHECK(w::parse(w::encode(r)).verdict == w::Verdict::malformed);
    r.cells.clear();
    CHECK(w::parse(w::encode(r)).verdict == w::Verdict::malformed);
    r.cells = {{3, 1, 1, 1}};
    r.exclusions = {2, 1};
    CHECK(w::parse(w::encode(r)).verdict == w::Verdict::malformed);
    r.exclusions = {0, 1};
    CHECK(w::parse(w::encode(r)).verdict == w::Verdict::malformed);
    r.exclusions = {1, 2, 3, 4};
    CHECK(w::parse(w::encode(r)).verdict == w::Verdict::malformed);
    r.exclusions = {1, 2, 3};
    CHECK(w::parse(w::encode(r)).verdict == w::Verdict::ok);
    // Probe list and the probe-mode rules. T23's literal hostile cases.
    CHECK((w::probe_list(0) == std::vector<u64>{0}));
    CHECK((w::probe_list(1) == std::vector<u64>{0, 1}));
    CHECK((w::probe_list(3) == std::vector<u64>{0, 1, 3}));
    CHECK((w::probe_list(6) == std::vector<u64>{0, 1, 3}));
    CHECK((w::probe_list(7) == std::vector<u64>{0, 1, 3, 7}));
    CHECK(w::probe_list(UINT64_MAX).size() == 65);
    w::Poll probe = p;
    probe.mode = 1;
    probe.n = 0;
    probe.set_size = 3;
    probe.cells = {{3, 0, 0, 0}, {1, 0, 0, 0}, {0, 0, 0, 0}};
    CHECK(w::parse(w::encode(probe)).verdict == w::Verdict::ok);
    probe.n = 1;
    CHECK(w::parse(w::encode(probe)).verdict == w::Verdict::malformed);
    probe.n = 0;
    probe.cells.push_back({0, 0, 0, 0});
    CHECK(w::parse(w::encode(probe)).verdict == w::Verdict::malformed);
    // Largest locally unusable poll is structurally fine.
    w::Poll big = p;
    big.set_size = 0x7fffffff;
    big.cells = {{0x7fffffff, 1, 1, 1}};
    CHECK(w::parse(w::encode(big)).verdict == w::Verdict::ok);
    // DIFF encodings.
    w::Diff d;
    d.header = h;
    d.set_size = 16;
    d.encoding = w::RANK;
    d.exclusion_count = 2;
    d.payload = {5, 1};
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::ok);
    // Rank first 5 then gap 2^64-1 wraps, and is malformed.
    d.payload = {5, 0xff};
    for (int i = 0; i < 8; ++i) d.payload.push_back(0xff);
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    // Noncanonical gap FD 01 00.
    d.payload = {5, 0xfd, 0x01, 0x00};
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    // exclusion_count above exclusion_bytes under rank.
    d.payload = {5};
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    // Rank at or above set_size.
    d.exclusion_count = 1;
    d.payload = {16};
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    // Trailing payload bytes.
    d.payload = {5, 0};
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    // Bitmap: length, high bits and population.
    d.encoding = w::BITMAP;
    d.set_size = 12;
    d.exclusion_count = 1;
    d.payload = {1, 0};
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::ok);
    d.payload = {1, 0x10};
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    d.payload = {3, 0};
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    d.payload = {1};
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    // Bitmap with set_size=2^64-1 and exclusion_bytes=0.
    d.set_size = UINT64_MAX;
    d.exclusion_count = 0;
    d.payload = {};
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    // Raw: ascending, length.
    d.encoding = w::RAW;
    d.set_size = 5;
    d.exclusion_count = 2;
    d.payload.clear();
    w::put_u64(d.payload, 2);
    w::put_u64(d.payload, 1);
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    // Disjoint lists.
    w::Diff lists;
    lists.header = h;
    lists.set_size = 5;
    lists.missing = {1, 2};
    lists.wanted = {2, 3};
    CHECK(w::parse(w::encode(lists)).verdict == w::Verdict::malformed);
    lists.wanted = {3};
    CHECK(w::parse(w::encode(lists)).verdict == w::Verdict::ok);
    // Enum domain.
    lists.encoding = 3;
    CHECK(w::parse(w::encode(lists)).verdict == w::Verdict::malformed);
    // More than 262123 ranks: the count check fires whatever the payload.
    d.encoding = w::RANK;
    d.set_size = u64{1} << 20;
    d.exclusion_count = w::MAX_IDS + 1;
    d.payload.assign(w::MAX_IDS + 1, 0);
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::malformed);
    d.exclusion_count = w::MAX_IDS;
    d.payload.assign(w::MAX_IDS, 0);
    CHECK(w::parse(w::encode(d)).verdict == w::Verdict::ok);
    // Noncanonical top-level count.
    auto noncanon = w::encode(w::Reply{h, {}, 1, {}, {{1, 1, 1, 1}}});
    const std::size_t count_at = 82 + 32 + 8;
    noncanon[count_at] = 0xfd;
    noncanon.insert(noncanon.begin() + static_cast<std::ptrdiff_t>(count_at) + 1, {0, 0});
    CHECK(w::parse(noncanon).verdict == w::Verdict::malformed);
    // Oversize.
    o::Bytes huge(w::MAX_MESSAGE + 1, 0);
    huge[0] = 3;
    CHECK(w::parse(huge).verdict == w::Verdict::malformed);
    // Correlation offsets.
    CHECK(w::poll_id_of(abstain) == u64{7});
    CHECK(!w::poll_id_of(o::ByteView(abstain.data(), 81)));
}

void run_table_cases() {
    namespace r = o::run_table;
    const r::Ratio beta{1, 5}, eps{1, 1000000000};
    struct Expected {
        u32 k, a, e_a, e_k, r_root, r_item;
        std::optional<u64> t3_root, t3_item, t4_root, t4_item;
    };
    // §8.3 check values.
    const std::vector<Expected> table = {
        {3, 3, 35, 35, 24, 24, std::nullopt, std::nullopt, std::nullopt, std::nullopt},
        {8, 6, 26, 94, 42, 44, std::nullopt, std::nullopt, std::nullopt, std::nullopt},
        {16, 11, 25, 188, 47, 48, 564, 564, 570, 581},
        {32, 20, 17, 377, 244, 253, 572, 585, 635, 649},
        {37, 23, 17, 436, 263, 272, 578, 595, 643, 660},
        {128, 78, 18, 1509, 193, 200, 605, 622, 672, 690},
    };
    for (const auto &row : table) {
        r::KEntry entry;
        CHECK(r::build_k(row.k, beta, eps, entry) == r::Build::ok);
        CHECK(entry.a == row.a);
        CHECK(entry.e.front() == row.e_a);
        CHECK(entry.e.back() == row.e_k);
        CHECK(entry.root.run_max == row.r_root);
        CHECK(entry.item.run_max == row.r_item);
        CHECK(entry.root.t.size() == row.r_root - 2);
        CHECK(entry.item.t.size() == row.r_item - 2);
        CHECK(entry.root.threshold(3) == row.t3_root);
        CHECK(entry.item.threshold(3) == row.t3_item);
        CHECK(entry.root.threshold(4) == row.t4_root);
        CHECK(entry.item.threshold(4) == row.t4_item);
        // §8.3: no run of length 1 or 2 qualifies, whatever its score.
        CHECK(!entry.root.qualifies(1, UINT64_MAX));
        CHECK(!entry.item.qualifies(2, UINT64_MAX));
        // At R every all-success path qualifies, including the weakest.
        CHECK(entry.root.qualifies(entry.root.run_max, u64{entry.root.run_max} * entry.e.front()));
        CHECK(entry.item.qualifies(entry.item.run_max, u64{entry.item.run_max} * entry.e.front()));
        // Scores are monotone in y, each at least 2^s.
        for (std::size_t i = 0; i < entry.e.size(); ++i) {
            CHECK(entry.e[i] >= 16);
            if (i) CHECK(entry.e[i] >= entry.e[i - 1]);
        }
    }
    r::KEntry eight;
    CHECK(r::build_k(8, beta, eps, eight) == r::Build::ok);
    // §8.3: K=8 first T_6=564, 564; earlier lengths have none.
    CHECK(!eight.root.threshold(5) && eight.root.threshold(6) == u64{564} && eight.item.threshold(6) == u64{564});
    // §8.3: K=32: T_4-T_3=63, e'(20)=17. T_r not monotone against e'(a).
    r::KEntry thirty_two;
    CHECK(r::build_k(32, beta, eps, thirty_two) == r::Build::ok);
    CHECK(*thirty_two.root.threshold(4) - *thirty_two.root.threshold(3) == 63);
    // Hand: Pr[Bin(3,3/5)>=3]=27/125, log2(125/27)=2.2108..., times 16 = 35.37.
    CHECK(r::score(3, beta, 3) == 35);
    // Hand: at beta=0 and K=3, tail(y=3)=1/8: exactly 3 bits, 48. Threshold: tail(2)=1/2, not below.
    CHECK(r::score(3, {0, 1}, 3) == 48);
    CHECK(r::success_threshold(3, {0, 1}) == 3);
    CHECK(r::success_threshold(3, beta) == 3);
    // Hand: at K=4, p0=3/5: tail(3)=.4752 is below 1/2 and tail(2)=.8208 is not.
    CHECK(r::success_threshold(4, beta) == 3);
    // Exact rational recursion for small K.
    for (u32 k : {3u, 4u, 5u, 8u, 16u}) {
        r::KEntry entry;
        CHECK(r::build_k(k, beta, eps, entry) == r::Build::ok);
        std::string why;
        const u32 max_r = k <= 5 ? 24 : k == 8 ? 14 : 8;
        const bool agrees = r::exact_rational_agrees(entry, beta, eps, max_r, why);
        if (!agrees) std::printf("  K=%u: %s\n", k, why.c_str());
        CHECK(agrees);
    }
    // Invalid inputs.
    r::KEntry unused;
    CHECK(r::build_k(2, beta, eps, unused) == r::Build::invalid_argument);
    CHECK(r::build_k(129, beta, eps, unused) == r::Build::invalid_argument);
    CHECK(r::build_k(8, {1, 3}, eps, unused) == r::Build::invalid_argument);
    CHECK(r::build_k(8, beta, {0, 1}, unused) == r::Build::invalid_argument);
    CHECK(r::build_k(8, beta, {1, 1}, unused) == r::Build::invalid_argument);
    // Feasibility: extreme epsilon pushes R above 4096 at K=64 only with huge work; a tiny work
    // limit shows the infeasible path.
    CHECK(r::build_k(32, beta, eps, unused, 1000) == r::Build::infeasible);
    // Canonical bytes: tag, then s, then lowest-terms ratios.
    r::Table table_bytes;
    table_bytes.beta = {2, 10};
    table_bytes.epsilon = {2, 2000000000};
    table_bytes.first_k = 3;
    table_bytes.last_k = 3;
    r::KEntry three;
    CHECK(r::build_k(3, beta, eps, three) == r::Build::ok);
    table_bytes.entries.push_back(three);
    const auto canon = r::canonical_bytes(table_bytes);
    CHECK(std::string(canon.begin(), canon.begin() + 21) == "snowstorm-run-table-1");
    CHECK(canon[21] == 4 && canon[22] == 0 && canon[25] == 1 && canon[33] == 5);
    CHECK(canon.size() == 21 + 4 + 16 + 16 + 8 + 4 + 4 + 2 * (4 + 22 * 8));

    // Check the existing slow-exact helper rather than trusting it.
    namespace x = snowstorm_math_test::exact;
    const x::Fraction beta_x(1, 5), p0 = x::null_probability(beta_x);
    for (u32 k : {3u, 8u, 16u, 32u, 64u}) {
        const u32 a = x::success_threshold(k, beta_x);
        CHECK(a == r::success_threshold(k, beta));
        for (u32 y = a; y <= k; ++y) {
            const auto helper = x::lattice_score(x::binomial_tail(k, p0, y), 4);
            CHECK(static_cast<u64>(helper) == r::score(k, beta, y));
        }
    }
    // Its exact tail T_r at K=8, r=6 against the normative rounded recursion.
    {
        std::vector<std::int64_t> per(9, 0);
        const u32 a = x::success_threshold(8, beta_x);
        for (u32 y = a; y <= 8; ++y) per[y] = x::lattice_score(x::binomial_tail(8, p0, y), 4);
        x::LatticeScore model{per};
        const auto atoms = x::run_distribution(8, p0, a, 6, model);
        const auto root = x::run_threshold(atoms, x::run_budget(x::Fraction(1, 1000000000), 6));
        CHECK(root.has_value() && static_cast<u64>(*root) == 564);
    }
}

o::Body body(u64 seed, std::vector<o::Outpoint> inputs, u64 incarnation = 0) {
    o::Body b;
    b.key.txid = fill(static_cast<u8>(seed));
    b.key.txid[1] = static_cast<u8>(seed >> 8);
    b.key.hash = fill(static_cast<u8>(seed + 128));
    b.key.hash[1] = static_cast<u8>(seed >> 8);
    b.incarnation = incarnation ? incarnation : seed;
    b.id = 1000 + seed;
    std::sort(inputs.begin(), inputs.end());
    b.inputs = std::move(inputs);
    return b;
}
o::Outpoint confirmed(u32 n) { return {fill(0xfe), n}; }
o::Outpoint output_of(const o::Body &parent, u32 n = 0) { return {parent.key.txid, n}; }

void cut_cases() {
    {
        namespace d = o::cut;
        // §5.4: the second side of a conflict is active OUT, its parent rule met.
        const auto left = body(90, {confirmed(90)}, 1), right = body(91, {confirmed(90)}, 2);
        const std::vector<o::Body> sides{left, right};
        auto both = d::select(sides, {});
        CHECK(both.selected.size() == 1 && both.selected[0] == left.key);
        CHECK(both.active_out.size() == 1 && both.active_out[0] == right.key && both.deferred.empty());
        CHECK(d::postconditions_hold(sides, {}, both));
        // A conflict with the prefix stays deferred.
        const std::vector<o::Body> frozen_left{left};
        const std::vector<o::Body> just_right{right};
        const auto against_prefix = d::select(just_right, frozen_left);
        CHECK(against_prefix.deferred.size() == 1 && against_prefix.active_out.empty());
        CHECK(d::postconditions_hold(just_right, frozen_left, against_prefix));
        // A child of the active-OUT side is deferred, since its parent isn't selected.
        const auto child_right = body(92, {output_of(right)}, 3);
        const std::vector<o::Body> with_child{left, right, child_right};
        const auto chain = d::select(with_child, {});
        CHECK(chain.deferred.size() == 1 && chain.deferred[0] == child_right.key);
        CHECK(d::postconditions_hold(with_child, {}, chain));
        // Rule 3: a contested member is deferred, even when otherwise selectable.
        const std::set<o::Key> marked{left.key, right.key};
        const auto held_back = d::select(sides, {}, {}, marked);
        CHECK(held_back.selected.empty() && held_back.active_out.empty() && held_back.deferred.size() == 2);
        CHECK(d::postconditions_hold(sides, {}, held_back, marked));
        // §3.1: a child of two tracked variants is selected with whichever variant is selected.
        o::Body v1 = body(93, {confirmed(93)}, 4), v2 = v1;
        v2.key.hash = fill(0x66);
        v2.incarnation = 5;
        const auto child_v = body(94, {output_of(v1)}, 6);
        const std::vector<o::Body> variants{v1, v2, child_v};
        const auto q7 = d::select(variants, {});
        CHECK(q7.selected.size() == 2 && q7.active_out.size() == 1 && q7.deferred.empty());
        CHECK(std::find(q7.selected.begin(), q7.selected.end(), child_v.key) != q7.selected.end());
        CHECK(d::postconditions_hold(variants, {}, q7));
        // §5.4 v5.28 condition 1: a conflict with a kept active body gives active stored OUT,
        // and a conflict with it and the prefix stays deferred.
        const std::vector<o::Body> kept_left{left};
        const auto against_kept = d::select(just_right, {}, {}, {}, kept_left);
        CHECK(against_kept.selected.empty() && against_kept.active_out.size() == 1 && against_kept.deferred.empty());
        CHECK(d::postconditions_hold(just_right, {}, against_kept, {}, kept_left));
        const auto both_ways = d::select(just_right, frozen_left, {}, {}, kept_left);
        CHECK(both_ways.deferred.size() == 1 && both_ways.active_out.empty());
        CHECK(d::postconditions_hold(just_right, frozen_left, both_ways, {}, kept_left));
        // A child of a kept active parent waits in U under condition 2.
        const auto child_left = body(95, {output_of(left)}, 7);
        const std::vector<o::Body> just_child{child_left};
        const auto kept_parent = d::select(just_child, {}, {}, {}, kept_left);
        CHECK(kept_parent.deferred.size() == 1 && kept_parent.selected.empty());
        CHECK(d::postconditions_hold(just_child, {}, kept_parent, {}, kept_left));
        // A deferral wrongly given as a selection fails the postconditions.
        CHECK(!d::postconditions_hold(just_child, {}, d::select(just_child, {}), {}, kept_left));
        CHECK(!d::postconditions_hold(just_right, {}, d::select(just_right, {}), {}, kept_left));
        // Condition 4: an ID with a FINAL-out item this epoch is deferred, even when its body
        // would only fail condition 1, and a rival is then selected.
        const std::set<u64> out_left{left.id};
        const auto skipped = d::select(sides, {}, {}, {}, {}, out_left);
        CHECK(skipped.selected.size() == 1 && skipped.selected[0] == right.key);
        CHECK(skipped.deferred.size() == 1 && skipped.deferred[0] == left.key && skipped.active_out.empty());
        CHECK(d::postconditions_hold(sides, {}, skipped, {}, {}, out_left));
        CHECK(!d::postconditions_hold(sides, {}, both, {}, {}, out_left));
        const std::set<u64> out_right{right.id};
        const auto loser_out = d::select(sides, {}, {}, {}, {}, out_right);
        CHECK(loser_out.selected.size() == 1 && loser_out.active_out.empty() && loser_out.deferred.size() == 1);
        CHECK(d::postconditions_hold(sides, {}, loser_out, {}, {}, out_right));
    }
    namespace c = o::cut;
    // Chain with child's incarnation below its parent's: topological order wins.
    const auto parent = body(5, {confirmed(1)}, 9);
    const auto child = body(6, {output_of(parent)}, 2);
    const std::vector<o::Body> chain{child, parent};
    auto result = c::select(chain, {});
    CHECK(result.visit.size() == 2 && result.visit[0] == parent.key && result.visit[1] == child.key);
    CHECK(result.selected.size() == 2 && result.deferred.empty());
    CHECK(c::postconditions_hold(chain, {}, result));
    // Conflicts: lowest incarnation wins, the loser's child is deferred.
    const auto a = body(10, {confirmed(2)}, 1), b = body(11, {confirmed(2)}, 2);
    const auto kid = body(12, {output_of(b)}, 3);
    const std::vector<o::Body> conflict{kid, b, a};
    result = c::select(conflict, {});
    CHECK(result.selected.size() == 1 && result.selected[0] == a.key);
    // §5.4: the loser is voted on from stored OUT, and its child waits for it.
    CHECK(result.active_out.size() == 1 && result.active_out[0] == b.key);
    CHECK(result.deferred.size() == 1 && result.deferred[0] == kid.key);
    CHECK(c::postconditions_hold(conflict, {}, result));
    // Conflict with the prefix, and parent in the prefix.
    const std::vector<o::Body> prefix{a};
    const std::vector<o::Body> after{b, body(13, {output_of(a)}, 4)};
    result = c::select(after, prefix);
    CHECK(result.selected.size() == 1 && result.selected[0] == after[1].key);
    CHECK(result.deferred.size() == 1 && result.deferred[0] == b.key);
    CHECK(c::postconditions_hold(after, prefix, result));
    // Random DAGs with conflicts: postconditions, and independence from input order.
    std::mt19937_64 rng(77);
    for (int trial = 0; trial < 2000; ++trial) {
        std::vector<o::Body> open;
        const int n = 1 + static_cast<int>(rng() % 24);
        for (int i = 0; i < n; ++i) {
            std::vector<o::Outpoint> inputs{confirmed(static_cast<u32>(rng() % 30))};
            if (i != 0 && rng() % 2) inputs.push_back(output_of(open[rng() % open.size()]));
            std::sort(inputs.begin(), inputs.end());
            inputs.erase(std::unique(inputs.begin(), inputs.end()), inputs.end());
            open.push_back(body(static_cast<u64>(i + 1), inputs, static_cast<u64>(i + 1) * 3 + rng() % 3));
        }
        const auto first = c::select(open, {});
        CHECK(c::postconditions_hold(open, {}, first));
        auto shuffled = open;
        std::shuffle(shuffled.begin(), shuffled.end(), rng);
        const auto second = c::select(shuffled, {});
        CHECK(first.selected == second.selected);
        // v5.28: the first selection's active bodies kept, a later arrival set cut against them,
        // with some IDs FINAL-out.
        std::vector<o::Body> kept, later;
        for (const auto &body_ : open) {
            if (std::find(first.selected.begin(), first.selected.end(), body_.key) != first.selected.end() && rng() % 2) kept.push_back(body_);
        }
        std::set<u64> out_ids;
        const int m = 1 + static_cast<int>(rng() % 12);
        for (int i = 0; i < m; ++i) {
            std::vector<o::Outpoint> inputs{confirmed(static_cast<u32>(rng() % 30))};
            if (!kept.empty() && rng() % 3 == 0) inputs.push_back(output_of(kept[rng() % kept.size()]));
            if (i != 0 && rng() % 2) inputs.push_back(output_of(later[rng() % later.size()]));
            std::sort(inputs.begin(), inputs.end());
            inputs.erase(std::unique(inputs.begin(), inputs.end()), inputs.end());
            later.push_back(body(static_cast<u64>(100 + i), inputs, static_cast<u64>(100 + i) * 3 + rng() % 3));
            if (rng() % 5 == 0) out_ids.insert(later.back().id);
        }
        const auto third = c::select(later, {}, {}, {}, kept, out_ids);
        CHECK(c::postconditions_hold(later, {}, third, {}, kept, out_ids));
    }
}

void constraint_cases() {
    namespace k = o::constraint;
    {
        // §8.5: with no retired member, the larger margin among stored-OUT members is preferred.
        const auto m1 = body(70, {confirmed(70)}), m2 = body(71, {confirmed(70)}), lone = body(72, {confirmed(72)});
        std::vector<k::Active> pair{{m1, false, k::Final::none, 1, 3}, {m2, false, k::Final::none, 2, 3}, {lone, false}};
        auto preferred = k::evaluate(pair, {});
        CHECK((preferred.working == std::set<o::Key>{m2.key}));
        CHECK((preferred.preferred_stored_out == std::set<o::Key>{m2.key}));
        // A lone stored-OUT body isn't in a set, so it's simply OUT.
        CHECK(!preferred.working.contains(lone.key));
        // Stored IN with a smaller margin than a stored-OUT member: the margin decides.
        pair = {{m1, true, k::Final::none, 1, 1}, {m2, false, k::Final::none, 3, 1}};
        CHECK((k::evaluate(pair, {}).working == std::set<o::Key>{m2.key}));
        // A retired member removes the stored-OUT candidates, leaving stored IN and FINAL-in.
        const auto m3 = body(73, {confirmed(70)});
        k::Context retired;
        retired.retired.insert(m3.key);
        const std::vector<o::Body> gone{m3};
        pair = {{m1, false, k::Final::none, 5, 1}, {m2, true, k::Final::none, 0, 0}};
        CHECK((k::evaluate(pair, {}, gone, 16, retired).working == std::set<o::Key>{m2.key}));
        pair = {{m1, false, k::Final::none, 5, 1}};
        CHECK(k::evaluate(pair, {}, gone, 16, retired).working.empty());
        // Contested members are all effectively OUT, aren't blocked, and leave the rest of W alone.
        std::vector<k::Active> marked{{m1, true}, {m2, false}, {lone, true}};
        marked[0].contested = marked[1].contested = true;
        const auto after_mark = k::evaluate(marked, {});
        CHECK((after_mark.working == std::set<o::Key>{lone.key}));
        CHECK(after_mark.blocked_by_conflict.empty());
        CHECK((after_mark.contested == std::set<o::Key>{m1.key, m2.key}));
        // A lone contested body is out too, and an unmarked rival is the set's candidate.
        std::vector<k::Active> one_marked{{m1, true}};
        one_marked[0].contested = true;
        CHECK(k::evaluate(one_marked, {}).working.empty());
        // Conflict sets are components: a chain of conflicts is one set of three.
        const auto c1 = body(74, {confirmed(74)}), c2 = body(75, {confirmed(74), confirmed(75)}), c3 = body(76, {confirmed(75)});
        const std::vector<o::Body> chain{c1, c2, c3, lone};
        const auto components = k::conflict_sets(chain);
        CHECK(components.size() == 1 && components[0].size() == 3);
        // §8.5 marks: per outpoint, 30 ended rounds, the earliest clock for a set, FINAL-in immune.
        k::MarkStore marks(30);
        const std::vector<o::Body> two{m1, m2};
        for (int i = 0; i < 29; ++i) {
            marks.round_end(two, {}, {});
            CHECK(marks.contested_among(two).empty());
        }
        marks.round_end(two, {}, {});
        CHECK((marks.contested_among(two) == std::set<o::Key>{m1.key, m2.key}));
        CHECK(marks.bound_bit(confirmed(70)) && !marks.denial_bit(confirmed(70)));
        // A later body spending the outpoint is contested on arrival, and a lone body keeps the mark.
        CHECK(marks.contested(m3));
        const std::vector<o::Body> lone_member{m1};
        marks.round_end(lone_member, {}, {});
        CHECK(marks.contested(m1) && marks.contested(m2));
        // A set's FINAL-in member keeps every member from the bound.
        k::MarkStore immune(3);
        for (int i = 0; i < 5; ++i) immune.round_end(two, {}, {m1.key});
        CHECK(immune.contested_among(two).empty());
        // A merged set runs on its earliest clock, and marks all its shared outpoints together.
        k::MarkStore merging(10);
        const auto far = body(77, {confirmed(77)}), bridge = body(78, {confirmed(70), confirmed(77)}), far2 = body(79, {confirmed(77)});
        const std::vector<o::Body> old_set{m1, m2}, both{m1, m2, far, far2, bridge};
        for (int i = 0; i < 6; ++i) merging.round_end(old_set, {}, {});
        std::vector<o::Body> separate{m1, m2, far, far2};
        for (int i = 0; i < 2; ++i) merging.round_end(separate, {}, {});
        CHECK(merging.contested_among(separate).empty());
        for (int i = 0; i < 2; ++i) merging.round_end(both, {}, {});
        CHECK(merging.contested_among(both).size() == 5);
        // A clock keeps running while its outpoint has one tracked spender, or none.
        k::MarkStore running(5);
        running.round_end(two, {}, {});
        const std::vector<o::Body> nothing;
        for (int i = 0; i < 2; ++i) running.round_end(nothing, {}, {});
        for (int i = 0; i < 1; ++i) running.round_end(two, {}, {});
        CHECK(running.contested_among(two).empty());
        running.round_end(two, {}, {});
        CHECK(running.contested_among(two).size() == 2);
        // Exit 1: FINAL-in lifts the marks on its own outpoints and no others, and a set with a
        // FINAL-in member isn't marked again.
        std::vector<o::Body> newly{bridge};
        merging.round_end(both, newly, {bridge.key});
        CHECK(!merging.marked(confirmed(70)) && !merging.marked(confirmed(77)));
        CHECK(!merging.contested(m1));
        k::MarkStore partial(1);
        const auto wide = body(84, {confirmed(84), confirmed(85)}), one = body(85, {confirmed(84)}), other = body(86, {confirmed(85)});
        const std::vector<o::Body> trio{one, other, wide};
        partial.round_end(trio, {}, {});
        CHECK(partial.contested_among(trio).size() == 3);
        partial.lift(one);
        CHECK(!partial.marked(confirmed(84)) && partial.marked(confirmed(85)) && partial.contested(other) && partial.contested(wide) && !partial.contested(one));
        // Denial: bit by outpoint, with or without a tracked spender, never on a live FINAL-in's.
        k::MarkStore denied(30);
        const std::vector<o::Outpoint> list{confirmed(70), confirmed(77)};
        const std::vector<o::Body> final_in_far{far};
        denied.deny(list, {}, final_in_far);
        CHECK(denied.denial_bit(confirmed(70)) && !denied.bound_bit(confirmed(70)) && !denied.marked(confirmed(77)));
        CHECK(denied.contested(m1));
        // Exit 2: a later admission giving two tracked spenders lifts a denial bit, not a bound bit,
        // and the clock starts there.
        const std::vector<o::Body> m1_alone{m1};
        denied.admitted(m1, m1_alone);
        CHECK(denied.denial_bit(confirmed(70)));
        denied.admitted(m2, two);
        CHECK(!denied.marked(confirmed(70)));
        k::MarkStore bound_stays(1);
        bound_stays.round_end(two, {}, {});
        const std::vector<o::Body> with_third{m1, m2, m3};
        bound_stays.admitted(m3, with_third);
        CHECK(bound_stays.bound_bit(confirmed(70)));
        // §7.3: two tracked spenders set no denial bit. One does.
        const std::vector<o::Outpoint> shared70{confirmed(70)};
        k::MarkStore two_spenders(30);
        two_spenders.deny(shared70, two, {});
        CHECK(!two_spenders.marked(confirmed(70)));
        // §8.5, v5.9: rounds and a time since the clock first started, read at round end. Zero is off.
        {
            k::MarkStore timed(3, UINT64_MAX, 2000000);
            timed.advance_time(1000);
            timed.observe(two);
            for (int i = 0; i < 10; ++i) {
                timed.advance_time(1000 + 100000 * static_cast<u64>(i));
                timed.round_end(two, {}, {});
                CHECK(!timed.marked(confirmed(70)));
            }
            // Time alone fires nothing: it takes a round end.
            timed.advance_time(2001000);
            CHECK(!timed.marked(confirmed(70)));
            timed.round_end(two, {}, {});
            CHECK(timed.bound_bit(confirmed(70)) && timed.contested(m1));
            // Time passes first, and rounds finish later: the third round end fires.
            k::MarkStore rounds_last(3, UINT64_MAX, 2000000);
            rounds_last.observe(two);
            rounds_last.advance_time(5000000);
            rounds_last.round_end(two, {}, {});
            rounds_last.round_end(two, {}, {});
            CHECK(!rounds_last.marked(confirmed(70)));
            rounds_last.round_end(two, {}, {});
            CHECK(rounds_last.bound_bit(confirmed(70)));
            // One spender left: the same time, on its own clock.
            k::MarkStore lone_timed(1, UINT64_MAX, 2000000);
            lone_timed.observe(two);
            const std::vector<o::Body> m1_alone{m1};
            lone_timed.round_end(m1_alone, {}, {});
            CHECK(!lone_timed.marked(confirmed(70)));
            lone_timed.advance_time(2000000);
            lone_timed.round_end(m1_alone, {}, {});
            CHECK(lone_timed.bound_bit(confirmed(70)));
            // A denial bit sets at the outcome, whatever the time.
            k::MarkStore denied(1, UINT64_MAX, 2000000);
            denied.deny(shared70, m1_alone, {});
            CHECK(denied.denial_bit(confirmed(70)));
            // A lift's restart gives the rounds back and leaves the time.
            k::MarkStore restart(2, UINT64_MAX, 2000000);
            restart.observe(two);
            restart.round_end(m1_alone, {}, {});
            restart.deny(shared70, m1_alone, {});
            restart.advance_time(9000000);
            restart.admitted(m2, two);
            CHECK(restart.restart_bit(confirmed(70)) && !restart.marked(confirmed(70)));
            restart.round_end(two, {}, {});
            CHECK(!restart.marked(confirmed(70)));
            restart.round_end(two, {}, {});
            CHECK(restart.bound_bit(confirmed(70)));
        }
        // §8.5: the bound fires at one spender, on a clock two spenders started.
        k::MarkStore one_left(3);
        one_left.observe(two);
        const std::vector<o::Body> m1_only{m1};
        one_left.round_end(m1_only, {}, {});
        one_left.round_end(m1_only, {}, {});
        CHECK(!one_left.marked(confirmed(70)));
        one_left.round_end(m1_only, {}, {});
        CHECK(one_left.bound_bit(confirmed(70)) && one_left.contested(m1));
        // A FINAL-in spender at one left stops it, and a denial bit takes no bound bit.
        k::MarkStore final_left(1);
        final_left.observe(two);
        final_left.round_end(m1_only, {}, std::set<o::Key>{m1.key});
        CHECK(!final_left.marked(confirmed(70)));
        k::MarkStore no_bound(1);
        no_bound.observe(two);
        no_bound.deny(shared70, m1_only, {});
        no_bound.round_end(m1_only, {}, {});
        CHECK(no_bound.denial_bit(confirmed(70)) && !no_bound.bound_bit(confirmed(70)));
        // Case B: a lift with no running clock starts one, and the restart stays unused.
        k::MarkStore case_b(30);
        case_b.deny(shared70, m1_only, {});
        for (int i = 0; i < 40; ++i) case_b.round_end(m1_only, {}, {});
        CHECK(case_b.denial_bit(confirmed(70)));
        case_b.admitted(m2, two);
        CHECK(!case_b.marked(confirmed(70)) && !case_b.restart_bit(confirmed(70)));
        for (int i = 0; i < 29; ++i) case_b.round_end(two, {}, {});
        CHECK(!case_b.marked(confirmed(70)));
        case_b.round_end(two, {}, {});
        CHECK(case_b.bound_bit(confirmed(70)));
        // Case C: one displaced, then denied. The first lift restarts, and a later one doesn't. So
        // the pair is in W for at most 30 rounds on each side of the restart, and the bound follows.
        k::MarkStore case_c(30);
        case_c.observe(two);
        for (int i = 0; i < 29; ++i) case_c.round_end(two, {}, {});
        case_c.deny(shared70, m1_only, {});
        CHECK(case_c.denial_bit(confirmed(70)));
        case_c.admitted(m2, two);
        CHECK(!case_c.marked(confirmed(70)) && case_c.restart_bit(confirmed(70)));
        for (int i = 0; i < 29; ++i) case_c.round_end(two, {}, {});
        CHECK(!case_c.marked(confirmed(70)));
        case_c.deny(shared70, m1_only, {});
        for (int i = 0; i < 5; ++i) case_c.round_end(m1_only, {}, {});
        case_c.admitted(m2, two);
        CHECK(!case_c.marked(confirmed(70)));
        case_c.round_end(two, {}, {});
        CHECK(case_c.bound_bit(confirmed(70)));
        // Case A: two spenders at the refusal, so no lift and no restart. The clock runs to the bound.
        k::MarkStore case_a(2);
        case_a.observe(two);
        case_a.deny(shared70, two, {});
        case_a.round_end(two, {}, {});
        case_a.round_end(two, {}, {});
        CHECK(case_a.bound_bit(confirmed(70)) && !case_a.restart_bit(confirmed(70)));
        // Both arrival orders end the same: bit set, then the admission lifts it; or tracked first and no bit.
        k::MarkStore order_one(30), order_two(30);
        order_one.deny(shared70, m1_only, {});
        order_one.admitted(m2, two);
        order_two.observe(two);
        order_two.deny(shared70, two, {});
        CHECK(!order_one.marked(confirmed(70)) && !order_two.marked(confirmed(70)));
        // §8.5 at the limit: a set with an unrecorded shared outpoint is contested with no record,
        // until FINAL-in of a member, and a spender leaving returns the other to W.
        k::MarkStore packed(30, 1);
        const std::vector<o::Outpoint> elsewhere{confirmed(77)};
        packed.deny(elsewhere, {}, {});
        CHECK((packed.contested_with_no_record(two, {}) == std::set<o::Key>{m1.key, m2.key}));
        CHECK(packed.contested_with_no_record(two, {m1.key}).empty());
        CHECK(packed.contested_with_no_record(m1_only, {}).empty());
        CHECK(k::MarkStore(30, 10).contested_with_no_record(two, {}).empty());
        // §12's record limit: a new mark isn't recorded, and is counted. Reset clears everything.
        k::MarkStore full(30, 1);
        full.deny(list, {}, {});
        CHECK(full.marked(confirmed(70)) && !full.marked(confirmed(77)) && full.dropped() == 1);
        full.reset();
        CHECK(!full.marked(confirmed(70)));
        // §8.5 buckets: lower key contributes, or the adopted body. The other stays active.
        auto b1 = body(80, {confirmed(80)}), b2 = body(81, {confirmed(81)});
        b2.id = b1.id;
        const std::vector<k::Active> bucket{{b1, true}, {b2, true}};
        auto plain = k::evaluate(bucket, {});
        const auto lower = std::min(b1.key, b2.key), higher = std::max(b1.key, b2.key);
        CHECK((plain.working == std::set<o::Key>{lower}));
        CHECK((plain.not_contributing == std::set<o::Key>{higher}));
        k::Context adopted;
        adopted.adopted[b1.id] = higher;
        CHECK((k::evaluate(bucket, {}, {}, 16, adopted).working == std::set<o::Key>{higher}));
        // §3.1: a child's parent is met by TxId, by whichever variant is kept.
        o::Body v1 = body(82, {confirmed(82)}), v2 = v1;
        v2.key.hash = fill(0x77);
        v2.id = 9999;
        const auto child = body(83, {confirmed(83), output_of(v1)});
        const std::vector<k::Active> variants{{v1, false, k::Final::none, 0, 3}, {v2, true, k::Final::none, 3, 0}, {child, true}};
        const auto q7 = k::evaluate(variants, {});
        CHECK(q7.working.contains(child.key) && q7.working.contains(v2.key) && !q7.working.contains(v1.key));
        const auto q7_iter = k::evaluate(variants, {}, {}, 0);
        CHECK(q7_iter.working == q7.working);
        // A variant frozen meets it too.
        const std::vector<o::Body> frozen_v{v2};
        const std::vector<k::Active> just_child{{child, true}};
        CHECK(k::evaluate(just_child, frozen_v, std::vector<o::Body>{v1}).working.contains(child.key));
    }
    const auto p = body(1, {confirmed(1)}), c1 = body(2, {output_of(p)}), c2 = body(3, {output_of(c1)});
    // Chain with its head OUT: closure removes both children.
    std::vector<k::Active> chain{{p, false}, {c1, true}, {c2, true}};
    auto result = k::evaluate(chain, {});
    CHECK(result.working.empty());
    CHECK(result.blocked_by_dependency.size() == 2);
    // Head IN: all three.
    chain[0].stored_in = true;
    result = k::evaluate(chain, {});
    CHECK(result.working.size() == 3);
    // Head frozen: both children in.
    const std::vector<o::Body> frozen{p};
    std::vector<k::Active> rest{{c1, true}, {c2, true}};
    CHECK(k::evaluate(rest, frozen).working.size() == 2);
    // A parent open is outside: the child is blocked.
    rest = {{c1, true}};
    const std::vector<o::Body> open{p};
    result = k::evaluate(rest, {}, open);
    CHECK(result.working.empty() && result.blocked_by_dependency.size() == 1);
    // Conflict tiebreaks: FINAL-in first.
    const auto x = body(4, {confirmed(4)}), y = body(5, {confirmed(4)});
    std::vector<k::Active> pair{{x, true, k::Final::none, 9, 0}, {y, true, k::Final::in, 0, 0}};
    result = k::evaluate(pair, {});
    CHECK(result.working.size() == 1 && result.working.contains(y.key));
    // Larger difference next.
    pair = {{x, true, k::Final::none, 1, 0}, {y, true, k::Final::none, 3, 0}};
    result = k::evaluate(pair, {});
    CHECK(result.working.contains(y.key) && result.blocked_by_conflict.contains(x.key));
    // Lower key last.
    pair = {{x, true, k::Final::none, 1, 0}, {y, true, k::Final::none, 1, 0}};
    result = k::evaluate(pair, {});
    CHECK(result.working.contains(std::min(x.key, y.key)));
    // Double FINAL-in: keep neither, emit once.
    pair = {{x, true, k::Final::in}, {y, true, k::Final::in}};
    result = k::evaluate(pair, {});
    CHECK(result.working.empty() && result.double_final_in.size() == 1);
    // §8.5, v5.8: a body conflicting any live FINAL-in body is out, kept or not. Chain x-y-z, then w on z.
    const auto chain_x = body(0x58, {confirmed(0x58)}), chain_y = body(0x59, {confirmed(0x58), confirmed(0x59)}), chain_z = body(0x5a, {confirmed(0x59), confirmed(0x5a)}), chain_w = body(0x5b, {confirmed(0x5a)});
    for (const bool stored_in : {true, false}) {
        std::vector<k::Active> third{{chain_x, true, k::Final::in}, {chain_y, true, k::Final::in}, {chain_z, stored_in, k::Final::none, 8, 0}};
        result = k::evaluate(third, {});
        CHECK(result.working.empty() && result.double_final_in.size() == 1 && result.blocked_by_conflict.contains(chain_z.key));
    }
    // A contested third member keeps its exception: not blocked, and it can still make another pair.
    {
        std::vector<k::Active> third{{chain_x, true, k::Final::in}, {chain_y, true, k::Final::in}, {chain_z, true, k::Final::none, 8, 0, true}};
        result = k::evaluate(third, {});
        CHECK(result.working.empty() && result.contested.contains(chain_z.key) && !result.blocked_by_conflict.contains(chain_z.key));
        third = {{chain_x, true, k::Final::in}, {chain_y, true, k::Final::in}, {chain_z, true, k::Final::in}};
        result = k::evaluate(third, {});
        CHECK(result.working.empty() && result.double_final_in.size() == 2);
        third.push_back({chain_w, true, k::Final::in});
        result = k::evaluate(third, {});
        CHECK(result.working.empty() && result.double_final_in.size() == 3);
        // Both ends FINAL-in and the middle not: both kept, and the middle is out.
        third = {{chain_x, true, k::Final::in}, {chain_y, true, k::Final::none, 8, 0}, {chain_z, true, k::Final::in}};
        result = k::evaluate(third, {});
        CHECK(result.working.size() == 2 && result.double_final_in.empty() && result.blocked_by_conflict.contains(chain_y.key));
    }
    // Conflict with the prefix blocks a FINAL-in.
    const std::vector<o::Body> frozen_x{x};
    std::vector<k::Active> loser{{y, true, k::Final::in}};
    CHECK(k::evaluate(loser, frozen_x).working.empty());
    // Removal by conflict does not restore a body that lost to it, once that winner leaves
    // through the closure ("after the conflict step").
    const auto q = body(6, {confirmed(6)}), winner = body(7, {confirmed(7), output_of(q)}), loser_w = body(8, {confirmed(7)});
    std::vector<k::Active> no_restore{{q, false}, {winner, true, k::Final::none, 5, 0}, {loser_w, true, k::Final::none, 1, 0}};
    result = k::evaluate(no_restore, {});
    CHECK(result.working.empty());
    CHECK(result.blocked_by_conflict.contains(loser_w.key) && result.blocked_by_dependency.contains(winner.key));
    // §8.5, v5.8: the same with the winner FINAL-in, and a rival that outvotes it.
    no_restore = {{q, false}, {winner, true, k::Final::in, 8, 0}, {loser_w, true, k::Final::none, 8, 0}};
    result = k::evaluate(no_restore, {});
    CHECK(result.working.empty() && result.blocked_by_conflict.contains(loser_w.key) && result.blocked_by_dependency.contains(winner.key));
    // Enumeration and iteration agree over random instances.
    std::mt19937_64 rng(11);
    for (int trial = 0; trial < 3000; ++trial) {
        std::vector<k::Active> active;
        const int n = 1 + static_cast<int>(rng() % 10);
        for (int i = 0; i < n; ++i) {
            std::vector<o::Outpoint> inputs{confirmed(static_cast<u32>(rng() % 12))};
            for (int parents = 0; parents < 2 && i > 0; ++parents) {
                if (rng() % 3 == 0) inputs.push_back(output_of(active[rng() % active.size()].body));
            }
            std::sort(inputs.begin(), inputs.end());
            inputs.erase(std::unique(inputs.begin(), inputs.end()), inputs.end());
            k::Active a{body(static_cast<u64>(i + 20), inputs), rng() % 4 != 0, rng() % 5 == 0 ? k::Final::in : k::Final::none, rng() % 4, rng() % 4};
            active.push_back(a);
        }
        const auto brute = k::evaluate(active, {}, {}, 16);
        const auto iterative = k::evaluate(active, {}, {}, 0);
        CHECK(brute.working == iterative.working);
        CHECK(brute.blocked_by_dependency == iterative.blocked_by_dependency);
    }
}

/** §8.5 over whole graphs: the brute-force and iterative closures agree, and W always satisfies
 * the rule's own invariants, for exhaustive small graphs and random ones. Also what each script
 * set reaches, since a node comparison is only as thorough as these scenarios are. */
void constraint_invariants(const o::scenario::Scenario &model) {
    namespace k = o::constraint;
    namespace sc = o::scenario;
    std::vector<k::Active> active;
    std::vector<o::Body> outside;
    for (const auto &entry : model.entries()) {
        if (entry.cls != sc::Class::active) {
            outside.push_back(entry.body);
            continue;
        }
        k::Active value;
        value.body = entry.body;
        value.stored_in = entry.item.stored_in;
        value.finality = entry.item.final_side == o::vote::Side::in ? k::Final::in : k::Final::none;
        value.count_in = entry.item.count_in;
        value.count_out = entry.item.count_out;
        active.push_back(std::move(value));
    }
    k::Context context;
    for (const auto &entry : model.entries()) {
        if (entry.cls == sc::Class::retired) context.retired.insert(entry.body.key);
    }
    const auto iterative = k::evaluate(active, {}, outside, 0, context);
    const auto &result = model.result();
    CHECK(iterative.working == result.working);
    CHECK(iterative.blocked_by_conflict == result.blocked_by_conflict);
    CHECK(iterative.blocked_by_dependency == result.blocked_by_dependency);
    for (const auto &a : model.entries()) {
        if (!result.working.contains(a.body.key)) continue;
        CHECK(a.cls == sc::Class::active);
        CHECK(a.item.stored_in || result.preferred_stored_out.contains(a.body.key));
        for (const auto &b : model.entries()) {
            if (a.body.key != b.body.key && result.working.contains(b.body.key)) CHECK(!o::directly_conflict(a.body, b.body));
            // Dependency closed, with no prefix in these scenarios.
            if (o::spends(a.body, b.body)) CHECK(result.working.contains(b.body.key));
        }
    }
    for (const auto &a : model.entries()) {
        // A blocked item never holds an IN run or an IN FINAL it gained while blocked.
        const bool blocked = result.blocked_by_conflict.contains(a.body.key) || result.blocked_by_dependency.contains(a.body.key);
        if (blocked && a.item.final_side == o::vote::Side::none) CHECK(a.item.run_side != o::vote::Side::in || a.item.run_length == 0);
        CHECK(!(result.blocked_by_conflict.contains(a.body.key) && result.working.contains(a.body.key)));
        CHECK(!(result.blocked_by_dependency.contains(a.body.key) && result.working.contains(a.body.key)));
    }
}
void constraint_scenario_cases() {
    namespace k = o::constraint;
    namespace sc = o::scenario;
    namespace rt = o::run_table;
    // Greedy conflict order on a path a-b-c: the margin decides who is visited first, and what
    // that first body conflicts with loses even if a third body could have kept both ends.
    const auto a = body(901, {confirmed(901), confirmed(950)}), b = body(902, {confirmed(902), confirmed(950), confirmed(951)}),
               c = body(903, {confirmed(903), confirmed(951)});
    {   // b ahead: b alone survives.
        std::vector<k::Active> list{{a, true, k::Final::none, 1, 0}, {b, true, k::Final::none, 3, 0}, {c, true, k::Final::none, 1, 0}};
        const auto result = k::evaluate(list, {});
        CHECK((result.working == std::set<o::Key>{b.key}));
        CHECK((result.blocked_by_conflict == std::set<o::Key>{a.key, c.key}));
    }
    {   // a ahead of b ahead of c: a is kept, b loses to a, and c, with b gone, is kept.
        std::vector<k::Active> list{{a, true, k::Final::none, 3, 0}, {b, true, k::Final::none, 2, 0}, {c, true, k::Final::none, 1, 0}};
        const auto result = k::evaluate(list, {});
        CHECK((result.working == std::set<o::Key>{a.key, c.key}));
        CHECK((result.blocked_by_conflict == std::set<o::Key>{b.key}));
    }
    {   // FINAL-in beats any margin, and a negative margin ranks by value rather than as unsigned.
        std::vector<k::Active> list{{a, true, k::Final::in, 0, 2}, {b, true, k::Final::none, 9, 0}};
        CHECK((k::evaluate(list, {}).working == std::set<o::Key>{a.key}));
        std::vector<k::Active> signs{{a, true, k::Final::none, 0, 2}, {b, true, k::Final::none, 1, 2}};
        CHECK((k::evaluate(signs, {}).working == std::set<o::Key>{b.key}));
    }
    {   // A stored-OUT member behind the margin isn't kept and is blocked, and it blocks its child.
        const auto child = body(904, {confirmed(904), output_of(a)});
        std::vector<k::Active> list{{a, false}, {b, true, k::Final::none, 1, 0}, {child, true}};
        const auto result = k::evaluate(list, {});
        CHECK((result.working == std::set<o::Key>{b.key}));
        CHECK((result.blocked_by_dependency == std::set<o::Key>{child.key}));
        CHECK((result.blocked_by_conflict == std::set<o::Key>{a.key}));
    }
    // Whole scenarios.
    rt::KEntry table;
    CHECK(rt::build_k(8, {1, 5}, {1, 1000000000}, table) == rt::Build::ok);
    o::vote::RunLaw law;
    law.a = table.a;
    law.score = [&](u32 y) { return static_cast<u64>(table.e[y - table.a]); };
    law.qualifies = [&](u64 r, u64 sum) { return table.item.qualifies(r, sum); };
    law.run_max = table.item.run_max;
    const auto everyone = [](const std::vector<o::Body> &bodies) {
        std::map<u64, u32> support;
        for (const auto &value : bodies) support[value.id] = 8;
        return support;
    };
    const auto exhaustive = [&](u32 n, bool deps, std::span<const sc::Target> targets) {
        sc::Coverage total;
        u64 seed = 0;
        std::vector<sc::Target> chosen(n);
        for (const auto &graph : sc::small_graphs(n, deps)) {
            ++seed;
            const auto bodies = sc::materialize(graph, seed, 1, 2);
            u64 combinations = 1;
            for (u32 i = 0; i < n; ++i) combinations *= targets.size();
            for (u64 index = 0; index < combinations; ++index) {
                u64 digits = index;
                for (u32 i = 0; i < n; ++i, digits /= targets.size()) chosen[i] = targets[digits % targets.size()];
                sc::Scenario model(8, law, bodies);
                bool going = model.round(model.settled(everyone(bodies)));
                for (u32 round = 0; going && round < sc::TARGET_ROUNDS; ++round) {
                    std::map<u64, u32> support;
                    support[bodies[0].id] = 8;
                    for (u32 i = 0; i < n; ++i) support[bodies[i + 1].id] = sc::support_for(chosen[i], round);
                    going = model.round(model.settled(std::move(support)));
                    constraint_invariants(model);
                }
                total.add(model.coverage());
            }
        }
        return total;
    };
    const auto conflict = exhaustive(3, false, sc::ALL_TARGETS_WITH_LATE);
    CHECK(conflict.won_by_final > 0);
    CHECK(conflict.won_by_margin > 0);
    CHECK(conflict.won_by_key > 0);
    // Under §8.5 a blocked member can't gain IN confidence, so votes alone never reach a double
    // FINAL-in here. A live case reaches it by a Pending FINAL-in's admission (T27).
    CHECK(conflict.final_in > 0);
    CHECK(conflict.final_out > 0);
    CHECK(conflict.unblocked > 0);
    CHECK(conflict.in_run_cleared > 0);
    CHECK(conflict.active_out_at_cut > 0);
    CHECK(conflict.preferred_stored_out > 0);
    const auto mixed = exhaustive(3, true, sc::ALL_TARGETS);
    CHECK(mixed.dependency_blocked > 0);
    CHECK(mixed.row_two > 0);
    CHECK(mixed.deferred_at_cut > 0);
    CHECK(mixed.stopped == 0); // settled() kept each script to what the text states.
    // Four bodies, all 4096 graphs, with the three targets that keep every body active.
    const std::array<sc::Target, 3> lively{sc::Target::in_strong, sc::Target::in_weak, sc::Target::out};
    const auto four = exhaustive(4, true, lively);
    CHECK(four.won_by_margin > 0);
    CHECK(four.won_by_key > 0);
    CHECK(four.dependency_blocked > 0);
    // Random graphs, above and below the brute-force limit.
    o::SplitMix64 rng{2026110};
    sc::Coverage random;
    for (u32 i = 0; i < 400; ++i) {
        const u32 n = i < 360 ? 4 + static_cast<u32>(rng.bounded(9)) : 16 + static_cast<u32>(rng.bounded(25));
        const auto graph = sc::random_graph(rng, n, i % 2 ? 150000 : 0, 150000);
        const auto bodies = sc::materialize(graph, 5000 + i, 1, 2);
        std::vector<sc::Target> mode(bodies.size());
        for (auto &value : mode) value = sc::ALL_TARGETS[rng.bounded(sc::ALL_TARGETS.size())];
        sc::Scenario model(8, law, bodies);
        bool going = model.round(model.settled(everyone(bodies)));
        for (u32 round = 0; going && round < 24; ++round) {
            going = model.round(model.settled(sc::random_support(rng, bodies, mode, 8)));
            constraint_invariants(model);
        }
        random.add(model.coverage());
    }
    CHECK(random.stopped == 0);
    CHECK(random.won_by_key > 0);
    CHECK(random.dependency_blocked > 0);
}

void capture_cases() {
    namespace c = o::capture;
    namespace w = o::wire;
    const c::IdSet a{10, 20, 30, 40};
    const u64 wanted[] = {20}, missing[] = {5, 35};
    const auto b = c::basis(a, wanted, missing);
    CHECK((b == std::vector<u64>{5, 10, 30, 35, 40}));
    CHECK(c::diff_lists_consistent(a, wanted, missing, 5));
    CHECK(!c::diff_lists_consistent(a, wanted, missing, 4));
    const u64 stray[] = {99};
    CHECK(!c::diff_lists_consistent(a, stray, missing, 5));
    const u64 present[] = {10};
    CHECK(!c::diff_lists_consistent(a, wanted, present, 4));
    // Each encoding round trips, and the hand byte shapes hold.
    const u64 ex[] = {10, 35};
    const auto raw = c::encode_exclusions(w::RAW, b, ex);
    CHECK(raw.size() == 16);
    const auto bitmap = c::encode_exclusions(w::BITMAP, b, ex);
    CHECK(bitmap == o::Bytes{0b01010});
    const auto rank = c::encode_exclusions(w::RANK, b, ex);
    CHECK((rank == o::Bytes{1, 1}));
    for (const auto &[enc, payload] : std::vector<std::pair<u8, o::Bytes>>{{w::RAW, raw}, {w::BITMAP, bitmap}, {w::RANK, rank}}) {
        const auto out = c::decode_exclusions(enc, 2, payload, b);
        CHECK(out && (*out == std::vector<u64>{10, 35}));
    }
    // Shortest, ties to lowest: one byte bitmap ties one byte rank for a single exclusion.
    const u64 single[] = {10};
    CHECK(c::choose_encoding(b, single) == w::BITMAP);
    CHECK(c::choose_encoding(b, {}) == w::RAW);
    std::vector<u64> large;
    for (u64 i = 1; i <= 2000; ++i) large.push_back(i);
    const u64 two[] = {1, 2000};
    CHECK(c::encode_exclusions(w::RANK, large, two).size() == 4);
    CHECK(c::choose_encoding(large, two) == w::RANK);
    // Hostile decodes.
    CHECK(!c::decode_exclusions(w::RAW, 1, c::encode_exclusions(w::RAW, b, stray), b));
    CHECK(!c::decode_exclusions(w::BITMAP, 2, bitmap, std::span<const u64>(b.data(), 3)));
    CHECK(!c::decode_exclusions(w::BITMAP, 1, bitmap, b));
    CHECK(!c::decode_exclusions(w::RANK, 3, rank, b));
    CHECK(!c::decode_exclusions(w::RANK, 1, rank, b));
    const o::Bytes outside{9};
    CHECK(!c::decode_exclusions(w::RANK, 1, outside, b));
    const o::Bytes noncanonical{0xfd, 1, 0};
    CHECK(!c::decode_exclusions(w::RANK, 1, noncanonical, b));
    o::Bytes wrap{1, 0xff};
    for (int i = 0; i < 8; ++i) wrap.push_back(0xff);
    CHECK(!c::decode_exclusions(w::RANK, 2, wrap, b));
    // The residual invariant under Ref changes, against a fresh recomputation.
    const c::IdSet peer{7, 11, 13, 19, 23}, ref{7, 11, 29};
    const auto raw_cells = snowstorm_oracle::encode(peer, 0, 64);
    c::ResidualModel model(raw_cells, ref);
    CHECK(model.invariant_holds());
    model.reference_add(13);
    CHECK(model.invariant_holds());
    model.reference_remove(29);
    CHECK(model.invariant_holds());
    model.reference_add(13); // Not a net change.
    CHECK(model.invariant_holds());
    // The peel recovers a full difference, with signs, and a stall is reported.
    std::vector<u64> indices(64);
    for (u64 i = 0; i < 64; ++i) indices[i] = i;
    std::vector<w::Cell> residual;
    const auto encoded = snowstorm_oracle::encode(ref, 0, 64);
    for (std::size_t i = 0; i < 64; ++i) residual.push_back(snowstorm_oracle::subtract(raw_cells[i], encoded[i]));
    const auto outcome = c::peel(residual, indices, ref);
    CHECK(outcome.complete.has_value());
    if (outcome.complete) {
        CHECK((outcome.complete->positive == c::IdSet{13, 19, 23}));
        CHECK((outcome.complete->negative == c::IdSet{29}));
    }
    // A pair sits only in cells with both items; check the pair path alone on two items.
    const c::IdSet pair{1000000007, 1000000009};
    const auto pair_cells = snowstorm_oracle::encode(pair, 0, 1);
    const u64 zero_index[] = {0};
    const auto pair_outcome = c::peel(pair_cells, zero_index, {});
    CHECK(pair_outcome.complete.has_value() && pair_outcome.complete->positive == pair);
    // Too few cells stall: two cells of ten items.
    c::IdSet many;
    for (u64 i = 1; i <= 10; ++i) many.insert(i * 7919);
    const auto few = snowstorm_oracle::encode(many, 0, 2);
    const u64 two_indices[] = {0, 1};
    CHECK(!c::peel(few, two_indices, {}).complete.has_value());
}

void vote_cases() {
    namespace v = o::vote;
    v::Captured cap{{1, 2, 3}, {1, 2}, {9}};
    auto votes = v::votes_for_match(cap);
    CHECK(votes.at(1) == v::Vote::yes && votes.at(3) == v::Vote::no && votes.at(9) == v::Vote::no);
    // DIFF: wanted drops 2; missing adds 9 and 8; 1 is excluded.
    const u64 wanted[] = {2}, missing[] = {8, 9}, ex[] = {1};
    votes = v::votes_for_diff(cap, wanted, missing, ex);
    CHECK(votes.at(1) == v::Vote::no && votes.at(2) == v::Vote::no && votes.at(3) == v::Vote::yes && votes.at(9) == v::Vote::yes);
    CHECK(!votes.contains(8));
    // Full reply: Ref is {1,2,3,9}. Peer holds {1,3,7}; size mismatch is terminal.
    CHECK(!v::votes_for_full_reply(cap, {1, 2, 3, 9}, {7}, {2, 9}, {}, 2));
    auto full = v::votes_for_full_reply(cap, {1, 2, 3, 9}, {7}, {2, 9}, {}, 3);
    CHECK(full && full->at(1) == v::Vote::yes && full->at(2) == v::Vote::no && full->at(9) == v::Vote::no);
    // An exclusion outside Ŝ is terminal.
    const u64 stray[] = {55};
    CHECK(!v::votes_for_full_reply(cap, {1, 2, 3, 9}, {7}, {2, 9}, stray, 3));
    // Partial: abstain on what is not decoded.
    const u64 ex3[] = {3};
    votes = v::votes_for_partial_reply(cap, {9}, {2}, ex3);
    CHECK(votes.at(9) == v::Vote::yes && votes.at(2) == v::Vote::no && votes.at(3) == v::Vote::no && votes.at(1) == v::Vote::abstain);
    // §§8.2,8.3: the table of §8.2, from the formula. a comes from §8.3's check values.
    const auto thresholds_are = [](u32 k, u32 a, u32 t_in, u32 t_out, u32 gate) {
        const auto t = v::thresholds(k, a);
        return t.t_in == t_in && t.t_out == t_out && t.gate == gate;
    };
    CHECK(thresholds_are(3, 3, 3, 2, 3));
    CHECK(thresholds_are(8, 6, 6, 5, 7));
    CHECK(thresholds_are(16, 11, 12, 9, 14));
    CHECK(thresholds_are(32, 20, 21, 17, 27));
    CHECK(thresholds_are(37, 23, 24, 19, 31));
    CHECK(thresholds_are(64, 39, 40, 33, 54));
    // §8.2 outside a conflict set. K=8: a=6, t_in=6, t_out=5, gate 7.
    v::RunLaw law{6, [](u32 y) { return u64{y} * 4; }, [](u64 r, u64) { return r >= 3; }, 42};
    v::ItemState item;
    item.stored_in = true;
    item.round(8, 4, 1, law); // Under a votes: ignored.
    CHECK(item.count_in == 0 && item.count_out == 0 && item.stored_in);
    item.round(8, 5, 1, law); // At a, below t_in: counts OUT, and equal counters move on one.
    CHECK(item.count_out == 1 && item.count_in == 0 && !item.stored_in);
    item.round(8, 4, 2, law); // Stored OUT, below t_out: OUT again.
    CHECK(item.count_out == 2 && !item.stored_in);
    item.round(8, 5, 1, law); // Stored OUT, at t_out: IN. Still behind.
    CHECK(item.count_in == 1 && item.count_out == 2 && !item.stored_in);
    item.round(8, 5, 1, law); // A tie keeps the value.
    CHECK(item.count_in == 2 && item.count_out == 2 && !item.stored_in);
    item.round(8, 5, 1, law);
    CHECK(item.count_in == 3 && item.stored_in);
    // Cap 2: a full lead takes 3 failing rounds to lose, and the smaller counter is what rises.
    // §8.2's plurality floor, and y=n moves nothing at any floor.
    const v::RoundContext in_a_set{true, false};
    const auto after_one = [&](u32 k, u32 yes, u32 no, u32 a, v::RoundContext context) {
        v::ItemState item;
        item.update_counters(k, yes, no, a, context);
        return std::pair{item.count_in, item.count_out};
    };
    using Counts = std::pair<u64, u64>;
    CHECK((after_one(37, 15, 14, 23, in_a_set) == Counts{0, 0})); // 29, under K-floor(K/5)=30.
    CHECK((after_one(37, 16, 14, 23, in_a_set) == Counts{1, 0}));
    CHECK((after_one(37, 14, 16, 23, in_a_set) == Counts{0, 1}));
    CHECK((after_one(37, 15, 15, 23, in_a_set) == Counts{0, 0}));
    CHECK((after_one(37, 18, 18, 23, in_a_set) == Counts{0, 0}));
    CHECK((after_one(37, 19, 2, 23, in_a_set) == Counts{1, 0})); // A majority doesn't read the floor.
    CHECK((after_one(8, 4, 3, 6, in_a_set) == Counts{1, 0}));    // 7, at K-floor(K/5)=7.
    CHECK((after_one(8, 3, 3, 6, in_a_set) == Counts{0, 0}));
    v::RoundContext low = in_a_set;
    low.plurality_floor = 10; // Raised to a.
    CHECK((after_one(37, 12, 10, 23, low) == Counts{0, 0}));
    CHECK((after_one(37, 12, 11, 23, low) == Counts{1, 0}));
    v::RoundContext off = in_a_set;
    off.plurality_floor = 38; // Above K.
    CHECK((after_one(37, 18, 17, 23, off) == Counts{0, 0}));
    CHECK((after_one(37, 12, 11, 23, {}) == Counts{0, 1})); // Outside a set, hysteresis alone.
    v::ItemState capped;
    capped.stored_in = true;
    for (int i = 0; i < 5; ++i) capped.update_counters(8, 7, 1, 6);
    CHECK(capped.count_in == 5 && capped.count_out == 3);
    capped.update_counters(8, 5, 3, 6);
    CHECK(capped.stored_in);
    capped.update_counters(8, 5, 3, 6);
    CHECK(capped.stored_in && capped.count_in == capped.count_out); // A tie keeps IN.
    capped.update_counters(8, 5, 3, 6);
    CHECK(!capped.stored_in);
    // §8.2 in a conflict set: a strict majority of K, nothing else, cap 8.
    const v::RoundContext in_set{true, false};
    v::ItemState contested_item;
    contested_item.stored_in = true;
    contested_item.update_counters(8, 4, 4, 6, in_set);
    CHECK(contested_item.count_in == 0 && contested_item.count_out == 0 && contested_item.stored_in);
    contested_item.update_counters(8, 5, 0, 6, in_set); // Below a, and it still counts.
    CHECK(contested_item.count_in == 1);
    for (int i = 0; i < 20; ++i) contested_item.update_counters(8, 0, 5, 6, in_set);
    CHECK(contested_item.count_out == 20 && contested_item.count_in == 12 && !contested_item.stored_in);
    // A difference above a new cap is clamped at the next update (§8.2).
    v::ItemState joined;
    joined.count_in = 9;
    joined.stored_in = true;
    joined.update_counters(8, 0, 5, 6, in_set);
    CHECK(joined.count_in == 9 && joined.count_out == 1);
    joined.count_in = 20;
    joined.count_out = 0;
    joined.update_counters(8, 7, 1, 6);
    CHECK(joined.count_in == 21 && joined.count_out == 19);
    // §8.2 D19: the coin skips only where neither side reached a, and leaves runs to §8.3.
    const v::RoundContext coin{false, true};
    v::ItemState coined;
    coined.stored_in = true;
    coined.update_counters(8, 5, 1, 6, coin);
    CHECK(coined.count_in == 0 && coined.count_out == 0 && coined.stored_in);
    coined.update_counters(8, 6, 2, 6, coin); // y reached a, so it isn't skipped.
    CHECK(coined.count_in == 1 && coined.count_out == 0);
    coined.update_counters(8, 2, 6, 6, coin); // So did n.
    CHECK(coined.count_out == 1);
    // §8.3: the IN side's gate. y=6 reaches a but not the gate: a round without success.
    v::ItemState gated;
    gated.stored_in = true;
    gated.round(8, 7, 1, law);
    gated.round(8, 7, 1, law);
    CHECK(gated.run_side == v::Side::in && gated.run_length == 2 && gated.run_score == 56);
    gated.round(8, 6, 2, law);
    CHECK(gated.run_length == 0 && gated.run_side == v::Side::none);
    // OUT stays at a.
    gated.round(8, 2, 6, law);
    CHECK(gated.run_side == v::Side::out && gated.run_length == 1);
    gated.round(8, 7, 1, law);
    CHECK(gated.run_side == v::Side::in && gated.run_length == 1);
    // §8.4: FINAL-in sets stored IN with the counters kept, even with count_out larger.
    v::ItemState flipped;
    flipped.stored_in = true;
    for (int i = 0; i < 12; ++i) flipped.round(8, 0, 5, law, in_set);
    CHECK(flipped.count_out == 12 && flipped.count_in == 4 && !flipped.stored_in);
    for (int i = 0; i < 3; ++i) flipped.round(8, 8, 0, law, in_set);
    CHECK(flipped.final_side == v::Side::in && flipped.stored_in && flipped.count_in < flipped.count_out);
    const auto final_counters = flipped.count_in;
    flipped.round(8, 8, 0, law, in_set); // Immutable.
    CHECK(flipped.count_in == final_counters);
    // FINAL-out at a, and preference then stays as the counters left it.
    v::ItemState shed;
    shed.stored_in = true;
    for (int i = 0; i < 3; ++i) shed.round(8, 2, 6, law);
    CHECK(shed.final_side == v::Side::out && !shed.stored_in);
    // Clamp at R.
    v::RootRun root;
    v::RunLaw clamp{2, [](u32) { return u64{5}; }, [](u64, u64) { return false; }, 3};
    for (int i = 0; i < 10; ++i) root.round(2, clamp);
    CHECK(root.length == 3 && root.score == 15);
    root.round(1, clamp);
    CHECK(root.length == 0 && root.score == 0);
    // K latch.
    v::Latch latch{32};
    CHECK(!latch.at_round_start(40) && latch.k == 32);
    CHECK(!latch.at_round_start(32) && latch.k == 32); // D at K clears nothing.
    CHECK(latch.at_round_start(31) && latch.k == 31);  // Below K, K follows D at once.
    CHECK(latch.sampled() == 31);
    CHECK(!latch.at_round_start(31) && latch.k == 31);
    CHECK(!latch.at_round_start(40) && latch.k == 31); // Raised only by reset, so a flap clears once.
    CHECK(!latch.at_round_start(31) && latch.k == 31);
    CHECK(latch.at_round_start(24) && latch.k == 24);  // Once per value of K.
    CHECK(!latch.at_round_start(2) && latch.k == 24);  // D<3 opens no round.
    latch.reset();
    CHECK(!latch.at_round_start(40) && latch.k == 32);
    // §8.1 v5.28: a performed idle cut keeps runs, and the next round sets K to min(D,sample_size).
    CHECK(latch.at_round_start(20) && latch.k == 20);
    latch.idle_cut();
    CHECK(!latch.at_round_start(2) && latch.k == 20); // D<7 opens no round, so the relatch waits.
    CHECK(latch.at_round_start(40) && latch.k == 32);  // A raise clears nonterminal kept runs.
    CHECK(!latch.at_round_start(40) && latch.k == 32); // Only at the first round after the cut.
    latch.idle_cut();
    CHECK(!latch.at_round_start(32) && latch.k == 32); // The same K clears nothing.
    latch.idle_cut();
    CHECK(latch.at_round_start(25) && latch.k == 25);  // A lowering there clears too.
    latch.reset();
    latch.idle_cut();
    CHECK(!latch.at_round_start(40) && latch.k == 32); // Unset K: no run to clear.
    // §6.11's count: more than K-a.
    CHECK(!v::past_catchup_trigger(14, 37, 23) && v::past_catchup_trigger(15, 37, 23));
    // §6.9: catch-up spacing.
    CHECK(v::next_round_start(1000, 100, 1100, true, false, 5000) == 1100);
    CHECK(v::next_round_start(1000, 100, 1100, true, false, 5000, 1000) == 2000);
    CHECK(v::next_round_start(1000, 100, 1100, true, false, 5000, 10000) == 11000);
    // Durations.
    CHECK(v::normal_duration({10, 40, 20, 30}, 2, 4, 1000) == 80);
    CHECK(v::normal_duration({10, 40, 20, 30}, 4, 4, 100) == 100);
    CHECK(v::normal_duration({0, 0, 0}, 3, 4, 100) == 1);
    CHECK(v::normal_duration({INT64_MAX, INT64_MAX, INT64_MAX}, 3, 4, 100) == 100);
    // Grow exactly when no root success and matches+unanswered reaches threshold.
    CHECK(v::next_duration(100, 10, false, 3, 3, 6, 1000) == 200);
    CHECK(v::next_duration(100, 10, false, 3, 2, 6, 1000) == 50);
    CHECK(v::next_duration(100, 10, true, 6, 6, 6, 1000) == 50);
    CHECK(v::next_duration(800, 10, false, 6, 0, 6, 1000) == 1000);
    CHECK(v::next_duration(100, 70, false, 0, 0, 6, 1000) == 70);
    // Imputation: upper median of measured, else rtt.
    const auto imputed = v::impute({5, std::nullopt, 9, 7, std::nullopt}, {1, 2, 3, 4, 5});
    CHECK(imputed[1] == 7 && imputed[4] == 7);
    const auto rtts = v::impute({std::nullopt, std::nullopt}, {3, 8});
    CHECK(rtts[0] == 3 && rtts[1] == 8);
    // Next round start.
    CHECK(v::next_round_start(100, 50, 120, true, false, 1000) == 120);
    CHECK(v::next_round_start(100, 50, 120, false, false, 1000) == 150);
    CHECK(v::next_round_start(100, 50, 120, true, true, 1000) == 1100);
}

void set_class_cases() {
    namespace s = o::set_class;
    const auto a = body(1, {confirmed(1)}), b = body(2, {confirmed(2)}), c = body(3, {confirmed(3)});
    const auto d = body(4, {confirmed(4)}), e = body(5, {confirmed(5)});
    {
        // §7.3 v5 rows and §7.1 rows 2 and 4.
        s::Model n({});
        n.admit(a);
        n.tip(std::vector<o::Body>{a});
        CHECK(n.discover(c.id, 7).row == s::Row::eight);
        n.outcome(c.id, 7, s::Outcome::held_matched, c.key.hash);
        CHECK(n.records().at(c.id).state == s::RecordState::awaiting);
        // hold_limit: the record ends, backoff stops a refetch, and HoldSpaceAvailable clears it.
        CHECK(n.discover(d.id, 7).row == s::Row::eight);
        const std::vector<o::Outpoint> shared{d.inputs.front()};
        const auto limited = n.outcome(d.id, 7, s::Outcome::refused_hold_limit, d.key.hash, shared);
        CHECK(limited.record_ended && limited.entered_hold_backoff && !limited.punished);
        CHECK(n.marks().denial_bit(d.inputs.front()));
        CHECK(n.discover(d.id, 8).row == s::Row::four);
        n.hold_space_available();
        CHECK(n.discover(d.id, 8).row == s::Row::eight);
        // hold_limit on a FINAL-in record waits.
        n.final_in(d.id);
        CHECK(n.outcome(d.id, 8, s::Outcome::refused_hold_limit, d.key.hash, shared).entered_final_wait);
        // hold_budget: the same record and backoff, with no mark.
        {
            s::Model b1({});
            b1.tip(std::vector<o::Body>{a});
            CHECK(b1.discover(d.id, 7).row == s::Row::eight);
            const auto budget = b1.outcome(d.id, 7, s::Outcome::refused_hold_budget, d.key.hash);
            CHECK(budget.record_ended && budget.entered_hold_backoff && !budget.punished);
            CHECK(!b1.marks().marked(d.inputs.front()));
            CHECK(b1.discover(d.id, 8).row == s::Row::four);
            b1.hold_space_available();
            CHECK(b1.discover(d.id, 8).row == s::Row::eight);
            b1.final_in(d.id);
            CHECK(b1.outcome(d.id, 8, s::Outcome::refused_hold_budget, d.key.hash).entered_final_wait);
            CHECK(b1.final_wait_retry(d.id, 3).has_value());
        }
        // hold_budget with hold_scope donor: only that donor backs off, until HoldSpaceAvailable.
        {
            s::Model b2({});
            b2.tip(std::vector<o::Body>{a});
            CHECK(b2.discover(d.id, 7).row == s::Row::eight);
            const auto budget = b2.outcome(d.id, 7, s::Outcome::refused_hold_budget_donor, d.key.hash);
            CHECK(budget.record_ended && budget.entered_hold_backoff && !budget.punished);
            CHECK(!b2.marks().marked(d.inputs.front()));
            CHECK(b2.hold_backoff().empty() && b2.donor_backoff().size() == 1);
            CHECK(b2.discover(d.id, 7).row == s::Row::four);
            CHECK(b2.discover(d.id, 8).row == s::Row::eight);
            CHECK(b2.outcome(d.id, 8, s::Outcome::refused_hold_budget_donor, d.key.hash).record_ended);
            CHECK(b2.discover(d.id, 8).row == s::Row::four);
            b2.hold_space_available();
            CHECK(b2.donor_backoff().empty());
            CHECK(b2.discover(d.id, 7).row == s::Row::eight);
        }
        // frozen_conflict: the record ends and x is locally rejected, reported if FINAL-in.
        CHECK(n.discover(e.id, 7).row == s::Row::eight);
        n.final_in(e.id);
        const auto frozen_refusal = n.outcome(e.id, 7, s::Outcome::refused_frozen_conflict, e.key.hash);
        CHECK(frozen_refusal.record_ended && frozen_refusal.final_in_frozen_conflict && !frozen_refusal.punished);
        CHECK(n.local_rejected().contains(e.id));
        // Row 2 activates a contested body too: it stays effectively OUT, and W doesn't change.
        s::Model m({});
        m.tip(std::vector<o::Body>{a});
        m.admit(b);
        CHECK(m.discover(b.id, 7).row == s::Row::two);
        CHECK(*m.class_of(b.key) == s::Class::active && !m.items().at(b.id).stored_in);
        // Row 2's two columns with a mark, and a mark on an outpoint nothing spends yet.
        {
            const std::vector<o::Outpoint> first{a.inputs.front()};
            s::Model idle({});
            idle.tip(std::vector<o::Body>{});
            CHECK(idle.discover(a.id, 7).row == s::Row::eight); // A record, for a list to arrive on.
            idle.outcome(a.id, 7, s::Outcome::refused_hold_limit, a.key.hash, first);
            CHECK(idle.marks().marked(a.inputs.front()));
            idle.admit(a);
            CHECK(idle.contested(a.key) && *idle.class_of(a.key) == s::Class::open);
            // The body waits in U through a cut, since rule 3 still fails.
            CHECK(idle.idle());
            CHECK(idle.cut().selected == 0 && *idle.class_of(a.key) == s::Class::open);
            CHECK(!idle.cut_due());
            CHECK(idle.discover(a.id, 8).row == s::Row::two);
            CHECK(*idle.class_of(a.key) == s::Class::active && !idle.cut_due());
            CHECK(idle.working().empty());
            // A body with no mark in the same idle epoch stays in U, and makes a cut due.
            idle.admit(d);
            idle.cut();
            CHECK(*idle.class_of(d.key) == s::Class::active);
            // §8.5 v5.28: the active contested body keeps its class and item across that cut.
            CHECK(*idle.class_of(a.key) == s::Class::active && idle.items().contains(a.id));
            s::Model idle2({.auto_cut = true});
            idle2.tip(std::vector<o::Body>{});
            idle2.admit(d);
            CHECK(idle2.discover(d.id, 7).row == s::Row::two);
            CHECK(*idle2.class_of(d.key) == s::Class::open && idle2.cut_due());
            // Rollover, an idle cut and the return step keep a mark, and the tip clears it.
            s::Model rolled({});
            rolled.tip(std::vector<o::Body>{d});
            CHECK(rolled.discover(a.id, 7).row == s::Row::eight);
            rolled.outcome(a.id, 7, s::Outcome::refused_hold_limit, a.key.hash, first);
            rolled.freeze();
            CHECK(rolled.marks().marked(a.inputs.front()));
            rolled.tip(std::vector<o::Body>{d});
            CHECK(!rolled.marks().marked(a.inputs.front()));
            // Exit 1 through the item.
            s::Model lifted({});
            lifted.tip(std::vector<o::Body>{d});
            CHECK(lifted.discover(a.id, 7).row == s::Row::eight);
            lifted.outcome(a.id, 7, s::Outcome::refused_hold_limit, a.key.hash, first);
            lifted.admit(a);
            CHECK(lifted.discover(a.id, 8).row == s::Row::two);
            CHECK(!lifted.working().contains(a.key));
            lifted.final_in(a.id);
            CHECK(!lifted.marks().marked(a.inputs.front()) && lifted.working().contains(a.key));
        }
        // FINAL-in sets stored IN (§8.4).
        m.final_in(b.id);
        CHECK(m.items().at(b.id).stored_in && m.working().contains(b.key));
        // §5.4: a body failing only rule 1 is active OUT, voted on, and outside W.
        const auto x1 = body(95, {confirmed(95)}), x2 = body(96, {confirmed(95)});
        s::Model q({});
        q.tip(std::vector<o::Body>{x1, x2});
        CHECK(q.class_of(x1.key) == s::Class::active && q.class_of(x2.key) == s::Class::active);
        CHECK(q.working().size() == 1);
    }
    // §5.7 worked case, row by row, with E before C's admission.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a, b});
        CHECK(n.advertised() == (s::IdSet{a.id, b.id}) && n.working().size() == 2);
        CHECK(n.admit(d).entered_u && n.working().size() == 2);
        auto found = n.discover(c.id, 77);
        CHECK(found.row == s::Row::eight && found.fetch);
        CHECK(n.pending() == s::IdSet{c.id} && n.reference().contains(c.id));
        CHECK(n.admit(e).entered_u);
        n.outcome(c.id, 77, s::Outcome::admitted_matched, c.key.hash);
        CHECK(n.records().at(c.id).state == s::RecordState::awaiting);
        const auto admitted = n.admit(c);
        CHECK(admitted.activated && admitted.record_consumed);
        CHECK(n.advertised() == (s::IdSet{a.id, b.id, c.id}));
        CHECK(n.working().size() == 2);
        CHECK(n.open_set().size() == 2);
        // Majority moves C IN.
        n.item(c.id)->stored_in = true;
        CHECK(n.working().size() == 3);
        CHECK(n.open_set() == (std::set<o::Key>{d.key, e.key}));
    }
    // C reached the node ordinarily first: row 2 without a second admission.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a, b});
        n.admit(c);
        const auto found = n.discover(c.id, 77);
        CHECK(found.row == s::Row::two && !found.fetch);
        CHECK(n.advertised().contains(c.id) && n.working().size() == 2);
    }
    // If AB froze first, it is not rewritten; C goes dormant then reaches U.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a, b});
        n.discover(c.id, 77);
        const auto freeze = n.freeze();
        CHECK(freeze.batch.size() == 2 && n.epoch() == 2);
        // The record targeted epoch 1, so after the rollover it is dormant (§7.2); the return step
        // no longer rewrites it (v5.28).
        CHECK(n.pending().empty() && n.records().at(c.id).recovery_epoch != n.epoch());
        const auto admitted = n.admit(c);
        CHECK(admitted.entered_u && admitted.record_consumed);
        CHECK(n.batches().front().size() == 2);
    }
    // Idle column of §7.1.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{});
        CHECK(n.idle());
        n.admit(a);
        auto found = n.discover(a.id, 7);
        CHECK(found.row == s::Row::two && n.open_set().contains(a.key) && n.cut_due());
        found = n.discover(c.id, 7);
        CHECK(found.row == s::Row::eight && found.fetch && n.records().at(c.id).recovery_epoch == 0);
        CHECK(n.pending().empty() && !n.reference().contains(c.id));
        found = n.discover(c.id, 8);
        CHECK(found.row == s::Row::five && n.records().at(c.id).donors.size() == 2 && n.pending().empty());
        const auto cut = n.cut();
        CHECK(cut.performed && cut.selected == 1);
        CHECK(n.records().at(c.id).recovery_epoch == 0);
        // Now nonidle, a disclosure retargets the dormant record with no new fetch.
        found = n.discover(c.id, 9);
        CHECK(found.row == s::Row::five && !found.fetch && n.pending().contains(c.id));
    }
    // Precedence: rejected with open body takes row 2; rejected with probation takes row 4.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a});
        n.discover(c.id, 7);
        CHECK(n.outcome(c.id, 7, s::Outcome::invalid_matched, c.key.hash).record_ended);
        CHECK(n.discover(c.id, 8).row == s::Row::four);
        n.admit(c);
        CHECK(n.discover(c.id, 8).row == s::Row::two);
        // Over quota: row 2 still applies to an open body and row 3 otherwise.
        n.admit(d);
        CHECK(n.discover(d.id, 9, true).row == s::Row::two);
        CHECK(n.discover(e.id, 9, true).row == s::Row::three);
        // Suspended: an open body still reclassifies, a new ID does not.
        n.set_suspended(true);
        const auto f = body(6, {confirmed(6)});
        n.admit(f);
        CHECK(n.discover(f.id, 9).row == s::Row::two);
        CHECK(n.discover(e.id, 9).row == s::Row::six);
    }
    // Probation: not_found marks it; a later claim fetches, without entering Ref.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a});
        n.discover(c.id, 7);
        const auto failed = n.outcome(c.id, 7, s::Outcome::not_found);
        CHECK(failed.punished && failed.record_ended && n.probation().contains(c.id));
        const auto retried = n.discover(c.id, 8);
        CHECK(retried.row == s::Row::seven && retried.fetch && !n.reference().contains(c.id));
    }
    // Row 1 registers an uncharged alternate, not for an over-quota donor.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a});
        n.discover(c.id, 7);
        CHECK(n.discover(c.id, 8).row == s::Row::one);
        CHECK(n.records().at(c.id).donors.size() == 2);
        n.discover(c.id, 9, true);
        CHECK(n.records().at(c.id).donors.size() == 2);
        // A not_found retries the alternate at once.
        const auto retried = n.outcome(c.id, 7, s::Outcome::not_found);
        CHECK(retried.retry_from == u64{8} && !retried.record_ended);
    }
    // FINAL-in waiting: from refusal; veto; retry, then limit.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a});
        n.discover(c.id, 7);
        n.final_in(c.id);
        CHECK(n.veto());
        CHECK(n.outcome(c.id, 7, s::Outcome::refused_matched, c.key.hash).entered_final_wait);
        CHECK(n.veto() && n.records().at(c.id).donors.size() == 1);
        CHECK(n.final_wait_retry(c.id, 3) == u64{7});
        n.end_record(c.id);
        CHECK(!n.veto());
    }
    // FINAL-out on Pending ends the record and keeps a marker (§8.4 v5.28); a later body enters
    // U and isn't selected, a later claim is one for a retired ID, and the freeze ends it.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a});
        n.discover(c.id, 7);
        n.final_out(c.id);
        CHECK(n.records().empty() && n.final_out_markers().contains(c.id));
        CHECK(!n.pending().contains(c.id) && !n.reference().contains(c.id));
        CHECK(n.discover(c.id, 8).row == s::Row::one && n.records().empty());
        CHECK(n.admit(c).entered_u);
        n.freeze();
        CHECK(n.final_out_markers().empty());
        // After the rollover the ID is selectable again.
        CHECK(*n.class_of(c.key) == s::Class::active);
    }
    // At the marker cap no marker is kept, which is counted, and a later body may be voted again.
    {
        s::Model n({.max_final_out_markers = 1});
        n.tip(std::vector<o::Body>{a});
        n.discover(c.id, 7);
        n.discover(d.id, 7);
        n.final_out(c.id);
        n.final_out(d.id);
        CHECK(n.final_out_markers().size() == 1 && n.final_out_markers_refused() == 1);
        CHECK(n.discover(d.id, 8).row == s::Row::eight);
    }
    // Disconnect: an alternate is refetched; no alternate ends a nonfinal record, with no mark.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a});
        n.discover(c.id, 7);
        n.discover(c.id, 8);
        const auto refetched = n.disconnect(7);
        CHECK(refetched.at(c.id) == 8);
        CHECK(n.disconnect(8).empty() && n.records().empty() && n.probation().empty());
    }
    // Return step, v5.28 (the owner's decision on Q1): an idle cut keeps active-OUT and retired
    // bodies, their items, and records with their recovery_epoch and item state.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a, b});
        n.discover(c.id, 7);
        n.item(c.id)->count_out = 3;
        n.item(a.id)->stored_in = false;
        n.item(a.id)->count_out = 5;
        n.final_out(b.id);
        CHECK(n.idle() && n.retired().size() == 1);
        const auto cut = n.cut();
        CHECK(cut.performed && cut.selected == 0 && n.working().empty());
        CHECK(*n.class_of(a.key) == s::Class::active && n.items().at(a.id).count_out == 5);
        CHECK(*n.class_of(b.key) == s::Class::retired);
        CHECK(n.records().at(c.id).recovery_epoch == 1 && n.records().at(c.id).item->count_out == 3);
        CHECK(n.epoch() == 1);
        // §7.4 row 1 with W empty: the kept tally carries to the admitted body.
        const auto admitted = n.admit(c);
        CHECK(admitted.activated && n.items().at(c.id).count_out == 3);
        // A later body under the retired ID enters U and isn't selected (condition 4). The kept
        // active conflict of condition 1 is in cut_cases: a rival here makes §8.5 take a into W.
        auto b2 = b;
        b2.key.hash = fill(0x77);
        b2.incarnation = 50;
        n.admit(b2);
        const auto again = n.cut();
        CHECK(again.performed && again.selected == 0 && again.deferred == 1);
        CHECK(*n.class_of(b2.key) == s::Class::open);
        // Selected, then not idle: declined.
        n.admit(d);
        CHECK(n.cut().selected == 1);
        CHECK(!n.cut().performed);
        // Resync pending: declined and stays due.
        n.item(d.id)->stored_in = false;
        n.admit(e);
        n.set_resync_pending(true);
        CHECK(!n.cut().performed && n.cut_due());
    }
    // A FINAL-in waiting record and its veto survive an idle cut (§7.5 v5.28).
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a});
        n.discover(c.id, 7);
        n.final_in(c.id);
        CHECK(n.outcome(c.id, 7, s::Outcome::refused_matched, c.key.hash).entered_final_wait);
        n.item(a.id)->stored_in = false;
        CHECK(n.idle() && n.veto());
        CHECK(n.cut().performed);
        CHECK(n.veto() && n.records().at(c.id).state == s::RecordState::final_wait);
    }
    // The idle seam is replaceable: an alternative that fetches nothing changes those paths only.
    {
        s::IdleBehaviour silent = [](s::Model &m, s::IdleEvent event, const s::IdleArgs &args) {
            if (event == s::IdleEvent::discovery_new) return;
            s::default_idle_behaviour(m, event, args);
        };
        s::Model n({}, silent);
        n.tip(std::vector<o::Body>{});
        CHECK(!n.discover(c.id, 7).fetch && n.records().empty());
    }
    // auto_cut off: an idle disclosure is counted and makes no cut due. It can still fetch.
    {
        s::Model n(s::Model::Config{false});
        n.tip(std::vector<o::Body>{});
        const auto found = n.discover(c.id, 7);
        CHECK(found.fetch && !n.cut_due() && n.idle_disclosures() == 1);
    }
    // Exact duplicates, a different incarnation, archived readmission and ghost removal.
    {
        s::Model n({});
        n.tip(std::vector<o::Body>{a});
        CHECK(n.admit(a).ignored);
        auto again = a;
        again.incarnation = 100;
        CHECK(n.admit(again).contract_error);
        CHECK(!n.remove(a.key, 100));
        n.freeze();
        CHECK(n.remove(a.key, a.incarnation));
        CHECK(n.class_of(a.key) == s::Class::frozen);
        CHECK(n.admit(again).ignored);
        CHECK(n.class_of(a.key) == s::Class::frozen);
    }
    // Conflict against the prefix: enters U, consumes, anomaly on FINAL-in.
    {
        const auto loser = body(7, {confirmed(1)});
        s::Model n({});
        n.tip(std::vector<o::Body>{a});
        n.freeze();
        n.admit(b);
        n.cut();
        n.discover(loser.id, 7);
        n.final_in(loser.id);
        const auto effect = n.admit(loser);
        CHECK(effect.entered_u && effect.record_consumed && effect.frozen_conflict_anomaly);
    }
}

void journal_cases() {
    namespace j = o::journal;
    const auto a = body(1, {confirmed(1)}), b = body(2, {confirmed(2)}), c = body(3, {confirmed(3)});
    const auto context = fill(0x11), next = fill(0x22);
    j::LiveSet core(8);
    CHECK(core.apply(j::Admitted{a, 1}) == j::Result::no_tip);
    j::HostJournal host(2, context);
    host.begin_section();
    host.end_section(true, context, false);
    auto events = host.drain();
    CHECK(events.size() == 1 && std::holds_alternative<j::TipSettled>(events[0]));
    CHECK(core.apply(events[0]) == j::Result::applied);
    host.admit(a);
    host.admit(b);
    for (const auto &event : host.drain()) CHECK(core.apply(event) == j::Result::applied);
    CHECK(core.live().size() == 2);
    // A replayed event is stale.
    auto seq = core.last_seq();
    auto replay = a;
    CHECK(core.apply(j::Admitted{replay, seq}) == j::Result::stale);
    // Overflow, then repair by a capture.
    host.admit(c);
    host.remove(a.key);
    host.admit(body(4, {confirmed(4)}));
    CHECK(host.overflowed());
    events = host.drain();
    CHECK(events.size() == 1 && std::holds_alternative<j::Overflowed>(events[0]));
    CHECK(core.apply(events[0]) == j::Result::applied && core.resync_pending());
    CHECK(host.drain().empty()); // Holding, with no repeat.
    host.capture();
    host.admit(body(5, {confirmed(5)}));
    events = host.drain();
    CHECK(std::holds_alternative<j::Resync>(events[0]));
    CHECK(core.apply(events[0]) == j::Result::applied && !core.resync_pending());
    CHECK(core.live().size() == 3);
    for (std::size_t i = 1; i < events.size(); ++i) CHECK(core.apply(events[i]) == j::Result::applied);
    CHECK(core.live().size() == 4);
    // Wrong context and backward resync are stale, leaving the flag.
    CHECK(core.apply(j::Overflowed{next}) == j::Result::stale && !core.resync_pending());
    CHECK(core.apply(j::Overflowed{context}) == j::Result::applied);
    CHECK(core.apply(j::Resync{next, core.last_seq(), {}}) == j::Result::stale);
    CHECK(core.apply(j::Resync{context, core.last_seq() - 1, {}}) == j::Result::stale);
    CHECK(core.resync_pending());
    // S equal to last applied is accepted, and the result does not depend on entry order.
    CHECK(core.apply(j::Resync{context, core.last_seq(), {c, b}}) == j::Result::applied);
    CHECK(core.live().size() == 2);
    // Capacity on a resync leaves it pending.
    CHECK(core.apply(j::Overflowed{context}) == j::Result::applied);
    std::vector<o::Body> nine;
    for (u64 i = 10; i < 19; ++i) nine.push_back(body(i, {confirmed(static_cast<u32>(i))}));
    CHECK(core.apply(j::Resync{context, core.last_seq(), nine}) == j::Result::capacity);
    CHECK(core.resync_pending());
    // A ghost is counted; a tip reset clears everything and marks staleness at its seq.
    CHECK(core.apply(j::Removed{a.key, 99, core.last_seq() + 1}) == j::Result::ghost);
    // Tip settlement: a section with no tip change writes no mark.
    j::HostJournal section(16, context);
    section.begin_section();
    section.end_section(false, next, false);
    CHECK(section.drain().empty());
    // A section with a tip change and no re-admission still marks; removals before it are covered.
    section.admit(a);
    section.drain();
    section.begin_section();
    section.remove(a.key);
    section.end_section(true, next, true);
    events = section.drain();
    CHECK(events.size() == 1);
    const auto &mark = std::get<j::TipSettled>(events[0]);
    CHECK(mark.context == next && mark.disconnected && mark.surviving.empty());
    // Two unread marks coalesce to the newest.
    const auto third = fill(0x33);
    section.begin_section();
    section.admit(b);
    section.end_section(true, third, false);
    section.begin_section();
    section.end_section(true, next, false);
    events = section.drain();
    CHECK(events.size() == 1 && std::get<j::TipSettled>(events[0]).context == next);
    CHECK(std::get<j::TipSettled>(events[0]).surviving.size() == 1);
    // Overflow across a tip: the TipChanged is the repair.
    j::HostJournal across(1, context);
    across.admit(a);
    across.admit(b);
    CHECK(across.overflowed());
    across.begin_section();
    across.end_section(true, next, false);
    events = across.drain();
    CHECK(events.size() == 1 && std::get<j::TipSettled>(events[0]).surviving.size() == 2);
    CHECK(!across.overflowed());
    // Surviving above M moves to the tip, tracks none and sets the flag.
    j::LiveSet tiny(1);
    j::TipSettled too_many{context, 5, false, {a, b}};
    CHECK(tiny.apply(too_many) == j::Result::capacity && tiny.resync_pending() && tiny.live().empty());
    CHECK(tiny.tip_generation() == 1);
    // A stale TipChanged is ignored.
    j::TipSettled older{next, 5, false, {}};
    CHECK(tiny.apply(older) == j::Result::stale && tiny.tip_generation() == 1);
    // Archived frozen bodies count against a resync's M.
    j::LiveSet archive(3);
    CHECK(archive.apply(j::TipSettled{context, 1, false, {a, b}}) == j::Result::applied);
    archive.note_frozen(a.key);
    CHECK(archive.apply(j::Removed{a.key, a.incarnation, 2}) == j::Result::applied);
    CHECK(archive.archived_not_live() == 1);
    CHECK(archive.apply(j::Admitted{c, 3}) == j::Result::applied);
    CHECK(archive.apply(j::Admitted{body(9, {confirmed(9)}), 4}) == j::Result::capacity);
    CHECK(archive.apply(j::Overflowed{context}) == j::Result::applied);
    CHECK(archive.apply(j::Resync{context, 4, {b, c, body(9, {confirmed(9)})}}) == j::Result::capacity);
    // Readmitting the archived body itself takes no new space.
    auto readmit = a;
    readmit.incarnation = 50;
    CHECK(archive.apply(j::Admitted{readmit, 5}) == j::Result::applied);
    CHECK(archive.archived_not_live() == 0);
}
} // namespace

/** The harness clock has no node behind it, so it is checked here. */
void scheduler_cases() {
    using namespace snowstorm::v2::test;
    Scheduler scheduler;
    std::vector<int> order;
    scheduler.enqueue(10, [&] { order.push_back(3); }, Scheduler::Order::timer);
    scheduler.enqueue(10, [&] { order.push_back(1); });
    scheduler.enqueue(10, [&] { order.push_back(2); });
    scheduler.enqueue(5, [&] { order.push_back(0); }, Scheduler::Order::timer);
    scheduler.advance_to(9);
    CHECK(order == std::vector<int>{0});
    CHECK(scheduler.now() == 9);
    scheduler.advance_to(20);
    CHECK((order == std::vector<int>{0, 1, 2, 3}));
    CHECK(scheduler.now() == 20);
    bool threw = false;
    try { scheduler.enqueue(19, [] {}); } catch (const std::runtime_error &) { threw = true; }
    CHECK(threw);
    threw = false;
    try { (void)checked_later(std::numeric_limits<SimTime>::max(), 1); } catch (const std::runtime_error &) { threw = true; }
    CHECK(threw);
    int count = 0;
    scheduler.enqueue(30, [&] { ++count; });
    scheduler.enqueue(31, [&] { ++count; });
    CHECK(scheduler.run_until([&] { return count == 1; }, 100));
    CHECK(scheduler.now() == 30);
    CHECK(!scheduler.run_until([&] { return count == 9; }, 100));
    CHECK(scheduler.now() == 100);
    // A link's draws are loss first, then jitter only for a kept message. A kept message with
    // no jitter uses exactly one draw.
    LinkRng a(77), b(77);
    const auto kept = draw_link(a, 10, 0, 0);
    CHECK(kept.delay == 10 && !kept.drop);
    (void)b.next();
    CHECK(a.next() == b.next());
    LinkRng c(78), d(78);
    const auto lost = draw_link(c, 10, 5, 1000000);
    CHECK(lost.drop);
    (void)d.next();
    CHECK(c.next() == d.next());
    LinkRng e(79), f(79);
    const auto jittered = draw_link(e, 10, 5, 0);
    (void)f.next();
    CHECK(jittered.delay == 10 + static_cast<SimTime>(f.next() % 6));
    threw = false;
    LinkRng g(1);
    try { (void)draw_link(g, -1, 0, 0); } catch (const std::runtime_error &) { threw = true; }
    CHECK(threw);
}

/** §§6.1,6.2 over the shape table, with the oracle encoder, decoder and parser checked against the
 * arithmetic of the sizes and against every structural violation. */
void exclusion_shape_cases() {
    namespace sh = o::exclusion_shapes;
    namespace w = o::wire;
    u64 shapes = 0, hostile = 0, choices[3] = {};
    bool all_round_trip = true, all_sizes = true, all_choices = true, all_longer_accepted = true;
    sh::for_each_shape([&](const sh::Shape &shape) {
        ++shapes;
        const auto sizes = sh::payload_sizes(shape);
        const u8 chosen = sh::expected_encoding(shape);
        ++choices[chosen];
        all_choices = all_choices && o::capture::choose_encoding(shape.basis, shape.exclusions) == chosen;
        for (const u8 encoding : {u8{w::RAW}, u8{w::BITMAP}, u8{w::RANK}}) {
            const auto diff = sh::valid_diff(shape, encoding);
            all_sizes = all_sizes && diff.payload.size() == sizes[encoding];
            const auto decoded = o::capture::decode_exclusions(encoding, shape.exclusions.size(), diff.payload, shape.basis);
            all_round_trip = all_round_trip && decoded && *decoded == shape.exclusions;
            // §6.2: "A receiver does not reject a longer valid one."
            const auto parsed = w::parse(w::encode(diff));
            all_longer_accepted = all_longer_accepted && parsed.verdict == w::Verdict::ok;
        }
        const auto base = sh::valid_diff(shape, chosen);
        for (const auto &frame : sh::hostile_frames(shape, base)) {
            ++hostile;
            if (w::parse(frame.frame).verdict != w::Verdict::malformed) {
                std::printf("accepted %s on %s\n", frame.name.c_str(), shape.name.c_str());
                ++failures;
            }
        }
        for (const auto &frame : sh::hostile_reply_frames(shape)) {
            ++hostile;
            if (w::parse(frame.frame).verdict != w::Verdict::malformed) {
                std::printf("accepted %s on %s\n", frame.name.c_str(), shape.name.c_str());
                ++failures;
            }
        }
        if (const auto outside = sh::outside_basis_frame(shape, base)) {
            const auto parsed = w::parse(*outside);
            CHECK(parsed.verdict == w::Verdict::ok);
            const auto &d = std::get<w::Diff>(*parsed.message);
            CHECK(!o::capture::decode_exclusions(d.encoding, d.exclusion_count, d.payload, shape.basis));
        }
    });
    CHECK(shapes >= 1311);
    CHECK(all_round_trip);
    CHECK(all_sizes);
    CHECK(all_choices);
    CHECK(all_longer_accepted);
    // Each encoding is the shortest somewhere, so the table exercises all three.
    CHECK(choices[0] > 0 && choices[1] > 0 && choices[2] > 0);
    std::printf("exclusion shapes: %llu, hostile frames: %llu, chosen raw/bitmap/rank: %llu/%llu/%llu\n",
                static_cast<unsigned long long>(shapes), static_cast<unsigned long long>(hostile), static_cast<unsigned long long>(choices[0]),
                static_cast<unsigned long long>(choices[1]), static_cast<unsigned long long>(choices[2]));
    // Hand-worked: 16 IDs excluding ranks 0 and 15. raw 16, bitmap 2, rank 1+1=2: a tie goes to
    // the lower value, bitmap, while the simulator's raw form of the same subset is 8 times longer.
    sh::Shape tie;
    for (u64 i = 1; i <= 16; ++i) tie.basis.push_back(i);
    tie.exclusions = {1, 16};
    CHECK((sh::payload_sizes(tie) == std::array<u64, 3>{16, 2, 2}));
    CHECK(sh::expected_encoding(tie) == w::BITMAP);
    // 800 IDs excluding one: raw 8, bitmap 100, rank 1 or 3, by the first rank's width.
    sh::Shape one;
    for (u64 i = 1; i <= 800; ++i) one.basis.push_back(i);
    one.exclusions = {253};
    CHECK((sh::payload_sizes(one) == std::array<u64, 3>{8, 100, 1}));
    one.exclusions = {254};
    CHECK((sh::payload_sizes(one) == std::array<u64, 3>{8, 100, 3}));
    CHECK(sh::expected_encoding(one) == w::RANK);
}

/** The all-pairs conflict_sets as it stood before it was grouped by outpoint, kept as the reference. */
std::vector<std::set<o::Key>> all_pairs_conflict_sets(std::span<const o::Body> tracked) {
    std::vector<std::size_t> parent(tracked.size());
    for (std::size_t i = 0; i < parent.size(); ++i) parent[i] = i;
    const auto find = [&](std::size_t i) {
        while (parent[i] != i) i = parent[i];
        return i;
    };
    for (std::size_t i = 0; i < tracked.size(); ++i) {
        for (std::size_t j = i + 1; j < tracked.size(); ++j) {
            if (o::directly_conflict(tracked[i], tracked[j])) parent[find(i)] = find(j);
        }
    }
    std::map<std::size_t, std::set<o::Key>> groups;
    for (std::size_t i = 0; i < tracked.size(); ++i) groups[find(i)].insert(tracked[i].key);
    std::vector<std::set<o::Key>> out;
    for (auto &[root, group] : groups) {
        if (group.size() >= 2) out.push_back(std::move(group));
    }
    return out;
}
struct ConflictSetComparison {
    u64 graphs{}, sets{}, order_differs{};
    void compare(const std::vector<o::Body> &tracked) {
        namespace k = o::constraint;
        const auto reference = all_pairs_conflict_sets(tracked);
        const auto grouped = k::conflict_sets(tracked);
        auto left = reference, right = grouped;
        std::sort(left.begin(), left.end());
        std::sort(right.begin(), right.end());
        CHECK(left == right);
        ++graphs;
        sets += reference.size();
        order_differs += reference != grouped ? 1 : 0;
    }
};
/** Sorted as Body requires, and repeats kept if a case asks for them. */
o::Body graph_body(u64 seed, std::vector<o::Outpoint> inputs) {
    std::sort(inputs.begin(), inputs.end());
    return body(seed, std::move(inputs));
}
void test_conflict_sets_match_the_all_pairs_reference() {
    namespace k = o::constraint;
    ConflictSetComparison c;
    // Every graph of four bodies over four outpoints, in every position, with an empty input list among them.
    const auto from_mask = [](unsigned mask, u32 base) {
        std::vector<o::Outpoint> inputs;
        for (u32 bit = 0; bit < 4; ++bit) {
            if (mask >> bit & 1) inputs.push_back(confirmed(base + bit));
        }
        return inputs;
    };
    for (unsigned m = 0; m < 65536; ++m) {
        std::vector<o::Body> graph;
        for (u64 i = 0; i < 4; ++i) graph.push_back(graph_body(9000 + i, from_mask(m >> (4 * i) & 15, 900)));
        c.compare(graph);
        // The same graph with a repeated outpoint in each body's own list.
        for (auto &member : graph) {
            if (!member.inputs.empty()) member.inputs.insert(member.inputs.begin(), member.inputs.front());
        }
        c.compare(graph);
    }
    // A body sharing several inputs with another, alone and with a third on one of them.
    c.compare({graph_body(9100, {confirmed(910), confirmed(911), confirmed(912)}), graph_body(9101, {confirmed(910), confirmed(911), confirmed(912)})});
    c.compare({graph_body(9102, {confirmed(913), confirmed(914)}), graph_body(9103, {confirmed(913), confirmed(914)}), graph_body(9104, {confirmed(914)})});
    // The same key twice: with one input list, and with two.
    c.compare({graph_body(9105, {confirmed(915)}), graph_body(9105, {confirmed(915)})});
    c.compare({graph_body(9106, {confirmed(916)}), graph_body(9106, {confirmed(917)}), graph_body(9107, {confirmed(917)})});
    // Chains through different outpoints, in order and in every rotation and reversal, at lengths from 3.
    for (u32 length : {3U, 4U, 5U, 8U, 33U, 200U}) {
        std::vector<o::Body> chain;
        for (u32 i = 0; i < length; ++i) chain.push_back(graph_body(9200 + i, {confirmed(1000 + i), confirmed(1001 + i)}));
        for (u32 turn = 0; turn < length; ++turn) {
            c.compare(chain);
            std::rotate(chain.begin(), chain.begin() + 1, chain.end());
        }
        std::reverse(chain.begin(), chain.end());
        c.compare(chain);
    }
    // A star, a cycle, and two components that a late body joins, which moves a union-find root backward.
    {
        std::vector<o::Body> star;
        for (u32 i = 0; i < 64; ++i) star.push_back(graph_body(9500 + i, {confirmed(1300), confirmed(1301 + i)}));
        c.compare(star);
        std::vector<o::Body> cycle;
        for (u32 i = 0; i < 16; ++i) cycle.push_back(graph_body(9600 + i, {confirmed(1400 + i), confirmed(1400 + (i + 1) % 16)}));
        c.compare(cycle);
        c.compare({graph_body(9700, {confirmed(1500), confirmed(1505)}), graph_body(9701, {confirmed(1500)}), graph_body(9702, {confirmed(1501)}),
                   graph_body(9703, {confirmed(1502)}), graph_body(9704, {confirmed(1501), confirmed(1502)}), graph_body(9705, {confirmed(1505)})});
    }
    // Random graphs, from sparse to dense, with repeats and repeated keys.
    o::SplitMix64 rng{20261102};
    for (u32 trial = 0; trial < 20000; ++trial) {
        const auto bodies = 2 + rng.bounded(trial % 100 == 0 ? 400 : 30);
        const auto pool = 1 + rng.bounded(bodies * 3);
        std::vector<o::Body> graph;
        for (u64 i = 0; i < bodies; ++i) {
            std::vector<o::Outpoint> inputs;
            const auto count = 1 + rng.bounded(4);
            for (u64 n = 0; n < count; ++n) inputs.push_back(confirmed(2000 + static_cast<u32>(rng.bounded(pool))));
            graph.push_back(graph_body(rng.bounded(8) == 0 ? 10000 + rng.bounded(bodies) : 20000 + i, std::move(inputs)));
        }
        c.compare(graph);
    }
    CHECK(c.sets > 0);
    // Whether the order of the sets reaches a result. evaluate() and contested_with_no_record() only look a key up or
    // take a union. round_end() is the one that writes per set, and reordering tracked reorders its sets, so its
    // marks and drop count have to come out the same, including at the record limit.
    u64 stores = 0, reordered = 0, with_bound_bit = 0, with_drops = 0;
    for (u32 trial = 0; trial < 5000; ++trial) {
        const auto bodies = 2 + rng.bounded(16);
        const auto pool = 1 + rng.bounded(20);
        std::vector<o::Body> graph;
        for (u64 i = 0; i < bodies; ++i) {
            std::vector<o::Outpoint> inputs;
            const auto count = 1 + rng.bounded(3);
            for (u64 n = 0; n < count; ++n) inputs.push_back(confirmed(3000 + static_cast<u32>(rng.bounded(pool))));
            std::sort(inputs.begin(), inputs.end());
            inputs.erase(std::unique(inputs.begin(), inputs.end()), inputs.end());
            graph.push_back(body(30000 + i, std::move(inputs)));
        }
        auto shuffled = graph;
        for (std::size_t i = shuffled.size(); i > 1; --i) std::swap(shuffled[i - 1], shuffled[rng.bounded(i)]);
        // The sets are disjoint, so evaluate()'s lookup finds the same set whichever comes first.
        const auto sets = k::conflict_sets(graph);
        std::set<o::Key> members;
        std::size_t total = 0;
        for (const auto &set : sets) {
            total += set.size();
            members.insert(set.begin(), set.end());
        }
        CHECK(total == members.size());
        reordered += sets != k::conflict_sets(shuffled) ? 1 : 0;
        const auto limit = rng.bounded(2) == 0 ? UINT64_MAX : rng.bounded(pool + 1);
        const auto bound = static_cast<u32>(1 + rng.bounded(4));
        k::MarkStore one(bound, limit), other(bound, limit);
        const std::set<o::Key> final_in{graph[rng.bounded(graph.size())].key};
        for (u32 round = 0; round < bound + 2; ++round) {
            one.round_end(graph, {}, final_in);
            other.round_end(shuffled, {}, final_in);
        }
        bool any_bound = false;
        for (u32 n = 0; n < pool; ++n) {
            CHECK(one.bound_bit(confirmed(3000 + n)) == other.bound_bit(confirmed(3000 + n)));
            any_bound = any_bound || one.bound_bit(confirmed(3000 + n));
        }
        CHECK(one.dropped() == other.dropped());
        with_bound_bit += any_bound ? 1 : 0;
        with_drops += one.dropped() != 0 ? 1 : 0;
        ++stores;
    }
    // Otherwise the comparison above would prove nothing.
    CHECK(c.order_differs > 0 && reordered > 0 && with_bound_bit > 0 && with_drops > 0);
    std::printf("conflict sets: %llu graphs, %llu sets, set order differs in %llu; %llu mark stores, order differing in %llu, bound bits in %llu, drops in %llu\n",
                static_cast<unsigned long long>(c.graphs), static_cast<unsigned long long>(c.sets),
                static_cast<unsigned long long>(c.order_differs), static_cast<unsigned long long>(stores),
                static_cast<unsigned long long>(reordered), static_cast<unsigned long long>(with_bound_bit),
                static_cast<unsigned long long>(with_drops));
}
// §6.11 v5.29/v5.30 "Yielding to the network": the oracles' yield rules, by hand.
void yield_cases() {
    namespace y = o::vote::yield;
    namespace s = o::set_class;
    // Candidates: at least a decoded listings, eligible only, recomputed from one round's listings.
    const std::set<u64> eligible{7, 8};
    std::vector<std::set<u64>> listings(4, std::set<u64>{7});
    CHECK(y::candidates(listings, 5, eligible).empty());         // Fewer than a listings.
    listings.push_back({7, 9});
    CHECK(y::candidates(listings, 5, eligible) == std::set<u64>{7}); // 9 isn't eligible.
    std::vector<std::set<u64>> poisoned{{7, 8}, {7}, {7}, {7}, {7}};
    CHECK(y::candidates(poisoned, 5, eligible) == std::set<u64>{7}); // One lister of 8 adds nothing.
    CHECK(y::candidates({}, 5, eligible).empty());               // Nothing decoded: no candidates.
    CHECK(!o::capture::round_can_support(4, 5) && o::capture::round_can_support(5, 5));
    // Trials.
    CHECK(y::trial_round(true, false, true, true, false));
    CHECK(!y::trial_round(false, false, true, true, false)); // Not in catch-up.
    CHECK(!y::trial_round(true, true, true, true, false));   // A live root run.
    CHECK(!y::trial_round(true, false, false, true, false)); // v5.31 C1: no ready candidate.
    CHECK(!y::trial_round(true, false, true, false, false)); // Yield root is the working root.
    CHECK(!y::trial_round(true, false, true, true, true));   // After a failed trial, an ordinary round.
    // Counter rules.
    o::vote::ItemState item;
    item.count_in = 1;
    item.count_out = 6;
    item.final_side = o::vote::Side::out;
    item.run_side = o::vote::Side::out;
    item.run_length = 3;
    y::take_in(item, o::vote::COUNTER_CAP);
    CHECK(item.stored_in && item.count_out == 6 && item.count_in == 8 && item.run_length == 0 && item.final_side == o::vote::Side::none);
    o::vote::ItemState rival;
    rival.stored_in = true;
    rival.count_in = 9;
    rival.count_out = 2;
    rival.final_side = o::vote::Side::in;
    y::take_out(rival, o::vote::CONFLICT_COUNTER_CAP);
    CHECK(!rival.stored_in && rival.count_in == 9 && rival.count_out == 17 && rival.final_side == o::vote::Side::none);
    o::vote::ItemState held_in;
    held_in.final_side = o::vote::Side::in;
    held_in.stored_in = true;
    held_in.count_in = 4;
    y::take_in(held_in, 2, true);
    CHECK(held_in.final_side == o::vote::Side::in && held_in.count_in == 4); // S2.
    y::Directions directions;
    directions.record(7, y::Direction::in);
    CHECK(directions.allows(7, y::Direction::in) && !directions.allows(7, y::Direction::out) && directions.allows(8, y::Direction::out));
    directions.tip();
    CHECK(directions.allows(7, y::Direction::out));
    // Trial capture: the proof is over IDs(O ∪ W_y).
    CHECK(o::capture::trial_proof_ids({3, 1}, {2, 3}) == std::vector<u64>({1, 2, 3}));
    // The retired child peers froze: W={B}, B0 retired; B0 supported is ready, W_y={B,B0}.
    {
        const auto b = body(201, {confirmed(201)});
        const auto b0 = body(202, {output_of(b), confirmed(202)});
        s::Model n({});
        n.tip(std::vector<o::Body>{b, b0});
        n.item(b0.id)->count_out = 4;
        n.item(b0.id)->stored_in = false;
        n.final_out(b0.id);
        CHECK(*n.class_of(b0.key) == s::Class::retired && n.yield_eligible().contains(b0.id));
        CHECK(n.plan_yield({}).candidates.empty());
        const auto plan = n.plan_yield({b0.id});
        CHECK(plan.ready == s::IdSet{b0.id} && plan.yield_working == std::set<o::Key>({b.key, b0.key}) && plan.rivals.empty());
        n.apply_yield(plan);
        CHECK(*n.class_of(b0.key) == s::Class::active);
        const auto &it = n.items().at(b0.id);
        CHECK(it.stored_in && it.count_out == 4 && it.count_in == 4 + o::vote::COUNTER_CAP && it.finality == s::Final::none);
        CHECK(n.working() == std::set<o::Key>({b.key, b0.key}));
        // A second FINAL-out in the tip: eligible again, and a new qualifying run may move it IN again.
        n.final_out(b0.id);
        CHECK(n.yield_eligible().contains(b0.id) && n.plan_yield({b0.id}).ready.contains(b0.id));
    }
    // v5.30: FINAL-in on X, peers froze its rival Y. Y is an in-rival; the yield drops X's FINAL-in
    // by the mirror rule. No reversal: once Y is moved IN and X OUT, X can't be moved IN by a yield.
    {
        const auto x = body(211, {confirmed(211)}, 1), yv = body(212, {confirmed(211)}, 2);
        s::Model n({});
        n.tip(std::vector<o::Body>{x, yv});
        n.final_in(x.id);
        n.item(x.id)->count_in = 6;
        CHECK(n.yield_eligible() == s::IdSet{yv.id});
        const auto plan = n.plan_yield({yv.id, x.id});
        CHECK(plan.candidates == s::IdSet{yv.id} && plan.ready == s::IdSet{yv.id});
        CHECK(plan.rivals == std::set<o::Key>{x.key});
        n.apply_yield(plan);
        const auto &xi = n.items().at(x.id);
        CHECK(!xi.stored_in && xi.finality == s::Final::none && xi.count_in == 6 && xi.count_out == 6 + o::vote::CONFLICT_COUNTER_CAP);
        CHECK(n.items().at(yv.id).stored_in && n.working() == std::set<o::Key>{yv.key});
        // Y later reaches FINAL-in: X is then an in-rival, but a yield can't move X IN or Y OUT.
        n.final_in(yv.id);
        CHECK(n.yield_eligible().contains(x.id));
        const auto back = n.plan_yield({x.id});
        CHECK(back.candidates == s::IdSet{x.id} && back.ready.empty() && back.rivals.empty());
        n.apply_yield(back);
        CHECK(n.items().at(yv.id).finality == s::Final::in && !n.items().at(x.id).stored_in);
    }
    // v5.31 C1: Z, a third spender retired here, is pinned while Y, which a yield moved IN, is
    // stored IN; it isn't ready and W_y keeps Y. P1: with Y stored OUT, Z isn't pinned, and Y is
    // left as it is, with no mirror rule and no OUT entry.
    {
        const auto x = body(241, {confirmed(241)}, 1), yv = body(242, {confirmed(241)}, 2), z = body(243, {confirmed(241)}, 3);
        s::Model n({});
        n.tip(std::vector<o::Body>{x, yv, z});
        n.final_in(x.id);
        n.final_out(z.id);
        CHECK(*n.class_of(z.key) == s::Class::retired);
        const auto first = n.plan_yield({yv.id});
        CHECK(first.ready == s::IdSet{yv.id});
        n.apply_yield(first);
        CHECK(n.yield_directions().at(yv.id) == o::vote::yield::Direction::in);
        const auto plan = n.plan_yield({z.id});
        CHECK(plan.candidates == s::IdSet{z.id} && plan.ready.empty() && plan.rivals.empty());
        CHECK(plan.yield_working == n.working() && plan.yield_working.contains(yv.key));
        CHECK(!o::vote::yield::trial_round(true, false, !plan.ready.empty(), true, false));
        n.item(yv.id)->stored_in = false; // Votes since moved Y OUT.
        n.item(yv.id)->count_out = n.item(yv.id)->count_in + o::vote::CONFLICT_COUNTER_CAP;
        const auto unpinned = n.plan_yield({z.id});
        CHECK(unpinned.ready == s::IdSet{z.id} && unpinned.yield_working.contains(z.key));
        CHECK(!unpinned.rivals.contains(yv.key) && unpinned.rivals.contains(x.key));
        const auto y_before = n.items().at(yv.id);
        n.apply_yield(unpinned);
        CHECK(n.items().at(yv.id).count_out == y_before.count_out && n.yield_directions().at(yv.id) == o::vote::yield::Direction::in);
    }
    // v5.31 C2: readiness is a fixpoint. C, a retired child of P, which is stored OUT and not
    // supported, has no body in W_y and drops, with the move of its rival R it alone needed; D is
    // ready, and W_y is W with D.
    {
        const auto p = body(251, {confirmed(251)});
        const auto c = body(252, {output_of(p), confirmed(252)});
        const auto r = body(253, {confirmed(252)});
        const auto d = body(254, {confirmed(254)});
        s::Model n({});
        n.tip(std::vector<o::Body>{p, c, r, d});
        n.final_out(c.id);
        n.final_out(d.id);
        n.item(p.id)->stored_in = false;
        CHECK(*n.class_of(c.key) == s::Class::retired && *n.class_of(d.key) == s::Class::retired);
        const auto plan = n.plan_yield({c.id, d.id});
        CHECK(plan.candidates == s::IdSet({c.id, d.id}) && plan.ready == s::IdSet{d.id});
        auto expected = n.working();
        expected.insert(d.key);
        CHECK(plan.rivals.empty() && plan.yield_working == expected);
        n.apply_yield(plan);
        CHECK(n.working() == plan.yield_working);
    }
    // v5.31 C6: a supported U body G with a candidate parent C and a parent W1 in W is a follower;
    // one whose other parent is a rival taken OUT isn't.
    {
        const auto w1 = body(261, {confirmed(261)});
        const auto c = body(262, {confirmed(262)});
        const auto g = body(263, {output_of(c), output_of(w1)});
        s::Model n({});
        n.tip(std::vector<o::Body>{w1, c});
        n.final_out(c.id);
        n.admit(g);
        CHECK(*n.class_of(g.key) == s::Class::open);
        const auto plan = n.plan_yield({c.id, g.id});
        CHECK(plan.ready == s::IdSet{c.id} && plan.followers == s::IdSet{g.id});
        CHECK(plan.yield_working == std::set<o::Key>({w1.key, c.key, g.key}));
        const auto k = body(264, {confirmed(261)}, 1); // A retired rival of W1, also supported.
        s::Model m({});
        m.tip(std::vector<o::Body>{w1, c, k});
        m.final_out(c.id);
        m.item(w1.id)->stored_in = true;
        m.item(w1.id)->count_in = o::vote::CONFLICT_COUNTER_CAP;
        m.item(k.id)->stored_in = false;
        m.final_out(k.id);
        CHECK(*m.class_of(k.key) == s::Class::retired && m.working().contains(w1.key));
        m.admit(g);
        const auto blocked = m.plan_yield({c.id, k.id, g.id});
        CHECK(blocked.ready.contains(k.id) && !blocked.yield_working.contains(w1.key));
        CHECK(!blocked.followers.contains(g.id));
    }
    // v5.31 C5: removing a FINAL-out item's last retired body keeps a donorless marker, eligible as
    // a candidate; at the P cap it is refused and counted.
    {
        const auto b = body(271, {confirmed(271)}, 1);
        s::Model n({});
        n.tip(std::vector<o::Body>{b});
        n.final_out(b.id);
        CHECK(n.remove(b.key, 1));
        CHECK(n.final_out_markers().contains(b.id) && n.yield_eligible().contains(b.id));
        s::Model::Config capped;
        capped.max_final_out_markers = 0;
        s::Model m(capped);
        m.tip(std::vector<o::Body>{b});
        m.final_out(b.id);
        CHECK(m.remove(b.key, 1));
        CHECK(m.final_out_markers().empty() && m.final_out_markers_refused() == 1 && !m.yield_eligible().contains(b.id));
    }
    // S2: a candidate already FINAL-in keeps its FINAL-in and counters when its FINAL-in rival drops.
    {
        const auto x = body(221, {confirmed(221)}, 1), yv = body(222, {confirmed(221)}, 2);
        s::Model n({});
        n.tip(std::vector<o::Body>{x, yv});
        n.final_in(x.id);
        n.final_in(yv.id);
        n.item(yv.id)->count_in = 5;
        const auto plan = n.plan_yield({yv.id});
        CHECK(plan.candidates == s::IdSet{yv.id});
        n.apply_yield(plan);
        CHECK(n.items().at(yv.id).finality == s::Final::in && n.items().at(yv.id).count_in == 5);
        if (plan.ready.contains(yv.id)) CHECK(n.items().at(x.id).finality == s::Final::none && !n.items().at(x.id).stored_in);
    }
    // A marker's ID: no tracked body, so not ready; with its delivered body in U, ready, and the
    // marker's counters restored.
    {
        const auto c = body(231, {confirmed(231)}), m = body(232, {confirmed(232)});
        s::Model n({});
        n.tip(std::vector<o::Body>{c});
        n.discover(m.id, 7);
        n.item(m.id)->count_out = 3;
        n.final_out(m.id);
        CHECK(n.final_out_markers().contains(m.id) && n.yield_eligible().contains(m.id));
        CHECK(n.plan_yield({m.id}).ready.empty());
        n.admit(m);
        const auto plan = n.plan_yield({m.id});
        CHECK(plan.ready == s::IdSet{m.id});
        n.apply_yield(plan);
        CHECK(!n.final_out_markers().contains(m.id) && *n.class_of(m.key) == s::Class::active);
        CHECK(n.items().at(m.id).count_out == 3 && n.items().at(m.id).count_in == 3 + o::vote::COUNTER_CAP);
    }
    // A contested candidate isn't ready.
    {
        const auto b = body(241, {confirmed(241)}), b0 = body(242, {confirmed(242)});
        s::Model n({});
        n.tip(std::vector<o::Body>{b, b0});
        CHECK(n.discover(b0.id + 100, 7).row == s::Row::eight);
        n.final_out(b0.id);
        const std::vector<o::Outpoint> shared{b0.inputs.front()};
        n.outcome(b0.id + 100, 7, s::Outcome::refused_hold_limit, o::Hash32{}, shared);
        if (n.marks().marked(b0.inputs.front())) CHECK(n.plan_yield({b0.id}).ready.empty());
    }
}

int main() {
    primitives();
    exclusion_shape_cases();
    scheduler_cases();
    wire_cases();
    run_table_cases();
    cut_cases();
    constraint_cases();
    constraint_scenario_cases();
    capture_cases();
    vote_cases();
    set_class_cases();
    yield_cases();
    journal_cases();
    test_conflict_sets_match_the_all_pairs_reference();
    std::printf("%llu checks, %llu failures\n", static_cast<unsigned long long>(checks), static_cast<unsigned long long>(failures));
    return failures == 0 ? 0 : 1;
}
