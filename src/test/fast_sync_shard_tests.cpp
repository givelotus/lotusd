// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/fast_sync.h>
#include <primitives/block.h>
#include <protocol.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <filesystem>

using namespace lotus::v2;

namespace {

Output MakeSpendableOutput(uint64_t value) {
    Output o;
    o.value = value;
    o.flags = 0;
    o.branches = {BranchLeaf(std::vector<uint8_t>{0x4e})};
    o.paths = {{0}};
    return o;
}

lotus::v2::Coin MakeCoinWithIndex(uint8_t tx_seed, uint32_t index,
                                  uint64_t value, uint64_t height = 10) {
    lotus::v2::Coin c;
    c.outpoint.tx_id.fill(0);
    c.outpoint.tx_id[0] = tx_seed;
    c.outpoint.tx_id[1] = static_cast<uint8_t>((index * 37u + tx_seed) & 0xFFu);
    c.outpoint.tx_id[2] = static_cast<uint8_t>((index >> 8) & 0xFFu);
    c.outpoint.index = index;
    c.output = MakeSpendableOutput(value);
    c.creation_height = height;
    c.creation_parent_mtp = 1000 + height * 120;
    c.coinbase = (index == 0);
    return c;
}

MonetaryState MakeTestMonetaryState() {
    MonetaryState m{};
    m.bootstrap_reserve = 500000000;
    m.tail_subsidy = 94;
    m.prev_work[0] = 2;
    m.ref_work_acc[0] = 4;
    return m;
}

Header MakePivotHeader(const ChainId &chain_id, uint64_t height,
                       const lotus::v2::Hash &utxo_root,
                       const MonetaryState &monetary) {
    Header h{};
    h.version = 2;
    h.prev_id.fill(0x11);
    h.bits = 0x207fffff;
    h.time = 1000 + height * 120;
    h.nonce = 42;
    h.size = HEADER_SIZE + 4;
    h.height = height;
    h.tx_root.fill(0x22);
    h.state_root = StateRoot(chain_id, height, utxo_root, monetary);
    return h;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(fast_sync_shard_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(protocol_message_types_and_wire_roundtrip) {
    const auto &all_types = getAllNetMessageTypes();
    BOOST_CHECK(std::find(all_types.begin(), all_types.end(),
                          std::string(NetMsgType::GETUTXOROOTS)) !=
                all_types.end());
    BOOST_CHECK(std::find(all_types.begin(), all_types.end(),
                          std::string(NetMsgType::UTXOROOTS)) !=
                all_types.end());
    BOOST_CHECK(std::find(all_types.begin(), all_types.end(),
                          std::string(NetMsgType::GETUTXOSHARD)) !=
                all_types.end());
    BOOST_CHECK(std::find(all_types.begin(), all_types.end(),
                          std::string(NetMsgType::UTXOSHARD)) !=
                all_types.end());

    GetUtxoRootsRequest req{};
    req.pivot_block_id.fill(0xAB);
    const auto req_bytes = EncodeGetUtxoRootsRequest(req);
    GetUtxoRootsRequest decoded_req{};
    std::string error;
    BOOST_CHECK(DecodeGetUtxoRootsRequest(req_bytes, decoded_req, error));
    BOOST_CHECK(decoded_req == req);

    GetUtxoShardRequest sreq{};
    sreq.pivot_block_id.fill(0xCD);
    sreq.prefix_depth = 11;
    sreq.prefix_bits = 0x05A2;
    std::vector<uint8_t> sreq_bytes;
    BOOST_CHECK(EncodeGetUtxoShardRequest(sreq, sreq_bytes, error));
    GetUtxoShardRequest decoded_sreq{};
    BOOST_CHECK(DecodeGetUtxoShardRequest(sreq_bytes, decoded_sreq, error));
    BOOST_CHECK(decoded_sreq == sreq);
}

BOOST_AUTO_TEST_CASE(depth8_shard_roots_export_fold_and_adaptive_subshards) {
    ChainId chain_id{};
    chain_id[0] = 0x77;
    const uint64_t pivot_height = 150;
    const MonetaryState monetary = MakeTestMonetaryState();

    UtxoSet utxo;
    // Populate shard 0x05 with a single leaf (cardinality_tag = 1).
    BOOST_REQUIRE(utxo.Insert(MakeCoinWithIndex(0x05, 1, 1000, 10)));
    // Populate shard 0x2A with 20 leaves so we can test adaptive splitting at max_shard_leaves = 6.
    for (uint32_t i = 0; i < 20; ++i) {
        BOOST_REQUIRE(utxo.Insert(MakeCoinWithIndex(0x2A, i + 1, 500 + i, 20)));
    }
    // Populate shard 0xFE with 3 leaves (cardinality_tag = 2).
    for (uint32_t i = 0; i < 3; ++i) {
        BOOST_REQUIRE(utxo.Insert(MakeCoinWithIndex(0xFE, i + 1, 900 + i, 30)));
    }

    const Header pivot_header =
        MakePivotHeader(chain_id, pivot_height, utxo.Root(), monetary);

    UtxoRootsMessage roots_msg{};
    std::string error;
    BOOST_REQUIRE(ExportUtxoRoots(utxo, chain_id, pivot_header, monetary,
                                  roots_msg, error));
    BOOST_CHECK_EQUAL(roots_msg.shards[0x05].cardinality_tag, 1);
    BOOST_CHECK_EQUAL(roots_msg.shards[0x2A].cardinality_tag, 2);
    BOOST_CHECK_EQUAL(roots_msg.shards[0xFE].cardinality_tag, 2);
    BOOST_CHECK_EQUAL(roots_msg.shards[0x00].cardinality_tag, 0);

    // Wire roundtrip of UtxoRootsMessage.
    const auto roots_wire = EncodeUtxoRootsMessage(roots_msg);
    UtxoRootsMessage decoded_roots{};
    BOOST_REQUIRE(DecodeUtxoRootsMessage(roots_wire, decoded_roots, error));
    BOOST_REQUIRE(VerifyUtxoRootsAgainstHeader(pivot_header, chain_id,
                                               decoded_roots, error));

    // Export adaptive sub-shards with max_shard_leaves = 6 so shard 0x2A splits to depth > 8.
    std::vector<UtxoShardMessage> shards;
    BOOST_REQUIRE(ExportAdaptiveUtxoShards(utxo, roots_msg.pivot_block_id,
                                           shards, error,
                                           /*max_shard_leaves=*/6));
    bool saw_deeper_subshard = false;
    for (const auto &s : shards) {
        if (s.prefix_depth > 8) saw_deeper_subshard = true;
        std::vector<uint8_t> swire;
        BOOST_REQUIRE(EncodeUtxoShardMessage(s, swire, error));
        UtxoShardMessage sdecoded{};
        BOOST_REQUIRE(DecodeUtxoShardMessage(swire, sdecoded, error));
        const uint8_t d8 = static_cast<uint8_t>(sdecoded.prefix_bits & 0xFFu);
        BOOST_REQUIRE(VerifyAndBuildUtxoShard(decoded_roots.shards[d8],
                                              pivot_height, sdecoded, nullptr,
                                              error));
    }
    BOOST_CHECK(saw_deeper_subshard);

    // Assemble full pivot UtxoSet.
    UtxoSet assembled;
    MonetaryState assembled_monetary{};
    BOOST_REQUIRE(AssembleAndVerifyFastSyncPivot(
        pivot_header, chain_id, decoded_roots, shards, assembled,
        assembled_monetary, error));
    BOOST_CHECK(assembled.Root() == utxo.Root());
    BOOST_CHECK_EQUAL(assembled.Size(), utxo.Size());
}

BOOST_AUTO_TEST_CASE(adversarial_hole_11_13_14_15_defenses) {
    ChainId chain_id{};
    chain_id[0] = 0x99;
    const uint64_t pivot_height = 200;
    const MonetaryState monetary = MakeTestMonetaryState();

    UtxoSet utxo;
    const lotus::v2::Coin coin_s1 = MakeCoinWithIndex(0x01, 1, 2000, 50);
    const lotus::v2::Coin coin_s2_a = MakeCoinWithIndex(0x02, 1, 3000, 60);
    const lotus::v2::Coin coin_s2_b = MakeCoinWithIndex(0x02, 2, 4000, 70);
    BOOST_REQUIRE(utxo.Insert(coin_s1));
    BOOST_REQUIRE(utxo.Insert(coin_s2_a));
    BOOST_REQUIRE(utxo.Insert(coin_s2_b));

    const Header pivot_header =
        MakePivotHeader(chain_id, pivot_height, utxo.Root(), monetary);
    UtxoRootsMessage roots_msg{};
    std::string error;
    BOOST_REQUIRE(ExportUtxoRoots(utxo, chain_id, pivot_header, monetary,
                                  roots_msg, error));

    // The coins determine the actual tag even when the roots message
    // gives a different nonempty hint. A different digest must still fail.
    {
        UtxoRootsMessage spoofed = roots_msg;
        spoofed.shards[0x01].cardinality_tag = 2;
        BOOST_CHECK(VerifyUtxoRootsAgainstHeader(pivot_header, chain_id,
                                                 spoofed, error));
        UtxoShardMessage shard_s1{};
        BOOST_REQUIRE(ExportUtxoShard(utxo, roots_msg.pivot_block_id, 8, 0x01,
                                      shard_s1, error));
        BOOST_CHECK(VerifyAndBuildUtxoShard(roots_msg.shards[0x01], pivot_height,
                                            shard_s1, nullptr, error));
        ShardRootEntry computed{};
        BOOST_REQUIRE(VerifyAndBuildUtxoShard(spoofed.shards[0x01], pivot_height,
                                              shard_s1, &computed, error));
        BOOST_CHECK(computed == roots_msg.shards[0x01]);
        BOOST_CHECK(!VerifyAndBuildUtxoShard(roots_msg.shards[0x02], pivot_height,
                                             shard_s1, nullptr, error));
    }

    UtxoShardMessage shard_s2{};
    BOOST_REQUIRE(ExportUtxoShard(utxo, roots_msg.pivot_block_id, 8, 0x02,
                                  shard_s2, error));

    // Hole 11b: Cross-shard key smuggling (injecting coin from shard 0x01 into shard 0x02).
    {
        UtxoShardMessage smuggled = shard_s2;
        smuggled.coins.push_back(coin_s1);
        BOOST_CHECK(!VerifyAndBuildUtxoShard(
            roots_msg.shards[0x02], pivot_height, smuggled, nullptr, error));
    }

    // Hole 11c: Unsorted / duplicate coin keys in shard.
    {
        UtxoShardMessage unsorted = shard_s2;
        std::reverse(unsorted.coins.begin(), unsorted.coins.end());
        BOOST_CHECK(!VerifyAndBuildUtxoShard(
            roots_msg.shards[0x02], pivot_height, unsorted, nullptr, error));
    }

    // Hole 11d: Burn output (flags & 0x02) smuggled in shard.
    {
        UtxoShardMessage burned = shard_s2;
        burned.coins[0].output.flags = 0x02;
        burned.coins[0].output.paths.clear();
        BOOST_CHECK(!VerifyAndBuildUtxoShard(
            roots_msg.shards[0x02], pivot_height, burned, nullptr, error));
    }

    // Hole 11e: Coin creation_height > pivot_height.
    {
        UtxoShardMessage future_coin = shard_s2;
        future_coin.coins[0].creation_height = pivot_height + 1;
        BOOST_CHECK(!VerifyAndBuildUtxoShard(roots_msg.shards[0x02],
                                             pivot_height, future_coin, nullptr,
                                             error));
    }

    // Hole 15: Exceeding 4096 leaves or invalid prefix_depth.
    {
        UtxoShardMessage oversized = shard_s2;
        oversized.coins.resize(kMaxUtxoShardLeaves + 1, coin_s2_a);
        BOOST_CHECK(!VerifyAndBuildUtxoShard(
            roots_msg.shards[0x02], pivot_height, oversized, nullptr, error));

        UtxoShardMessage bad_depth = shard_s2;
        bad_depth.prefix_depth = 17;
        BOOST_CHECK(!VerifyAndBuildUtxoShard(
            roots_msg.shards[0x02], pivot_height, bad_depth, nullptr, error));
    }

    // Holes 13 & 14: Dual Pivot Authentication Gate and 10-block Pivot Safety Cushion.
    {
        FastSyncPivotCandidate cand{};
        cand.pivot_height = 500;
        cand.best_header_height = 600;
        cand.has_minimum_chain_work = false;
        cand.is_avalanche_finalized = true;
        BOOST_CHECK(!CheckFastSyncPivotEligibility(cand, error));

        cand.has_minimum_chain_work = true;
        cand.is_avalanche_finalized = false;
        cand.buried_blocks = 99;
        cand.distinct_netgroup_confirmations = 3;
        BOOST_CHECK(!CheckFastSyncPivotEligibility(cand, error));

        cand.buried_blocks = 100;
        cand.distinct_netgroup_confirmations = 2;
        BOOST_CHECK(!CheckFastSyncPivotEligibility(cand, error));

        cand.distinct_netgroup_confirmations = 3;
        cand.pivot_height = 595; // Only 5 blocks below tip (< 10 cushion).
        BOOST_CHECK(!CheckFastSyncPivotEligibility(cand, error));

        cand.pivot_height = 500;
        BOOST_CHECK(CheckFastSyncPivotEligibility(cand, error));
    }
}

BOOST_AUTO_TEST_CASE(block_undo_request_wire_roundtrip) {
    const auto &all_types = getAllNetMessageTypes();
    BOOST_CHECK(std::find(all_types.begin(), all_types.end(),
                          std::string(NetMsgType::GETBLOCKUNDO)) !=
                all_types.end());
    BOOST_CHECK(std::find(all_types.begin(), all_types.end(),
                          std::string(NetMsgType::BLOCKUNDO)) !=
                all_types.end());

    GetBlockUndoRequest ureq{};
    ureq.block_id.fill(0x55);
    const auto ureq_wire = EncodeGetBlockUndoRequest(ureq);
    GetBlockUndoRequest ureq_decoded{};
    std::string error;
    BOOST_REQUIRE(DecodeGetBlockUndoRequest(ureq_wire, ureq_decoded, error));
    BOOST_CHECK(ureq_decoded == ureq);
}

BOOST_AUTO_TEST_CASE(fast_sync_wire_and_validation_edge_cases) {
    std::string error;
    ChainId chain_id{};
    chain_id[0] = 0x42;
    const uint64_t pivot_height = 100;
    const MonetaryState monetary = MakeTestMonetaryState();

    // 1. CheckFastSyncPivotEligibility: pivot_height > best_header_height
    {
        FastSyncPivotCandidate cand{};
        cand.has_minimum_chain_work = true;
        cand.pivot_height = 700;
        cand.best_header_height = 600;
        BOOST_CHECK(!CheckFastSyncPivotEligibility(cand, error));
    }

    // 2. FoldShardPair & FoldDepth8ShardRoots invalid entry checks
    {
        ShardRootEntry invalid_entry{3, EmptyUtxoRoot()};
        ShardRootEntry valid_empty{0, EmptyUtxoRoot()};
        ShardRootEntry out_entry{};
        BOOST_CHECK(!FoldShardPair(0, 0, invalid_entry, valid_empty, out_entry));

        std::array<ShardRootEntry, kFastSyncShardCount> bad_shards{};
        for (auto &s : bad_shards) {
            s = valid_empty;
        }
        bad_shards[0] = invalid_entry;
        BOOST_CHECK(!FoldDepth8ShardRoots(bad_shards, &error).has_value());
    }

    // 3. Wire decode/encode validation gates
    {
        GetUtxoRootsRequest rreq{};
        BOOST_CHECK(!DecodeGetUtxoRootsRequest({0x01, 0x02}, rreq, error));

        UtxoRootsMessage rmsg{};
        BOOST_CHECK(!DecodeUtxoRootsMessage({0x01, 0x02}, rmsg, error));
        auto valid_roots_wire = EncodeUtxoRootsMessage(rmsg);
        // Set invalid cardinality_tag = 3 on shard 0, which follows the
        // block id, the height and the monetary record.
        valid_roots_wire[32 + 8 + lotus::v2::MONETARY_RECORD_BYTES] = 3;
        BOOST_CHECK(!DecodeUtxoRootsMessage(valid_roots_wire, rmsg, error));

        GetUtxoShardRequest sreq{};
        std::vector<uint8_t> sbytes;
        sreq.prefix_depth = 7;
        BOOST_CHECK(!EncodeGetUtxoShardRequest(sreq, sbytes, error));
        sreq.prefix_depth = 8;
        sreq.prefix_bits = 0x0100;
        BOOST_CHECK(!EncodeGetUtxoShardRequest(sreq, sbytes, error));
        BOOST_CHECK(!DecodeGetUtxoShardRequest({0x01}, sreq, error));
        std::vector<uint8_t> bad_sreq(35, 0);
        bad_sreq[32] = 7;
        BOOST_CHECK(!DecodeGetUtxoShardRequest(bad_sreq, sreq, error));
        bad_sreq[32] = 8;
        bad_sreq[34] = 1; // prefix_bits = 0x0100
        BOOST_CHECK(!DecodeGetUtxoShardRequest(bad_sreq, sreq, error));

        UtxoShardMessage smsg{};
        smsg.prefix_depth = 7;
        BOOST_CHECK(!EncodeUtxoShardMessage(smsg, sbytes, error));
        smsg.prefix_depth = 8;
        smsg.prefix_bits = 0x0100;
        BOOST_CHECK(!EncodeUtxoShardMessage(smsg, sbytes, error));
        smsg.prefix_bits = 0;
        smsg.prefix_depth = 9; // expects 1 boundary sibling
        BOOST_CHECK(!EncodeUtxoShardMessage(smsg, sbytes, error));
        smsg.prefix_depth = 8;
        smsg.coins.resize(kMaxUtxoShardLeaves + 1);
        BOOST_CHECK(!EncodeUtxoShardMessage(smsg, sbytes, error));
        smsg.coins.resize(1); // empty branches -> EncodeCoin fails
        BOOST_CHECK(!EncodeUtxoShardMessage(smsg, sbytes, error));

        // Encode & decode 260 coins (exercises 2-byte CompactSize 253..65535)
        smsg.coins.clear();
        for (uint32_t i = 0; i < 260; ++i) {
            smsg.coins.push_back(MakeCoinWithIndex(0x01, i + 1, 1000 + i, 10));
        }
        BOOST_REQUIRE(EncodeUtxoShardMessage(smsg, sbytes, error));
        UtxoShardMessage sdecoded{};
        BOOST_REQUIRE(DecodeUtxoShardMessage(sbytes, sdecoded, error));
        BOOST_CHECK_EQUAL(sdecoded.coins.size(), 260U);

        // ReadCompactSize (253, 254, 255) and DecodeCanonicalCoinBytes edge cases
        auto make_shard_hdr = [](const std::vector<uint8_t> &tail) {
            std::vector<uint8_t> b(35, 0);
            b[32] = 8;
            b.insert(b.end(), tail.begin(), tail.end());
            return b;
        };
        // 253 with < 2 bytes and non-canonical < 253
        BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr({253, 0}), sdecoded, error));
        BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr({253, 10, 0}), sdecoded, error));
        // 254 with < 4 bytes, non-canonical < 0x10000, and valid 0x10000 (> max 4096)
        BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr({254, 1, 2}), sdecoded, error));
        BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr({254, 1, 0, 0, 0}), sdecoded, error));
        BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr({254, 0, 0, 1, 0}), sdecoded, error));
        // 255 with < 8 bytes, non-canonical < 0x100000000, and valid 0x100000000 (> max 4096)
        BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr({255, 1, 2, 3}), sdecoded, error));
        BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr({255, 1, 0, 0, 0, 0, 0, 0, 0}), sdecoded, error));
        BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr({255, 0, 0, 0, 0, 1, 0, 0, 0}), sdecoded, error));
        // Coin record with coin_len = 10 (< 54 -> invalid coin byte length, lines 90-92)
        {
            std::vector<uint8_t> short_coin = {1, 10};
            short_coin.resize(12, 0);
            BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr(short_coin), sdecoded, error));
        }
        // Coin record with coin_len = 54, output length = 20 (invalid coin output framing, lines 104-106)
        {
            std::vector<uint8_t> bad_frame_coin = {1, 54};
            bad_frame_coin.resize(2 + 54, 0);
            bad_frame_coin[2 + 36] = 20;
            BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr(bad_frame_coin), sdecoded, error));
        }
        // Coin record with coin_len = 55, output length = 1, invalid output byte 0xFF (lines 110-111)
        {
            std::vector<uint8_t> bad_out_coin = {1, 55};
            bad_out_coin.resize(2 + 55, 0);
            bad_out_coin[2 + 36] = 1;
            bad_out_coin[2 + 37] = 0xFF;
            BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr(bad_out_coin), sdecoded, error));
        }
        // Coin record with valid burn output (passes DecodeOutput, fails EncodeCoin in DecodeCanonicalCoinBytes, lines 124-126)
        {
            Output burn_out = MakeSpendableOutput(500);
            burn_out.flags = 0x02;
            burn_out.paths.clear();
            std::vector<uint8_t> burn_out_bytes;
            BOOST_REQUIRE(EncodeOutput(burn_out, burn_out_bytes, error));
            std::vector<uint8_t> burn_coin_rec(36, 0x11);
            burn_coin_rec.push_back(static_cast<uint8_t>(burn_out_bytes.size()));
            burn_coin_rec.insert(burn_coin_rec.end(), burn_out_bytes.begin(),
                                 burn_out_bytes.end());
            burn_coin_rec.resize(burn_coin_rec.size() + 17, 0);
            std::vector<uint8_t> tail = {1, static_cast<uint8_t>(burn_coin_rec.size())};
            tail.insert(tail.end(), burn_coin_rec.begin(), burn_coin_rec.end());
            BOOST_CHECK(!DecodeUtxoShardMessage(make_shard_hdr(tail), sdecoded, error));
        }

        // Trailing bytes in utxoshard
        auto trailing_sbytes = sbytes;
        trailing_sbytes.push_back(0x00);
        BOOST_CHECK(!DecodeUtxoShardMessage(trailing_sbytes, sdecoded, error));

        // Truncated utxoshard cases
        BOOST_CHECK(!DecodeUtxoShardMessage({0x01, 0x02}, sdecoded, error));
        std::vector<uint8_t> bad_smsg(36, 0);
        bad_smsg[32] = 7;
        BOOST_CHECK(!DecodeUtxoShardMessage(bad_smsg, sdecoded, error));
        bad_smsg[32] = 8;
        bad_smsg[34] = 1;
        BOOST_CHECK(!DecodeUtxoShardMessage(bad_smsg, sdecoded, error));
        bad_smsg[34] = 0;
        bad_smsg[32] = 10; // expects 2 siblings (64 bytes), only 1 byte left
        BOOST_CHECK(!DecodeUtxoShardMessage(bad_smsg, sdecoded, error));

        // Corrupt the coinbase flag in the versioned canonical coin tail.
        auto bad_cb_sbytes = sbytes;
        bad_cb_sbytes[bad_cb_sbytes.size() - COIN_METADATA_BYTES + 16] = 2;
        BOOST_CHECK(!DecodeUtxoShardMessage(bad_cb_sbytes, sdecoded, error));

        // Truncated coin record
        auto trunc_coin_sbytes = sbytes;
        trunc_coin_sbytes.pop_back();
        BOOST_CHECK(!DecodeUtxoShardMessage(trunc_coin_sbytes, sdecoded, error));

        // GetBlockUndoRequest / BlockUndoMessage wire errors
        GetBlockUndoRequest ureq{};
        BOOST_CHECK(!DecodeGetBlockUndoRequest({0x01}, ureq, error));
        BlockUndoMessage umsg{};
        umsg.prior_spent_coins.resize(1); // empty branches -> EncodeCoin fails
        std::vector<uint8_t> ubytes;
        BOOST_CHECK(!EncodeBlockUndoMessage(umsg, umsg.prior_spent_coins.size(), ubytes, error));
        umsg.prior_spent_coins[0] = MakeCoinWithIndex(0x01, 1, 1000, 10);
        BOOST_REQUIRE(EncodeBlockUndoMessage(umsg, umsg.prior_spent_coins.size(), ubytes, error));
        // Encode & decode 65536 coins in BlockUndoMessage (exercises 4-byte WriteCompactSize/ReadCompactSize 254)
        {
            BlockUndoMessage big_umsg{};
            big_umsg.prior_spent_coins.assign(65536, umsg.prior_spent_coins[0]);
            std::vector<uint8_t> big_ubytes;
            BOOST_REQUIRE(EncodeBlockUndoMessage(big_umsg, big_umsg.prior_spent_coins.size(), big_ubytes, error));
            BlockUndoMessage big_udecoded{};
            BOOST_REQUIRE(DecodeBlockUndoMessage(big_ubytes, UINT64_MAX, big_udecoded, error));
            BOOST_CHECK_EQUAL(big_udecoded.prior_spent_coins.size(), 65536U);
            // More coins than the caller's bound.
            BOOST_CHECK(!EncodeBlockUndoMessage(big_umsg, 65535, big_ubytes, error));
            std::vector<uint8_t> bad_count_ubytes(88, 0);
            bad_count_ubytes.insert(bad_count_ubytes.end(), {255, 0, 0, 0, 0, 1, 0, 0, 0});
            BOOST_CHECK(!DecodeBlockUndoMessage(bad_count_ubytes, UINT64_MAX, big_udecoded, error));
        }
        auto trailing_ubytes = ubytes;
        trailing_ubytes.push_back(0);
        BlockUndoMessage udecoded{};
        BOOST_CHECK(!DecodeBlockUndoMessage(trailing_ubytes, UINT64_MAX, udecoded, error));
        auto bad_cb_ubytes = ubytes;
        bad_cb_ubytes[bad_cb_ubytes.size() - COIN_METADATA_BYTES + 16] = 2;
        BOOST_CHECK(!DecodeBlockUndoMessage(bad_cb_ubytes, UINT64_MAX, udecoded, error));
        auto trunc_ubytes = ubytes;
        trunc_ubytes.pop_back();
        BOOST_CHECK(!DecodeBlockUndoMessage(trunc_ubytes, UINT64_MAX, udecoded, error));
        BOOST_CHECK(!DecodeBlockUndoMessage({0x01, 0x02}, UINT64_MAX, udecoded, error));
    }

    // 4. VerifyUtxoRootsAgainstHeader, VerifyAndBuildUtxoShard, Export*, AssembleAndVerifyFastSyncPivot
    {
        UtxoSet utxo;
        const auto c1 = MakeCoinWithIndex(0x01, 1, 1000, 10);
        const auto c2 = MakeCoinWithIndex(0x02, 1, 2000, 10);
        const auto c3 = MakeCoinWithIndex(0x02, 2, 3000, 10);
        BOOST_REQUIRE(utxo.Insert(c1));
        BOOST_REQUIRE(utxo.Insert(c2));
        BOOST_REQUIRE(utxo.Insert(c3));

        const Header pivot_hdr =
            MakePivotHeader(chain_id, pivot_height, utxo.Root(), monetary);
        UtxoRootsMessage roots{};
        BOOST_REQUIRE(
            ExportUtxoRoots(utxo, chain_id, pivot_hdr, monetary, roots, error));

        Header bad_ver_hdr = pivot_hdr;
        bad_ver_hdr.time = MAX_TIME + 1;
        BOOST_CHECK(
            !ExportUtxoRoots(utxo, chain_id, bad_ver_hdr, monetary, roots, error));
        Header bad_sr_hdr = pivot_hdr;
        bad_sr_hdr.state_root[0] ^= 0xFF;
        BOOST_CHECK(
            !ExportUtxoRoots(utxo, chain_id, bad_sr_hdr, monetary, roots, error));

        UtxoRootsMessage bad_id_roots = roots;
        bad_id_roots.pivot_block_id[0] ^= 0xFF;
        BOOST_CHECK(!VerifyUtxoRootsAgainstHeader(pivot_hdr, chain_id,
                                                  bad_id_roots, error));
        UtxoRootsMessage bad_ht_roots = roots;
        bad_ht_roots.height = pivot_height + 1;
        BOOST_CHECK(!VerifyUtxoRootsAgainstHeader(pivot_hdr, chain_id,
                                                  bad_ht_roots, error));
        UtxoRootsMessage bad_mon_roots = roots;
        bad_mon_roots.monetary_state.fill(0);
        BOOST_CHECK(!VerifyUtxoRootsAgainstHeader(pivot_hdr, chain_id,
                                                  bad_mon_roots, error));
        UtxoRootsMessage bad_tag_roots = roots;
        bad_tag_roots.shards[0].cardinality_tag = 3;
        BOOST_CHECK(!VerifyUtxoRootsAgainstHeader(pivot_hdr, chain_id,
                                                  bad_tag_roots, error));

        // Shard 0x01 has 1 coin (cardinality_tag == 1), shard 0x02 has 2 coins (cardinality_tag == 2),
        // shard 0x00 has 0 coins (cardinality_tag == 0).
        const uint16_t tag1_s = 0x01;
        const uint16_t tag2_s = 0x02;
        const uint16_t empty_s = 0x00;

        UtxoShardMessage s_out{};
        BOOST_CHECK(!ExportUtxoShard(utxo, roots.pivot_block_id, 7, 0, s_out,
                                     error));
        BOOST_CHECK(!ExportUtxoShard(utxo, roots.pivot_block_id, 8, 0x0100,
                                     s_out, error));
        BOOST_CHECK(!ExportUtxoShard(utxo, roots.pivot_block_id, 8, tag2_s,
                                     s_out, error, /*max_shard_leaves=*/1));
        std::vector<UtxoShardMessage> adaptive_out;
        BOOST_CHECK(!ExportAdaptiveUtxoShards(utxo, roots.pivot_block_id,
                                              adaptive_out, error, 0));

        // SplitAndExportShardsRecursive empty branch (lines 173-174) and depth-16 limit (lines 185-187):
        // Two coins with identical tx_id[0..1] share all 16 prefix bits of OutpointKey!
        {
            UtxoSet same16_utxo;
            lotus::v2::Coin sc1 = MakeCoinWithIndex(0x09, 1, 1000, 10);
            lotus::v2::Coin sc2 = MakeCoinWithIndex(0x09, 2, 2000, 10);
            sc2.outpoint.tx_id[1] = sc1.outpoint.tx_id[1];
            BOOST_REQUIRE(same16_utxo.Insert(sc1));
            BOOST_REQUIRE(same16_utxo.Insert(sc2));
            std::vector<UtxoShardMessage> fail_adaptive;
            BOOST_CHECK(!ExportAdaptiveUtxoShards(same16_utxo,
                                                  roots.pivot_block_id,
                                                  fail_adaptive, error, 1));

            // Exercise ComputeSubtreeEntry failure paths (lines 146-147, 162-163, 179-180, 781-783)
            auto &mutable_coins =
                const_cast<std::vector<lotus::v2::Coin> &>(same16_utxo.Coins());
            mutable_coins.push_back(sc1); // duplicate OutpointKey -> depth >= 256 in ComputeSubtreeEntry
            const uint16_t opp_prefix9 = static_cast<uint16_t>(
                OutpointPrefixBits(OutpointKey(sc1.outpoint), 9) ^ 0x0100u);
            BOOST_CHECK(!ExportUtxoShard(same16_utxo, roots.pivot_block_id, 9,
                                         opp_prefix9, s_out, error));
            mutable_coins.pop_back();
            mutable_coins[0].output.branches.clear(); // UtxoLeaf fails on sc1
            mutable_coins[1].outpoint.tx_id[1] ^= 1u; // differ at depth 8 so depth-9 split calls ExportUtxoShard
            BOOST_CHECK(!ExportAdaptiveUtxoShards(same16_utxo,
                                                  roots.pivot_block_id,
                                                  fail_adaptive, error, 1));
        }

        // VerifyAndBuildUtxoShard edge cases: invalid expected entry, prefix_bits out of range,
        // boundary_siblings mismatch, unencodable coin (empty branches), and empty sub-shard sibling folding
        BOOST_REQUIRE(ExportUtxoShard(utxo, roots.pivot_block_id, 8, tag1_s,
                                      s_out, error));
        ShardRootEntry bad_expected{3, EmptyUtxoRoot()};
        BOOST_CHECK(!VerifyAndBuildUtxoShard(bad_expected, pivot_height, s_out,
                                             nullptr, error));
        UtxoShardMessage bad_bits_shard = s_out;
        bad_bits_shard.prefix_bits = 0x0100;
        BOOST_CHECK(!VerifyAndBuildUtxoShard(roots.shards[tag1_s],
                                             pivot_height, bad_bits_shard,
                                             nullptr, error));
        UtxoShardMessage bad_sib_shard = s_out;
        bad_sib_shard.boundary_siblings.push_back(EmptyUtxoRoot());
        BOOST_CHECK(!VerifyAndBuildUtxoShard(roots.shards[tag1_s],
                                             pivot_height, bad_sib_shard,
                                             nullptr, error));
        UtxoShardMessage bad_leaf_shard = s_out;
        bad_leaf_shard.coins[0].output.branches.clear();
        BOOST_CHECK(!VerifyAndBuildUtxoShard(roots.shards[tag1_s],
                                             pivot_height, bad_leaf_shard,
                                             nullptr, error));

        // Empty sub-shard with non-empty boundary siblings (exercises lines 431 and 441-453)
        UtxoShardMessage empty_sub{};
        empty_sub.pivot_block_id = roots.pivot_block_id;
        empty_sub.prefix_depth = 10;
        empty_sub.prefix_bits = tag1_s;
        empty_sub.boundary_siblings = {EmptyUtxoRoot(),
                                       roots.shards[tag1_s].subtree_root};
        BOOST_CHECK(VerifyAndBuildUtxoShard(roots.shards[tag1_s],
                                            pivot_height, empty_sub, nullptr,
                                            error));
        empty_sub.boundary_siblings = {roots.shards[tag1_s].subtree_root,
                                       roots.shards[tag1_s].subtree_root};
        BOOST_CHECK(!VerifyAndBuildUtxoShard(roots.shards[tag1_s],
                                             pivot_height, empty_sub, nullptr,
                                             error));

        // AssembleAndVerifyFastSyncPivot error branches
        BOOST_REQUIRE(ExportAdaptiveUtxoShards(utxo, roots.pivot_block_id,
                                               adaptive_out, error));
        UtxoSet out_u;
        MonetaryState out_m{};
        // Both nonempty hints describe the same authenticated commitment.
        // The assembled coins must still match the complete depth-8 digest.
        for (uint8_t hint : {1, 2}) {
            auto equivalent = roots;
            equivalent.shards[tag1_s].cardinality_tag = hint;
            equivalent.shards[tag2_s].cardinality_tag = hint;
            BOOST_CHECK_MESSAGE(AssembleAndVerifyFastSyncPivot(
                pivot_hdr, chain_id, equivalent, adaptive_out, out_u, out_m,
                error), error);
        }
        // Invalid roots_msg (lines 849-850)
        BOOST_CHECK(!AssembleAndVerifyFastSyncPivot(
            pivot_hdr, chain_id, bad_id_roots, adaptive_out, out_u, out_m, error));
        // Missing shards
        BOOST_CHECK(!AssembleAndVerifyFastSyncPivot(
            pivot_hdr, chain_id, roots, {}, out_u, out_m, error));
        // Duplicate shard prefix
        auto dup_shards = adaptive_out;
        dup_shards.push_back(adaptive_out[0]);
        BOOST_CHECK(!AssembleAndVerifyFastSyncPivot(
            pivot_hdr, chain_id, roots, dup_shards, out_u, out_m, error));
        // Overlapping coin across distinct-prefix subshards (depth 8 and depth 9 for tag1_s, lines 911-913)
        {
            UtxoShardMessage s_depth9{};
            const uint16_t prefix9 =
                OutpointPrefixBits(OutpointKey(c1.outpoint), 9);
            BOOST_REQUIRE(ExportUtxoShard(utxo, roots.pivot_block_id, 9,
                                          prefix9, s_depth9, error));
            auto overlap_shards = adaptive_out;
            overlap_shards.push_back(s_depth9);
            BOOST_CHECK(!AssembleAndVerifyFastSyncPivot(
                pivot_hdr, chain_id, roots, overlap_shards, out_u, out_m,
                error));
        }
        // Mismatched pivot_block_id in shard
        auto bad_pid_shards = adaptive_out;
        bad_pid_shards[0].pivot_block_id[0] ^= 0xFF;
        BOOST_CHECK(!AssembleAndVerifyFastSyncPivot(
            pivot_hdr, chain_id, roots, bad_pid_shards, out_u, out_m, error));
        // Invalid prefix_depth in shard
        auto bad_pdepth_shards = adaptive_out;
        bad_pdepth_shards[0].prefix_depth = 7;
        BOOST_CHECK(!AssembleAndVerifyFastSyncPivot(
            pivot_hdr, chain_id, roots, bad_pdepth_shards, out_u, out_m, error));
        // Invalid subshard inside non-empty depth-8 shard (lines 907-908)
        auto bad_sub_shards = adaptive_out;
        bad_sub_shards[0].boundary_siblings.push_back(EmptyUtxoRoot());
        BOOST_CHECK(!AssembleAndVerifyFastSyncPivot(
            pivot_hdr, chain_id, roots, bad_sub_shards, out_u, out_m, error));
        // Incomplete subshard coverage for split depth-8 shard (lines 926-929)
        std::vector<UtxoShardMessage> split_shards;
        BOOST_REQUIRE(ExportAdaptiveUtxoShards(utxo, roots.pivot_block_id,
                                               split_shards, error,
                                               /*max_shard_leaves=*/1));
        BOOST_REQUIRE_GT(split_shards.size(), adaptive_out.size());
        split_shards.pop_back();
        BOOST_CHECK(!AssembleAndVerifyFastSyncPivot(
            pivot_hdr, chain_id, roots, split_shards, out_u, out_m, error));
        // Valid empty depth-8 shard supplied in shards list, plus invalid empty subshard (lines 877-878)
        UtxoShardMessage empty_s0{};
        BOOST_REQUIRE(ExportUtxoShard(utxo, roots.pivot_block_id, 8, empty_s,
                                      empty_s0, error));
        auto with_empty_s0 = adaptive_out;
        with_empty_s0.push_back(empty_s0);
        BOOST_CHECK(AssembleAndVerifyFastSyncPivot(
            pivot_hdr, chain_id, roots, with_empty_s0, out_u, out_m, error));
        auto with_bad_empty_s0 = adaptive_out;
        UtxoShardMessage bad_empty_s0 = empty_s0;
        bad_empty_s0.boundary_siblings.push_back(EmptyUtxoRoot());
        with_bad_empty_s0.push_back(bad_empty_s0);
        BOOST_CHECK(!AssembleAndVerifyFastSyncPivot(
            pivot_hdr, chain_id, roots, with_bad_empty_s0, out_u, out_m, error));
    }
}

BOOST_AUTO_TEST_CASE(parallel_smt_batch_import_and_circulating_supply) {
    UtxoSet utxo;
    for (uint32_t i = 0; i < 64; ++i) {
        BOOST_REQUIRE(utxo.Insert(
            MakeCoinWithIndex(static_cast<uint8_t>(i * 3 + 1), i + 1,
                              1000 + i * 10, 25)));
    }
    const MonetaryState mon = MakeTestMonetaryState();
    uint256 raw_hash{};
    raw_hash.begin()[0] = 0x58;
    const BlockHash pivot_hash{raw_hash};

    ImportV2BlockStateCoinsAndMonetary(pivot_hash, utxo.Coins(), mon,
                                       lotus::v2::HeaderHistoryFrontier{}, {},
                                       /*nBits=*/0x207fffff, /*is_tip=*/true);

    std::vector<lotus::v2::Coin> exported_coins;
    MonetaryState exported_mon{};
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(pivot_hash, 25,
                                                  exported_coins,
                                                  exported_mon));
    BOOST_CHECK_EQUAL(exported_coins.size(), 64U);
    BOOST_CHECK(EncodeMonetaryState(exported_mon) == EncodeMonetaryState(mon));

    UtxoSet reconstructed;
    for (const auto &c : exported_coins) {
        BOOST_REQUIRE(reconstructed.Insert(c));
    }
    BOOST_CHECK(reconstructed.Root() == utxo.Root());
}

BOOST_AUTO_TEST_CASE(shard_fold_passes_a_lone_side_up) {
    // A pair of subtrees with one empty side is the other side itself,
    // whatever it holds; only two non-empty sides make a node, which hashes
    // its depth and the shared prefix bits below it.
    const ShardRootEntry empty{0, EmptyUtxoRoot()};
    const lotus::v2::Coin lone = MakeCoinWithIndex(0x82, 1, 1000);
    lotus::v2::Hash lone_digest;
    BOOST_REQUIRE(UtxoLeaf(lone, lone_digest));
    const ShardRootEntry leaf{1, lone_digest};
    // Three outputs of one transaction: all in shard 0x02, one sub-prefix.
    std::vector<lotus::v2::Coin> outputs;
    UtxoSet many;
    for (uint32_t i = 0; i < 3; ++i) {
        auto c = MakeCoinWithIndex(0x02, 0, 1000);
        c.outpoint.tx_id[1] = 0;
        c.outpoint.index = i;
        outputs.push_back(c);
        BOOST_REQUIRE(many.Insert(c));
    }
    const ShardRootEntry node{2, many.Root()};
    ShardRootEntry out;
    for (const ShardRootEntry &side : {leaf, node}) {
        BOOST_REQUIRE(FoldShardPair(3, 0b101, empty, side, out));
        BOOST_CHECK(out == side);
        BOOST_REQUIRE(FoldShardPair(3, 0b101, side, empty, out));
        BOOST_CHECK(out == side);
    }
    BOOST_REQUIRE(FoldShardPair(3, 0b101, empty, empty, out));
    BOOST_CHECK(out == empty);
    BOOST_REQUIRE(FoldShardPair(3, 0b101, node, leaf, out));
    lotus::v2::Hash prefix{}, expected;
    prefix[0] = 0b101;
    BOOST_REQUIRE(UtxoNode(3, prefix, node.subtree_root, leaf.subtree_root, expected));
    BOOST_CHECK(out.cardinality_tag == 2 && out.subtree_root == expected);
    BOOST_CHECK_MESSAGE(!FoldShardPair(3, 0b1101, node, leaf, out),
                        "a prefix bit at the pair's depth rejects");

    // One non-empty shard folds to its subtree through all eight levels.
    std::array<ShardRootEntry, kFastSyncShardCount> shards;
    shards.fill(empty);
    shards[0x02] = node;
    BOOST_CHECK(FoldDepth8ShardRoots(shards) == many.Root());
    // Two shards first differing at bit 7 meet in one node at depth 7.
    shards[0x82] = leaf;
    UtxoSet both = many;
    BOOST_REQUIRE(both.Insert(lone));
    BOOST_CHECK(FoldDepth8ShardRoots(shards) == both.Root());

    // A sub-shard that is empty, beside a sibling holding the three outputs:
    // the sibling passes up unchanged to the depth-8 entry.
    UtxoShardMessage sub;
    std::string error;
    const uint16_t empty_bits = 0x002 | (1u << 9);
    BOOST_REQUIRE_MESSAGE(ExportUtxoShard(many, lotus::v2::Hash{}, 10, empty_bits, sub, error),
                          error);
    BOOST_REQUIRE(sub.coins.empty() && sub.boundary_siblings.size() == 2);
    BOOST_CHECK(sub.boundary_siblings[0] == many.Root());
    BOOST_CHECK(sub.boundary_siblings[1] == EmptyUtxoRoot());
    BOOST_CHECK_MESSAGE(VerifyAndBuildUtxoShard(node, 150, sub, nullptr, error), error);
    // The full sub-shard holding them verifies against the same entry.
    BOOST_REQUIRE(ExportUtxoShard(many, lotus::v2::Hash{}, 10, 0x002, sub, error));
    BOOST_REQUIRE(sub.coins.size() == 3);
    BOOST_CHECK_MESSAGE(VerifyAndBuildUtxoShard(node, 150, sub, nullptr, error), error);
}

// A block undo is bounded by the block it is for (the count its caller
// derives from the block) and by its own bytes, not by a fixed count.
// A block spending more than a million coins: its undo round-trips under
// the block's own count, and a count above the block's is refused.
BOOST_AUTO_TEST_CASE(undo_of_a_block_spending_over_a_million_coins) {
    std::string error;
    const lotus::v2::Coin coin = MakeCoinWithIndex(0x01, 1, 1000, 10);
    {
        const uint64_t spent{1'000'001};
        BlockUndoMessage undo{};
        undo.prior_spent_coins.assign(spent, coin);
        undo.prior_spent_coins.back().outpoint.index = 7;
        std::vector<uint8_t> wire;
        BOOST_REQUIRE_MESSAGE(EncodeBlockUndoMessage(undo, spent, wire, error),
                              error);
        BlockUndoMessage decoded{};
        BOOST_REQUIRE_MESSAGE(
            DecodeBlockUndoMessage(wire, spent, decoded, error), error);
        BOOST_CHECK_EQUAL(decoded.prior_spent_coins.size(), spent);
        BOOST_CHECK(decoded.prior_spent_coins.back().outpoint.index == 7);
        BOOST_CHECK(!DecodeBlockUndoMessage(wire, spent - 1, decoded, error));
        BOOST_CHECK(!EncodeBlockUndoMessage(undo, spent - 1, wire, error));
    }

}

// A declared count the payload cannot hold is refused before anything is
// allocated for it, whatever bound the caller gives.
BOOST_AUTO_TEST_CASE(undo_count_beyond_its_payload_is_refused) {
    std::string error;
    for (const std::vector<uint8_t> &count :
         {std::vector<uint8_t>{254, 0xff, 0xff, 0xff, 0xff},
          std::vector<uint8_t>{254, 0x40, 0x42, 0x0f, 0x00},
          std::vector<uint8_t>{2}}) {
        std::vector<uint8_t> wire(32 + MONETARY_RECORD_BYTES, 0);
        wire.insert(wire.end(), count.begin(), count.end());
        // One coin record's worth, short of a second.
        wire.resize(wire.size() + kMinBlockUndoCoinRecordBytes, 0);
        BlockUndoMessage decoded{};
        BOOST_CHECK(!DecodeBlockUndoMessage(
            wire, std::numeric_limits<uint64_t>::max(), decoded, error));
        BOOST_CHECK_EQUAL(error, "blockundo coin count exceeds its payload");
    }

}

BOOST_AUTO_TEST_SUITE_END()

