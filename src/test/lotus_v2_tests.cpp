// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <key.h>
#include <lotus_v2/block_wire.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/disk_state.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/header.h>
#include <lotus_v2/incremental_utxo.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/ordinary_validation.h>
#include <lotus_v2/set_reconciliation.h>
#include <lotus_v2/signing.h>
#include <lotus_v2/sparse_state.h>
#include <lotus_v2/tagged_hash.h>
#include <lotus_v2/transaction.h>
#include <lotus_v2/vendor/blake3/blake3.h>
#include <lotus_v2/vendor/blake3/blake3_impl.h>
#include <lotus_v2/vm.h>
#include <future>
#include <node/snapshot.h>
#include <node/transaction.h>
#include <node/txadmission.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/sigcache.h>
#include <script/scriptcache.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/util/random.h>
#include <test/util/parallel_range.h>
#include <test/util/setup_common.h>
#include <undo.h>
#include <util/fs.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

enum class Blake3Mode {
    Regular,
    Keyed,
    DeriveKey,
};

struct PortableOutput {
    uint32_t input_cv[8];
    uint64_t counter;
    uint8_t block[BLAKE3_BLOCK_LEN];
    uint8_t block_len;
    uint8_t flags;
};

static void PortableCompressChunk(const uint8_t *chunk, size_t chunk_len,
                                  const uint32_t key[8], uint64_t chunk_counter,
                                  uint8_t flags, PortableOutput &out) {
    uint32_t cv[8];
    std::memcpy(cv, key, BLAKE3_KEY_LEN);
    uint8_t blocks_compressed = 0;

    while (chunk_len > BLAKE3_BLOCK_LEN) {
        const uint8_t start_flag = (blocks_compressed == 0) ? CHUNK_START : 0;
        blake3_compress_in_place_portable(cv, chunk, BLAKE3_BLOCK_LEN,
                                          chunk_counter, flags | start_flag);
        chunk += BLAKE3_BLOCK_LEN;
        chunk_len -= BLAKE3_BLOCK_LEN;
        blocks_compressed += 1;
    }

    std::memcpy(out.input_cv, cv, 32);
    out.counter = chunk_counter;
    std::memset(out.block, 0, BLAKE3_BLOCK_LEN);
    if (chunk_len > 0) {
        std::memcpy(out.block, chunk, chunk_len);
    }
    out.block_len = static_cast<uint8_t>(chunk_len);
    const uint8_t start_flag = (blocks_compressed == 0) ? CHUNK_START : 0;
    out.flags = flags | start_flag | CHUNK_END;
}

static void PortableOutputChainingValue(const PortableOutput &out,
                                        uint8_t cv_bytes[32]) {
    uint32_t cv_words[8];
    std::memcpy(cv_words, out.input_cv, 32);
    blake3_compress_in_place_portable(cv_words, out.block, out.block_len,
                                      out.counter, out.flags);
    store_cv_words(cv_bytes, cv_words);
}

static void PortableOutputRootBytes(const PortableOutput &out, uint8_t *dest,
                                    size_t dest_len) {
    uint64_t output_block_counter = 0;
    while (dest_len > 0) {
        uint8_t wide_buf[64];
        blake3_compress_xof_portable(out.input_cv, out.block, out.block_len,
                                     output_block_counter, out.flags | ROOT,
                                     wide_buf);
        const size_t take = (dest_len < 64) ? dest_len : 64;
        std::memcpy(dest, wide_buf, take);
        dest += take;
        dest_len -= take;
        output_block_counter += 1;
    }
}

static PortableOutput PortableSubtreeOutput(const uint8_t *input,
                                            size_t input_len,
                                            const uint32_t key[8],
                                            uint64_t chunk_counter,
                                            uint8_t flags) {
    if (input_len <= BLAKE3_CHUNK_LEN) {
        PortableOutput out{};
        PortableCompressChunk(input, input_len, key, chunk_counter, flags, out);
        return out;
    }
    const size_t full_chunks = (input_len - 1) / BLAKE3_CHUNK_LEN;
    const size_t left_chunks = round_down_to_power_of_2(full_chunks);
    const size_t left_len = left_chunks * BLAKE3_CHUNK_LEN;

    const PortableOutput left_out =
        PortableSubtreeOutput(input, left_len, key, chunk_counter, flags);
    const PortableOutput right_out = PortableSubtreeOutput(
        input + left_len, input_len - left_len, key,
        chunk_counter + left_chunks, flags);

    PortableOutput parent{};
    std::memcpy(parent.input_cv, key, 32);
    parent.counter = 0;
    PortableOutputChainingValue(left_out, parent.block);
    PortableOutputChainingValue(right_out, parent.block + 32);
    parent.block_len = BLAKE3_BLOCK_LEN;
    parent.flags = flags | PARENT;
    return parent;
}

// Reference BLAKE3 evaluation that exclusively calls *_portable C primitives.
static void PortableBlake3Hash(const uint8_t *input, size_t input_len,
                               Blake3Mode mode,
                               const uint8_t keyed_key[BLAKE3_KEY_LEN],
                               const char *derive_context, uint8_t *out,
                               size_t out_len) {
    uint32_t key_words[8];
    uint8_t flags = 0;

    if (mode == Blake3Mode::Regular) {
        std::memcpy(key_words, IV, 32);
        flags = 0;
    } else if (mode == Blake3Mode::Keyed) {
        load_key_words(keyed_key, key_words);
        flags = KEYED_HASH;
    } else {
        const size_t ctx_len = std::strlen(derive_context);
        const PortableOutput ctx_out = PortableSubtreeOutput(
            reinterpret_cast<const uint8_t *>(derive_context), ctx_len, IV, 0,
            DERIVE_KEY_CONTEXT);
        uint8_t context_key[BLAKE3_KEY_LEN];
        PortableOutputRootBytes(ctx_out, context_key, BLAKE3_KEY_LEN);
        load_key_words(context_key, key_words);
        flags = DERIVE_KEY_MATERIAL;
    }

    const PortableOutput root_out =
        PortableSubtreeOutput(input, input_len, key_words, 0, flags);
    PortableOutputRootBytes(root_out, out, out_len);
}

static void SimdBlake3Hash(const uint8_t *input, size_t input_len,
                           Blake3Mode mode,
                           const uint8_t keyed_key[BLAKE3_KEY_LEN],
                           const char *derive_context, uint8_t *out,
                           size_t out_len, size_t stream_step = 0) {
    blake3_hasher hasher;
    if (mode == Blake3Mode::Regular) {
        blake3_hasher_init(&hasher);
    } else if (mode == Blake3Mode::Keyed) {
        blake3_hasher_init_keyed(&hasher, keyed_key);
    } else {
        blake3_hasher_init_derive_key(&hasher, derive_context);
    }

    if (stream_step == 0 || input_len == 0) {
        blake3_hasher_update(&hasher, input, input_len);
    } else {
        size_t pos = 0;
        while (pos < input_len) {
            const size_t n =
                (input_len - pos < stream_step) ? (input_len - pos) : stream_step;
            blake3_hasher_update(&hasher, input + pos, n);
            pos += n;
        }
    }
    blake3_hasher_finalize(&hasher, out, out_len);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(lotus_v2_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(end_to_end_bulk_preconsensus_and_overlay_commit) {
    // 1. Initialize DiskStateStore at Genesis + Block 1 with 20 spendable UTXOs
    const fs::path db_dir = m_args.GetDataDirNet() / "v2_e2e_overlay_db";
    fs::create_directories(db_dir);

    lotus::v2::DiskStateOptions opts{};
    opts.identity[0] = 0x11;
    opts.profile_digest[0] = 0x22;

    lotus::v2::DiskStateMetadata gen_meta{};
    gen_meta.tip[0] = 0x01;

    lotus::v2::DiskStateStore store;
    lotus::v2::DiskStateError err;
    BOOST_REQUIRE_MESSAGE(
        lotus::v2::DiskStateStore::Open(fs::PathToString(db_dir), opts,
                                        gen_meta, store, err),
        err.message);

    lotus::v2::DiskStateMetadata b1_meta{};
    b1_meta.tip[0] = 0x11;
    std::shared_ptr<const lotus::v2::SmtNode> base_utxo_root;
    std::vector<lotus::v2::Coin> b1_coins;
    {
        lotus::v2::DiskStateTransaction txn;
        BOOST_REQUIRE_MESSAGE(store.Begin(txn, err), err.message);
        for (uint32_t i = 0; i < 20; ++i) {
            lotus::v2::Hash txid{};
            txid[0] = 0x50;
            txid[1] = static_cast<uint8_t>(i);
            lotus::v2::Coin coin{};
            coin.outpoint = {txid, 0};
            coin.output.value = 100000;
            coin.output.branches = {lotus::v2::Hash32{1}};
            coin.output.paths = {{0}};
            coin.creation_height = 1;
            coin.creation_parent_mtp = 1000;
            coin.coinbase = false;
            BOOST_REQUIRE_MESSAGE(txn.Insert(coin, err), err.message);
            lotus::v2::SmtInsert(base_utxo_root, coin);
            b1_coins.push_back(coin);
        }
        BOOST_REQUIRE_MESSAGE(txn.Commit(b1_meta, err), err.message);
    }
    BOOST_CHECK(store.Root() == lotus::v2::SmtRoot(base_utxo_root));

    // 2. Simulate two nodes A and B building epoch overlays on top of Block 1,
    //    where Node A has all 10 transactions and Node B is missing 2 of them
    //    in the same syndrome bucket.
    const auto [k0, k1] = lotus::v2::DeriveEpochSipHashKey(b1_meta.tip, 1);

    lotus::v2::MerklixOverlayManager mgr_a;
    mgr_a.ResetToTip(b1_meta.tip, base_utxo_root,
                     lotus::v2::GetInitialV2MonetaryState(), 2, 1120);

    lotus::v2::BucketSyndrome syn_a{};
    lotus::v2::BucketSyndrome syn_b{};
    std::vector<uint64_t> missing_short_ids;

    for (uint32_t i = 0; i < 10; ++i) {
        lotus::v2::Hash txid{}, txhash{};
        txid[0] = 0x60;
        txid[1] = static_cast<uint8_t>(i);
        txhash = txid;

        lotus::v2::Coin out_coin{};
        out_coin.outpoint = {txid, 0};
        out_coin.output.value = 95000;
        out_coin.output.branches = {lotus::v2::Hash32{1}};
        out_coin.output.paths = {{0}};
        out_coin.creation_height = 2;
        out_coin.creation_parent_mtp = 1120;

        BOOST_REQUIRE(mgr_a.AddTransaction(
            txid, txhash, 250, {b1_coins[i].outpoint}, {out_coin}, 5000, 1));

        const uint64_t sid = lotus::v2::ComputeShortTxId(k0, k1, txid);
        syn_a.Add(sid);
        if (i != 3 && i != 7) {
            syn_b.Add(sid);
        } else {
            missing_short_ids.push_back(sid);
        }
    }
    std::sort(missing_short_ids.begin(), missing_short_ids.end());

    // 3. Reconcile Node A and Node B's bucket syndromes via GF(2^64) BCH decoding
    const lotus::v2::BucketSyndrome diff_syn =
        syn_a.SymmetricDifference(syn_b);
    const auto decoded = lotus::v2::DecodeBucketSyndrome(diff_syn);
    BOOST_REQUIRE(decoded.status == lotus::v2::ReconcileStatus::Decoded);
    BOOST_REQUIRE_EQUAL(decoded.roots.size(), 2U);
    BOOST_CHECK_EQUAL(decoded.roots[0], missing_short_ids[0]);
    BOOST_CHECK_EQUAL(decoded.roots[1], missing_short_ids[1]);

    // 4. Freeze Epoch 1 on Node A and commit finalized overlay to DiskStateStore
    const auto &frozen = mgr_a.FreezeEpochBatch();
    BOOST_CHECK_EQUAL(frozen.GetTxCount(), 10U);

    lotus::v2::DiskStateMetadata b2_meta{};
    b2_meta.tip[0] = 0x22;
    BOOST_REQUIRE_MESSAGE(
        store.CommitFinalizedOverlay(frozen, {}, b2_meta, err), err.message);
    BOOST_CHECK(store.Root() == frozen.GetUtxoRootDigest());
}

BOOST_AUTO_TEST_CASE(blake3_simd_bit_identical_to_portable) {
    const size_t simd_deg = blake3_simd_degree();
#if defined(__aarch64__) || defined(_M_ARM64)
    BOOST_CHECK_EQUAL(simd_deg, 4U);
#elif defined(__x86_64__) || defined(_M_X64)
    BOOST_CHECK_GE(simd_deg, 4U);
#else
    BOOST_CHECK_GE(simd_deg, 1U);
#endif

    // Standard BLAKE3 test key and context string from official test vectors.
    static constexpr const char *kTestKeyStr =
        "whats the Elvish word for friend";
    static constexpr const char *kTestContext =
        "BLAKE3 2019-12-27 16:29:52 test vectors context";
    uint8_t key[BLAKE3_KEY_LEN];
    std::memcpy(key, kTestKeyStr, BLAKE3_KEY_LEN);

    const std::array<size_t, 11> kTestLengths = {
        0, 1, 63, 64, 65, 134, 1023, 1024, 1025, 4096, 65536};

    std::vector<uint8_t> input_buf(65536);
    for (size_t i = 0; i < input_buf.size(); ++i) {
        input_buf[i] = static_cast<uint8_t>(i % 251);
    }

    for (size_t len : kTestLengths) {
        for (Blake3Mode mode :
             {Blake3Mode::Regular, Blake3Mode::Keyed, Blake3Mode::DeriveKey}) {
            std::array<uint8_t, 128> out_portable{};
            std::array<uint8_t, 128> out_simd_oneshot{};
            std::array<uint8_t, 128> out_simd_step1{};
            std::array<uint8_t, 128> out_simd_step63{};
            std::array<uint8_t, 128> out_simd_step1023{};

            PortableBlake3Hash(input_buf.data(), len, mode, key, kTestContext,
                               out_portable.data(), out_portable.size());
            SimdBlake3Hash(input_buf.data(), len, mode, key, kTestContext,
                           out_simd_oneshot.data(), out_simd_oneshot.size(), 0);
            SimdBlake3Hash(input_buf.data(), len, mode, key, kTestContext,
                           out_simd_step1.data(), out_simd_step1.size(), 1);
            SimdBlake3Hash(input_buf.data(), len, mode, key, kTestContext,
                           out_simd_step63.data(), out_simd_step63.size(), 63);
            SimdBlake3Hash(input_buf.data(), len, mode, key, kTestContext,
                           out_simd_step1023.data(), out_simd_step1023.size(),
                           1023);

            BOOST_CHECK_MESSAGE(
                out_simd_oneshot == out_portable,
                "SIMD one-shot mismatch vs portable at len=" << len);
            BOOST_CHECK_MESSAGE(
                out_simd_step1 == out_portable,
                "SIMD 1-byte streaming mismatch vs portable at len=" << len);
            BOOST_CHECK_MESSAGE(
                out_simd_step63 == out_portable,
                "SIMD 63-byte streaming mismatch vs portable at len=" << len);
            BOOST_CHECK_MESSAGE(
                out_simd_step1023 == out_portable,
                "SIMD 1023-byte streaming mismatch vs portable at len=" << len);
        }
    }

    // Verify official BLAKE3 test vectors for len=0 and len=1 across all 3 modes.
    std::array<uint8_t, 32> digest32{};
    SimdBlake3Hash(input_buf.data(), 0, Blake3Mode::Regular, key, kTestContext,
                   digest32.data(), digest32.size());
    BOOST_CHECK_EQUAL(
        HexStr(digest32),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");

    SimdBlake3Hash(input_buf.data(), 0, Blake3Mode::Keyed, key, kTestContext,
                   digest32.data(), digest32.size());
    BOOST_CHECK_EQUAL(
        HexStr(digest32),
        "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26");

    SimdBlake3Hash(input_buf.data(), 0, Blake3Mode::DeriveKey, key, kTestContext,
                   digest32.data(), digest32.size());
    BOOST_CHECK_EQUAL(
        HexStr(digest32),
        "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d");

    SimdBlake3Hash(input_buf.data(), 1, Blake3Mode::Regular, key, kTestContext,
                   digest32.data(), digest32.size());
    BOOST_CHECK_EQUAL(
        HexStr(digest32),
        "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213");

    // Also test blake3_hash_many directly across batch sizes 1..64.
    std::vector<const uint8_t *> chunk_ptrs(64);
    for (size_t i = 0; i < 64; ++i) {
        chunk_ptrs[i] = input_buf.data() + i * BLAKE3_CHUNK_LEN;
    }
    for (size_t num_inputs : {size_t{1}, size_t{2}, size_t{3}, size_t{4},
                              size_t{7}, size_t{8}, size_t{15}, size_t{16},
                              size_t{31}, size_t{32}, size_t{64}}) {
        std::vector<uint8_t> many_simd(num_inputs * BLAKE3_OUT_LEN);
        std::vector<uint8_t> many_port(num_inputs * BLAKE3_OUT_LEN);

        blake3_hash_many(chunk_ptrs.data(), num_inputs,
                         BLAKE3_CHUNK_LEN / BLAKE3_BLOCK_LEN, IV, 0, true, 0,
                         CHUNK_START, CHUNK_END, many_simd.data());
        blake3_hash_many_portable(chunk_ptrs.data(), num_inputs,
                                  BLAKE3_CHUNK_LEN / BLAKE3_BLOCK_LEN, IV, 0,
                                  true, 0, CHUNK_START, CHUNK_END,
                                  many_port.data());
        BOOST_CHECK_MESSAGE(many_simd == many_port,
                            "blake3_hash_many chunk mismatch at num_inputs="
                                << num_inputs);

        // Parent node mode (blocks = 1, increment_counter = false)
        blake3_hash_many(chunk_ptrs.data(), num_inputs, 1, IV, 0, false, PARENT,
                         0, 0, many_simd.data());
        blake3_hash_many_portable(chunk_ptrs.data(), num_inputs, 1, IV, 0,
                                  false, PARENT, 0, 0, many_port.data());
        BOOST_CHECK_MESSAGE(many_simd == many_port,
                            "blake3_hash_many parent mismatch at num_inputs="
                                << num_inputs);
    }
}

BOOST_AUTO_TEST_CASE(blake3_simd_microbenchmark) {
    constexpr size_t kBufSize = 65536;
    constexpr size_t kIterations = 256; // 16 MiB total per benchmark leg
    std::vector<uint8_t> buf(kBufSize);
    for (size_t i = 0; i < buf.size(); ++i) {
        buf[i] = static_cast<uint8_t>((i * 131 + 17) & 0xff);
    }

    std::vector<const uint8_t *> chunk_ptrs(kBufSize / BLAKE3_CHUNK_LEN);
    for (size_t i = 0; i < chunk_ptrs.size(); ++i) {
        chunk_ptrs[i] = buf.data() + i * BLAKE3_CHUNK_LEN;
    }

    std::vector<uint8_t> cvs_port(chunk_ptrs.size() * BLAKE3_OUT_LEN);
    std::vector<uint8_t> cvs_simd(chunk_ptrs.size() * BLAKE3_OUT_LEN);

    const auto t0 = std::chrono::steady_clock::now();
    for (size_t iter = 0; iter < kIterations; ++iter) {
        blake3_hash_many_portable(chunk_ptrs.data(), chunk_ptrs.size(),
                                  BLAKE3_CHUNK_LEN / BLAKE3_BLOCK_LEN, IV, iter,
                                  true, 0, CHUNK_START, CHUNK_END,
                                  cvs_port.data());
    }
    const auto t1 = std::chrono::steady_clock::now();
    for (size_t iter = 0; iter < kIterations; ++iter) {
        blake3_hash_many(chunk_ptrs.data(), chunk_ptrs.size(),
                         BLAKE3_CHUNK_LEN / BLAKE3_BLOCK_LEN, IV, iter, true, 0,
                         CHUNK_START, CHUNK_END, cvs_simd.data());
    }
    const auto t2 = std::chrono::steady_clock::now();

    BOOST_CHECK(cvs_port == cvs_simd);

    const double port_sec =
        std::chrono::duration<double>(t1 - t0).count();
    const double simd_sec =
        std::chrono::duration<double>(t2 - t1).count();
    const double total_mib =
        static_cast<double>(kBufSize * kIterations) / (1024.0 * 1024.0);
    const double port_mibs = (port_sec > 0.0) ? (total_mib / port_sec) : 0.0;
    const double simd_mibs = (simd_sec > 0.0) ? (total_mib / simd_sec) : 0.0;
    const double speedup = (simd_sec > 0.0) ? (port_sec / simd_sec) : 1.0;

    std::array<uint8_t, 32> h_port{}, h_simd{};
    uint8_t dummy_key[32]{};
    const auto t3 = std::chrono::steady_clock::now();
    for (size_t iter = 0; iter < kIterations; ++iter) {
        buf[0] = static_cast<uint8_t>(iter);
        PortableBlake3Hash(buf.data(), buf.size(), Blake3Mode::Regular,
                           dummy_key, "", h_port.data(), h_port.size());
    }
    const auto t4 = std::chrono::steady_clock::now();
    for (size_t iter = 0; iter < kIterations; ++iter) {
        buf[0] = static_cast<uint8_t>(iter);
        SimdBlake3Hash(buf.data(), buf.size(), Blake3Mode::Regular, dummy_key,
                       "", h_simd.data(), h_simd.size());
    }
    const auto t5 = std::chrono::steady_clock::now();
    BOOST_CHECK(h_port == h_simd);

    const double full_port_sec =
        std::chrono::duration<double>(t4 - t3).count();
    const double full_simd_sec =
        std::chrono::duration<double>(t5 - t4).count();
    const double full_port_mibs =
        (full_port_sec > 0.0) ? (total_mib / full_port_sec) : 0.0;
    const double full_simd_mibs =
        (full_simd_sec > 0.0) ? (total_mib / full_simd_sec) : 0.0;
    const double full_speedup =
        (full_simd_sec > 0.0) ? (full_port_sec / full_simd_sec) : 1.0;

    BOOST_TEST_MESSAGE("BLAKE3 hash_many SIMD degree=" << blake3_simd_degree()
                       << " portable=" << port_mibs << " MiB/s"
                       << " simd=" << simd_mibs << " MiB/s"
                       << " speedup=" << speedup << "x");
    BOOST_TEST_MESSAGE("BLAKE3 64KB hasher SIMD degree=" << blake3_simd_degree()
                       << " portable=" << full_port_mibs << " MiB/s"
                       << " simd=" << full_simd_mibs << " MiB/s"
                       << " speedup=" << full_speedup << "x");
}

// These integration fixtures must create native coins before measuring or
// testing native validation. Legacy signing helpers cannot spend native
// outputs.
static std::vector<uint8_t> NativeBenchmarkProgram() {
    auto program = ParseHex(
        "20f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9bb");
    return program;
}

static CMutableTransaction
NativeBenchmarkSpend(const CTransaction &previous, uint32_t index,
                     const std::vector<Amount> &values, uint8_t mode = 0,
                     const std::vector<uint8_t> &program = NativeBenchmarkProgram()) {
    using namespace lotus::v2;
    CMutableTransaction tx;
    tx.nVersion = 7;
    tx.nV2Lock = 0;
    CTxIn input(COutPoint(previous.GetId(), index));
    input.nFlags = 1;
    input.nPathIndex = 0;
    BranchWitness witness;
    witness.script = program;
    input.vWitnesses = {witness};
    tx.vin.push_back(std::move(input));
    for (Amount value : values) {
        Output output;
        output.value = value / SATOSHI;
        output.branches = {BranchLeaf(program)};
        output.paths = {{0}};
        tx.vout.push_back(CTxOut::FromV2Output(output));
    }
    PreparedSigningContext prepared;
    std::string error;
    BOOST_REQUIRE_MESSAGE(
        PrepareSigningContext(
            tx.ToV2Transaction(), DefaultTxProfile, GetActiveV2ChainId(),
            {previous.vout[index].ToV2Output()}, prepared, error),
        error);
    lotus::v2::Hash message{};
    BOOST_REQUIRE_MESSAGE(
        SigningMessage(prepared, 0, 0, mode, std::nullopt, message, error),
        error);
    std::array<uint8_t, 32> secret{}, aux{};
    secret[31] = 3;
    std::vector<uint8_t> signature;
    BOOST_REQUIRE_MESSAGE(
        SignBip340Message(secret, message, mode, aux, signature, error), error);
    tx.vin[0].vWitnesses[0].arguments = {std::move(signature)};
    return tx;
}

BOOST_FIXTURE_TEST_CASE(batch_admission_finds_the_bad_signature_and_keeps_the_rest,
                        TestChain100Setup) {
    using namespace lotus::v2;
    const auto program = NativeBenchmarkProgram();
    Output output;
    output.value = 100000;
    output.branches = {BranchLeaf(program)};
    output.paths = {{0}};
    constexpr size_t count{9};
    const auto funding = MineV2Coinbase(
        std::vector<CTxOut>(count, CTxOut::FromV2Output(output)));
    std::vector<CTransactionRef> txs;
    for (size_t i = 0; i < count; ++i) {
        auto spend = NativeBenchmarkSpend(*funding, i, {90000 * SATOSHI});
        if (i == 4) {
            spend.vin[0].vWitnesses[0].arguments[0][10] ^= 1;
        }
        txs.push_back(MakeTransactionRef(std::move(spend)));
    }
    StagedAdmissionOptions options;
    options.script_threads = 2;
    options.expected_mempool = m_node.mempool.get();
    StagedAdmissionStats stats;
    const auto results =
        AcceptToMemoryPoolStaged(*m_node.chainman, txs, options, &stats);
    BOOST_REQUIRE_EQUAL(results.size(), count);
    for (size_t i = 0; i < count; ++i) {
        BOOST_REQUIRE(results[i].has_value());
        BOOST_CHECK_EQUAL(
            results[i]->m_result_type == MempoolAcceptResult::ResultType::VALID,
            i != 4);
    }
    BOOST_CHECK_EQUAL(m_node.mempool->size(), count - 1);
    // Only the transaction with the bad signature lost its preparation.
    BOOST_CHECK_EQUAL(stats.native_reused, count - 1);
}

// The fast path rebuilds the signed message by hand and is also used for blocks,
// so any difference from the VM is a chain split. Every signature mode, and
// signatures that are malformed in the ways the shape check looks at, must get
// the verdict of signature rules applied to the VM's own message.
BOOST_FIXTURE_TEST_CASE(native_signature_fast_path_matches_the_vm,
                        TestChain100Setup) {
    using namespace lotus::v2;
    const auto program = NativeBenchmarkProgram();
    const auto chain = m_node.chainman->GetParams().V2ChainId();
    enum class Tamper { NONE, FLIP_BIT, ADD_ZERO_BYTE, ADD_BAD_MODE, DROP_BYTE };
    for (const uint8_t mode : {uint8_t{0}, uint8_t{1}, uint8_t{2}}) {
        for (const Tamper tamper : {Tamper::NONE, Tamper::FLIP_BIT,
                                    Tamper::ADD_ZERO_BYTE, Tamper::ADD_BAD_MODE,
                                    Tamper::DROP_BYTE}) {
            BOOST_TEST_MESSAGE("mode " << int(mode) << " tamper "
                                       << int(tamper));
            Output output;
            output.value = 100000;
            output.branches = {BranchLeaf(program)};
            output.paths = {{0}};
            const auto funding = MineV2Coinbase({CTxOut::FromV2Output(output)});
            auto spend = NativeBenchmarkSpend(
                *funding, 0, {funding->vout[0].nValue - 10000 * SATOSHI}, mode);
            auto &signature = spend.vin[0].vWitnesses[0].arguments[0];
            switch (tamper) {
                case Tamper::NONE:
                    break;
                case Tamper::FLIP_BIT:
                    signature[10] ^= 1;
                    break;
                case Tamper::ADD_ZERO_BYTE:
                    if (signature.size() != 64) continue;
                    signature.push_back(0);
                    break;
                case Tamper::ADD_BAD_MODE:
                    if (signature.size() != 64) continue;
                    signature.push_back(3);
                    break;
                case Tamper::DROP_BYTE:
                    signature.pop_back();
                    break;
            }
            const auto tx = MakeTransactionRef(spend);

            // The VM on its own: run the input through the script check.
            auto &cache = m_node.chainman->m_validation_cache.m_signature_cache;
            auto resolved = std::make_shared<CScriptCheck::V2ResolvedCoins>(1);
            (*resolved)[0] = funding->vout[0].ToV2Output();
            auto deferred = std::make_shared<V2DeferredTxChecks>(*tx);
            TxSigCheckLimiter limiter;
            const CTxOut empty;
            CScriptCheck check(empty, *tx, cache, 0, STANDARD_SCRIPT_VERIFY_FLAGS,
                               /*cacheIn=*/false, tx->GetPrecomputedData(),
                               &limiter, nullptr, resolved);
            check.SetV2Deferred(deferred);
            check.SetV2ChainId(chain);
            const bool vm_valid{!check().has_value() &&
                                deferred->Run().Accepted() &&
                                !deferred->RuleFailure()};
            BOOST_CHECK_EQUAL(vm_valid, tamper == Tamper::NONE);

            // Admission through the fast path.
            StagedAdmissionOptions options;
            options.script_threads = 2;
            options.expected_mempool = m_node.mempool.get();
            StagedAdmissionStats stats;
            const auto results =
                AcceptToMemoryPoolStaged(*m_node.chainman, {tx}, options, &stats);
            BOOST_REQUIRE_EQUAL(results.size(), 1U);
            BOOST_REQUIRE(results[0].has_value());
            BOOST_CHECK_EQUAL(results[0]->m_result_type ==
                                  MempoolAcceptResult::ResultType::VALID,
                              vm_valid);
            if (vm_valid) {
                BOOST_CHECK_EQUAL(stats.native_reused, 1U);
                BOOST_CHECK_EQUAL(deferred->SigChecks(), 0);
            }
            LOCK2(cs_main, m_node.mempool->cs);
            m_node.mempool->clear();
        }
    }
}

BOOST_FIXTURE_TEST_CASE(v2_native_crypto_warmup_keeps_authoritative_context,
                        TestChain100Setup) {
    using namespace lotus::v2;
    const auto program = NativeBenchmarkProgram();
    Output output;
    output.value = 1000000;
    output.branches = {BranchLeaf(program)};
    output.paths = {{0}};
    const auto funding = MineV2Coinbase({CTxOut::FromV2Output(output)});
    auto mutable_tx = NativeBenchmarkSpend(
        *funding, 0, {funding->vout[0].nValue - 10000 * SATOSHI});
    const auto tx = MakeTransactionRef(mutable_tx);
    const auto chain = m_node.chainman->GetParams().V2ChainId();
    auto &cache = m_node.chainman->m_validation_cache.m_signature_cache;
    auto message_for = [&](const CTransaction &spend, const CTxOut &coin) {
        lotus::v2::Hash message{};
        std::string error;
        BOOST_REQUIRE_MESSAGE(SigningMessage(
            spend.ToV2Transaction(), DefaultTxProfile, chain,
            {coin.ToV2Output()}, 0, 0, 0, std::nullopt, message, error), error);
        return message;
    };
    auto entry_for = [&](const CTransaction &spend, const CTxOut &coin) {
        uint256 entry;
        cache.ComputeBip340Entry(
            entry, message_for(spend, coin),
            spend.vin[0].vWitnesses[0].arguments[0],
            std::span<const uint8_t>(program.data() + 1, 32), false);
        return entry;
    };
    auto authoritative = [&](const CTransactionRef &spend) {
        LOCK(cs_main);
        return m_node.chainman->ProcessTransaction(spend, /*test_accept=*/true);
    };
    const auto entry = entry_for(*tx, funding->vout[0]);
    BOOST_CHECK(!cache.Get(entry, false));
    // A runtime chain-parameter constructor can temporarily change this
    // inherited global. Warmup must use the selected chainman's owned ID.
    const auto previous_chain = GetActiveV2ChainId();
    auto other_chain = previous_chain;
    other_chain[0] ^= 1;
    struct RestoreChain {
        ChainId previous;
        ~RestoreChain() { SetActiveV2ChainId(previous); }
    } restore_chain{previous_chain};
    SetActiveV2ChainId(other_chain);
    const auto preparation = PrecomputeMempoolAdmission(*m_node.chainman, tx, {});
    SetActiveV2ChainId(previous_chain);
    BOOST_CHECK(!preparation.standard.ran && !preparation.consensus.ran);
    BOOST_CHECK(preparation.spent_outputs.empty());
    bool shared_hit{false};
    std::thread reader([&] { shared_hit = cache.Get(entry, false); });
    reader.join();
    BOOST_CHECK(shared_hit);
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);

    // TxId excludes witnesses: a different signature must not inherit success.
    auto bad = mutable_tx;
    bad.vin[0].vWitnesses[0].arguments[0][10] ^= 1;
    const auto bad_tx = MakeTransactionRef(std::move(bad));
    BOOST_REQUIRE(bad_tx->GetId() == tx->GetId());
    BOOST_REQUIRE(bad_tx->GetHash() != tx->GetHash());
    const auto bad_entry = entry_for(*bad_tx, funding->vout[0]);
    PrecomputeMempoolAdmission(*m_node.chainman, bad_tx, {});
    BOOST_CHECK(!cache.Get(bad_entry, false));
    BOOST_CHECK(authoritative(bad_tx).m_result_type != MempoolAcceptResult::ResultType::VALID);

    const COutPoint prevout(funding->GetId(), 0);
    const auto original = WITH_LOCK(cs_main,
        return m_node.chainman->ActiveChainstate().CoinsTip().GetCoin(prevout));
    BOOST_REQUIRE(original.has_value());
    auto replace_coin = [&](const ::Coin &coin) {
        LOCK(cs_main);
        auto &coins = m_node.chainman->ActiveChainstate().CoinsTip();
        BOOST_REQUIRE(coins.SpendCoin(prevout));
        coins.AddCoin(prevout, ::Coin(coin), false);
    };
    // A changed value creates a different signing message. Commit resolves it
    // again; the old valid primitive entry is not a transaction verdict.
    auto changed_output = original->GetTxOut().ToV2Output();
    --changed_output.value;
    replace_coin(::Coin(CTxOut::FromV2Output(changed_output),
                      original->GetHeight(), original->IsCoinBase()));
    BOOST_CHECK(!cache.Get(entry_for(*tx, CTxOut::FromV2Output(changed_output)), false));
    BOOST_CHECK(authoritative(tx).m_result_type != MempoolAcceptResult::ResultType::VALID);
    replace_coin(*original);
    // Metadata does not change the signature message, but maturity still does.
    const auto height = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Height());
    replace_coin(::Coin(original->GetTxOut(), height, true));
    BOOST_CHECK(authoritative(tx).m_result_type != MempoolAcceptResult::ResultType::VALID);
    replace_coin(*original);

    // A mathematically valid signature may precede a failed deferred rule.
    // Warming that primitive must not authorize the forbidden state output.
    auto forbidden = mutable_tx;
    auto state_output = forbidden.vout[0].ToV2Output();
    state_output.flags |= OUTPUT_FLAG_HAS_STATE;
    state_output.state_root[0] = 1;
    forbidden.vout[0] = CTxOut::FromV2Output(state_output);
    std::array<uint8_t, 32> secret{};
    secret[31] = 3;
    std::string sign_error;
    BOOST_REQUIRE_MESSAGE(SignBip340Message(
        secret, message_for(CTransaction(forbidden), funding->vout[0]), 0, {},
        forbidden.vin[0].vWitnesses[0].arguments[0], sign_error), sign_error);
    const auto forbidden_tx = MakeTransactionRef(std::move(forbidden));
    PrecomputeMempoolAdmission(*m_node.chainman, forbidden_tx, {});
    BOOST_CHECK(cache.Get(entry_for(*forbidden_tx, funding->vout[0]), false));
    BOOST_CHECK(authoritative(forbidden_tx).m_result_type != MempoolAcceptResult::ResultType::VALID);

    // Disconnect the latest block after warming. Current contextual checks
    // still run at the new tip; this mature unchanged coin remains spendable.
    CBlockIndex *tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveTip());
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, tip));
    const auto final = authoritative(tx);
    BOOST_REQUIRE_MESSAGE(final.m_result_type == MempoolAcceptResult::ResultType::VALID,
                          final.m_state.ToString());
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

BOOST_FIXTURE_TEST_CASE(v2_staged_native_signatures_warm_before_authoritative_commit,
                        TestChain100Setup) {
    using namespace lotus::v2;
    const auto program = NativeBenchmarkProgram();
    Output output;
    output.value = 1000000;
    output.branches = {BranchLeaf(program)};
    output.paths = {{0}};
    const auto coin = CTxOut::FromV2Output(output);
    const auto funding = MineV2Coinbase({coin, coin, coin});
    WITH_LOCK(cs_main, ::node::PublishChainTipSnapshot(
        *m_node.chainman, m_node.mempool.get()));
    std::vector<CTransactionRef> txs;
    for (uint32_t i = 0; i < 3; ++i) {
        auto tx = NativeBenchmarkSpend(*funding, i,
            {funding->vout[i].nValue - 10000 * SATOSHI});
        if (i == 1) tx.vin[0].vWitnesses[0].arguments[0][10] ^= 1;
        txs.push_back(MakeTransactionRef(std::move(tx)));
    }
    auto &cache = m_node.chainman->m_validation_cache.m_signature_cache;
    std::array<uint256, 3> entries;
    for (size_t i = 0; i < txs.size(); ++i) {
        lotus::v2::Hash message{};
        std::string error;
        BOOST_REQUIRE_MESSAGE(SigningMessage(
            txs[i]->ToV2Transaction(), DefaultTxProfile,
            m_node.chainman->GetParams().V2ChainId(),
            {funding->vout[i].ToV2Output()}, 0, 0, 0, std::nullopt,
            message, error), error);
        cache.ComputeBip340Entry(entries[i], message,
            txs[i]->vin[0].vWitnesses[0].arguments[0],
            std::span<const uint8_t>(program.data() + 1, 32), false);
        BOOST_REQUIRE(!cache.Get(entries[i], false));
    }
    StagedAdmissionOptions options;
    options.script_threads = 2;
    options.expected_mempool = m_node.mempool.get();
    options.test_between_phases = [&] {
        AssertLockNotHeld(cs_main);
        BOOST_CHECK(cache.Get(entries[0], false));
        BOOST_CHECK(!cache.Get(entries[1], false));
        BOOST_CHECK(cache.Get(entries[2], false));
        BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
        // A valid warmed signature must not authorize a changed input value.
        LOCK(cs_main);
        auto &view = m_node.chainman->ActiveChainstate().CoinsTip();
        const COutPoint previous(funding->GetId(), 2);
        const auto old = view.GetCoin(previous);
        BOOST_REQUIRE(old.has_value());
        auto changed = old->GetTxOut().ToV2Output();
        --changed.value;
        BOOST_REQUIRE(view.SpendCoin(previous));
        view.AddCoin(previous, ::Coin(CTxOut::FromV2Output(changed),
            old->GetHeight(), old->IsCoinBase()), false);
    };
    StagedAdmissionStats stats;
    const auto results = AcceptToMemoryPoolStaged(*m_node.chainman, txs, options, &stats);
    BOOST_REQUIRE_EQUAL(results.size(), 3U);
    for (const auto &result : results) BOOST_REQUIRE(result.has_value());
    BOOST_CHECK(results[0]->m_result_type == MempoolAcceptResult::ResultType::VALID);
    BOOST_CHECK(results[1]->m_result_type != MempoolAcceptResult::ResultType::VALID);
    BOOST_CHECK(results[2]->m_result_type != MempoolAcceptResult::ResultType::VALID);
    BOOST_CHECK_EQUAL(stats.precomputed, 0U); // Native execution verdicts are not reused.
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 1U);
}

static void RequireNativeScriptsUncached(ChainstateManager &chainman,
                                        const CTransactionRef &tx) {
    LOCK(cs_main);
    const uint32_t flags = GetMempoolScriptFlags(chainman.ActiveChainstate());
    auto &validation_cache = chainman.m_validation_cache;
    for (const uint32_t exact_flags :
         std::array<uint32_t, 2>{flags, flags | STANDARD_SCRIPT_VERIFY_FLAGS}) {
        ScriptCacheElement element(ScriptCacheKey(*tx, exact_flags,
            validation_cache.ScriptExecutionCacheHasher()), 0);
        BOOST_REQUIRE(!validation_cache.m_script_execution_cache.get(
            element, /*erase=*/false));
    }
}

// A raw batch prepared before cs_main may use that work only for the exact chain
// context and coins it was prepared against.
BOOST_FIXTURE_TEST_CASE(raw_batch_preparation_is_bound_to_tip_and_coins,
                        TestChain100Setup) {
    using namespace lotus::v2;
    auto program = NativeBenchmarkProgram();
    program.insert(program.begin(), {0x01, 0x42, 0x79});
    Output output;
    output.value = 1000000;
    output.branches = {BranchLeaf(program)};
    output.paths = {{0}};
    const auto funding =
        MineV2Coinbase(std::vector<CTxOut>(10, CTxOut::FromV2Output(output)));
    auto spend = [&](uint32_t index) {
        return MakeTransactionRef(NativeBenchmarkSpend(
            *funding, index, {funding->vout[index].nValue - 10000 * SATOSHI}, 0,
            program));
    };
    struct Outcome {
        bool prepared;
        bool reused;
        bool accepted;
        std::string reason;
    };
    // Prepare, let the world change, then admit. A dry run leaves the pool alone.
    auto run = [&](const CTransactionRef &tx,
                   const std::function<void()> &between) {
        RequireNativeScriptsUncached(*m_node.chainman, tx);
        WITH_LOCK(cs_main, ::node::PublishChainTipSnapshot(
                               *m_node.chainman, m_node.mempool.get()));
        const Package txs{tx};
        std::vector<PrecomputedBatchTxData> pre(1);
        PrecomputeSingleTxData(*tx, pre[0]);
        PrepareNativeRawTxBatch(*m_node.chainman, *m_node.mempool, txs, pre);
        const bool prepared{pre[0].native != nullptr};
        if (between) between();
        RequireNativeScriptsUncached(*m_node.chainman, tx);
        LOCK(cs_main);
        const auto result = ProcessRawTxBatch(
            m_node.chainman->ActiveChainstate(), *m_node.mempool, txs,
            /*test_accept=*/true, CFeeRate(Amount::zero()), &pre);
        return Outcome{prepared, NativeRawTxPreparationReused(pre[0]),
                       result.m_state.IsValid(),
                       result.m_state.GetRejectReason()};
    };
    auto replace_coin = [&](uint32_t index, auto make) {
        LOCK(cs_main);
        auto &view = m_node.chainman->ActiveChainstate().CoinsTip();
        const COutPoint previous(funding->GetId(), index);
        const auto old = view.GetCoin(previous);
        BOOST_REQUIRE(old);
        ::Coin changed{make(*old)};
        BOOST_REQUIRE(view.SpendCoin(previous));
        view.AddCoin(previous, std::move(changed), false);
    };

    // Nothing changed: the scripts don't run again.
    {
        const auto outcome = run(spend(0), {});
        BOOST_CHECK(outcome.prepared);
        BOOST_CHECK(outcome.reused);
        BOOST_CHECK_MESSAGE(outcome.accepted, outcome.reason);
    }
    // A bad signature is never reported as prepared, and the batch rejects it.
    {
        auto bad = CMutableTransaction(*spend(1));
        bad.vin[0].vWitnesses[0].arguments[0][10] ^= 1;
        const auto outcome = run(MakeTransactionRef(std::move(bad)), {});
        BOOST_CHECK(!outcome.prepared);
        BOOST_CHECK(!outcome.reused);
        BOOST_CHECK(!outcome.accepted);
    }
    // Same output, different coin metadata: still valid, but checked again. A
    // comparison of the output alone would reuse these.
    for (uint32_t field = 0; field < 4; ++field) {
        const uint32_t index{field + 2};
        const auto outcome = run(spend(index), [&] {
            replace_coin(index, [&](const ::Coin &old) {
                return ::Coin(old.GetTxOut(),
                              old.GetHeight() - (field == 0 ? 1 : 0),
                              field == 1 ? false : old.IsCoinBase(),
                              old.nFeePerOutput + (field == 2 ? 1 : 0),
                              field == 3 ? 9999999 : old.nExpirationHeight);
            });
        });
        BOOST_CHECK(outcome.prepared);
        BOOST_CHECK(!outcome.reused);
        BOOST_CHECK_MESSAGE(outcome.accepted, outcome.reason);
    }
    // The coin's value changed, which invalidates the signature: the verified
    // signature must not carry over.
    {
        const auto outcome = run(spend(6), [&] {
            replace_coin(6, [&](const ::Coin &old) {
                auto changed = old.GetTxOut().ToV2Output();
                --changed.value;
                return ::Coin(CTxOut::FromV2Output(changed), old.GetHeight(),
                              old.IsCoinBase(), old.nFeePerOutput,
                              old.nExpirationHeight);
            });
        });
        BOOST_CHECK(outcome.prepared);
        BOOST_CHECK(!outcome.reused);
        BOOST_CHECK(!outcome.accepted);
    }
    // A new tip voids the preparation, even though the coin is untouched.
    {
        const auto outcome = run(spend(7), [&] {
            MineV2Coinbase({CTxOut::FromV2Output(output)});
        });
        BOOST_CHECK(outcome.prepared);
        BOOST_CHECK(!outcome.reused);
        BOOST_CHECK_MESSAGE(outcome.accepted, outcome.reason);
    }
}

BOOST_FIXTURE_TEST_CASE(v2_staged_native_success_reuse_and_authoritative_fallback,
                        TestChain100Setup) {
    using namespace lotus::v2;
    // Force an actual, record-free VM invocation rather than the special
    // single-key shape: PUSH(42), DROP, then the usual signed program.
    auto program = NativeBenchmarkProgram();
    program.insert(program.begin(), {0x01, 0x42, 0x79});
    Output output;
    output.value = 1000000;
    output.branches = {BranchLeaf(program)};
    output.paths = {{0}};
    const auto coin = CTxOut::FromV2Output(output);
    const auto funding = MineV2Coinbase(std::vector<CTxOut>(10, coin));
    auto publish = [&] {
        LOCK(cs_main);
        ::node::PublishChainTipSnapshot(*m_node.chainman, m_node.mempool.get());
    };
    auto spend = [&](uint32_t index) {
        return MakeTransactionRef(NativeBenchmarkSpend(*funding, index,
            {funding->vout[index].nValue - 10000 * SATOSHI}, 0, program));
    };
    auto admit = [&](std::vector<CTransactionRef> &txs,
                     const std::function<void()> &between,
                     StagedAdmissionStats &stats) {
        // New transaction identities and explicit cache misses ensure an old
        // script-cache hit cannot masquerade as Phase C VM fallback/reuse.
        for (const auto &tx : txs) RequireNativeScriptsUncached(*m_node.chainman, tx);
        StagedAdmissionOptions options;
        options.script_threads = 2;
        options.expected_mempool = m_node.mempool.get();
        options.test_between_phases = between;
        return AcceptToMemoryPoolStaged(*m_node.chainman, txs, options, &stats);
    };
    auto result_valid = [](const auto &results) {
        BOOST_REQUIRE_EQUAL(results.size(), 1U);
        BOOST_REQUIRE(results[0].has_value());
        BOOST_REQUIRE_MESSAGE(results[0]->m_result_type ==
            MempoolAcceptResult::ResultType::VALID, results[0]->m_state.ToString());
    };
    publish();
    {
        std::vector<CTransactionRef> txs{spend(0)};
        StagedAdmissionStats stats;
        result_valid(admit(txs, {}, stats));
        BOOST_CHECK_EQUAL(stats.precomputed, 0U); // Existing legacy-only metric.
        BOOST_CHECK_EQUAL(stats.native_prepared, 1U);
        BOOST_CHECK_EQUAL(stats.native_reused, 1U);
        // This counts real CScriptCheck executions on the committing caller:
        // both current flag sets bypass VM input execution in Phase C.
        BOOST_CHECK_EQUAL(stats.native_inputs_checked, 0U);
    }
    publish();
    {
        std::vector<CTransactionRef> txs{spend(1)};
        const auto id = txs[0]->GetId();
        const auto hash = txs[0]->GetHash();
        StagedAdmissionStats stats;
        const auto results = admit(txs, [&] {
            auto bad = CMutableTransaction(*txs[0]);
            bad.vin[0].vWitnesses[0].arguments[0][10] ^= 1;
            txs[0] = MakeTransactionRef(std::move(bad));
            BOOST_REQUIRE(txs[0]->GetId() == id);
            BOOST_REQUIRE(txs[0]->GetHash() != hash);
        }, stats);
        BOOST_REQUIRE(results[0]);
        BOOST_CHECK(results[0]->m_result_type != MempoolAcceptResult::ResultType::VALID);
        BOOST_CHECK_EQUAL(stats.native_prepared, 1U);
        BOOST_CHECK_EQUAL(stats.native_reused, 0U);
        BOOST_CHECK_GT(stats.native_inputs_checked, 0U);
    }
    // Each metadata-only change leaves a mature, spendable coin and the same
    // signing message. Full Coin matching must still take authoritative VM
    // fallback. All four metadata fields are independent of CTxOut equality.
    for (uint32_t field = 0; field < 4; ++field) {
        publish();
        const uint32_t index = field + 2;
        const COutPoint previous(funding->GetId(), index);
        std::vector<CTransactionRef> txs{spend(index)};
        StagedAdmissionStats stats;
        result_valid(admit(txs, [&] {
            LOCK(cs_main);
            auto &view = m_node.chainman->ActiveChainstate().CoinsTip();
            const auto old = view.GetCoin(previous);
            BOOST_REQUIRE(old);
            ::Coin changed(old->GetTxOut(),
                old->GetHeight() - (field == 0 ? 1 : 0),
                field == 1 ? false : old->IsCoinBase(),
                old->nFeePerOutput + (field == 2 ? 1 : 0),
                field == 3 ? 9999999 : old->nExpirationHeight);
            BOOST_REQUIRE(view.SpendCoin(previous));
            view.AddCoin(previous, std::move(changed), false);
        }, stats));
        BOOST_CHECK_EQUAL(stats.native_prepared, 1U);
        BOOST_CHECK_EQUAL(stats.native_reused, 0U);
        BOOST_CHECK_GT(stats.native_inputs_checked, 0U);
    }
    publish();
    {
        std::vector<CTransactionRef> txs{spend(6)};
        StagedAdmissionStats stats;
        const auto results = admit(txs, [&] {
            LOCK(cs_main);
            auto &view = m_node.chainman->ActiveChainstate().CoinsTip();
            const COutPoint previous(funding->GetId(), 6);
            const auto old = view.GetCoin(previous);
            BOOST_REQUIRE(old);
            auto changed = old->GetTxOut().ToV2Output();
            --changed.value; // A new message, so the old signature is invalid.
            BOOST_REQUIRE(view.SpendCoin(previous));
            view.AddCoin(previous, ::Coin(CTxOut::FromV2Output(changed),
                old->GetHeight(), old->IsCoinBase(), old->nFeePerOutput,
                old->nExpirationHeight), false);
        }, stats);
        BOOST_REQUIRE(results[0]);
        BOOST_CHECK(results[0]->m_result_type != MempoolAcceptResult::ResultType::VALID);
        BOOST_CHECK_EQUAL(stats.native_prepared, 1U);
        BOOST_CHECK_EQUAL(stats.native_reused, 0U);
        BOOST_CHECK_GT(stats.native_inputs_checked, 0U);
    }
    publish();
    {
        std::vector<CTransactionRef> txs{spend(7)};
        StagedAdmissionStats stats;
        // A different tip forces fallback even though this mature coin is
        // unchanged. Reorg/context validation remains ordinary admission.
        result_valid(admit(txs, [&] {
            Chainstate *active = nullptr;
            CBlockIndex *tip = nullptr;
            {
                LOCK(cs_main);
                active = &m_node.chainman->ActiveChainstate();
                tip = active->m_chain.Tip();
            }
            BlockValidationState state;
            BOOST_REQUIRE(active->InvalidateBlock(state, tip));
        }, stats));
        BOOST_CHECK_EQUAL(stats.native_prepared, 1U);
        BOOST_CHECK_EQUAL(stats.native_reused, 0U);
        BOOST_CHECK_GT(stats.native_inputs_checked, 0U);
    }
    publish();
    {
        // No immutable coin coverage must mean fallback, never rejection.
        auto &publisher = ::node::GetGlobalSnapshotPublisher();
        const auto original = publisher.Load();
        auto missing = std::make_shared<::node::ChainAndMempoolSnapshot>(*original);
        missing->has_utxo_snapshot = false;
        publisher.Publish(missing);
        std::vector<CTransactionRef> txs{spend(8)};
        StagedAdmissionStats stats;
        result_valid(admit(txs, {}, stats));
        BOOST_CHECK_EQUAL(stats.native_prepared, 0U);
        BOOST_CHECK_EQUAL(stats.native_reused, 0U);
        BOOST_CHECK_GT(stats.native_inputs_checked, 0U);
    }
}

BOOST_FIXTURE_TEST_CASE(v2_staged_native_deferred_results_are_not_reused,
                        TestChain100Setup) {
    using namespace lotus::v2;
    // ENFORCEOUTPUT with wildcard template and zero claim is valid but
    // produces an OutputClaim. Its success must be recomputed in Phase C.
    std::vector<uint8_t> claims{0x08, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x10};
    claims.insert(claims.end(), 16, 0);
    claims.push_back(0xeb);
    const auto signed_program = NativeBenchmarkProgram();
    claims.insert(claims.end(), signed_program.begin(), signed_program.end());
    Output output;
    output.value = 1000000;
    output.branches = {BranchLeaf(claims)};
    output.paths = {{0}};
    Output plain = output;
    plain.branches = {BranchLeaf(signed_program)};
    const auto funding = MineV2Coinbase({CTxOut::FromV2Output(output),
                                       CTxOut::FromV2Output(plain)});
    WITH_LOCK(cs_main, ::node::PublishChainTipSnapshot(
        *m_node.chainman, m_node.mempool.get()));
    StagedAdmissionOptions options;
    options.script_threads = 2;
    options.expected_mempool = m_node.mempool.get();
    StagedAdmissionStats stats;
    const auto tx = MakeTransactionRef(NativeBenchmarkSpend(*funding, 0,
        {funding->vout[0].nValue - 10000 * SATOSHI}, 0, claims));
    RequireNativeScriptsUncached(*m_node.chainman, tx);
    const auto result = AcceptToMemoryPoolStaged(*m_node.chainman, {tx}, options, &stats);
    BOOST_REQUIRE(result[0]);
    BOOST_REQUIRE_MESSAGE(result[0]->m_result_type == MempoolAcceptResult::ResultType::VALID,
                          result[0]->m_state.ToString());
    BOOST_CHECK_EQUAL(stats.native_prepared, 0U);
    BOOST_CHECK_EQUAL(stats.native_reused, 0U);
    BOOST_CHECK_GT(stats.native_inputs_checked, 0U);

    // Record-free is not enough: valid signatures plus an unauthorized state
    // output fail the transaction's final rule, so no success may escape B.
    auto forbidden = NativeBenchmarkSpend(*funding, 1,
        {funding->vout[1].nValue - 10000 * SATOSHI});
    auto state_output = forbidden.vout[0].ToV2Output();
    state_output.flags |= OUTPUT_FLAG_HAS_STATE;
    state_output.state_root[0] = 1;
    forbidden.vout[0] = CTxOut::FromV2Output(state_output);
    lotus::v2::Hash message{};
    std::string error;
    BOOST_REQUIRE_MESSAGE(SigningMessage(forbidden.ToV2Transaction(),
        DefaultTxProfile, m_node.chainman->GetParams().V2ChainId(),
        {funding->vout[1].ToV2Output()}, 0, 0, 0, std::nullopt, message,
        error), error);
    std::array<uint8_t, 32> secret{};
    secret[31] = 3;
    BOOST_REQUIRE_MESSAGE(SignBip340Message(secret, message, 0, {},
        forbidden.vin[0].vWitnesses[0].arguments[0], error), error);
    WITH_LOCK(cs_main, ::node::PublishChainTipSnapshot(
        *m_node.chainman, m_node.mempool.get()));
    const auto forbidden_tx = MakeTransactionRef(std::move(forbidden));
    RequireNativeScriptsUncached(*m_node.chainman, forbidden_tx);
    const auto rejected = AcceptToMemoryPoolStaged(*m_node.chainman,
        {forbidden_tx}, options, &stats);
    BOOST_REQUIRE(rejected[0]);
    BOOST_CHECK(rejected[0]->m_result_type != MempoolAcceptResult::ResultType::VALID);
    BOOST_CHECK_EQUAL(stats.native_prepared, 0U);
    BOOST_CHECK_EQUAL(stats.native_reused, 0U);
    BOOST_CHECK_GT(stats.native_inputs_checked, 0U);
}

BOOST_FIXTURE_TEST_CASE(v2_snapshot_crypto_warmup_is_advisory,
                        TestChain100Setup) {
    using namespace lotus::v2;
    Output output;
    const auto program = NativeBenchmarkProgram();
    output.value = 1000000;
    output.branches = {BranchLeaf(program)};
    output.paths = {{0}};
    const auto funding = MineV2Coinbase({CTxOut::FromV2Output(output)});
    auto &publisher = ::node::GetGlobalSnapshotPublisher();
    WITH_LOCK(cs_main, ::node::PublishChainTipSnapshot(
        *m_node.chainman, m_node.mempool.get()));
    const auto original = publisher.Load();
    BOOST_REQUIRE(original && original->has_utxo_snapshot &&
                  original->entry_tree && original->next_script_flags);
    struct RestoreSnapshot {
        ::node::SnapshotPublisher &publisher;
        std::shared_ptr<const ::node::ChainAndMempoolSnapshot> snapshot;
        ~RestoreSnapshot() { publisher.Publish(std::move(snapshot)); }
    } restore{publisher, original};
    auto &cache = m_node.chainman->m_validation_cache.m_signature_cache;
    const auto chain = m_node.chainman->GetParams().V2ChainId();
    auto entry_for = [&](const CTransaction &tx, const CTxOut &coin) {
        lotus::v2::Hash message{};
        std::string error;
        BOOST_REQUIRE_MESSAGE(SigningMessage(
            tx.ToV2Transaction(), DefaultTxProfile, chain,
            {coin.ToV2Output()}, 0, 0, 0, std::nullopt, message, error), error);
        uint256 entry;
        cache.ComputeBip340Entry(entry, message,
            tx.vin[0].vWitnesses[0].arguments[0],
            std::span<const uint8_t>(program.data() + 1, 32), false);
        return entry;
    };
    auto warm = [&](const CTransactionRef &tx) {
        const auto result = PrecomputeMempoolAdmission(
            *m_node.chainman, tx, {}, m_node.mempool.get());
        BOOST_CHECK(!result.standard.ran && !result.consensus.ran);
        BOOST_CHECK(result.spent_outputs.empty());
    };
    auto tx = MakeTransactionRef(NativeBenchmarkSpend(
        *funding, 0, {funding->vout[0].nValue - 10000 * SATOSHI}));
    const auto entry = entry_for(*tx, funding->vout[0]);
    BOOST_REQUIRE(!cache.Get(entry, false));
    // A fully published context can finish preparation while a different
    // thread owns cs_main. Release the lock before joining even on failure.
    std::future<void> pending;
    bool ready = false;
    {
        LOCK(cs_main);
        pending = std::async(std::launch::async, [&] { warm(tx); });
        ready = pending.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    }
    pending.get();
    BOOST_CHECK(ready);
    BOOST_CHECK(cache.Get(entry, false));
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);

    // An old view with a different value can only warm its own message. It
    // neither exports an acceptance verdict nor poisons the valid key.
    auto changed = std::make_shared<::node::ChainAndMempoolSnapshot>(*original);
    Outpoint outpoint{};
    std::copy_n(funding->GetId().begin(), 32, outpoint.tx_id.begin());
    outpoint.index = 0;
    const auto old_coin = SmtFind(changed->tip_utxo_root, outpoint);
    BOOST_REQUIRE(old_coin);
    auto changed_coin = *old_coin;
    --changed_coin.output.value;
    SmtInsert(changed->tip_utxo_root, changed_coin);
    publisher.Publish(changed);
    auto tx2 = MakeTransactionRef(NativeBenchmarkSpend(
        *funding, 0, {funding->vout[0].nValue - 10001 * SATOSHI}));
    const auto entry2 = entry_for(*tx2, funding->vout[0]);
    warm(tx2);
    BOOST_CHECK(!cache.Get(entry2, false));
    BOOST_CHECK(!cache.Get(entry_for(*tx2,
        CTxOut::FromV2Output(changed_coin.output)), false));
    {
        LOCK(cs_main);
        const auto result = m_node.chainman->ProcessTransaction(tx2, true);
        BOOST_CHECK_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID,
                            result.m_state.ToString());
    }
    // Missing coverage, missing rules, foreign ownership and a missing leaf
    // all fall back to ordinary locked preparation, not a missing-input error.
    for (int scenario = 0; scenario < 4; ++scenario) {
        auto incomplete = std::make_shared<::node::ChainAndMempoolSnapshot>(*original);
        if (scenario == 0) incomplete->has_utxo_snapshot = false;
        if (scenario == 1) incomplete->next_script_flags.reset();
        if (scenario == 2) incomplete->mempool_ptr = nullptr;
        if (scenario == 3) incomplete->tip_utxo_root.reset();
        publisher.Publish(incomplete);
        auto fallback_tx = MakeTransactionRef(NativeBenchmarkSpend(*funding, 0,
            {funding->vout[0].nValue - (10002 + scenario) * SATOSHI}));
        const auto fallback_entry = entry_for(*fallback_tx, funding->vout[0]);
        BOOST_REQUIRE(!cache.Get(fallback_entry, false));
        warm(fallback_tx);
        BOOST_CHECK(cache.Get(fallback_entry, false));
    }
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    publisher.Publish(original);
    auto invalid = NativeBenchmarkSpend(*funding, 0,
        {funding->vout[0].nValue - 10010 * SATOSHI});
    invalid.vin[0].vWitnesses[0].arguments[0][10] ^= 1;
    auto invalid_tx = MakeTransactionRef(std::move(invalid));
    warm(invalid_tx);
    BOOST_CHECK(!cache.Get(entry_for(*invalid_tx, funding->vout[0]), false));
    {
        LOCK(cs_main);
        BOOST_CHECK(m_node.chainman->ProcessTransaction(invalid_tx, true).m_result_type !=
                    MempoolAcceptResult::ResultType::VALID);
        const auto accepted = m_node.chainman->ProcessTransaction(tx, false);
        BOOST_REQUIRE_MESSAGE(accepted.m_result_type == MempoolAcceptResult::ResultType::VALID,
                              accepted.m_state.ToString());
        ::node::PublishChainTipSnapshot(*m_node.chainman, m_node.mempool.get());
    }
    const auto with_parent = publisher.Load();
    BOOST_REQUIRE(with_parent->entry_tree->get(Uint256RadixKey(tx->GetId())));
    auto child = MakeTransactionRef(NativeBenchmarkSpend(*tx, 0,
        {tx->vout[0].nValue - 10000 * SATOSHI}));
    const auto child_entry = entry_for(*child, tx->vout[0]);
    warm(child);
    BOOST_CHECK(cache.Get(child_entry, false));
    // Pinning an older generation without the new parent is advisory only:
    // absent leaves fall back and resolve the actual unconfirmed parent.
    publisher.Publish(original);
    auto child2 = MakeTransactionRef(NativeBenchmarkSpend(*tx, 0,
        {tx->vout[0].nValue - 10001 * SATOSHI}));
    const auto child2_entry = entry_for(*child2, tx->vout[0]);
    warm(child2);
    BOOST_CHECK(cache.Get(child2_entry, false));
    {
        LOCK(cs_main);
        const auto result = m_node.chainman->ProcessTransaction(child2, true);
        BOOST_CHECK_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID,
                            result.m_state.ToString());
    }
}

BOOST_FIXTURE_TEST_CASE(v2_async_admission_prepares_without_cs_main,
                        TestChain100Setup) {
    using namespace lotus::v2;
    using namespace std::chrono_literals;
    Output output;
    output.value = 1000000;
    output.branches = {BranchLeaf(NativeBenchmarkProgram())};
    output.paths = {{0}};
    const auto funding = MineV2Coinbase({CTxOut::FromV2Output(output)});
    WITH_LOCK(cs_main, ::node::PublishChainTipSnapshot(
        *m_node.chainman, m_node.mempool.get()));
    const auto spend = MakeTransactionRef(NativeBenchmarkSpend(
        *funding, 0, {funding->vout[0].nValue - 10000 * SATOSHI}));
    BOOST_REQUIRE(m_node.args);
    BOOST_REQUIRE(m_node.args->GetBoolArg("-parallelmempool", ::node::DEFAULT_PARALLEL_MEMPOOL));
    m_node.rpc_admission = std::make_unique<::node::RpcAdmissionDispatcher>();
    auto promise = std::make_shared<std::promise<::node::RpcAdmissionOutcome>>();
    auto outcome = promise->get_future();
    std::future<void> submitted;
    bool prepared_without_lock = false;
    bool commit_waited = false;
    {
        LOCK(cs_main);
        submitted = std::async(std::launch::async, [&, promise] {
            ::node::SubmitRpcAdmission(m_node, spend, Amount::zero(),
                [promise](std::exception_ptr error, ::node::RpcAdmissionOutcome result) {
                    if (error) promise->set_exception(error);
                    else promise->set_value(std::move(result));
                });
        });
        prepared_without_lock = submitted.wait_for(2s) == std::future_status::ready;
        commit_waited = outcome.wait_for(0ms) != std::future_status::ready;
    }
    // Always release cs_main before joining, including when preparation
    // accidentally falls back to its locked path.
    submitted.get();
    const auto result = outcome.get();
    m_node.rpc_admission->Stop();
    m_node.rpc_admission.reset();
    BOOST_CHECK(prepared_without_lock);
    BOOST_CHECK(commit_waited);
    BOOST_CHECK(result.result == ::node::TransactionError::OK);
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 1U);
}

BOOST_FIXTURE_TEST_CASE(v2_kernel_throughput_benchmark, TestChain100Setup) {
    const unsigned int hw_threads =
        std::max(1U, std::thread::hardware_concurrency());

    // =========================================================================
    // 1. BLAKE3 NEON SIMD Hashing (Single-Core & Multi-Core)
    // =========================================================================
    constexpr size_t kChunkCount = 64;
    constexpr size_t kBufSize = kChunkCount * BLAKE3_CHUNK_LEN; // 64 KiB
    constexpr size_t kItersPerThread = 512; // 32 MiB per thread
    std::vector<uint8_t> buf(kBufSize);
    for (size_t i = 0; i < buf.size(); ++i) {
        buf[i] = static_cast<uint8_t>((i * 131 + 17) & 0xff);
    }
    std::vector<const uint8_t *> chunk_ptrs(kChunkCount);
    for (size_t i = 0; i < kChunkCount; ++i) {
        chunk_ptrs[i] = buf.data() + i * BLAKE3_CHUNK_LEN;
    }

    // 1a. Single-core blake3_hash_many (1KB chunks)
    std::vector<uint8_t> cvs_sc(kChunkCount * BLAKE3_OUT_LEN);
    const auto b3_sc_t0 = std::chrono::steady_clock::now();
    for (size_t iter = 0; iter < kItersPerThread; ++iter) {
        blake3_hash_many(chunk_ptrs.data(), kChunkCount,
                         BLAKE3_CHUNK_LEN / BLAKE3_BLOCK_LEN, IV, iter, true, 0,
                         CHUNK_START, CHUNK_END, cvs_sc.data());
    }
    const auto b3_sc_t1 = std::chrono::steady_clock::now();
    const double b3_sc_sec =
        std::chrono::duration<double>(b3_sc_t1 - b3_sc_t0).count();
    const double b3_sc_mb =
        static_cast<double>(kBufSize * kItersPerThread) / (1000.0 * 1000.0);
    const double b3_sc_mbs = b3_sc_mb / b3_sc_sec;
    const double b3_sc_chunk_hps =
        static_cast<double>(kChunkCount * kItersPerThread) / b3_sc_sec;

    // 1b. Multi-core blake3_hash_many (1KB chunks)
    const auto b3_mc_t0 = std::chrono::steady_clock::now();
    {
        std::vector<std::thread> workers;
        workers.reserve(hw_threads);
        for (unsigned int tid = 0; tid < hw_threads; ++tid) {
            workers.emplace_back([&, tid]() {
                std::vector<uint8_t> local_cvs(kChunkCount * BLAKE3_OUT_LEN);
                for (size_t iter = 0; iter < kItersPerThread; ++iter) {
                    blake3_hash_many(chunk_ptrs.data(), kChunkCount,
                                     BLAKE3_CHUNK_LEN / BLAKE3_BLOCK_LEN, IV,
                                     iter + tid * 10000, true, 0, CHUNK_START,
                                     CHUNK_END, local_cvs.data());
                }
                if (local_cvs[0] == 0xff) {
                    std::atomic_signal_fence(std::memory_order_seq_cst);
                }
            });
        }
        for (auto &w : workers) {
            w.join();
        }
    }
    const auto b3_mc_t1 = std::chrono::steady_clock::now();
    const double b3_mc_sec =
        std::chrono::duration<double>(b3_mc_t1 - b3_mc_t0).count();
    const double b3_mc_mb =
        b3_sc_mb * static_cast<double>(hw_threads);
    const double b3_mc_mbs = b3_mc_mb / b3_mc_sec;
    const double b3_mc_chunk_hps =
        static_cast<double>(kChunkCount * kItersPerThread * hw_threads) /
        b3_mc_sec;

    // 1c. 250-byte Transaction Hashing (single-core & multi-core)
    constexpr size_t kTxHashIters = 200000;
    std::array<uint8_t, 250> sample_tx_bytes{};
    for (size_t i = 0; i < sample_tx_bytes.size(); ++i) {
        sample_tx_bytes[i] = static_cast<uint8_t>(i * 7 + 3);
    }
    uint8_t tx_digest[32]{};
    const auto b3_tx_sc_t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < kTxHashIters; ++i) {
        sample_tx_bytes[0] = static_cast<uint8_t>(i);
        blake3_hasher h;
        blake3_hasher_init(&h);
        blake3_hasher_update(&h, sample_tx_bytes.data(), sample_tx_bytes.size());
        blake3_hasher_finalize(&h, tx_digest, 32);
    }
    const auto b3_tx_sc_t1 = std::chrono::steady_clock::now();
    const double b3_tx_sc_sec =
        std::chrono::duration<double>(b3_tx_sc_t1 - b3_tx_sc_t0).count();
    const double b3_tx_sc_hps =
        static_cast<double>(kTxHashIters) / b3_tx_sc_sec;

    const auto b3_tx_mc_t0 = std::chrono::steady_clock::now();
    {
        std::vector<std::thread> workers;
        workers.reserve(hw_threads);
        for (unsigned int tid = 0; tid < hw_threads; ++tid) {
            workers.emplace_back([tid]() {
                std::array<uint8_t, 250> local_tx{};
                local_tx[1] = static_cast<uint8_t>(tid);
                uint8_t out[32]{};
                for (size_t i = 0; i < kTxHashIters; ++i) {
                    local_tx[0] = static_cast<uint8_t>(i);
                    blake3_hasher h;
                    blake3_hasher_init(&h);
                    blake3_hasher_update(&h, local_tx.data(), local_tx.size());
                    blake3_hasher_finalize(&h, out, 32);
                }
            });
        }
        for (auto &w : workers) {
            w.join();
        }
    }
    const auto b3_tx_mc_t1 = std::chrono::steady_clock::now();
    const double b3_tx_mc_sec =
        std::chrono::duration<double>(b3_tx_mc_t1 - b3_tx_mc_t0).count();
    const double b3_tx_mc_hps =
        static_cast<double>(kTxHashIters * hw_threads) / b3_tx_mc_sec;

    // =========================================================================
    // 2. TxOverlayArena + SmtNode Persistent Merklix Overlay Insertion
    // =========================================================================
    constexpr size_t kOverlayTxCount = 10000;
    const fs::path db_dir = m_args.GetDataDirNet() / "v2_kernel_bench_db";
    fs::create_directories(db_dir);

    lotus::v2::DiskStateOptions opts{};
    opts.identity[0] = 0x42;
    opts.profile_digest[0] = 0x99;
    lotus::v2::DiskStateMetadata gen_meta{};
    gen_meta.tip[0] = 0x01;
    lotus::v2::DiskStateStore store;
    lotus::v2::DiskStateError err;
    BOOST_REQUIRE_MESSAGE(
        lotus::v2::DiskStateStore::Open(fs::PathToString(db_dir), opts,
                                        gen_meta, store, err),
        err.message);

    lotus::v2::DiskStateMetadata b1_meta{};
    b1_meta.tip[0] = 0x11;
    std::shared_ptr<const lotus::v2::SmtNode> base_utxo_root;
    std::vector<lotus::v2::Coin> base_coins;
    base_coins.reserve(kOverlayTxCount);
    {
        lotus::v2::DiskStateTransaction txn;
        BOOST_REQUIRE_MESSAGE(store.Begin(txn, err), err.message);
        for (uint32_t i = 0; i < kOverlayTxCount; ++i) {
            lotus::v2::Hash txid{};
            txid[0] = 0x70;
            std::memcpy(&txid[4], &i, sizeof(i));
            lotus::v2::Coin coin{};
            coin.outpoint = {txid, 0};
            coin.output.value = 100000;
            coin.output.branches = {lotus::v2::Hash32{1}};
            coin.output.paths = {{0}};
            coin.creation_height = 1;
            coin.creation_parent_mtp = 1000;
            coin.coinbase = false;
            BOOST_REQUIRE_MESSAGE(txn.Insert(coin, err), err.message);
            lotus::v2::SmtInsert(base_utxo_root, coin);
            base_coins.push_back(coin);
        }
        BOOST_REQUIRE_MESSAGE(txn.Commit(b1_meta, err), err.message);
    }

    // Pre-build 10,000 overlay transactions in memory
    struct PrebuiltOverlayTx {
        lotus::v2::Hash txid;
        lotus::v2::Hash txhash;
        lotus::v2::Outpoint spent_op;
        lotus::v2::Coin out_coin;
    };
    std::vector<PrebuiltOverlayTx> overlay_txs(kOverlayTxCount);
    for (uint32_t i = 0; i < kOverlayTxCount; ++i) {
        lotus::v2::Hash txid{};
        txid[0] = 0x80;
        std::memcpy(&txid[4], &i, sizeof(i));
        overlay_txs[i].txid = txid;
        overlay_txs[i].txhash = txid;
        overlay_txs[i].spent_op = base_coins[i].outpoint;
        overlay_txs[i].out_coin.outpoint = {txid, 0};
        overlay_txs[i].out_coin.output.value = 99000;
        overlay_txs[i].out_coin.output.branches = {lotus::v2::Hash32{1}};
        overlay_txs[i].out_coin.output.paths = {{0}};
        overlay_txs[i].out_coin.creation_height = 2;
        overlay_txs[i].out_coin.creation_parent_mtp = 1120;
    }

    // 2a. Measure TxOverlayArena::InsertTxLeaf alone (pure Subtree A Merklix radix arena)
    lotus::v2::TxOverlayArena pure_tx_arena;
    pure_tx_arena.Reserve(kOverlayTxCount * 2 + 16);
    uint32_t arena_root_idx = lotus::v2::TxOverlayArena::kNullIdx;
    const auto arena_t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < kOverlayTxCount; ++i) {
        arena_root_idx = pure_tx_arena.InsertTxLeaf(
            arena_root_idx, overlay_txs[i].txid, overlay_txs[i].txhash);
    }
    const auto arena_t1 = std::chrono::steady_clock::now();
    BOOST_CHECK_EQUAL(pure_tx_arena.Count(arena_root_idx), kOverlayTxCount);
    const double arena_sec =
        std::chrono::duration<double>(arena_t1 - arena_t0).count();
    const double arena_tps =
        static_cast<double>(kOverlayTxCount) / arena_sec;

    // 2b. Measure full MerklixOverlayManager::AddTransaction (TxOverlayArena +
    // persistent SmtNode UTXO delete & insert + fee accumulators)
    lotus::v2::MerklixOverlayManager mgr;
    mgr.ResetToTip(b1_meta.tip, base_utxo_root,
                   lotus::v2::GetInitialV2MonetaryState(), 2, 1120);
    const auto ovl_t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < kOverlayTxCount; ++i) {
        BOOST_REQUIRE(mgr.AddTransaction(
            overlay_txs[i].txid, overlay_txs[i].txhash, 250,
            {overlay_txs[i].spent_op}, {overlay_txs[i].out_coin}, 1000, 1));
    }
    const auto ovl_t1 = std::chrono::steady_clock::now();
    const double ovl_sec =
        std::chrono::duration<double>(ovl_t1 - ovl_t0).count();
    const double ovl_tps =
        static_cast<double>(kOverlayTxCount) / ovl_sec;

    // 2c. Measure FreezeEpochBatch + O(1) root extraction + DiskStateStore::CommitFinalizedOverlay
    const auto freeze_t0 = std::chrono::steady_clock::now();
    const auto &frozen = mgr.FreezeEpochBatch();
    const lotus::v2::Hash utxo_digest = frozen.GetUtxoRootDigest();
    const auto freeze_t1 = std::chrono::steady_clock::now();
    const double freeze_us =
        std::chrono::duration<double, std::micro>(freeze_t1 - freeze_t0).count();
    BOOST_CHECK(!utxo_digest.empty());

    lotus::v2::DiskStateMetadata b2_meta{};
    b2_meta.tip[0] = 0x22;
    const auto disk_t0 = std::chrono::steady_clock::now();
    BOOST_REQUIRE_MESSAGE(
        store.CommitFinalizedOverlay(frozen, {}, b2_meta, err), err.message);
    const auto disk_t1 = std::chrono::steady_clock::now();
    const double disk_sec =
        std::chrono::duration<double>(disk_t1 - disk_t0).count();
    const double disk_tps =
        static_cast<double>(kOverlayTxCount) / disk_sec;

    // =========================================================================
    // 3. GF(2^64) BCH Syndrome Computation & Root Solving
    // =========================================================================
    constexpr size_t kSyndromeTxCount = 1000000;
    const auto [k0, k1] = lotus::v2::DeriveEpochSipHashKey(b1_meta.tip, 1);
    lotus::v2::BucketSyndrome syn_sc{};
    const auto syn_sc_t0 = std::chrono::steady_clock::now();
    for (uint32_t i = 0; i < kSyndromeTxCount; ++i) {
        lotus::v2::Hash txid{};
        std::memcpy(txid.data(), &i, sizeof(i));
        const uint64_t sid = lotus::v2::ComputeShortTxId(k0, k1, txid);
        syn_sc.Add(sid);
    }
    const auto syn_sc_t1 = std::chrono::steady_clock::now();
    const double syn_sc_sec =
        std::chrono::duration<double>(syn_sc_t1 - syn_sc_t0).count();
    const double syn_sc_tps =
        static_cast<double>(kSyndromeTxCount) / syn_sc_sec;

    // Multi-core syndrome accumulation
    const auto syn_mc_t0 = std::chrono::steady_clock::now();
    {
        std::vector<std::thread> workers;
        workers.reserve(hw_threads);
        for (unsigned int tid = 0; tid < hw_threads; ++tid) {
            workers.emplace_back([&, tid]() {
                lotus::v2::BucketSyndrome local_syn{};
                for (uint32_t i = 0; i < kSyndromeTxCount; ++i) {
                    lotus::v2::Hash txid{};
                    txid[8] = static_cast<uint8_t>(tid);
                    std::memcpy(txid.data(), &i, sizeof(i));
                    const uint64_t sid =
                        lotus::v2::ComputeShortTxId(k0, k1, txid);
                    local_syn.Add(sid);
                }
                if (local_syn.s1 == 1ULL) {
                    std::atomic_signal_fence(std::memory_order_seq_cst);
                }
            });
        }
        for (auto &w : workers) {
            w.join();
        }
    }
    const auto syn_mc_t1 = std::chrono::steady_clock::now();
    const double syn_mc_sec =
        std::chrono::duration<double>(syn_mc_t1 - syn_mc_t0).count();
    const double syn_mc_tps =
        static_cast<double>(kSyndromeTxCount * hw_threads) / syn_mc_sec;

    // Degree-2 BCH root solving in GF(2^64)
    constexpr size_t kDecodeIters = 100000;
    std::vector<lotus::v2::BucketSyndrome> deg2_syndromes(kDecodeIters);
    for (size_t i = 0; i < kDecodeIters; ++i) {
        const uint64_t r1 = (uint64_t(i + 1) * 0x9e3779b97f4a7c15ULL) | 1ULL;
        const uint64_t r2 = (uint64_t(i + 1) * 0xbf58476d1ce4e5b9ULL) | 2ULL;
        deg2_syndromes[i].Add(r1);
        deg2_syndromes[i].Add(r2);
    }
    size_t decoded_roots_total = 0;
    const auto bch_sc_t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < kDecodeIters; ++i) {
        auto res = lotus::v2::DecodeBucketSyndrome(deg2_syndromes[i]);
        decoded_roots_total += res.roots.size();
    }
    const auto bch_sc_t1 = std::chrono::steady_clock::now();
    BOOST_CHECK_EQUAL(decoded_roots_total, kDecodeIters * 2);
    const double bch_sc_sec =
        std::chrono::duration<double>(bch_sc_t1 - bch_sc_t0).count();
    const double bch_sc_buckets_ps =
        static_cast<double>(kDecodeIters) / bch_sc_sec;
    const double bch_sc_roots_ps =
        static_cast<double>(decoded_roots_total) / bch_sc_sec;

    const auto bch_mc_t0 = std::chrono::steady_clock::now();
    {
        std::vector<std::thread> workers;
        workers.reserve(hw_threads);
        for (unsigned int tid = 0; tid < hw_threads; ++tid) {
            workers.emplace_back([&]() {
                size_t local_roots = 0;
                for (size_t i = 0; i < kDecodeIters; ++i) {
                    auto res =
                        lotus::v2::DecodeBucketSyndrome(deg2_syndromes[i]);
                    local_roots += res.roots.size();
                }
                if (local_roots == 0) {
                    std::atomic_signal_fence(std::memory_order_seq_cst);
                }
            });
        }
        for (auto &w : workers) {
            w.join();
        }
    }
    const auto bch_mc_t1 = std::chrono::steady_clock::now();
    const double bch_mc_sec =
        std::chrono::duration<double>(bch_mc_t1 - bch_mc_t0).count();
    const double bch_mc_buckets_ps =
        static_cast<double>(kDecodeIters * hw_threads) / bch_mc_sec;
    const double bch_mc_roots_ps =
        static_cast<double>(decoded_roots_total * hw_threads) / bch_mc_sec;

    // =========================================================================
    // 4. CheckTxInputs + Script/Signature Verification + ConnectBlock Throughput
    // =========================================================================
    constexpr size_t kValTxCount = 2000;
    const auto program = NativeBenchmarkProgram();
    const CScript coinbase_spk(program.begin(), program.end());
    // A transaction has at most MAX_V2_TX_OUTPUTS outputs, so kFanouts native
    // transactions share the kValTxCount outputs. Their inputs come from a V2
    // coinbase (a legacy transaction cannot create V2 outputs).
    constexpr size_t kFanouts = 8;
    constexpr size_t kOutsPerFanout = kValTxCount / kFanouts;
    static_assert(kOutsPerFanout <= MAX_V2_TX_OUTPUTS);
    // The funding coinbase claims the subsidy of its own block, which is
    // not that of the fixture's first block.
    const Amount fanout_in =
        GetBlockSubsidy(WITH_LOCK(cs_main,
                                  return m_node.chainman->ActiveTip()),
                        m_node.chainman->GetConsensus()) /
        int64_t(kFanouts);
    lotus::v2::Output funding_output;
    funding_output.value = fanout_in / SATOSHI;
    funding_output.branches = {lotus::v2::BranchLeaf(program)};
    funding_output.paths = {{0}};
    const CTransactionRef funding = MineV2Coinbase(std::vector<CTxOut>(
        kFanouts, CTxOut::FromV2Output(funding_output)));

    const Amount per_out =
        (fanout_in - 100000 * SATOSHI) / int64_t(kOutsPerFanout);
    std::vector<CMutableTransaction> fanout_mtxs;
    std::vector<CTransactionRef> fanout_txs;
    for (size_t f = 0; f < kFanouts; ++f) {
        fanout_mtxs.push_back(NativeBenchmarkSpend(
            *funding, uint32_t(f),
            std::vector<Amount>(kOutsPerFanout, per_out)));
        fanout_txs.push_back(MakeTransactionRef(fanout_mtxs.back()));
    }
    m_coinbase_version = 7;
    const CBlock fanout_block = CreateAndProcessBlock(fanout_mtxs, coinbase_spk);
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                        fanout_block.GetHash());

    std::vector<CMutableTransaction> signed_mtxs;
    std::vector<CTransactionRef> signed_txs;
    signed_mtxs.reserve(kValTxCount);
    signed_txs.reserve(kValTxCount);
    for (size_t i = 0; i < kValTxCount; ++i) {
        auto tx = NativeBenchmarkSpend(*fanout_txs[i / kOutsPerFanout],
                                       uint32_t(i % kOutsPerFanout),
                                       {per_out - 10000 * SATOSHI});
        signed_txs.push_back(MakeTransactionRef(tx));
        signed_mtxs.push_back(std::move(tx));
    }

    // 4a. Consensus::CheckTxInputs single-core throughput
    double check_inputs_tps = 0.0;
    {
        LOCK(cs_main);
        const CCoinsViewCache &view =
            m_node.chainman->ActiveChainstate().CoinsTip();
        const int spend_height =
            m_node.chainman->ActiveChain().Height() + 1;
        constexpr size_t kCheckLoops = 50;
        const auto ci_t0 = std::chrono::steady_clock::now();
        for (size_t loop = 0; loop < kCheckLoops; ++loop) {
            for (const auto &tx : signed_txs) {
                TxValidationState state;
                Amount fee = Amount::zero();
                BOOST_REQUIRE_MESSAGE(Consensus::CheckTxInputs(
                                          *tx, state, view, spend_height, fee),
                                      state.ToString());
            }
        }
        const auto ci_t1 = std::chrono::steady_clock::now();
        const double ci_sec =
            std::chrono::duration<double>(ci_t1 - ci_t0).count();
        check_inputs_tps =
            static_cast<double>(kValTxCount * kCheckLoops) / ci_sec;
    }

    // 4b. Native VM + BIP340 signature verification (single- and multi-core).
    std::vector<PrecomputedTransactionData> txdata_vec;
    txdata_vec.reserve(kValTxCount);
    for (const auto &tx : signed_txs)
        txdata_vec.emplace_back(*tx);
    auto verify_signature = [&](size_t i) {
        CScriptCheck check(
            fanout_txs[i / kOutsPerFanout]->vout[i % kOutsPerFanout],
            *signed_txs[i],
            m_node.chainman->m_validation_cache.m_signature_cache, 0, 0, false,
            txdata_vec[i]);
        return !check().has_value();
    };
    const auto vs_sc_t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < kValTxCount; ++i) {
        BOOST_REQUIRE(verify_signature(i));
    }
    const auto vs_sc_t1 = std::chrono::steady_clock::now();
    const double vs_sc_sec =
        std::chrono::duration<double>(vs_sc_t1 - vs_sc_t0).count();
    const double vs_sc_tps = static_cast<double>(kValTxCount) / vs_sc_sec;

    std::atomic<bool> signatures_valid{true};
    const auto vs_mc_t0 = std::chrono::steady_clock::now();
    {
        std::vector<std::thread> workers;
        workers.reserve(hw_threads);
        for (unsigned int tid = 0; tid < hw_threads; ++tid) {
            workers.emplace_back([&]() {
                for (size_t i = 0; i < kValTxCount; ++i) {
                    if (!verify_signature(i)) signatures_valid = false;
                }
            });
        }
        for (auto &worker : workers)
            worker.join();
    }
    BOOST_REQUIRE(signatures_valid.load());
    const auto vs_mc_t1 = std::chrono::steady_clock::now();
    const double vs_mc_sec =
        std::chrono::duration<double>(vs_mc_t1 - vs_mc_t0).count();
    const double vs_mc_tps =
        static_cast<double>(kValTxCount * hw_threads) / vs_mc_sec;

    // 4c. Full Block Assembly + ConnectBlock (2,000 txs)
    const auto cb_t0 = std::chrono::steady_clock::now();
    CBlock big_block = CreateAndProcessBlock(signed_mtxs, coinbase_spk);
    const auto cb_t1 = std::chrono::steady_clock::now();
    const double cb_sec =
        std::chrono::duration<double>(cb_t1 - cb_t0).count();
    const double cb_tps = static_cast<double>(kValTxCount) / cb_sec;
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                        big_block.GetHash());
    BOOST_CHECK_EQUAL(big_block.vtx.size(), kValTxCount + 1);

    std::cout << "LOTUS_V2_WORKLOAD=native_v7_bip340_p2pk_2000tx_v1\n"
              << "\n=== V2 KERNEL THROUGHPUT BENCHMARK RESULTS (threads="
              << hw_threads << ") ===\n"
              << "BLAKE3_HASH_MANY_SC_MBPS=" << b3_sc_mbs
              << " BLAKE3_HASH_MANY_SC_HPS=" << b3_sc_chunk_hps << "\n"
              << "BLAKE3_HASH_MANY_MC_MBPS=" << b3_mc_mbs
              << " BLAKE3_HASH_MANY_MC_HPS=" << b3_mc_chunk_hps << "\n"
              << "BLAKE3_250B_TX_SC_HPS=" << b3_tx_sc_hps
              << " BLAKE3_250B_TX_MC_HPS=" << b3_tx_mc_hps << "\n"
              << "TX_OVERLAY_ARENA_INSERT_TPS=" << arena_tps << "\n"
              << "MERKLIX_OVERLAY_MGR_ADD_TX_TPS=" << ovl_tps << "\n"
              << "MERKLIX_FREEZE_EPOCH_US=" << freeze_us << "\n"
              << "DISK_STATE_COMMIT_FINALIZED_OVERLAY_TPS=" << disk_tps << "\n"
              << "GF64_SYNDROME_ACCUM_SC_TPS=" << syn_sc_tps
              << " GF64_SYNDROME_ACCUM_MC_TPS=" << syn_mc_tps << "\n"
              << "GF64_BCH_DEG2_SOLVE_SC_BUCKETS_PS=" << bch_sc_buckets_ps
              << " GF64_BCH_DEG2_SOLVE_SC_ROOTS_PS=" << bch_sc_roots_ps << "\n"
              << "GF64_BCH_DEG2_SOLVE_MC_BUCKETS_PS=" << bch_mc_buckets_ps
              << " GF64_BCH_DEG2_SOLVE_MC_ROOTS_PS=" << bch_mc_roots_ps << "\n"
              << "CHECK_TX_INPUTS_SC_TPS=" << check_inputs_tps << "\n"
              << "VERIFY_SCRIPT_SIG_SC_TPS=" << vs_sc_tps
              << " VERIFY_SCRIPT_SIG_MC_TPS=" << vs_mc_tps << "\n"
              << "CREATE_AND_CONNECT_BLOCK_2000TX_TPS=" << cb_tps
              << " CREATE_AND_CONNECT_BLOCK_2000TX_MS=" << (cb_sec * 1000.0)
              << "\n=== END V2 KERNEL THROUGHPUT BENCHMARK ===\n"
              << std::endl;
}

BOOST_AUTO_TEST_CASE(native_signing_work_uses_common_executor_fallback) {
    using lotus::v2::RunParallelSigningWork;
    const auto check_inline = [] {
        const auto caller = std::this_thread::get_id();
        std::array<std::atomic<unsigned>, 257> visits{};
        std::atomic<bool> on_caller{true};
        RunParallelSigningWork(visits.size(), 8, [&](size_t begin, size_t end) {
            if (std::this_thread::get_id() != caller) on_caller = false;
            for (size_t i = begin; i < end; ++i)
                ++visits[i];
        });
        return on_caller.load() &&
               std::all_of(visits.begin(), visits.end(),
                           [](const auto &n) { return n.load() == 1; });
    };
    ScopedParallelRangeBlocker blocker;
    auto contended = std::async(std::launch::async, check_inline);
    const bool completed = contended.wait_for(std::chrono::seconds(5)) ==
                           std::future_status::ready;
    blocker.Release();
    BOOST_CHECK(completed);
    BOOST_CHECK(contended.get());

    std::atomic<unsigned> nested_failures{0};
    util::GetParallelRangeExecutor().Run(2, 1, [&](size_t, size_t) {
        if (!check_inline()) ++nested_failures;
    });
    BOOST_CHECK_EQUAL(nested_failures.load(), 0U);
    BOOST_CHECK_THROW(RunParallelSigningWork(257, 8,
                                             [](size_t, size_t) {
                                                 throw std::runtime_error(
                                                     "signing work failure");
                                             }),
                      std::runtime_error);
    std::atomic<size_t> visits{0};
    RunParallelSigningWork(
        257, 8, [&](size_t begin, size_t end) { visits += end - begin; });
    BOOST_CHECK_EQUAL(visits.load(), 257U);
}

BOOST_AUTO_TEST_CASE(v2_nullfail_and_batch_sig_collector) {
    using namespace lotus::v2;
    const VmProfile vm_profile{512, 8, 128, 16, 8, 256, 8, 100000};
    std::array<uint8_t, 32> secret{};
    secret[31] = 3;
    std::array<uint8_t, 32> aux{};
    const auto pubkey = ParseHex(
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");

    // 1. Verify mandatory NULLFAIL on OP_CHECKDATASIG (0xbd)
    VmBytes alg0(16, 0);
    lotus::v2::Hash msg0{};
    msg0.fill(0x42);
    std::vector<uint8_t> valid_sig;
    std::string err;
    BOOST_REQUIRE(SignBip340Message(secret, msg0, 0, aux, valid_sig, err));
    VmBytes msg_bytes(msg0.begin(), msg0.end());

    // Valid signature succeeds
    BOOST_CHECK(EvaluateVm(ParseHex("bd"),
                           {valid_sig, msg_bytes, pubkey, alg0}, vm_profile)
                    .status == VmStatus::Success);

    // Empty signature pushes false (0), so OP_CHECKDATASIG OP_NOT (bd9c) succeeds
    BOOST_CHECK(EvaluateVm(ParseHex("bd9c"),
                           {VmBytes{}, msg_bytes, pubkey, alg0}, vm_profile)
                    .status == VmStatus::Success);

    // Non-empty invalid signature immediately aborts with CHECKDATASIG NULLFAIL
    auto bad_sig = valid_sig;
    bad_sig[10] ^= 0x01;
    const auto nf_res = EvaluateVm(
        ParseHex("bd9c"), {bad_sig, msg_bytes, pubkey, alg0}, vm_profile);
    BOOST_CHECK(nf_res.status == VmStatus::Invalid);
    BOOST_CHECK_EQUAL(nf_res.error, "CHECKDATASIG NULLFAIL");

    // 2. Verify 256-signature BatchSigCollector multi-scalar batch verification
    //    and bisection pinpointing of single-bit-flip failures
    constexpr size_t kBatchCount = 256;
    BatchSigCollector collector;
    collector.Reserve(kBatchCount);
    std::vector<lotus::v2::Hash> msgs(kBatchCount);
    std::vector<std::vector<uint8_t>> sigs(kBatchCount);
    for (size_t i = 0; i < kBatchCount; ++i) {
        msgs[i].fill(0);
        msgs[i][0] = uint8_t(i & 0xff);
        msgs[i][1] = uint8_t((i >> 8) & 0xff);
        msgs[i][2] = 0xa5;
        aux[0] = uint8_t(i & 0xff);
        BOOST_REQUIRE(SignBip340Message(secret, msgs[i], 0, aux, sigs[i], err));
        VmBytes m(msgs[i].begin(), msgs[i].end());
        BOOST_REQUIRE(EvaluateVm(ParseHex("bd"), {sigs[i], m, pubkey, alg0},
                                 vm_profile, 0, 0, &collector)
                          .status == VmStatus::Success);
    }
    BOOST_CHECK_EQUAL(collector.Size(), kBatchCount);

    const auto seq_t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < kBatchCount; ++i) {
        BOOST_REQUIRE(VerifyBip340Signature(pubkey, sigs[i], msgs[i], false) ==
                      SignatureStatus::Valid);
    }
    const auto seq_t1 = std::chrono::steady_clock::now();

    const auto batch_st_t0 = std::chrono::steady_clock::now();
    BOOST_CHECK(collector.VerifyAll(1));
    const auto batch_st_t1 = std::chrono::steady_clock::now();

    const auto batch_mt_t0 = std::chrono::steady_clock::now();
    BOOST_CHECK(collector.VerifyAll(4));
    const auto batch_mt_t1 = std::chrono::steady_clock::now();

    const double seq_us =
        std::chrono::duration<double, std::micro>(seq_t1 - seq_t0).count();
    const double batch_st_us =
        std::chrono::duration<double, std::micro>(batch_st_t1 - batch_st_t0)
            .count();
    const double batch_mt_us =
        std::chrono::duration<double, std::micro>(batch_mt_t1 - batch_mt_t0)
            .count();
    std::cout << "BIP340_256_SIG_SEQ_US=" << seq_us
              << " BATCH_ST_US=" << batch_st_us
              << " BATCH_MT_US=" << batch_mt_us << "\n";

    for (size_t corrupt_idx : {size_t(0), size_t(41), size_t(129), size_t(255)}) {
        BatchSigCollector bad_collector;
        bad_collector.Reserve(kBatchCount);
        for (size_t i = 0; i < kBatchCount; ++i) {
            auto s = sigs[i];
            if (i == corrupt_idx) {
                s[19] ^= 0x04;
            }
            BOOST_REQUIRE(bad_collector.Add(pubkey, s, msgs[i]));
        }
        BOOST_CHECK(!bad_collector.VerifyAll(1));
        BOOST_CHECK(!bad_collector.VerifyAll(4));
        const auto fail_st = bad_collector.FirstFailingIndex(1);
        const auto fail_mt = bad_collector.FirstFailingIndex(4);
        BOOST_REQUIRE(fail_st.has_value());
        BOOST_REQUIRE(fail_mt.has_value());
        BOOST_CHECK_EQUAL(*fail_st, corrupt_idx);
        BOOST_CHECK_EQUAL(*fail_mt, corrupt_idx);
    }

    // 3. Verify BatchSigCollector::FirstFailingIndex on mixed BIP340 + legacy
    //    Schnorr items (both single-threaded and multi-threaded worker pool).
    CKey legacy_key;
    legacy_key.Set(secret.begin(), secret.end(), true);
    const CPubKey legacy_pubkey = legacy_key.GetPubKey();
    std::vector<uint256> legacy_msgs(64);
    std::vector<std::vector<uint8_t>> legacy_sigs(64);
    for (size_t j = 0; j < 64; ++j) {
        legacy_msgs[j] = uint256{};
        legacy_msgs[j].begin()[0] = static_cast<uint8_t>(j);
        legacy_msgs[j].begin()[1] = 0x77;
        BOOST_REQUIRE(legacy_key.SignSchnorr(legacy_msgs[j], legacy_sigs[j]));
    }
    for (size_t corrupt_leg : {size_t(0), size_t(19), size_t(63)}) {
        BatchSigCollector mixed;
        for (size_t i = 0; i < 32; ++i) {
            BOOST_REQUIRE(mixed.Add(pubkey, sigs[i], msgs[i]));
        }
        for (size_t j = 0; j < 64; ++j) {
            auto ls = legacy_sigs[j];
            if (j == corrupt_leg) {
                ls[11] ^= 0x02;
            }
            BOOST_REQUIRE(mixed.AddLegacySchnorr(
                std::span<const uint8_t>(legacy_pubkey.data(),
                                         legacy_pubkey.size()),
                ls, legacy_msgs[j].begin()));
        }
        BOOST_CHECK(!mixed.VerifyAll(1));
        BOOST_CHECK(!mixed.VerifyAll(4));
        const auto fail_st = mixed.FirstFailingIndex(1);
        const auto fail_mt = mixed.FirstFailingIndex(4);
        BOOST_REQUIRE(fail_st.has_value());
        BOOST_REQUIRE(fail_mt.has_value());
        BOOST_CHECK_EQUAL(*fail_st, 32U + corrupt_leg);
        BOOST_CHECK_EQUAL(*fail_mt, 32U + corrupt_leg);
    }
    // Force chunk coverage during common-pool contention and recursion. The
    // errors lie outside chunk zero and cross the native/legacy boundary.
    BatchSigCollector two_bad_native, bad_legacy;
    for (size_t i = 0; i < kBatchCount; ++i) {
        auto sig = sigs[i];
        if (i == 41 || i == 255) sig[19] ^= 0x04;
        BOOST_REQUIRE(two_bad_native.Add(pubkey, sig, msgs[i]));
        BOOST_REQUIRE(bad_legacy.Add(pubkey, sigs[i], msgs[i]));
    }
    for (size_t j = 0; j < legacy_sigs.size(); ++j) {
        auto sig = legacy_sigs[j];
        if (j == 19 || j == 63) sig[11] ^= 0x02;
        BOOST_REQUIRE(bad_legacy.AddLegacySchnorr(
            std::span<const uint8_t>(legacy_pubkey.data(),
                                     legacy_pubkey.size()),
            sig, legacy_msgs[j].begin()));
    }
    BatchSigCollector many_valid, many_bad;
    const size_t large_count =
        16 * (std::max<size_t>(std::thread::hardware_concurrency(), 1) + 1);
    for (size_t i = 0; i < large_count; ++i) {
        BOOST_REQUIRE(many_valid.Add(pubkey, sigs[i % kBatchCount],
                                     msgs[i % kBatchCount]));
        auto sig = sigs[i % kBatchCount];
        if (i + 1 == large_count) sig[19] ^= 0x04;
        BOOST_REQUIRE(many_bad.Add(pubkey, sig, msgs[i % kBatchCount]));
    }
    const auto check_verdicts = [&] {
        // Preserve explicit logical requests even when larger than hardware.
        for (size_t threads : {size_t(0), size_t(4), size_t(1024)}) {
            if (!collector.VerifyAll(threads) ||
                collector.FirstFailingIndex(threads).has_value() ||
                two_bad_native.VerifyAll(threads) ||
                two_bad_native.FirstFailingIndex(threads) != size_t(41) ||
                bad_legacy.VerifyAll(threads) ||
                bad_legacy.FirstFailingIndex(threads) != kBatchCount + 19) {
                return false;
            }
        }
        return many_valid.VerifyAll(large_count) &&
               !many_valid.FirstFailingIndex(large_count).has_value() &&
               !many_bad.VerifyAll(large_count) &&
               many_bad.FirstFailingIndex(large_count) == large_count - 1;
    };
    ScopedParallelRangeBlocker blocker;
    auto contended = std::async(std::launch::async, check_verdicts);
    const bool completed = contended.wait_for(std::chrono::seconds(30)) ==
                           std::future_status::ready;
    blocker.Release();
    BOOST_CHECK(completed);
    BOOST_CHECK(contended.get());
    std::atomic<unsigned> failures{0};
    util::GetParallelRangeExecutor().Run(2, 1, [&](size_t, size_t) {
        if (!check_verdicts()) ++failures;
    });
    BOOST_CHECK_EQUAL(failures.load(), 0U);
}

BOOST_FIXTURE_TEST_CASE(v2_parallel_utxo_dependency_validation,
                        TestChain100Setup) {
    const auto program = NativeBenchmarkProgram();
    const CScript coinbase_spk(program.begin(), program.end());
    // Native funding needs a V2 coinbase; a legacy coinbase pays the program
    // as a legacy script, which a version 7 input cannot spend.
    m_coinbase_version = 7;
    const CBlock funding = CreateAndProcessBlock({}, coinbase_spk);
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                        funding.GetHash());
    this->mineBlocks(100);

    // Eight independent chains of depth four exercise intra-batch resolution.
    constexpr size_t kChains = 8;
    constexpr size_t kChainDepth = 4;
    const Amount total_in = funding.vtx[0]->vout[0].nValue;
    const Amount per_chain = (total_in - 50000 * SATOSHI) / int64_t(kChains);
    const CMutableTransaction fanout_mtx = NativeBenchmarkSpend(
        *funding.vtx[0], 0, std::vector<Amount>(kChains, per_chain));
    CTransactionRef fanout_tx = MakeTransactionRef(fanout_mtx);
    const CBlock fanout_block =
        CreateAndProcessBlock({fanout_mtx}, coinbase_spk);
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                        fanout_block.GetHash());

    std::vector<CTransactionRef> batch_txs;
    std::vector<CMutableTransaction> batch_mtxs;
    batch_txs.reserve(kChains * kChainDepth);
    batch_mtxs.reserve(kChains * kChainDepth);

    for (size_t c = 0; c < kChains; ++c) {
        CTransactionRef previous = fanout_tx;
        uint32_t index = uint32_t(c);
        Amount value = per_chain;
        for (size_t d = 0; d < kChainDepth; ++d) {
            value -= 10000 * SATOSHI;
            auto tx = NativeBenchmarkSpend(*previous, index, {value});
            previous = MakeTransactionRef(tx);
            index = 0;
            batch_mtxs.push_back(std::move(tx));
            batch_txs.push_back(previous);
        }
    }

    // 1. Corrupting a signature in the middle of the batch must fail cleanly
    {
        std::vector<CTransactionRef> bad_batch = batch_txs;
        CMutableTransaction bad_mtx = batch_mtxs[17];
        BOOST_REQUIRE_EQUAL(bad_mtx.vin[0].vWitnesses[0].arguments[0].size(),
                            64U);
        bad_mtx.vin[0].vWitnesses[0].arguments[0][10] ^= 0x01;
        bad_batch[17] = MakeTransactionRef(std::move(bad_mtx));

        LOCK(cs_main);
        const auto bad_res = ProcessRawTxBatch(
            m_node.chainman->ActiveChainstate(), *m_node.mempool, bad_batch,
            /*test_accept=*/false);
        BOOST_REQUIRE(bad_res.m_state.IsInvalid());
        const auto rejected = bad_res.m_tx_results.find(bad_batch[17]->GetId());
        BOOST_REQUIRE(rejected != bad_res.m_tx_results.end());
        BOOST_CHECK_MESSAGE(rejected->second.m_state.GetRejectReason().find(
                                "mandatory-script-verify-flag-failed") !=
                                std::string::npos,
                            rejected->second.m_state.ToString());
        BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    }

    // 2. Valid dependency-chain batch succeeds via static UTXO resolution +
    //    multi-core parallel script verification
    {
        LOCK(cs_main);
        const auto ok_res = ProcessRawTxBatch(
            m_node.chainman->ActiveChainstate(), *m_node.mempool, batch_txs,
            /*test_accept=*/false);
        BOOST_CHECK_MESSAGE(ok_res.m_state.IsValid(),
                            ok_res.m_state.ToString());
        BOOST_CHECK_EQUAL(ok_res.m_tx_results.size(), batch_txs.size());
        BOOST_CHECK_EQUAL(m_node.mempool->size(), batch_txs.size());
    }

    // 3. ConnectBlock validates and connects the 32 chained transactions
    CBlock connected = CreateAndProcessBlock(batch_mtxs, coinbase_spk);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                          connected.GetHash());
        BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    }
}

BOOST_FIXTURE_TEST_CASE(v2_native_v7_chained_schnorr_batch_and_block,
                        TestChain100Setup) {
    using namespace lotus::v2;
    const auto program = NativeBenchmarkProgram();
    const CScript coinbase_spk(program.begin(), program.end());
    // Native funding needs a V2 coinbase; a legacy coinbase pays the program
    // as a legacy script, which a version 7 input cannot spend.
    m_coinbase_version = 7;
    const CBlock funding = CreateAndProcessBlock({}, coinbase_spk);
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                        funding.GetHash());
    this->mineBlocks(100);

    std::array<uint8_t, 32> secret{};
    secret[31] = 3;
    std::array<uint8_t, 32> aux{};
    const auto pubkey = ParseHex(
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");

    std::vector<uint8_t> v2_p2pk_script;
    v2_p2pk_script.reserve(34);
    v2_p2pk_script.push_back(0x20);
    v2_p2pk_script.insert(v2_p2pk_script.end(), pubkey.begin(), pubkey.end());
    v2_p2pk_script.push_back(0xbb); // OP_CHECKSIG (V2 BIP340 Schnorr)
    const lotus::v2::Hash branch_leaf = BranchLeaf(v2_p2pk_script);

    auto make_v2_txout = [&](Amount val) -> CTxOut {
        Output o;
        o.flags = 0;
        o.value = static_cast<uint64_t>(val / SATOSHI);
        o.branches = {branch_leaf};
        o.paths = {{0}};
        return CTxOut::FromV2Output(o);
    };

    constexpr size_t kChains = 8;
    constexpr size_t kChainDepth = 4;

    // Fan out an actual mature native coinbase, with a native BIP340 witness.
    const Amount total_in = funding.vtx[0]->vout[0].nValue;
    const Amount per_chain = (total_in - 50000 * SATOSHI) / int64_t(kChains);
    const CMutableTransaction fanout_mtx = NativeBenchmarkSpend(
        *funding.vtx[0], 0, std::vector<Amount>(kChains, per_chain));
    CTransactionRef fanout_tx = MakeTransactionRef(fanout_mtx);
    const CBlock fanout_block =
        CreateAndProcessBlock({fanout_mtx}, coinbase_spk);
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                        fanout_block.GetHash());

    std::vector<CTransactionRef> batch_txs;
    std::vector<CMutableTransaction> batch_mtxs;
    batch_txs.reserve(kChains * kChainDepth);
    batch_mtxs.reserve(kChains * kChainDepth);

    for (size_t c = 0; c < kChains; ++c) {
        TxId prev_txid = fanout_tx->GetId();
        uint32_t prev_vout = uint32_t(c);
        Amount prev_val = per_chain;
        CTxOut prev_txout = fanout_tx->vout[c];

        for (size_t d = 0; d < kChainDepth; ++d) {
            CMutableTransaction mtx;
            mtx.nVersion = 7;
            mtx.nV2Lock = 0;
            mtx.nLockTime = 0;

            CTxIn txin(COutPoint(prev_txid, prev_vout), CScript(),
                       CTxIn::SEQUENCE_FINAL);
            txin.nFlags = 1;
            txin.nPathIndex = 0;
            BranchWitness wit;
            wit.script = v2_p2pk_script;
            txin.vWitnesses = {wit};
            mtx.vin.push_back(std::move(txin));

            const Amount next_val = prev_val - 10000 * SATOSHI;
            CTxOut next_txout = make_v2_txout(next_val);
            mtx.vout.push_back(next_txout);

            // Alternate between mode=0 (64-byte) and mode=1 (65-byte) BIP340
            const uint8_t sighash_mode =
                static_cast<uint8_t>((c + d) % 2 == 0 ? 0 : 1);
            const Transaction v2tx_unsigned = mtx.ToV2Transaction();
            ResolvedCoins resolved = {prev_txout.ToV2Output()};
            PreparedSigningContext prep;
            std::string err;
            BOOST_REQUIRE_MESSAGE(
                PrepareSigningContext(v2tx_unsigned, DefaultTxProfile,
                                      GetActiveV2ChainId(), resolved, prep,
                                      err),
                err);
            lotus::v2::Hash sighash_msg{};
            BOOST_REQUIRE_MESSAGE(SigningMessage(prep, 0, 0, sighash_mode,
                                                 std::nullopt, sighash_msg,
                                                 err),
                                  err);
            aux[0] = static_cast<uint8_t>(c);
            aux[1] = static_cast<uint8_t>(d);
            std::vector<uint8_t> sig_bytes;
            BOOST_REQUIRE_MESSAGE(
                SignBip340Message(secret, sighash_msg, sighash_mode, aux,
                                  sig_bytes, err),
                err);
            BOOST_CHECK_EQUAL(sig_bytes.size(),
                              sighash_mode == 0 ? 64U : 65U);
            mtx.vin[0].vWitnesses[0].arguments = {std::move(sig_bytes)};

            // Verify pure v7 wire serialization roundtrip
            DataStream ss{};
            ss << mtx;
            CTransactionRef tx_ref =
                MakeTransactionRef(CMutableTransaction(deserialize, ss));
            BOOST_CHECK_EQUAL(tx_ref->nVersion, 7U);
            BOOST_CHECK_EQUAL(tx_ref->GetId(), mtx.GetId());
            BOOST_CHECK_EQUAL(tx_ref->GetHash(), mtx.GetHash());

            prev_txid = tx_ref->GetId();
            prev_vout = 0;
            prev_val = next_val;
            prev_txout = next_txout;
            batch_mtxs.push_back(std::move(mtx));
            batch_txs.push_back(std::move(tx_ref));
        }
    }

    // 1. Corrupting a V2 witness signature in the batch must fail cleanly
    {
        std::vector<CTransactionRef> bad_batch = batch_txs;
        CMutableTransaction bad_mtx = batch_mtxs[11];
        bad_mtx.vin[0].vWitnesses[0].arguments[0][15] ^= 0x01;
        bad_batch[11] = MakeTransactionRef(std::move(bad_mtx));

        LOCK(cs_main);
        const auto bad_res = ProcessRawTxBatch(
            m_node.chainman->ActiveChainstate(), *m_node.mempool, bad_batch,
            /*test_accept=*/false);
        BOOST_REQUIRE(bad_res.m_state.IsInvalid());
        const auto rejected = bad_res.m_tx_results.find(bad_batch[11]->GetId());
        BOOST_REQUIRE(rejected != bad_res.m_tx_results.end());
        BOOST_CHECK_MESSAGE(rejected->second.m_state.GetRejectReason().find(
                                "mandatory-script-verify-flag-failed") !=
                                std::string::npos,
                            rejected->second.m_state.ToString());
        BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    }

    // 2. Valid 32-tx chained nVersion==7 batch succeeds via ProcessRawTxBatch
    {
        LOCK(cs_main);
        const auto ok_res = ProcessRawTxBatch(
            m_node.chainman->ActiveChainstate(), *m_node.mempool, batch_txs,
            /*test_accept=*/false);
        BOOST_CHECK_MESSAGE(ok_res.m_state.IsValid(),
                            ok_res.m_state.ToString());
        BOOST_CHECK_EQUAL(ok_res.m_tx_results.size(), batch_txs.size());
        BOOST_CHECK_EQUAL(m_node.mempool->size(), batch_txs.size());
    }

    // 3. ConnectBlock validates and connects all 32 chained nVersion==7 txs
    CBlock connected = CreateAndProcessBlock(batch_mtxs, coinbase_spk);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                          connected.GetHash());
        BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    }
}

BOOST_AUTO_TEST_CASE(c17a_fee_backed_utxo_expiry_and_expired_spends) {
    // 1. Consensus constants & fee-backed lifespan math
    // Each network compiles its own lifespan, and selecting a network
    // installs it. Mainnet's minimum is one year of 120 s blocks; regtest's
    // is short.
    BOOST_CHECK(lotus::v2::UtxoLifespan() ==
                Params().GetConsensus().utxoLifespan);
    BOOST_CHECK(CreateChainParams(ArgsManager{}, ChainType::MAIN)
                    ->GetConsensus()
                    .utxoLifespan == lotus::v2::MAIN_UTXO_LIFESPAN);
    BOOST_CHECK(CreateChainParams(ArgsManager{}, ChainType::TESTNET)
                    ->GetConsensus()
                    .utxoLifespan == lotus::v2::MAIN_UTXO_LIFESPAN);
    BOOST_CHECK(CreateChainParams(ArgsManager{}, ChainType::REGTEST)
                    ->GetConsensus()
                    .utxoLifespan == lotus::v2::REGTEST_UTXO_LIFESPAN);
    BOOST_CHECK_EQUAL(lotus::v2::REGTEST_UTXO_LIFESPAN.min_blocks, 1000ULL);
    BOOST_CHECK_EQUAL(lotus::v2::MAIN_UTXO_LIFESPAN.min_blocks, 262980ULL);
    BOOST_CHECK_EQUAL(lotus::v2::MAIN_UTXO_LIFESPAN.max_blocks, 21024000ULL);
    BOOST_CHECK_EQUAL(lotus::v2::MAIN_UTXO_LIFESPAN.rent_atoms_per_block, 1ULL);
    // The arithmetic below is worked with a minimum of 131,400 blocks.
    static constexpr lotus::v2::UtxoLifespanParams kWorked{131400, 21024000, 1};
    struct WorkedLifespan {
        WorkedLifespan() { lotus::v2::SetUtxoLifespan(kWorked); }
        ~WorkedLifespan() {
            lotus::v2::SetUtxoLifespan(Params().GetConsensus().utxoLifespan);
        }
    } worked_lifespan;
    BOOST_CHECK_THROW(lotus::v2::SetUtxoLifespan({0, 10, 1}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(lotus::v2::SetUtxoLifespan({11, 10, 1}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(lotus::v2::SetUtxoLifespan({1, 10, 0}),
                      std::invalid_argument);

    BOOST_CHECK_EQUAL(lotus::v2::ComputeTxFeePerSpendableOutput(1000000ULL, 4),
                      250000ULL);
    BOOST_CHECK_EQUAL(lotus::v2::ComputeTxFeePerSpendableOutput(1000000ULL, 0),
                      0ULL);

    // Zero fee gets the minimum (131,400 blocks here); at the flat rate each
    // atom of fee share adds a block
    const auto lifespan_blocks = [](bool coinbase, uint64_t fee_per_output) {
        return lotus::v2::ComputeUtxoLifespanBlocks(
            kWorked, coinbase, fee_per_output,
            lotus::v2::FlatRentRate(kWorked));
    };
    BOOST_CHECK_EQUAL(lifespan_blocks(false, 0),
                      131400ULL);
    BOOST_CHECK_EQUAL(lifespan_blocks(false, 50000),
                      181400ULL);
    // Proportional fee extension: 131,400 + 1,000,000 = 1,131,400 blocks
    BOOST_CHECK_EQUAL(lifespan_blocks(false, 1000000),
                      1131400ULL);
    // Large fee clamps to 80 years (21,024,000 blocks)
    BOOST_CHECK_EQUAL(lifespan_blocks(false, 50000000),
                      21024000ULL);
    // Coinbase outputs always receive 80-year maximum lifespan
    BOOST_CHECK_EQUAL(lifespan_blocks(true, 0),
                      21024000ULL);

    BOOST_CHECK_EQUAL(lotus::v2::ComputeUtxoExpirationHeight(100, false, 0),
                      131500ULL);
    BOOST_CHECK_EQUAL(
        lotus::v2::ComputeUtxoExpirationHeight(100, false, 500000), 631500ULL);
    BOOST_CHECK_EQUAL(lotus::v2::ComputeUtxoExpirationHeight(100, true, 0),
                      21024100ULL);

    // 2. An expired coin: anyone may spend it with an expired-spend input,
    //    from its expiry height on and not before; its owner's script spends
    //    it at any height. The rule is the same in the library's candidate
    //    check and in Consensus::CheckTxInputs.
    {
        const lotus::v2::VmBytes true_script = {0x4e}; // Lotus V2 OP_1
        const lotus::v2::Hash branch_leaf = lotus::v2::BranchLeaf(true_script);

        lotus::v2::Coin coin{};
        coin.outpoint.tx_id[0] = 0x11;
        coin.outpoint.index = 0;
        coin.output.value = 50000;
        coin.output.branches = {branch_leaf};
        coin.output.paths = {{0}};
        coin.creation_height = 10;
        coin.creation_parent_mtp = 1000;
        coin.fee_per_output = 0;
        coin.expiration_height = 131410ULL;
        BOOST_CHECK(!lotus::v2::IsUtxoExpired(coin, 131409ULL));
        BOOST_CHECK(lotus::v2::IsUtxoExpired(coin, 131410ULL));

        lotus::v2::DevelopmentUtxoView dev_view;
        dev_view.emplace(coin.outpoint, coin);

        auto make_tx = [&](uint8_t kind) {
            lotus::v2::Transaction tx{};
            lotus::v2::Input in{};
            in.flags = kind;
            in.prev_txid = coin.outpoint.tx_id;
            in.prev_index = coin.outpoint.index;
            in.sequence = UINT32_MAX;
            if (kind == 1) {
                in.witnesses = {lotus::v2::BranchWitness{true_script, {}, {}}};
            }
            tx.inputs = {in};
            lotus::v2::Output out{};
            out.value = 49000;
            out.branches = {branch_leaf};
            out.paths = {{0}};
            tx.outputs = {out};
            return tx;
        };
        const auto owner_tx = make_tx(1);
        const auto anyone_tx = make_tx(4);

        // The expired-spend input is its outpoint, sequence and kind: 41
        // bytes, with no path index and no witness. One that carries a
        // witness does not encode.
        std::vector<uint8_t> wire;
        std::string codec_error;
        BOOST_REQUIRE(lotus::v2::EncodeInputFull(anyone_tx.inputs[0],
                                                 lotus::v2::DefaultTxProfile,
                                                 wire, codec_error));
        BOOST_CHECK_EQUAL(wire.size(), 41U);
        BOOST_CHECK_EQUAL(wire[40], 4);
        std::vector<uint8_t> tx_wire;
        BOOST_REQUIRE(lotus::v2::EncodeTransaction(
            anyone_tx, lotus::v2::DefaultTxProfile, tx_wire, codec_error));
        lotus::v2::Transaction decoded;
        BOOST_REQUIRE(lotus::v2::DecodeTransaction(
            tx_wire, lotus::v2::DefaultTxProfile, decoded, codec_error));
        BOOST_CHECK_EQUAL(decoded.inputs[0].flags, 4);
        BOOST_CHECK(decoded.inputs[0].witnesses.empty());
        auto with_witness = anyone_tx;
        with_witness.inputs[0].witnesses = {
            lotus::v2::BranchWitness{true_script, {}, {}}};
        BOOST_CHECK(!lotus::v2::EncodeTransaction(
            with_witness, lotus::v2::DefaultTxProfile, tx_wire, codec_error));

        lotus::v2::OrdinaryCandidateProfile ord_profile{
            lotus::v2::DefaultTxProfile,
            lotus::v2::VmProfile{512, 8, 8192, 32, 32, 65536, 16, 100000},
            lotus::v2::VmCostProfile{},
            131409ULL,
            2000ULL,
            2ULL,
            100ULL,
            10000000ULL};
        ord_profile.vm_cost.max_invocation_cost = 1000000;
        ord_profile.vm_cost.structural_byte_cost = 1;
        for (auto &opcode : ord_profile.vm_cost.opcode) {
            opcode = {1, 1, 1};
        }
        const lotus::v2::ChainId chain_id = GetActiveV2ChainId();
        lotus::v2::OrdinaryCandidateEffects effects{};
        std::string ord_err;

        // One block before expiry: the owner may spend, a stranger may not.
        ord_profile.candidate_height = 131409ULL;
        BOOST_CHECK(lotus::v2::CheckOrdinaryCandidate(
            owner_tx, ord_profile, chain_id, dev_view, effects, ord_err));
        BOOST_CHECK(!lotus::v2::CheckOrdinaryCandidate(
            anyone_tx, ord_profile, chain_id, dev_view, effects, ord_err));
        BOOST_CHECK_EQUAL(ord_err, "bad-txns-input-not-expired");

        // At the expiry height: both may. The stranger's transaction takes
        // the coin's whole value in, like any spend: 49,000 out, 1,000 fee.
        ord_profile.candidate_height = 131410ULL;
        BOOST_CHECK_MESSAGE(lotus::v2::CheckOrdinaryCandidate(
                                owner_tx, ord_profile, chain_id, dev_view,
                                effects, ord_err),
                            ord_err);
        BOOST_CHECK_MESSAGE(lotus::v2::CheckOrdinaryCandidate(
                                anyone_tx, ord_profile, chain_id, dev_view,
                                effects, ord_err),
                            ord_err);
        BOOST_REQUIRE_EQUAL(effects.created.size(), 1U);
        BOOST_CHECK_EQUAL(effects.created[0].fee_per_output, 1000ULL);

        // The same rule in Consensus::CheckTxInputs.
        CCoinsView coins_dummy;
        CCoinsViewCache cache(&coins_dummy);
        const COutPoint native_op(TxId(uint256::ONE), 0);
        const COutPoint token_op(TxId(uint256::ONE), 1);
        lotus::v2::Output held = coin.output;
        cache.AddCoin(native_op,
                      ::Coin(CTxOut::FromV2Output(held), 10, false, 0,
                             131410ULL),
                      false);
        lotus::v2::Output token_held = coin.output;
        token_held.flags = 0x01;
        token_held.token_id[0] = 0x77;
        token_held.value = 600;
        cache.AddCoin(token_op,
                      ::Coin(CTxOut::FromV2Output(token_held), 10, false, 0,
                             131410ULL),
                      false);

        auto host_tx = [&](uint8_t kind, bool take_token,
                           uint64_t token_out) {
            CMutableTransaction mtx;
            mtx.nVersion = 7;
            for (const COutPoint &op : {native_op, token_op}) {
                if (op == token_op && !take_token) continue;
                CTxIn in(op);
                in.nFlags = kind;
                if (kind == 1) {
                    in.vWitnesses = {
                        lotus::v2::BranchWitness{true_script, {}, {}}};
                }
                mtx.vin.push_back(std::move(in));
            }
            lotus::v2::Output out = coin.output;
            out.value = 49000;
            mtx.vout.push_back(CTxOut::FromV2Output(out));
            if (token_out != 0) {
                lotus::v2::Output tok = token_held;
                tok.value = token_out;
                mtx.vout.push_back(CTxOut::FromV2Output(tok));
            }
            return CTransaction(mtx);
        };
        Amount txfee = Amount::zero();
        {
            TxValidationState early;
            BOOST_CHECK(!Consensus::CheckTxInputs(host_tx(4, false, 0), early,
                                                  cache, 131409, txfee));
            BOOST_CHECK_EQUAL(early.GetRejectReason(),
                              "bad-txns-input-not-expired");
            TxValidationState owner_early, owner_late, anyone;
            BOOST_CHECK(Consensus::CheckTxInputs(host_tx(1, false, 0),
                                                 owner_early, cache, 131409,
                                                 txfee));
            BOOST_CHECK(Consensus::CheckTxInputs(host_tx(1, false, 0),
                                                 owner_late, cache, 131410,
                                                 txfee));
            BOOST_CHECK(Consensus::CheckTxInputs(host_tx(4, false, 0), anyone,
                                                 cache, 131410, txfee));
            // The whole value of the coin is the transaction's to spend.
            BOOST_CHECK_EQUAL(txfee / SATOSHI, 1000);
        }
        {
            // A token coin spent this way obeys token conservation like any
            // other: its 600 units may move to an output, and no more.
            TxValidationState moved, inflated;
            BOOST_CHECK(Consensus::CheckTxInputs(host_tx(4, true, 600), moved,
                                                 cache, 131410, txfee));
            BOOST_CHECK(!Consensus::CheckTxInputs(host_tx(4, true, 601),
                                                  inflated, cache, 131410,
                                                  txfee));
        }
    }
}

// C16a: one transaction's inputs of one asset total at most MAX_MONEY, and so
// do its outputs of that asset. The rule holds for every token id exactly as
// for native value, with minted and burned amounts counted in the outputs.
// What a signature signs names the kind of every input. A third party cannot
// turn a signed transaction's script spend into an expired spend, or the
// reverse, and keep the signatures of its other inputs: the message each of
// them signed changes, and so does the transaction id.
BOOST_AUTO_TEST_CASE(signing_message_commits_to_each_input_kind) {
    const lotus::v2::VmBytes true_script = {0x4e};
    lotus::v2::Output held{};
    held.value = 50000;
    held.branches = {lotus::v2::BranchLeaf(true_script)};
    held.paths = {{0}};
    auto make_tx = [&](uint8_t other_kind) {
        lotus::v2::Transaction tx{};
        for (uint8_t i = 0; i < 2; ++i) {
            lotus::v2::Input in{};
            in.flags = i == 0 ? 1 : other_kind;
            in.prev_txid[0] = 0x31 + i;
            in.sequence = UINT32_MAX;
            if (in.flags == 1) {
                in.witnesses = {lotus::v2::BranchWitness{true_script, {}, {}}};
            }
            tx.inputs.push_back(in);
        }
        lotus::v2::Output out = held;
        out.value = 99000;
        tx.outputs = {out};
        return tx;
    };
    const lotus::v2::ChainId chain_id = GetActiveV2ChainId();
    const lotus::v2::ResolvedCoins resolved{held, held};
    auto message_of = [&](const lotus::v2::Transaction &tx, uint8_t mode) {
        lotus::v2::Hash message{};
        std::string error;
        BOOST_REQUIRE_MESSAGE(
            lotus::v2::SigningMessage(tx, lotus::v2::DefaultTxProfile,
                                      chain_id, resolved, 0, 0, mode,
                                      std::nullopt, message, error),
            error);
        return message;
    };
    auto txid_of = [&](const lotus::v2::Transaction &tx) {
        lotus::v2::IdentityDigests ids;
        std::string error;
        BOOST_REQUIRE_MESSAGE(
            lotus::v2::ComputeIdentities(tx, lotus::v2::DefaultTxProfile,
                                         chain_id, ids, error),
            error);
        return ids.txid;
    };
    const auto both_scripts = make_tx(1);
    const auto one_expired = make_tx(4);
    BOOST_CHECK(message_of(both_scripts, 0) != message_of(one_expired, 0));
    BOOST_CHECK(txid_of(both_scripts) != txid_of(one_expired));
    // An expired-spend input has nothing to sign with, so no message exists
    // for it.
    lotus::v2::Hash message{};
    std::string error;
    BOOST_CHECK(!lotus::v2::SigningMessage(
        one_expired, lotus::v2::DefaultTxProfile, chain_id, resolved, 1, 0, 0,
        std::nullopt, message, error));
}

BOOST_AUTO_TEST_CASE(c16a_per_asset_transaction_totals) {
    const int64_t cap = MAX_MONEY / SATOSHI;
    BOOST_REQUIRE_EQUAL(cap, int64_t{1} << 62);
    lotus::v2::Hash32 token_a{}, token_b{};
    token_a.fill(0xaa);
    token_b.fill(0xbb);
    const auto output = [](int64_t atoms, const lotus::v2::Hash32 *token,
                           uint8_t extra_flags = 0) {
        lotus::v2::Output out;
        out.value = uint64_t(atoms);
        out.flags = (token ? 0x01 : 0x00) | extra_flags;
        if (token) {
            out.token_id = *token;
        }
        out.branches = {lotus::v2::Hash32{1}};
        // A burn output has no spend path.
        if ((extra_flags & 0x02) == 0) {
            out.paths = {{0}};
        }
        return CTxOut::FromV2Output(out);
    };

    CCoinsView base;
    CCoinsViewCache cache(&base);
    uint8_t next_coin = 1;
    // Check a transaction spending coins of the given outputs, creating
    // `created`, with `mints` mint inputs. Returns the reject reason, empty
    // when the transaction passes.
    const auto check = [&](const std::vector<CTxOut> &spent,
                           const std::vector<CTxOut> &created,
                           const std::vector<lotus::v2::Hash32> &mints = {}) {
        CMutableTransaction mtx;
        mtx.nVersion = 7;
        // The scripts are not run here; an input only needs a well-formed
        // witness for the transaction to have an id.
        lotus::v2::BranchWitness witness;
        witness.script = {0x4e};
        for (const CTxOut &coin : spent) {
            uint256 id;
            *id.begin() = next_coin++;
            const COutPoint outpoint{TxId(id), 0};
            cache.AddCoin(outpoint,
                          ::Coin(coin, 10, false, 0, 1'000'000ULL), false);
            CTxIn in(outpoint);
            in.nFlags = 1;
            in.vWitnesses = {witness};
            mtx.vin.push_back(in);
        }
        for (const lotus::v2::Hash32 &token : mints) {
            uint256 id;
            std::memcpy(id.begin(), token.data(), 32);
            CTxIn in(COutPoint{TxId(id), 0});
            in.nFlags = 3;
            in.vWitnesses = {witness};
            mtx.vin.push_back(in);
        }
        mtx.vout = created;
        TxValidationState state;
        Amount fee = Amount::zero();
        const bool ok = Consensus::CheckTxInputs(CTransaction(mtx), state,
                                                 cache, 100, fee);
        BOOST_CHECK_EQUAL(ok, state.GetRejectReason().empty());
        return state.GetRejectReason();
    };
    const CTxOut native_fee = output(1000, nullptr);

    // Token inputs: exactly 2^62 in total passes, in one coin or in two.
    BOOST_CHECK_EQUAL(check({native_fee, output(cap, &token_a)},
                            {output(cap, &token_a)}), "");
    BOOST_CHECK_EQUAL(check({native_fee, output(cap - 1, &token_a),
                             output(1, &token_a)},
                            {output(cap, &token_a)}), "");
    // Two inputs of 2^62 of one token: refused, whatever the outputs are.
    BOOST_CHECK_EQUAL(check({native_fee, output(cap, &token_a),
                             output(cap, &token_a)},
                            {output(cap, &token_a)}),
                      "bad-txns-inputvalues-outofrange");
    BOOST_CHECK_EQUAL(check({native_fee, output(cap, &token_a),
                             output(1, &token_a)},
                            {output(1, &token_a)}),
                      "bad-txns-inputvalues-outofrange");
    // The total is per token id: 2^62 of each of two tokens passes.
    BOOST_CHECK_EQUAL(check({native_fee, output(cap, &token_a),
                             output(cap, &token_b)},
                            {output(cap, &token_a), output(cap, &token_b)}),
                      "");

    // Token outputs summing to 2^62 + 1: refused before conservation is
    // judged, so the reason is the total and not inflation. A burn output
    // counts in the total.
    BOOST_CHECK_EQUAL(check({native_fee, output(cap, &token_a)},
                            {output(cap, &token_a), output(1, &token_a)}),
                      "bad-txns-txouttotal-toolarge");
    BOOST_CHECK_EQUAL(check({native_fee, output(cap, &token_a)},
                            {output(cap, &token_a),
                             output(1, &token_a, /*IS_BURN*/ 0x02)}),
                      "bad-txns-txouttotal-toolarge");
    // One more atom out than in, below the cap, is ordinary inflation.
    BOOST_CHECK_EQUAL(check({native_fee, output(cap - 1, &token_a)},
                            {output(cap, &token_a)}),
                      "bad-txns-token-inflation");

    // A mint may bring the output total to 2^62 and not past it.
    BOOST_CHECK_EQUAL(check({native_fee}, {output(cap, &token_a)}, {token_a}),
                      "");
    BOOST_CHECK_EQUAL(check({native_fee, output(cap - 5, &token_a)},
                            {output(cap, &token_a)}, {token_a}), "");
    BOOST_CHECK_EQUAL(check({native_fee},
                            {output(cap, &token_a), output(1, &token_a)},
                            {token_a}),
                      "bad-txns-txouttotal-toolarge");
    BOOST_CHECK_EQUAL(check({native_fee, output(cap, &token_a)},
                            {output(cap, &token_a), output(1, &token_a)},
                            {token_a}),
                      "bad-txns-txouttotal-toolarge");

    // Native value follows the same rule.
    BOOST_CHECK_EQUAL(check({output(cap, nullptr)}, {output(cap, nullptr)}),
                      "");
    BOOST_CHECK_EQUAL(check({output(cap, nullptr), output(1, nullptr)},
                            {output(cap, nullptr)}),
                      "bad-txns-inputvalues-outofrange");
    // Token amounts do not count toward the native totals, nor native
    // amounts toward a token's.
    BOOST_CHECK_EQUAL(check({output(cap, nullptr), output(cap, &token_a)},
                            {output(cap, nullptr), output(cap, &token_a)}),
                      "");
}

// A block is Header || transaction_count:u32 || Bytes(Tx)[count], where
// Bytes() is the transaction's shortest CompactSize byte length and its bytes,
// and the header's size is the exact encoded length. The standalone codec
// (lotus_v2::DecodeBlockWire) is the reference for the node's CBlock.
BOOST_AUTO_TEST_CASE(cblock_serializes_in_p04_layout) {
    // The regtest genesis: mainnet's carries a legacy transaction, which the
    // standalone codec doesn't decode.
    const auto regtest = CreateChainParams(ArgsManager{}, ChainType::REGTEST);
    const CChainParams &params = *regtest;
    const ScopedV2ChainId scoped_chain_id(params.V2ChainId());
    const CBlock &genesis = params.GenesisBlock();
    DataStream stream{};
    stream << genesis;
    const std::vector<uint8_t> wire(UCharCast(stream.data()),
                                    UCharCast(stream.data()) + stream.size());
    BOOST_CHECK_EQUAL(genesis.GetSize(), wire.size());

    lotus::v2::FramedBlock framed;
    std::string error;
    BOOST_REQUIRE_MESSAGE(lotus::v2::DecodeBlockWire(
                              wire, lotus::v2::DefaultTxProfile,
                              params.V2ChainId(), framed, error),
                          error);
    BOOST_CHECK_EQUAL(framed.transactions.size(), genesis.vtx.size());
    BOOST_CHECK_EQUAL(framed.wire_bytes, wire.size());

    // The count is a u32, then each transaction follows its frame length.
    const size_t pos = lotus::v2::HEADER_SIZE;
    BOOST_CHECK_EQUAL(ReadLE32(wire.data() + pos), genesis.vtx.size());
    const uint64_t cb_size = ::GetSerializeSize(*genesis.vtx[0]);
    BOOST_REQUIRE(cb_size < 252);
    BOOST_CHECK_EQUAL(wire[pos + 4], cb_size);

    CBlock decoded;
    DataStream in{wire};
    in >> decoded;
    BOOST_CHECK(in.empty());
    BOOST_CHECK_EQUAL(decoded.GetHash(), genesis.GetHash());
    BOOST_REQUIRE_EQUAL(decoded.vtx.size(), genesis.vtx.size());
    BOOST_CHECK_EQUAL(decoded.vtx[0]->GetId(), genesis.vtx[0]->GetId());

    // A frame longer than its transaction is refused: each transaction must
    // consume its frame exactly.
    std::vector<uint8_t> loose(wire);
    loose[pos + 4] += 1;
    loose.push_back(0);
    DataStream loose_in{loose};
    CBlock rejected;
    BOOST_CHECK_THROW(loose_in >> rejected, std::ios_base::failure);
}

// A block of many transactions of every length class takes exactly the
// header, the count and each transaction's framed size, and decodes back to
// the same bytes. A transaction that ends before or after its frame, or a
// length not written in its shortest form, makes the block undecodable.
BOOST_AUTO_TEST_CASE(block_transaction_frames_are_exact) {
    CBlock block;
    uint64_t expected = lotus::v2::HEADER_SIZE + BLOCK_TX_COUNT_SIZE;
    for (size_t n = 0; n < 600; ++n) {
        CMutableTransaction tx;
        tx.vin.resize(1);
        // Sizes below 253 bytes, from 253 and above 65,535 bytes: one-,
        // three- and five-byte lengths.
        tx.vin[0].scriptSig.resize(n == 7 ? 70'000 : n % 3 == 2 ? 400 + n : n % 90);
        tx.vout.resize(1);
        tx.vout[0].nValue = int64_t(n) * SATOSHI;
        block.vtx.push_back(MakeTransactionRef(tx));
        expected += BlockFramedTxSize(block.vtx.back()->GetTotalSize());
    }
    BOOST_CHECK_EQUAL(BlockFramedTxSize(252), 253U);
    BOOST_CHECK_EQUAL(BlockFramedTxSize(253), 256U);
    BOOST_CHECK_EQUAL(BlockFramedTxSize(65'536), 65'541U);

    DataStream stream{};
    stream << block;
    const std::vector<uint8_t> wire(UCharCast(stream.data()),
                                    UCharCast(stream.data()) + stream.size());
    BOOST_CHECK_EQUAL(wire.size(), expected);
    BOOST_CHECK_EQUAL(::GetSerializeSize(block), expected);

    const auto decodes = [](const std::vector<uint8_t> &bytes, CBlock &out) {
        DataStream in{bytes};
        try {
            in >> out;
        } catch (const std::ios_base::failure &) {
            return false;
        }
        return in.empty();
    };
    CBlock decoded;
    BOOST_REQUIRE(decodes(wire, decoded));
    BOOST_REQUIRE_EQUAL(decoded.vtx.size(), block.vtx.size());
    for (size_t n = 0; n < block.vtx.size(); ++n) {
        BOOST_CHECK(decoded.vtx[n]->GetHash() == block.vtx[n]->GetHash());
    }
    DataStream again{};
    again << decoded;
    BOOST_CHECK(again.str() == stream.str());

    // The first transaction's frame: one length byte, then its bytes.
    const size_t first = lotus::v2::HEADER_SIZE + BLOCK_TX_COUNT_SIZE;
    const uint8_t first_size = wire[first];
    BOOST_REQUIRE_EQUAL(first_size, block.vtx[0]->GetTotalSize());
    CBlock rejected;

    // A frame one byte longer than its transaction: the transaction ends
    // before its frame does.
    std::vector<uint8_t> overlong(wire);
    overlong[first] = first_size + 1;
    overlong.insert(overlong.begin() + first + 1 + first_size, 0x00);
    BOOST_CHECK(!decodes(overlong, rejected));

    // A frame one byte shorter than its transaction: the transaction runs
    // past its frame.
    std::vector<uint8_t> shortened(wire);
    shortened[first] = first_size - 1;
    BOOST_CHECK(!decodes(shortened, rejected));

    // The same length written in three bytes where one is the shortest.
    std::vector<uint8_t> padded(wire);
    padded[first] = 0xfd;
    padded.insert(padded.begin() + first + 1, {first_size, 0x00});
    BOOST_CHECK(!decodes(padded, rejected));

    // A count that promises more transactions than the block holds.
    std::vector<uint8_t> miscounted(wire);
    WriteLE32(miscounted.data() + lotus::v2::HEADER_SIZE,
              uint32_t(block.vtx.size() + 1));
    BOOST_CHECK(!decodes(miscounted, rejected));
}

BOOST_AUTO_TEST_SUITE_END()

