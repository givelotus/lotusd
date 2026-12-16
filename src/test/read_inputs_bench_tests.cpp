// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Block connection time with and without read inputs. A measurement, not a
// check: it runs only when LOTUS_READ_INPUTS_BENCH is set, and prints one
// line per kind of block. LOTUS_READ_INPUTS_BENCH_PAR sets -par (default 0:
// the node's choice), LOTUS_READ_INPUTS_BENCH_TXS the transactions per block
// (default 1000) and LOTUS_READ_INPUTS_BENCH_REPS the blocks per kind
// (default 5).
//
// Kinds:
//   plain        1 key spend -> 1 output
//   two-inputs   2 key spends -> 2 outputs (spend and recreate a coin)
//   hot-read     1 key spend + 1 read of one coin all transactions read
//   reads-1      1 key spend + 1 read of a coin no other transaction reads
//   reads-4      1 key spend + 4 reads of coins no other transaction reads
// The read kinds need a node with read inputs; a node without them runs
// plain and two-inputs only.

#include <chain.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <key.h>
#include <lotus_v2/signing.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <cstdio>
#include <string>

#ifndef LOTUS_READ_INPUTS_BENCH_HAVE_READS
#define LOTUS_READ_INPUTS_BENCH_HAVE_READS 1
#endif

using namespace lotus::v2;

namespace {

size_t EnvSize(const char *name, size_t fallback) {
    const char *value = std::getenv(name);
    return value ? size_t(std::strtoull(value, nullptr, 10)) : fallback;
}

std::string ParArg() {
    return "-par=" + std::to_string(EnvSize("LOTUS_READ_INPUTS_BENCH_PAR", 0));
}

struct BenchSetup : TestChain100Setup {
    CScript program;
    std::vector<std::pair<CTransactionRef, uint32_t>> coins;
    size_t next_coin{0};

    explicit BenchSetup(const std::string &par)
        : TestChain100Setup(ChainType::REGTEST, {par.c_str()}) {
        const auto public_key = coinbaseKey.GetPubKey();
        std::vector<uint8_t> bytes{0x20};
        bytes.insert(bytes.end(), public_key.begin() + 1, public_key.end());
        bytes.push_back(0xbb);
        program = CScript(bytes.begin(), bytes.end());
        m_coinbase_txns.clear();
        m_coinbase_version = 7;
        // 40 coinbases, all mature.
        for (int i = 0; i < COINBASE_MATURITY + 40; ++i) {
            const auto block = CreateAndProcessBlock({}, program);
            if (i < 40) m_coinbase_txns.push_back(block.vtx[0]);
        }
    }

    std::vector<uint8_t> Program() const {
        return {program.begin(), program.end()};
    }

    CMutableTransaction
    Tx(const std::vector<std::pair<CTransactionRef, uint32_t>> &spent,
       size_t n_out, const std::vector<COutPoint> &reads) {
        CMutableTransaction tx;
        tx.nVersion = 7;
        ResolvedCoins resolved;
        Amount total = Amount::zero();
        for (const auto &[parent, index] : spent) {
            CTxIn input(COutPoint(parent->GetId(), index));
            input.nFlags = 1;
            input.nPathIndex = 0;
            BranchWitness witness;
            witness.script = Program();
            input.vWitnesses = {witness};
            tx.vin.push_back(std::move(input));
            resolved.emplace_back(parent->vout[index].ToV2Output());
            total += parent->vout[index].nValue;
        }
        const Amount each = (total - 100000 * SATOSHI) / int64_t(n_out);
        for (size_t o = 0; o < n_out; ++o) {
            Output output;
            output.value = each / SATOSHI;
            output.branches = {BranchLeaf(std::span<const uint8_t>(
                program.data(), program.size()))};
            output.paths = {{0}};
            tx.vout.push_back(CTxOut::FromV2Output(output));
        }
#if LOTUS_READ_INPUTS_BENCH_HAVE_READS
        tx.vread = reads;
#else
        BOOST_REQUIRE(reads.empty());
#endif
        PreparedSigningContext prepared;
        std::string error;
        BOOST_REQUIRE_MESSAGE(PrepareSigningContext(tx.ToV2Transaction(),
                                                    DefaultTxProfile,
                                                    GetActiveV2ChainId(),
                                                    resolved, prepared, error),
                              error);
        std::array<uint8_t, 32> secret{}, aux{};
        std::copy(coinbaseKey.begin(), coinbaseKey.end(), secret.begin());
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            lotus::v2::Hash message{};
            BOOST_REQUIRE(SigningMessage(prepared, i, 0, 0, std::nullopt,
                                         message, error));
            std::vector<uint8_t> signature;
            BOOST_REQUIRE(
                SignBip340Message(secret, message, 0, aux, signature, error));
            tx.vin[i].vWitnesses[0].arguments = {std::move(signature)};
        }
        return tx;
    }

    // Confirmed coins of the key program: fan the coinbases out.
    void MakeCoins(size_t wanted) {
        size_t cb = 0;
        while (coins.size() - next_coin < wanted) {
            std::vector<CMutableTransaction> fan;
            for (size_t t = 0; t < 4 && cb < 40; ++t, ++cb) {
                fan.push_back(Tx({{m_coinbase_txns[cb], 0}}, 250, {}));
            }
            BOOST_REQUIRE(!fan.empty());
            std::vector<CMutableTransaction> second;
            for (const auto &f : fan) {
                const auto ref = MakeTransactionRef(f);
                for (uint32_t o = 0; o < 250; ++o) {
                    second.push_back(Tx({{ref, o}}, 50, {}));
                }
            }
            Connect(fan);
            for (size_t i = 0; i < second.size(); i += 250) {
                std::vector<CMutableTransaction> part(
                    second.begin() + i,
                    second.begin() + std::min(second.size(), i + 250));
                Connect(part);
                for (const auto &s : part) {
                    const auto ref = MakeTransactionRef(s);
                    for (uint32_t o = 0; o < s.vout.size(); ++o) {
                        coins.emplace_back(ref, o);
                    }
                }
            }
        }
    }
    std::pair<CTransactionRef, uint32_t> Take() { return coins.at(next_coin++); }

    double Connect(const std::vector<CMutableTransaction> &txns) {
        const CBlock block = CreateBlock(txns, program,
                                         m_node.chainman->ActiveChainstate());
        auto shared = std::make_shared<const CBlock>(block);
        const auto start = std::chrono::steady_clock::now();
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(shared, true, true,
                                                       nullptr));
        const auto end = std::chrono::steady_clock::now();
        BOOST_REQUIRE(WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()
                                                    ->GetBlockHash()) ==
                      block.GetHash());
        return std::chrono::duration<double, std::milli>(end - start).count();
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(read_inputs_bench_tests)

BOOST_AUTO_TEST_CASE(block_connection_time) {
    if (!std::getenv("LOTUS_READ_INPUTS_BENCH")) {
        BOOST_TEST_MESSAGE("set LOTUS_READ_INPUTS_BENCH to measure");
        return;
    }
    const size_t n_txs = EnvSize("LOTUS_READ_INPUTS_BENCH_TXS", 1000);
    const size_t reps = EnvSize("LOTUS_READ_INPUTS_BENCH_REPS", 5);
    BenchSetup setup(ParArg());
    // Per block at most 2 spent coins and 4 read coins a transaction.
    // The same coin set with and without reads, so both builds connect
    // blocks against equal databases.
    setup.MakeCoins(30 * n_txs * reps + 16);
    // LOTUS_READ_INPUTS_BENCH_COLD=1: write the coins out and empty the
    // coins cache, so that every spent or read coin is fetched from the
    // coins database.
    if (EnvSize("LOTUS_READ_INPUTS_BENCH_COLD", 0)) {
        LOCK(cs_main);
        setup.m_node.chainman->ActiveChainstate().ForceFlushStateToDisk();
    }
    struct Kind {
        const char *name;
        size_t spends, outputs, reads;
        bool hot;
    };
    // two-inputs is also the spend-and-recreate form of a read: the shared
    // coin is spent and paid back to a second output.
    std::vector<Kind> kinds{{"plain", 1, 1, 0, false},
                            {"two-inputs", 2, 2, 0, false}};
#if LOTUS_READ_INPUTS_BENCH_HAVE_READS
    kinds.push_back({"hot-read", 1, 1, 1, true});
    kinds.push_back({"reads-1", 1, 1, 1, false});
    kinds.push_back({"reads-4", 1, 1, 4, false});
    kinds.push_back({"reads-16", 1, 1, 16, false});
#endif
    const auto hot = setup.Take();
    const COutPoint hot_outpoint(hot.first->GetId(), hot.second);
    // Interleave the kinds so that drift in machine load spreads evenly.
    std::vector<std::vector<double>> times(kinds.size());
    for (size_t r = 0; r < reps; ++r) {
        for (size_t k = 0; k < kinds.size(); ++k) {
            const Kind &kind = kinds[k];
            std::vector<CMutableTransaction> txns;
            txns.reserve(n_txs);
            for (size_t t = 0; t < n_txs; ++t) {
                std::vector<std::pair<CTransactionRef, uint32_t>> spent;
                for (size_t s = 0; s < kind.spends; ++s) {
                    spent.push_back(setup.Take());
                }
                std::vector<COutPoint> reads;
                for (size_t q = 0; q < kind.reads; ++q) {
                    if (kind.hot) {
                        reads.push_back(hot_outpoint);
                    } else {
                        const auto c = setup.Take();
                        reads.emplace_back(c.first->GetId(), c.second);
                    }
                }
                txns.push_back(setup.Tx(spent, kind.outputs, reads));
            }
            times[k].push_back(setup.Connect(txns));
        }
    }
    for (size_t k = 0; k < kinds.size(); ++k) {
        auto t = times[k];
        std::sort(t.begin(), t.end());
        const double median = t[t.size() / 2];
        std::printf("read-inputs-bench par=%zu cold=%zu txs=%zu kind=%s "
                    "median_ms=%.2f min_ms=%.2f max_ms=%.2f us_per_tx=%.2f\n",
                    EnvSize("LOTUS_READ_INPUTS_BENCH_PAR", 0),
                    EnvSize("LOTUS_READ_INPUTS_BENCH_COLD", 0), n_txs,
                    kinds[k].name, median, t.front(), t.back(),
                    1000.0 * median / double(n_txs));
    }
}

BOOST_AUTO_TEST_SUITE_END()
