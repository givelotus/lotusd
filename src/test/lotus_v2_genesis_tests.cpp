// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <arith_uint256.h>
#include <atomic>
#include <iostream>
#include <limits>
#include <thread>
#include <chainparams.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <lotus_v2/monetary.h>
#include <core_io.h>
#include <key_io.h>
#include <lotus_v2/address.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <streams.h>
#include <txdb.h>
#include <util/chaintype.h>
#include <util/signalinterrupt.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <future>
#include <stdexcept>

BOOST_FIXTURE_TEST_SUITE(lotus_v2_genesis_tests, BasicTestingSetup)

// Every network's genesis block follows the same rules: no previous block and
// one transaction, a version 7 coinbase naming the zero parent at height 0
// that claims nothing. Its only output is an empty burn, so genesis creates
// no coins.
static void CheckGenesisShape(ChainType type) {
    const auto params = CreateChainParams(ArgsManager{}, type);
    const ScopedV2ChainId scoped_chain_id(params->V2ChainId());
    const CBlock &genesis = params->GenesisBlock();

    BOOST_CHECK_EQUAL(genesis.GetHash(),
                      params->GetConsensus().hashGenesisBlock);
    BOOST_CHECK(genesis.hashPrevBlock.IsNull());
    BOOST_CHECK_EQUAL(genesis.nHeight, 0);
    BOOST_REQUIRE_EQUAL(genesis.vtx.size(), 1U);
    const CTransaction &coinbase = *genesis.vtx[0];
    BOOST_CHECK_EQUAL(coinbase.nVersion, 7);
    BOOST_CHECK(coinbase.IsCoinBase());
    BOOST_REQUIRE_EQUAL(coinbase.vin.size(), 1U);
    BOOST_CHECK(coinbase.vin[0].prevout == COutPoint(TxId(), 0));
    BOOST_CHECK(!coinbase.vin[0].vCoinbaseData.empty());
    BOOST_REQUIRE_EQUAL(coinbase.vout.size(), 1U);
    BOOST_CHECK(coinbase.vout[0].nValue == Amount::zero());
    BOOST_CHECK_EQUAL(coinbase.vout[0].nFlags, 2);
    BOOST_CHECK(coinbase.vout[0].vPaths.empty());
    BOOST_CHECK(coinbase.GetValueOut() == Amount::zero());

    TxValidationState tx_state;
    BOOST_CHECK(ContextualCheckTransaction(params->GetConsensus(), coinbase,
                                           tx_state, 0, 0));

    DataStream stream{};
    stream << genesis;
    CBlock decoded;
    stream >> decoded;
    BOOST_CHECK_EQUAL(decoded.GetHash(), genesis.GetHash());
    BOOST_CHECK_EQUAL(decoded.hashMerkleRoot, genesis.hashMerkleRoot);

    // The genesis target is the monetary profile's work anchor, the same
    // value the difficulty rule is anchored on.
    arith_uint256 target;
    target.SetCompact(genesis.nBits);
    const arith_uint256 work = (~target / (target + 1)) + 1;
    const lotus::v2::Hash &anchor =
        lotus::v2::MonetaryProfileFor(params->GetMonetaryNetwork())
            .genesis_work;
    uint256 anchor_le;
    std::copy(anchor.begin(), anchor.end(), anchor_le.begin());
    BOOST_CHECK(work == UintToArith256(anchor_le));
}

static bool GenesisHasProofOfWork(ChainType type) {
    const auto params = CreateChainParams(ArgsManager{}, type);
    const ScopedV2ChainId scoped_chain_id(params->V2ChainId());
    // Without CheckProofOfWork's exemption for the genesis block.
    Consensus::Params consensus = params->GetConsensus();
    consensus.hashGenesisBlock = BlockHash{};
    return CheckProofOfWork(params->GenesisBlock().GetHash(),
                            params->GenesisBlock().nBits, consensus);
}

// Mainnet's genesis has its final target and rules, but its time and nonce
// are not set, so it has no proof of work yet, and it has no fund payee.
BOOST_AUTO_TEST_CASE(mainnet_genesis_is_not_final) {
    CheckGenesisShape(ChainType::MAIN);
    const auto params = CreateChainParams(ArgsManager{}, ChainType::MAIN);
    BOOST_CHECK_EQUAL(params->GenesisBlock().nBits, 0x1a280830U);
    BOOST_CHECK(!GenesisHasProofOfWork(ChainType::MAIN));
    // Start-up refuses mainnet for the one constant still unset.
    BOOST_REQUIRE_EQUAL(params->UnsetLaunchConstants().size(), 1U);
    BOOST_CHECK_EQUAL(params->UnsetLaunchConstants()[0],
                      "the genesis block's time and nonce");
}

// Mainnet and testnet pay the treasury share and the pool fee to the fund's
// address by default, and both addresses name one key.
BOOST_AUTO_TEST_CASE(fund_address) {
    const std::pair<ChainType, std::string> networks[] = {
        {ChainType::MAIN,
         "xpi1pmuv6d58e3n6hn3yursftdpsm0x4aml9nakzy5vntrvqu82f849vqacwkmxke"},
        {ChainType::TESTNET,
         "txpi1pmuv6d58e3n6hn3yursftdpsm0x4aml9nakzy5vntrvqu82f849vq7nrs8jmj"},
    };
    std::vector<CScript> payees;
    for (const auto &[chain, address] : networks) {
        const auto params = CreateChainParams(ArgsManager{}, chain);
        const Consensus::Params &consensus = params->GetConsensus();
        // One payee, read by both defaults.
        BOOST_REQUIRE_EQUAL(consensus.defaultTreasuryOutputs.size(), 1U);
        const CScript payee = consensus.defaultTreasuryOutputs[0].first;
        BOOST_CHECK(payee == consensus.defaultPoolFeeScript);
        // The node's own decoder reads the address to that payee, and the
        // payee encodes back to exactly that address.
        BOOST_CHECK(NativePayeeScript(DecodeDestination(address, *params)) ==
                    payee);
        const auto dest = NativePayeeDestination(payee);
        BOOST_REQUIRE(dest);
        lotus::v2::Hash32 key_hash;
        std::copy(dest->payload.begin(), dest->payload.end(),
                  key_hash.begin());
        BOOST_CHECK_EQUAL(
            lotus::v2::EncodeKeyHashAddress(chain == ChainType::MAIN
                                                ? lotus::v2::AddressNetwork::MAINNET
                                                : lotus::v2::AddressNetwork::TESTNET,
                                            key_hash),
            address);
        payees.push_back(payee);
    }
    // The same key on both networks.
    BOOST_CHECK(payees[0] == payees[1]);
    // Not the regtest test key, which anyone can spend.
    BOOST_CHECK(payees[0] != CreateChainParams(ArgsManager{}, ChainType::REGTEST)
                                 ->GetConsensus()
                                 .defaultPoolFeeScript);
}

BOOST_AUTO_TEST_CASE(testnet_genesis) {
    CheckGenesisShape(ChainType::TESTNET);
    BOOST_CHECK(GenesisHasProofOfWork(ChainType::TESTNET));
    const auto params = CreateChainParams(ArgsManager{}, ChainType::TESTNET);
    BOOST_CHECK_EQUAL(params->GenesisBlock().nBits, 0x1d050000U);
    BOOST_CHECK(!params->GetConsensus().allowLegacyTransactions);
    BOOST_CHECK(params->UnsetLaunchConstants().empty());
    BOOST_CHECK(!params->GetConsensus().defaultPoolFeeScript.empty());
}

BOOST_AUTO_TEST_CASE(regtest_genesis) {
    CheckGenesisShape(ChainType::REGTEST);
    BOOST_CHECK(GenesisHasProofOfWork(ChainType::REGTEST));
    BOOST_CHECK(CreateChainParams(ArgsManager{}, ChainType::REGTEST)
                    ->UnsetLaunchConstants()
                    .empty());
}

// Not a test: finds the nonces of the testnet and regtest genesis blocks.
// Run it by name after a change to anything a genesis block commits to,
//   test_bitcoin --run_test=lotus_v2_genesis_tests/find_genesis_nonces
// and set the constants it prints in kernel/chainparams.cpp. Testnet's
// target takes about half a billion hashes.
BOOST_AUTO_TEST_CASE(find_genesis_nonces, *boost::unit_test::disabled()) {
    for (const ChainType type : {ChainType::REGTEST, ChainType::TESTNET}) {
        const auto params = CreateChainParams(ArgsManager{}, type);
        const CBlockHeader genesis = params->GenesisBlock();
        arith_uint256 target;
        target.SetCompact(genesis.nBits);
        const uint64_t threads =
            std::max(1U, std::thread::hardware_concurrency());
        std::atomic<uint64_t> found{std::numeric_limits<uint64_t>::max()};
        std::vector<std::thread> workers;
        for (uint64_t t = 0; t < threads; ++t) {
            workers.emplace_back([&, t] {
                const ScopedV2ChainId scoped(params->V2ChainId());
                CBlockHeader header = genesis;
                // Each worker walks its own residue; the lowest hit wins.
                for (uint64_t n = t; n < found.load(); n += threads) {
                    header.nNonce = n;
                    if (UintToArith256(header.GetHash()) <= target) {
                        uint64_t seen = found.load();
                        while (n < seen &&
                               !found.compare_exchange_weak(seen, n)) {
                        }
                        return;
                    }
                }
            });
        }
        for (std::thread &worker : workers) {
            worker.join();
        }
        CBlockHeader header = genesis;
        header.nNonce = found.load();
        const ScopedV2ChainId scoped(params->V2ChainId());
        std::cout << params->GetChainTypeString()
                  << " genesis nonce = " << found.load() << ", block id "
                  << header.GetHash().ToString() << std::endl;
    }
}

// The genesis block survives the block index's disk round trip.
BOOST_AUTO_TEST_CASE(genesis_disk_block_index_roundtrip) {
    LOCK(cs_main);
    const auto params = CreateChainParams(ArgsManager{}, ChainType::TESTNET);
    const ScopedV2ChainId scoped_chain_id(params->V2ChainId());
    const CBlock &genesis = params->GenesisBlock();
    const BlockHash genesis_hash = genesis.GetHash();

    CBlockIndex index(genesis);
    index.phashBlock = &genesis_hash;
    index.pprev = nullptr;
    index.nTx = uint32_t(genesis.vtx.size());
    index.nStatus = index.nStatus.withData(true);
    BOOST_CHECK_EQUAL(index.GetBlockHeader().GetHash(), genesis_hash);

    CDiskBlockIndex stored(&index), loaded;
    DataStream stream;
    stream << stored;
    stream >> loaded;
    BOOST_CHECK(loaded.hashPrev.IsNull());
    BOOST_CHECK_EQUAL(loaded.ConstructBlockHash(), genesis_hash);

    CBlockTreeDB db(DBParams{
        .path = m_args.GetDataDirNet() / "blocks" / "index_genesis_roundtrip",
        .cache_bytes = 1 << 20,
        .memory_only = true,
    });
    BOOST_REQUIRE(db.Upgrade());
    std::vector<const CBlockIndex *> to_write{&index};
    db.WriteBatchSync({}, 0, to_write);

    std::unordered_map<BlockHash, CBlockIndex, SaltedBlockHashHasher> block_map;
    util::SignalInterrupt interrupt;
    BOOST_REQUIRE(db.LoadBlockIndexGuts(
        params->GetConsensus(),
        [&](const BlockHash &hash) -> CBlockIndex * {
            if (hash.IsNull()) {
                return nullptr;
            }
            const auto [it, inserted] = block_map.try_emplace(hash);
            if (inserted) {
                it->second.phashBlock = &it->first;
            }
            return &it->second;
        },
        interrupt));
    BOOST_REQUIRE_EQUAL(block_map.size(), 1U);
    const CBlockIndex &reloaded = block_map.at(genesis_hash);
    BOOST_CHECK(reloaded.pprev == nullptr);
    BOOST_CHECK_EQUAL(reloaded.nHeight, 0);
    BOOST_CHECK_EQUAL(reloaded.GetBlockHeader().GetHash(), genesis_hash);
}

namespace {
CMutableTransaction IdentityDomainFixture(bool fallback) {
    lotus::v2::Transaction tx;
    lotus::v2::Input input;
    input.prev_txid.fill(0x11);
    input.sequence = CTxIn::SEQUENCE_FINAL;
    input.flags = 1;
    input.witnesses.push_back({{0x51}, {}, {}});
    tx.inputs.push_back(input);
    lotus::v2::Output output;
    output.value = 1000;
    output.branches.push_back(lotus::v2::Hash32{});
    output.branches[0].fill(0x33);
    output.paths.push_back({0});
    // One output exercises InitHashes' fast path; seventeen use its general
    // ComputeTransactionIdentities fallback. Neither needs admission/UTXO state.
    tx.outputs.assign(fallback ? 17 : 1, output);
    return CMutableTransaction::FromV2Transaction(tx);
}

bool IdentityMatchesDomain(const CTransaction &tx,
                           const lotus::v2::ChainId &domain) {
    lotus::v2::Hash32 id{}, hash{};
    std::string error;
    return lotus::v2::ComputeTransactionIdentities(
               tx.ToV2Transaction(), lotus::v2::DefaultTxProfile, domain,
               id, hash, error) &&
           std::equal(id.begin(), id.end(), tx.GetId().begin()) &&
           std::equal(hash.begin(), hash.end(), tx.GetHash().begin());
}

bool DecodeIdentityInDomain(const CMutableTransaction &fixture,
                            const lotus::v2::ChainId &domain) {
    const auto original = MakeTransactionRef(fixture);
    const auto wire = EncodeHexTx(*original);
    CMutableTransaction decoded;
    if (!DecodeHexTx(decoded, wire)) return false;
    const auto immutable = MakeTransactionRef(decoded);
    // The RPC decode path caches identities when mutable bytes become an
    // immutable transaction. A later domain restoration cannot repair them.
    if (!IdentityMatchesDomain(*immutable, domain) ||
        decoded.GetId() != immutable->GetId() ||
        decoded.GetHash() != immutable->GetHash()) return false;
    DataStream stream;
    stream << *immutable;
    const CTransaction roundtrip(deserialize, stream);
    return IdentityMatchesDomain(roundtrip, domain) &&
           EncodeHexTx(roundtrip) == wire;
}
} // namespace

BOOST_AUTO_TEST_CASE(scoped_chain_domain_is_owned_nested_and_thread_local) {
    const auto selected = GetActiveV2ChainId();
    const auto main = CreateChainParams(ArgsManager{}, ChainType::MAIN);
    const auto test = CreateChainParams(ArgsManager{}, ChainType::TESTNET);
    const auto outer_domain = main->V2ChainId() == selected
                                  ? test->V2ChainId() : main->V2ChainId();
    const auto inner_domain = outer_domain == main->V2ChainId()
                                  ? test->V2ChainId() : main->V2ChainId();
    const std::array fixtures{IdentityDomainFixture(false),
                              IdentityDomainFixture(true)};
    {
        auto borrowed = outer_domain;
        const ScopedV2ChainId scope(borrowed);
        borrowed.fill(0x7f); // The scope owns its value.
        BOOST_CHECK(GetActiveV2ChainId() == outer_domain);
        // This call must complete while the main-network scope is still held.
        // A process-global temporary selector leaks that domain into this
        // unscoped RPC-like reader and gives permanently incorrect cached IDs.
        auto reader = std::async(std::launch::async, [&] {
            const bool selected_domain = GetActiveV2ChainId() == selected;
            const bool fast_identity = DecodeIdentityInDomain(fixtures[0], selected);
            const bool fallback_identity = DecodeIdentityInDomain(fixtures[1], selected);
            return selected_domain && fast_identity && fallback_identity;
        });
        for (const auto &fixture : fixtures)
            BOOST_CHECK(DecodeIdentityInDomain(fixture, outer_domain));
        // Join before nesting changes even the control's process domain: the
        // old implementation fails deterministically, without a raced write.
        BOOST_CHECK(reader.get());
        try {
            const ScopedV2ChainId nested(inner_domain);
            BOOST_CHECK(GetActiveV2ChainId() == inner_domain);
            for (const auto &fixture : fixtures)
                BOOST_CHECK(DecodeIdentityInDomain(fixture, inner_domain));
            throw std::runtime_error("restore nested construction domain");
        } catch (const std::runtime_error &) {
        }
        BOOST_CHECK(GetActiveV2ChainId() == outer_domain);
    }
    BOOST_CHECK(GetActiveV2ChainId() == selected);
}

BOOST_AUTO_TEST_CASE(parallel_chain_factories_preserve_selected_rpc_identity) {
    const auto selected = GetActiveV2ChainId();
    const std::array types{ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST};
    std::array<BlockHash, 3> genesis_ids;
    for (size_t i = 0; i < types.size(); ++i)
        genesis_ids[i] = CreateChainParams(ArgsManager{}, types[i])
                             ->GetConsensus().hashGenesisBlock;
    const std::array fixtures{IdentityDomainFixture(false),
                              IdentityDomainFixture(true)};
    std::vector<std::future<bool>> workers;
    for (size_t i = 0; i < types.size(); ++i) {
        workers.push_back(std::async(std::launch::async, [&, i] {
            for (unsigned iteration = 0; iteration < 12; ++iteration) {
                const auto params = CreateChainParams(ArgsManager{}, types[i]);
                if (params->GetConsensus().hashGenesisBlock != genesis_ids[i] ||
                    GetActiveV2ChainId() != selected) return false;
                for (const auto &tx : params->GenesisBlock().vtx) {
                    if (tx->nVersion == 7 &&
                        !IdentityMatchesDomain(*tx, params->V2ChainId()))
                        return false;
                }
                {
                    const ScopedV2ChainId scope(params->V2ChainId());
                    if (params->GenesisBlock().GetHash() != genesis_ids[i])
                        return false;
                    for (const auto &fixture : fixtures)
                        if (!DecodeIdentityInDomain(fixture, params->V2ChainId()))
                            return false;
                }
                if (GetActiveV2ChainId() != selected) return false;
            }
            return true;
        }));
    }
    workers.push_back(std::async(std::launch::async, [&] {
        for (unsigned iteration = 0; iteration < 36; ++iteration) {
            if (GetActiveV2ChainId() != selected) return false;
            for (const auto &fixture : fixtures)
                if (!DecodeIdentityInDomain(fixture, selected)) return false;
        }
        return true;
    }));
    // Drain every owned task before fixtures/expectations leave scope. Worker
    // callbacks return owned verdicts; Boost assertions stay on this thread.
    for (auto &worker : workers) BOOST_CHECK(worker.get());
    BOOST_CHECK(GetActiveV2ChainId() == selected);
}

BOOST_AUTO_TEST_SUITE_END()
