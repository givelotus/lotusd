// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <arith_uint256.h>
#include <atomic>
#include <iostream>
#include <limits>
#include <optional>
#include <thread>
#include <chainparams.h>
#include <checkpoints.h>
#include <span.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/header.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/vendor/blake3/blake3.h>
#include <primitives/v2_outputs.h>
#include <util/strencodings.h>
#include <util/string.h>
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
#include <cstdlib>
#include <span>
#include <string_view>
#include <vector>
#include <future>
#include <stdexcept>

BOOST_FIXTURE_TEST_SUITE(lotus_v2_genesis_tests, BasicTestingSetup)

// Common genesis block invariants across networks: no previous block, height 0,
// version 7 coinbase naming the zero parent at height 0, serialization round
// trip, and genesis target matching the monetary profile's work anchor.
// Testnet and regtest carry one zero-burn coinbase; mainnet carries its two
// symbolic genesis transactions (checked in mainnet_genesis_is_not_final and
// mainnet_genesis_transactions_and_empty_state).
static void CheckGenesisShape(ChainType type) {
    const auto params = CreateChainParams(ArgsManager{}, type);
    const ScopedV2ChainId scoped_chain_id(params->V2ChainId());
    const CBlock &genesis = params->GenesisBlock();

    BOOST_CHECK_EQUAL(genesis.GetHash(),
                      params->GetConsensus().hashGenesisBlock);
    BOOST_CHECK(genesis.hashPrevBlock.IsNull());
    BOOST_CHECK_EQUAL(genesis.nHeight, 0);
    BOOST_REQUIRE(!genesis.vtx.empty());
    const CTransaction &coinbase = *genesis.vtx[0];
    BOOST_CHECK_EQUAL(coinbase.nVersion, 7);
    BOOST_CHECK(coinbase.IsCoinBase());
    BOOST_REQUIRE_EQUAL(coinbase.vin.size(), 1U);
    BOOST_CHECK(coinbase.vin[0].prevout == COutPoint(TxId(), 0));
    BOOST_CHECK(!coinbase.vin[0].vCoinbaseData.empty());
    BOOST_REQUIRE_EQUAL(coinbase.vout.size(), 1U);

    if (type != ChainType::MAIN) {
        BOOST_REQUIRE_EQUAL(genesis.vtx.size(), 1U);
        BOOST_CHECK(coinbase.vout[0].nValue == Amount::zero());
        BOOST_CHECK_EQUAL(coinbase.vout[0].nFlags, 2);
        BOOST_CHECK(coinbase.vout[0].vPaths.empty());
        BOOST_CHECK(coinbase.GetValueOut() == Amount::zero());
    }

    TxValidationState tx_state;
    BOOST_CHECK(ContextualCheckTransaction(params->GetConsensus(), coinbase,
                                           tx_state, 0, 0));

    DataStream stream{};
    stream << genesis;
    CBlock decoded;
    stream >> decoded;
    BOOST_CHECK_EQUAL(decoded.GetHash(), genesis.GetHash());
    BOOST_CHECK_EQUAL(decoded.hashMerkleRoot, genesis.hashMerkleRoot);
    BOOST_CHECK_EQUAL(decoded.vtx.size(), genesis.vtx.size());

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

// Mainnet's genesis has its final time, target and rules. Its nonce and id
// are not set. The id will not have to meet the block's own target, so no
// proof of work is asked of it here.
// The chain ids are computed from the networks' names; these are the results.
// A change here changes every block id, state root and signature.
BOOST_AUTO_TEST_CASE(chain_ids_are_derived_from_the_network_names) {
    const auto hex = [](const lotus::v2::ChainId &id) { return HexStr(id); };
    BOOST_CHECK_EQUAL(
        hex(lotus::v2::ChainIdFromName("Lotus mainnet")),
        "36df495b8bf7cd48ed5a3edc73f94ecfc83ac88aa3132d25e2728695ba424aab");
    BOOST_CHECK_EQUAL(
        hex(lotus::v2::ChainIdFromName("Lotus testnet")),
        "351f977dc036298ecd5e3fd985695a29ecf5e0f8ddf8a8b41007f4b51367f806");
    BOOST_CHECK_EQUAL(
        hex(lotus::v2::ChainIdFromName("Lotus regtest")),
        "244898178ea06f0573852df89bc01ad80a65953abe6450d9bdf860ec5b2a5d7a");
    for (const auto &[type, name] :
         {std::pair{ChainType::MAIN, "Lotus mainnet"},
          std::pair{ChainType::TESTNET, "Lotus testnet"},
          std::pair{ChainType::REGTEST, "Lotus regtest"}}) {
        BOOST_CHECK(CreateChainParams(*m_node.args, type)->V2ChainId() ==
                    lotus::v2::ChainIdFromName(name));
    }
}

BOOST_AUTO_TEST_CASE(mainnet_genesis_is_not_final) {
    CheckGenesisShape(ChainType::MAIN);
    const auto params = CreateChainParams(ArgsManager{}, ChainType::MAIN);
    BOOST_CHECK_EQUAL(params->GenesisBlock().nBits, 0x1a280830U);
    // Start-up refuses mainnet for the one constant still unset.
    BOOST_REQUIRE_EQUAL(params->UnsetLaunchConstants().size(), 1U);
    BOOST_CHECK_EQUAL(params->UnsetLaunchConstants()[0],
                      "the genesis block's nonce and id");
    // 2026-12-21T20:50:00Z
    BOOST_CHECK_EQUAL(params->GenesisBlock().GetBlockTime(), 1797886200);
}

// Mainnet's genesis carries two symbolic transactions:
// 1. A version 7 coinbase pushing "In the beginning was the Logos" and the
//    Lotus Legacy mainnet genesis id, paying 50 coins to Satoshi's 2009
//    genesis key.
// 2. A version 1 transaction spending Bitcoin's genesis coinbase output
//    4a5e1e4b...a33b:0 back to Satoshi's genesis key ("Returned to sender").
// Neither transaction enters the coin set or supply.
BOOST_AUTO_TEST_CASE(mainnet_genesis_transactions_and_empty_state) {
    const auto params = CreateChainParams(ArgsManager{}, ChainType::MAIN);
    const ScopedV2ChainId scoped_chain_id(params->V2ChainId());
    const lotus::v2::ScopedMonetaryNetwork scoped_monetary(
        params->GetMonetaryNetwork());
    const CBlock &genesis = params->GenesisBlock();
    const BlockHash genesis_hash = genesis.GetHash();

    const auto bytes = [](const char *s) {
        return std::vector<uint8_t>(reinterpret_cast<const uint8_t *>(s),
                                    reinterpret_cast<const uint8_t *>(s) +
                                        std::strlen(s));
    };
    const CScript satoshi_script =
        CScript() << ParseHex(
                         "04678afdb0fe5548271967f1a67130b7105cd6a828e03909"
                         "a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112"
                         "de5c384df7ba0b8d578a4c702b6bf11d5f")
                  << OP_CHECKSIG;
    const BlockHash legacy_genesis = *BlockHash::FromHex(
        "70f458d989ac4e4bd1d51fdd4a84e683e14d3d9d917eee58de0cbc0a00000000");
    const CScript expected_coinbase_script =
        CScript() << 486604799 << CScriptNum(4)
                  << bytes("In the beginning was the Logos")
                  << std::vector<uint8_t>(legacy_genesis.begin(),
                                          legacy_genesis.end());

    BOOST_REQUIRE_EQUAL(genesis.vtx.size(), 2U);

    // 1. Coinbase transaction.
    const CTransaction &coinbase = *genesis.vtx[0];
    BOOST_CHECK_EQUAL(coinbase.nVersion, 7);
    BOOST_CHECK(coinbase.IsCoinBase());
    BOOST_REQUIRE_EQUAL(coinbase.vin.size(), 1U);
    BOOST_CHECK(coinbase.vin[0].prevout == COutPoint(TxId(), 0));
    BOOST_CHECK_EQUAL(coinbase.vin[0].nFlags, 2);
    BOOST_CHECK(coinbase.vin[0].fHasCoinbaseData);
    BOOST_CHECK(coinbase.vin[0].vCoinbaseData ==
                std::vector<uint8_t>(expected_coinbase_script.begin(),
                                     expected_coinbase_script.end()));
    BOOST_REQUIRE_EQUAL(coinbase.vout.size(), 1U);
    const CTxOut expected_coinbase_out = V0LeafOutput(50 * COIN, satoshi_script);
    BOOST_CHECK(coinbase.vout[0].nValue == 50 * COIN);
    BOOST_CHECK(coinbase.vout[0] == expected_coinbase_out);

    // 2. "Returned to sender" transaction spending Bitcoin's genesis coinbase.
    const CTransaction &returned = *genesis.vtx[1];
    BOOST_CHECK_EQUAL(returned.nVersion, 1);
    BOOST_CHECK(!returned.IsCoinBase());
    BOOST_REQUIRE_EQUAL(returned.vin.size(), 1U);
    const TxId btc_genesis_txid = *TxId::FromHex(
        "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a");
    BOOST_CHECK(returned.vin[0].prevout == COutPoint(btc_genesis_txid, 0));
    const CScript expected_return_script_sig =
        CScript() << bytes(
            "Satoshi's genesis coins, spent at last. Returned to sender.");
    BOOST_CHECK(returned.vin[0].scriptSig == expected_return_script_sig);
    BOOST_REQUIRE_EQUAL(returned.vout.size(), 1U);
    BOOST_CHECK(returned.vout[0].nValue == 50 * COIN);
    BOOST_CHECK(returned.vout[0].scriptPubKey == satoshi_script);

    // Both transactions are symbolic: genesis leaves the coin set empty,
    // hands over no pending coinbase, and adds nothing to the supply.
    const lotus::v2::MonetaryState initial_mon =
        lotus::v2::InitialMonetaryStateFor(lotus::v2::MonetaryNetwork::Mainnet);
    const lotus::v2::Hash expected_state_root = lotus::v2::StateRoot(
        params->V2ChainId(), 0, lotus::v2::SmtRoot(nullptr), initial_mon);
    BOOST_CHECK(std::equal(expected_state_root.begin(),
                           expected_state_root.end(),
                           genesis.hashStateRoot.begin()));

    std::shared_ptr<const lotus::v2::SmtNode> utxo_root;
    lotus::v2::MonetaryState mon_state{};
    BOOST_REQUIRE(GetV2BlockStateSnapshot(genesis_hash, utxo_root, mon_state));
    BOOST_CHECK(!utxo_root);
    BOOST_CHECK(lotus::v2::SmtRoot(utxo_root) == lotus::v2::SmtRoot(nullptr));
    BOOST_CHECK(mon_state.bootstrap_reserve == initial_mon.bootstrap_reserve);
    BOOST_CHECK(mon_state.tail_subsidy == initial_mon.tail_subsidy);
    BOOST_CHECK(mon_state.ref_work_acc == initial_mon.ref_work_acc);

    std::shared_ptr<const lotus::v2::SmtNode> child_base_root;
    lotus::v2::MonetaryState child_base_mon{};
    BOOST_REQUIRE(
        GetV2ChildBaseState(genesis_hash, child_base_root, child_base_mon));
    BOOST_CHECK(!child_base_root);

    std::vector<lotus::v2::Coin> pending;
    BOOST_REQUIRE(GetV2BlockPendingCoinbase(genesis_hash, pending));
    BOOST_CHECK(pending.empty());

    BOOST_CHECK(GetV2BlockCirculatingSupply(genesis_hash) == 0);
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

// The bytes of the chain parameters, written here as raw bytes and compared
// as raw bytes, so that no hex helper stands between the pin and the value.
// How a hash or a number is written in the source or shown to a person may
// change; these bytes are what blocks commit to and may not.
BOOST_AUTO_TEST_CASE(chain_parameters_keep_their_bytes) {
    const auto raw = [](const auto &value) {
        return HexStr(Span<const uint8_t>(value.begin(), value.end()));
    };
    struct Network {
        ChainType type;
        // Null: not pinned (mainnet's genesis is not final).
        const char *genesis_id;
        // The limit as stored: the number's bytes, least significant first.
        const char *pow_limit;
    };
    const Network networks[] = {
        {ChainType::MAIN, nullptr,
         "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000"},
        {ChainType::TESTNET,
         "5041555a85275ac0428b7aa9c65b65f70b2095e7cfa557676653d1bc03000000",
         "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f0000"},
        {ChainType::REGTEST,
         "a5333ff94c5e5c1d82649917d3f6ed5def793feebd91a9afbf4ec7e349d5c440",
         "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
    };
    for (const Network &network : networks) {
        const auto params = CreateChainParams(ArgsManager{}, network.type);
        const Consensus::Params &consensus = params->GetConsensus();
        if (network.genesis_id) {
            BOOST_CHECK_EQUAL(raw(consensus.hashGenesisBlock),
                              network.genesis_id);
        }
        BOOST_CHECK_EQUAL(raw(consensus.powLimit), network.pow_limit);
        BOOST_CHECK_EQUAL(raw(consensus.nMinimumChainWork),
                          std::string(64, '0'));
        BOOST_CHECK_EQUAL(raw(consensus.defaultAssumeValid),
                          std::string(64, '0'));
        BOOST_CHECK(params->Checkpoints().mapCheckpoints.empty());
    }

    // The snapshots regtest accepts.
    const auto regtest = CreateChainParams(ArgsManager{}, ChainType::REGTEST);
    const auto snapshot_110 = regtest->AssumeutxoForHeight(110).value();
    BOOST_CHECK_EQUAL(
        raw(snapshot_110.hash_serialized),
        "11193ef556ada5d5b48998cd9ac97327f083199424657daaaf473092b6451849");
    BOOST_CHECK_EQUAL(
        raw(snapshot_110.blockhash),
        "8ef4f64ed1116550b630f35d1136ffa6864d52f1573dbe50c4e0212bd9a5535a");
    const auto snapshot_299 = regtest->AssumeutxoForHeight(299).value();
    BOOST_CHECK_EQUAL(
        raw(snapshot_299.hash_serialized),
        "dbd4c8038085bec01d6f892161a32a8dec8dbc7a0c0db75e265af1bd52111eec");
    BOOST_CHECK_EQUAL(
        raw(snapshot_299.blockhash),
        "cca3c548ff462d7db7f7a224ff30df62dabdd0fead363823759c96f65aec9d0a");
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

// Not a test: what a grinder outside this program needs to search for
// mainnet's genesis nonce, and the id a nonce gives. Run it by name,
//   test_bitcoin --run_test=lotus_v2_genesis_tests/mainnet_genesis_work
// and, for the ids of some nonces and the best of them,
//   LOTUS_GENESIS_NONCE="<decimal> <decimal> ..." test_bitcoin --run_test=...
// The best nonce is the one whose id is the lowest little-endian number (the
// lowest number, not the lowest printed string); it and its id are then set
// as MAINNET_GENESIS_NONCE and MAINNET_GENESIS_ID in kernel/chainparams.cpp.
// Everything printed comes from the node's own header serializer and hashes.
// The printed steps are also followed here with plain BLAKE3 and must give
// the id the node computes, so an implementation that reproduces the test
// vectors computes the node's ids.
BOOST_AUTO_TEST_CASE(mainnet_genesis_work, *boost::unit_test::disabled()) {
    const auto params = CreateChainParams(ArgsManager{}, ChainType::MAIN);
    const ScopedV2ChainId scoped(params->V2ChainId());

    const auto tagged = [](std::string_view tag,
                           std::span<const uint8_t> payload) {
        blake3_hasher hasher;
        blake3_hasher_init(&hasher);
        blake3_hasher_update(&hasher, tag.data(), tag.size());
        const uint8_t zero = 0;
        blake3_hasher_update(&hasher, &zero, 1);
        blake3_hasher_update(&hasher, payload.data(), payload.size());
        lotus::v2::Hash out;
        blake3_hasher_finalize(&hasher, out.data(), out.size());
        return out;
    };
    struct Steps {
        std::array<uint8_t, lotus::v2::HEADER_SIZE> wire;
        lotus::v2::Hash body;
        std::vector<uint8_t> work;
        lotus::v2::Hash work_hash;
        BlockHash id;
    };
    const auto steps = [&](uint64_t nonce) {
        CBlockHeader genesis = params->GenesisBlock();
        genesis.nNonce = nonce;
        const lotus::v2::Header header = genesis.ToV2Header();
        Steps out;
        BOOST_REQUIRE(lotus::v2::SerializeHeader(header, out.wire));
        out.body = lotus::v2::BodyHash(params->V2ChainId(), header);
        // The work input is bits, time and nonce exactly as the header
        // carries them, then the body hash.
        out.work.assign(out.wire.begin() + 32, out.wire.begin() + 50);
        out.work.insert(out.work.end(), out.body.begin(), out.body.end());
        out.work_hash = tagged("Lotus/header/work", out.work);
        std::vector<uint8_t> id_input(out.wire.begin(), out.wire.begin() + 32);
        id_input.insert(id_input.end(), out.work_hash.begin(),
                        out.work_hash.end());
        const lotus::v2::Hash id = tagged("Lotus/blockid", id_input);
        out.id = genesis.GetHash();
        BOOST_REQUIRE(std::equal(id.begin(), id.end(), out.id.begin()));
        return out;
    };

    // An id is a 256-bit little-endian number, its last byte the most
    // significant, compared as MeetsTarget compares it with the target.
    const auto better = [](const BlockHash &a, const BlockHash &b) {
        for (int i = 31; i >= 0; --i) {
            if (a.begin()[i] != b.begin()[i]) {
                return a.begin()[i] < b.begin()[i];
            }
        }
        return false;
    };
    if (const char *nonces = std::getenv("LOTUS_GENESIS_NONCE")) {
        std::optional<std::pair<uint64_t, BlockHash>> best;
        for (const std::string &word : util::SplitString(nonces, " ,")) {
            if (word.empty()) {
                continue;
            }
            const uint64_t n = std::stoull(word);
            const BlockHash id = steps(n).id;
            std::cout << "nonce " << n << " block id " << id.ToString()
                      << std::endl;
            if (!best || better(id, best->second)) {
                best.emplace(n, id);
            }
        }
        if (best) {
            std::cout << "best: nonce " << best->first << " block id "
                      << best->second.ToString() << std::endl;
        }
        return;
    }

    const Steps zero = steps(0);
    std::cout
        << "mainnet genesis header, 134 bytes, nonce 0:\n  "
        << HexStr(zero.wire) << "\n"
        << "  the nonce is bytes 42..49, 8 bytes, little-endian\n"
        << "  (bytes 0..31 parent id, 32..35 bits, 36..41 time, 50..53 "
           "version, 54..61 size,\n   62..69 height, 70..101 transaction "
           "root, 102..133 state root)\n"
        << "body hash, 32 bytes, the same for every nonce:\n  "
        << HexStr(zero.body) << "\n"
        << "work input, 50 bytes = header bytes 32..49 || body hash; the "
           "nonce is its bytes 10..17\n"
        << "work hash = BLAKE3(\"Lotus/header/work\" || 0x00 || work "
           "input), 32 bytes\n"
        << "block id  = BLAKE3(\"Lotus/blockid\" || 0x00 || header bytes "
           "0..31 || work hash), 32 bytes\n"
        << "The id is printed as its bytes in order, as the node's RPC "
           "prints hashes. As a number\nit is little-endian: its last byte "
           "is the most significant, so a good id ends in\nzeros. The best "
           "id is the lowest number, not the lowest string; given several\n"
           "nonces in LOTUS_GENESIS_NONCE, this test names the best.\n"
        << "test vectors:\n";
    for (const uint64_t nonce :
         {uint64_t{0}, uint64_t{1}, uint64_t{0x0123456789abcdef},
          std::numeric_limits<uint64_t>::max()}) {
        const Steps v = steps(nonce);
        std::cout << "  nonce " << nonce << "\n    header     "
                  << HexStr(v.wire) << "\n    work input "
                  << HexStr(v.work) << "\n    work hash  "
                  << HexStr(v.work_hash) << "\n    block id   "
                  << v.id.ToString() << "\n";
    }
    std::cout << std::flush;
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
