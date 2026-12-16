// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <kernel/chainparams.h>

#include <primitives/v2_outputs.h>

#include <chainparamsconstants.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <lotus_v2/address.h>
#include <lotus_v2/commitment.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>

static std::vector<uint8_t> MessageBytes(const char *message) {
    return std::vector<uint8_t>((const uint8_t *)message,
                                (const uint8_t *)message + strlen(message));
}

/**
 * The nonces that give the genesis blocks their proof of work. They are the
 * only genesis constants: each block and its id follow from
 * CreateGenesisBlock and the network's parameters, and everything that names
 * a genesis block reads it from the chain parameters. A change to anything a
 * genesis block commits to needs new nonces; the unit test
 * lotus_v2_genesis_tests/find_genesis_nonces finds testnet's and regtest's,
 * and the tests beside it fail until they are set.
 *
 * Mainnet's genesis block is named by its id, set here with its nonce. The
 * nonce is the best one found by the launch deadline, the one that gives the
 * lowest id, and the id need not meet the block's own target: nothing checks
 * a genesis block's proof of work. Its target still sets block 1's difficulty
 * and the work anchor.
 *
 * UNSET: mainnet's nonce and id, chosen last, once everything else the block
 * commits to is final. lotus_v2_genesis_tests/mainnet_genesis_work prints
 * what a grinder needs and the id a nonce gives. Mainnet does not start until
 * the block built with the nonce has the id.
 */
static constexpr uint64_t MAINNET_GENESIS_NONCE = 0;
static constexpr const char *MAINNET_GENESIS_ID = "";
static constexpr uint64_t TESTNET_GENESIS_NONCE = 901469460;
static constexpr uint64_t REGTEST_GENESIS_NONCE = 1;

/**
 * The regtest monetary state after `height` blocks. Every regtest block has
 * the work of the genesis target, so the state follows from the height alone.
 */
static lotus::v2::MonetaryState RegtestMonetaryStateAt(int height) {
    const lotus::v2::MonetaryProfile &profile =
        lotus::v2::MonetaryProfileFor(lotus::v2::MonetaryNetwork::Regtest);
    lotus::v2::MonetaryState state =
        lotus::v2::InitialMonetaryStateFor(lotus::v2::MonetaryNetwork::Regtest);
    for (int i = 0; i < height; ++i) {
        state = lotus::v2::NextMonetaryState(profile, state, 2);
    }
    return state;
}

/**
 * A network's genesis block. It has no previous block and begins with a
 * version 7 coinbase that names the zero parent at height 0. Genesis is never
 * connected, so it creates no coins and adds nothing to the supply regardless
 * of its outputs or any symbolic extra transactions; the first spendable coins
 * are block 1's.
 *
 * The caller selects the network's chain id and monetary profile first: the
 * transaction, the state root and the block id all commit to them.
 */
static CBlock CreateGenesisBlock(std::vector<uint8_t> coinbaseData,
                                 const CScript &genesisOutputScript,
                                 Amount genesisReward, uint64_t nTime,
                                 uint64_t nNonce, uint32_t nBits,
                                 std::vector<CTransactionRef> extraTxs = {}) {
    CMutableTransaction coinbase;
    coinbase.nVersion = 7;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout = COutPoint(TxId(), 0);
    coinbase.vin[0].nFlags = 2;
    coinbase.vin[0].fHasCoinbaseData = true;
    coinbase.vin[0].vCoinbaseData = std::move(coinbaseData);
    coinbase.vout.push_back(V0LeafOutput(genesisReward, genesisOutputScript));

    CBlock genesis;
    genesis.SetBlockTime(nTime);
    genesis.nBits = nBits;
    genesis.nNonce = nNonce;
    genesis.nHeaderVersion = lotus::v2::kHeaderVersion;
    genesis.nHeight = 0;
    genesis.hashPrevBlock = BlockHash();
    genesis.vtx.push_back(MakeTransactionRef(std::move(coinbase)));
    for (auto &tx : extraTxs) {
        genesis.vtx.push_back(std::move(tx));
    }
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    genesis.hashStateRoot =
        ComputeV2BlockStateRoot(genesis, BlockHash(), 0, 0, false);
    genesis.SetSize(GetSerializeSize(genesis));
    RecordV2BlockState(genesis, genesis.GetHash(), BlockHash(), 0, 0);
    return genesis;
}

/**
 * Each network has one genesis target. Its compact form is the genesis
 * block's nBits, which anchors the difficulty rule, and its work is the
 * anchor W_g of the network's monetary profile, which the tail subsidy and
 * the relay fee index are measured against. This is the one place that holds
 * the two to each other; a network whose constants disagree does not build
 * its parameters.
 */
static void CheckGenesisTargetIsTheWorkAnchor(
    const CBlock &genesis, lotus::v2::MonetaryNetwork network) {
    arith_uint256 target;
    target.SetCompact(genesis.nBits);
    // The work of a target: 2^256 / (target + 1).
    const arith_uint256 work = (~target / (target + 1)) + 1;
    const lotus::v2::Hash &anchor =
        lotus::v2::MonetaryProfileFor(network).genesis_work;
    uint256 anchor_le;
    std::copy(anchor.begin(), anchor.end(), anchor_le.begin());
    assert(work == UintToArith256(anchor_le));
}

namespace {
/**
 * Chain ids. Block ids, state roots and proof of work all commit to the
 * chain id, so blocks, headers and work from one network are never valid on
 * another. Each id is computed from the network's name alone
 * (lotus::v2::ChainIdFromName); chainparams_tests pins the results.
 */
const lotus::v2::ChainId V2_MAINNET_CHAIN_ID =
    lotus::v2::ChainIdFromName("Lotus mainnet");
const lotus::v2::ChainId V2_TESTNET_CHAIN_ID =
    lotus::v2::ChainIdFromName("Lotus testnet");
const lotus::v2::ChainId V2_REGTEST_CHAIN_ID =
    lotus::v2::ChainIdFromName("Lotus regtest");

} // namespace

/** The native key-hash script that pays a key hash. */
static CScript KeyHashPayee(const lotus::v2::Hash32 &key_hash) {
    const std::vector<uint8_t> program = lotus::v2::KeyHashProgram(key_hash);
    return CScript(program.begin(), program.end());
}

/**
 * Each network's fund address: the default destination of both the treasury
 * and the built-in pool's fee. An operator may still point either one
 * elsewhere.
 *
 * Mainnet and testnet pay one key, held by the fund. This is its key hash,
 * the payload of xpi1pmuv6d58e3n6hn3yursftdpsm0x4aml9nakzy5vntrvqu82f849vqacwkmxke
 * on mainnet and of
 * txpi1pmuv6d58e3n6hn3yursftdpsm0x4aml9nakzy5vntrvqu82f849vq7nrs8jmj on
 * testnet.
 */
static const char *const FUND_KEY_HASH =
    "df19a6d0f98cf579c49c1c12b6861b79abddfcb3ed844a326b1b01c3a927a958";

/**
 * TEST ONLY: regtest pays the key the test framework owns and anyone can
 * derive, the secp256k1 secret key 0x00...01. Coins paid to it have no value
 * and anyone may spend them.
 */
static const char *const REGTEST_FUND_KEY =
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

static lotus::v2::Hash32 Hash32FromHex(const char *hex) {
    const std::vector<uint8_t> bytes = ParseHex(hex);
    assert(bytes.size() == 32);
    lotus::v2::Hash32 hash;
    std::copy(bytes.begin(), bytes.end(), hash.begin());
    return hash;
}

/** Point a network's two fund defaults, treasury and pool fee, at one payee. */
static void SetDefaultFundPayee(Consensus::Params &consensus,
                                const CScript &payee) {
    consensus.defaultTreasuryOutputs = {{payee, 1}};
    consensus.defaultPoolFeeScript = payee;
}

/**
 * Main network
 */
class CMainParams : public CChainParams {
public:
    explicit CMainParams(const ChainOptions &opts) {
        m_chain_type = ChainType::MAIN;
        consensus.BIP16Height = 0;
        consensus.BIP34Height = 0;
        consensus.BIP34Hash = BlockHash();
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 0;
        consensus.powLimit = Uint256FromNumericHex(
            "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // two weeks
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2 * 60;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;

        // two days
        consensus.nDAAHalfLife = 2 * 24 * 60 * 60;

        // A quarter of each coinbase goes to the staking reward winner and a
        // quarter to the treasury.
        consensus.enableStakingRewards = true;
        consensus.enableTreasury = true;
        // Staking must not need a fortune: 100,000 XPI a stake, held for
        // a week of blocks. A quorum needs 62,500,000,000 XPI staked, about
        // 5,040 blocks of issuance at launch, and 1% of the issued supply.
        consensus.avalancheStakeDust = 100'000 * COIN;
        consensus.avalancheStakeMaturity = 5040;
        consensus.avalancheMinQuorumStake = int64_t{62'500'000'000} * COIN;
        consensus.avalancheMinQuorumSupplyPermille = 10;
        // A quorum needs 8 connected avalanche nodes.
        consensus.avalancheMinQuorumNodes = 8;
        SetDefaultFundPayee(consensus,
                            KeyHashPayee(Hash32FromHex(FUND_KEY_HASH)));

        // The best chain should have at least this much work.
        consensus.nMinimumChainWork =
            ChainParamsConstants::MAINNET_MINIMUM_CHAIN_WORK;

        // By default assume that the signatures in ancestors of this block are
        // valid.
        consensus.defaultAssumeValid =
            ChainParamsConstants::MAINNET_DEFAULT_ASSUME_VALID;

        /**
         * The message start string is designed to be unlikely to occur in
         * normal data. The characters are rarely used upper ASCII, not valid as
         * UTF-8, and produce a large 32-bit integer with any alignment.
         */
        diskMagic[0] = 0xda;
        diskMagic[1] = 0xc6;
        diskMagic[2] = 0xdd;
        diskMagic[3] = 0xe4;
        netMagic[0] = 0xce;
        netMagic[1] = 0xae;
        netMagic[2] = 0xde;
        netMagic[3] = 0x98;
        nDefaultPort = 10605;
        nPruneAfterHeight = 100000;
        m_assumed_blockchain_size =
            ChainParamsConstants::MAINNET_ASSUMED_BLOCKCHAIN_SIZE;
        m_assumed_chain_state_size =
            ChainParamsConstants::MAINNET_ASSUMED_CHAINSTATE_SIZE;
        m_snowstorm_sample_size = 37;

        m_v2_chain_id = V2_MAINNET_CHAIN_ID;
        m_monetary_network = lotus::v2::MonetaryNetwork::Mainnet;
        {
            const ScopedV2ChainId scoped_chain_id(m_v2_chain_id);
            const lotus::v2::ScopedMonetaryNetwork scoped_monetary(
                m_monetary_network);
            const CScript satoshiGenesisScript =
                CScript() << ParseHex(
                                 "04678afdb0fe5548271967f1a67130b7105cd6a828e039"
                                 "09a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51e"
                                 "c112de5c384df7ba0b8d578a4c702b6bf11d5f")
                          << OP_CHECKSIG;
            // Lotus Legacy mainnet genesis block hash (display order:
            // 000000000abc0cde58ee7e919d3d4de183e6844add1fd5d14b4eac89d958f470).
            const BlockHash legacyGenesis = *BlockHash::FromHex(
                "70f458d989ac4e4bd1d51fdd4a84e683e14d3d9d917eee58de0cbc0a00000000");
            const CScript coinbaseScriptSig =
                CScript() << 486604799 << CScriptNum(4)
                          << MessageBytes("In the beginning was the Logos")
                          << std::vector<uint8_t>(legacyGenesis.begin(),
                                                  legacyGenesis.end());

            // A plain version 1 (Bitcoin-format) transaction spending Bitcoin's
            // genesis coinbase output (display order:
            // 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b:0),
            // named by its SHA256d. Genesis transactions are symbolic only and
            // are never validated or added to the coin set.
            CMutableTransaction returnToSender;
            returnToSender.nVersion = 1;
            returnToSender.vin.resize(1);
            returnToSender.vin[0].prevout = COutPoint(
                *TxId::FromHex("3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51"
                               "323a9fb8aa4b1e5e4a"),
                0);
            returnToSender.vin[0].scriptSig =
                CScript() << MessageBytes(
                    "Satoshi's genesis coins, spent at last. Returned to sender.");
            returnToSender.vout.resize(1);
            returnToSender.vout[0].nValue = 50 * COIN;
            returnToSender.vout[0].scriptPubKey = satoshiGenesisScript;

            // 2026-12-21T20:50:00Z, the December solstice.
            genesis = CreateGenesisBlock(
                std::vector<uint8_t>(coinbaseScriptSig.begin(),
                                     coinbaseScriptSig.end()),
                satoshiGenesisScript, 50 * COIN, /*nTime=*/1797886200,
                MAINNET_GENESIS_NONCE, /*nBits=*/0x1a280830,
                {MakeTransactionRef(std::move(returnToSender))});
            consensus.hashGenesisBlock = genesis.GetHash();
            if (consensus.hashGenesisBlock !=
                BlockHash(uint256S(MAINNET_GENESIS_ID))) {
                m_unset_launch_constants.push_back(
                    "the genesis block's nonce and id");
            }
        }
        CheckGenesisTargetIsTheWorkAnchor(genesis, m_monetary_network);

        // The inherited eCash seeders and fixed seeds would only ever return
        // eCash nodes. The mainnet's public node, a first peer for a node
        // that knows none. It is not a seeder: finding no seeder records
        // under the name, ThreadDNSAddressSeed keeps the name as a node's
        // address on the default port, so the node syncs from it as an
        // outbound peer, and address gossip gives the rest.
        vSeeds.clear();
        vSeeds.emplace_back("mainnet.lotus.net");

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<uint8_t>(1, 0);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<uint8_t>(1, 5);
        base58Prefixes[SECRET_KEY] = std::vector<uint8_t>(1, 128);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x88, 0xB2, 0x1E};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x88, 0xAD, 0xE4};
        // Legacy addresses do not exist on this network; nothing prints this.
        cashaddrPrefix = "lotus";

        vFixedSeeds.clear();

        fDefaultConsistencyChecks = false;
        fRequireStandard = true;
        m_is_test_chain = false;
        m_is_mockable_chain = false;

        checkpointData = CheckpointData(ChainType::MAIN);

        // No assumeutxo snapshots or transaction statistics exist for the
        // Lotus V2 chain yet.
        m_assumeutxo_data = {};
        chainTxData = ChainTxData{0, 0, 0};
    }
};

/**
 * Testnet (v3)
 */
class CTestNetParams : public CChainParams {
public:
    explicit CTestNetParams(const ChainOptions &opts) {
        m_chain_type = ChainType::TESTNET;
        consensus.BIP16Height = 0;
        consensus.BIP34Height = 0;
        consensus.BIP34Hash = BlockHash();
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 0;
        consensus.powLimit = Uint256FromNumericHex(
            "00007fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // two weeks
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2 * 60;
        // No exception to the difficulty rule, as on mainnet.
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;

        // two days
        consensus.nDAAHalfLife = 2 * 24 * 60 * 60;

        // As on mainnet: a quarter of each coinbase to the staking reward
        // winner and a quarter to the treasury.
        consensus.enableStakingRewards = true;
        consensus.enableTreasury = true;
        // Staking must not need a fortune: 100,000 XPI a stake, held for
        // a week of blocks. A quorum needs 62,500,000,000 XPI staked, about
        // 5,040 blocks of issuance at launch, and 1% of the issued supply.
        consensus.avalancheStakeDust = 100'000 * COIN;
        consensus.avalancheStakeMaturity = 5040;
        consensus.avalancheMinQuorumStake = int64_t{62'500'000'000} * COIN;
        consensus.avalancheMinQuorumSupplyPermille = 10;
        // A quorum needs 15 connected avalanche nodes, where mainnet needs
        // 8.
        consensus.avalancheMinQuorumNodes = 15;
        SetDefaultFundPayee(consensus,
                            KeyHashPayee(Hash32FromHex(FUND_KEY_HASH)));

        // The best chain should have at least this much work.
        consensus.nMinimumChainWork =
            ChainParamsConstants::TESTNET_MINIMUM_CHAIN_WORK;

        // By default assume that the signatures in ancestors of this block are
        // valid.
        consensus.defaultAssumeValid =
            ChainParamsConstants::TESTNET_DEFAULT_ASSUME_VALID;

        diskMagic[0] = 0xf3;
        diskMagic[1] = 0x9f;
        diskMagic[2] = 0xf4;
        diskMagic[3] = 0x96;
        netMagic[0] = 0xc2;
        netMagic[1] = 0xb6;
        netMagic[2] = 0xf0;
        netMagic[3] = 0xcf;
        nDefaultPort = 11605;
        nPruneAfterHeight = 1000;
        m_assumed_blockchain_size =
            ChainParamsConstants::TESTNET_ASSUMED_BLOCKCHAIN_SIZE;
        m_assumed_chain_state_size =
            ChainParamsConstants::TESTNET_ASSUMED_CHAINSTATE_SIZE;
        // The reset testnet has about 15 nodes.
        m_snowstorm_sample_size = 15;

        m_v2_chain_id = V2_TESTNET_CHAIN_ID;
        m_monetary_network = lotus::v2::MonetaryNetwork::Testnet;
        {
            const ScopedV2ChainId scoped_chain_id(m_v2_chain_id);
            const lotus::v2::ScopedMonetaryNetwork scoped_monetary(
                m_monetary_network);
            // 2026-12-11T00:00:00Z
            genesis = CreateGenesisBlock(
                MessageBytes(
                    "11/Dec/2026 Lotus testnet: one rule in one place"),
                CScript() << OP_RETURN, Amount::zero(), /*nTime=*/1796947200,
                TESTNET_GENESIS_NONCE, /*nBits=*/0x1d050000);
            consensus.hashGenesisBlock = genesis.GetHash();
        }
        CheckGenesisTargetIsTheWorkAnchor(genesis, m_monetary_network);

        vFixedSeeds.clear();
        vSeeds.clear();
        // The testnet's public node, a first peer for a node that knows none.
        // It is not a seeder: finding no seeder records under the name,
        // ThreadDNSAddressSeed keeps the name as a node's address, so the
        // node syncs from it as an outbound peer, and address gossip gives
        // the rest.
        vSeeds.emplace_back("testnet.lotus.net");

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<uint8_t>(1, 111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<uint8_t>(1, 196);
        base58Prefixes[SECRET_KEY] = std::vector<uint8_t>(1, 239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};
        // Legacy addresses do not exist on this network; nothing prints this.
        cashaddrPrefix = "lotustest";


        fDefaultConsistencyChecks = false;
        fRequireStandard = false;
        m_is_test_chain = true;
        m_is_mockable_chain = false;

        checkpointData = CheckpointData(ChainType::TESTNET);

        m_assumeutxo_data = {};
        chainTxData = ChainTxData{0, 0, 0};
    }
};

/**
 * Regression test
 */
class CRegTestParams : public CChainParams {
public:
    explicit CRegTestParams(const ChainOptions &opts) {
        m_chain_type = ChainType::REGTEST;
        consensus.BIP16Height = 0;
        consensus.BIP34Height = 0;
        consensus.BIP34Hash = BlockHash();
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 0;
        consensus.powLimit = Uint256FromNumericHex(
            "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // two weeks
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.allowNullStateRoot = true;
        // Short, so that tests mine past a coin's expiry.
        consensus.utxoLifespan = lotus::v2::REGTEST_UTXO_LIFESPAN;
        // INHERITED-FORMAT-ONLY: regtest alone accepts version 1 and 2
        // transactions and coinbases. Setting this false is the end of the
        // inherited format; every site with this tag has to be converted or
        // deleted first.
        consensus.allowLegacyTransactions = true;
        consensus.fPowNoRetargeting = true;

        // two days
        consensus.nDAAHalfLife = 2 * 24 * 60 * 60;

        // Off by default on regtest, so the inherited tests keep their
        // one-output coinbases. Tests of the split turn both on.
        consensus.enableStakingRewards = false;
        consensus.enableTreasury = false;
        // Small next to a regtest block reward, so that a test can stake
        // what it mines.
        consensus.avalancheStakeDust = 100 * COIN;
        consensus.avalancheStakeMaturity = 2016;
        consensus.avalancheMinQuorumStake = 10'000 * COIN;
        consensus.avalancheMinQuorumSupplyPermille = 1;
        consensus.avalancheMinQuorumNodes = 8;
        SetDefaultFundPayee(
            consensus,
            KeyHashPayee(lotus::v2::NativeKeyHash(std::span<const uint8_t, 32>(
                Hash32FromHex(REGTEST_FUND_KEY)))));

        // The best chain should have at least this much work.
        consensus.nMinimumChainWork = Uint256FromNumericHex("0x00");

        // By default assume that the signatures in ancestors of this block are
        // valid.
        consensus.defaultAssumeValid = BlockHash();

        diskMagic[0] = 0x8d;
        diskMagic[1] = 0x99;
        diskMagic[2] = 0xbf;
        diskMagic[3] = 0xcc;
        netMagic[0] = 0x9e;
        netMagic[1] = 0xbd;
        netMagic[2] = 0xfd;
        netMagic[3] = 0xc5;
        nDefaultPort = 12605;
        nPruneAfterHeight = opts.fastprune ? 100 : 1000;
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;
        m_snowstorm_sample_size = 37;

        if (opts.regtest_block_size_floor) {
            consensus.blockSizeLimit.floor = *opts.regtest_block_size_floor;
        }
        if (opts.regtest_block_size_window) {
            consensus.blockSizeLimit.window = *opts.regtest_block_size_window;
        }

        m_v2_chain_id = V2_REGTEST_CHAIN_ID;
        // The rules of the public networks at regtest's trivial target.
        m_monetary_network = lotus::v2::MonetaryNetwork::Regtest;
        {
            const ScopedV2ChainId scoped_chain_id(m_v2_chain_id);
            const lotus::v2::ScopedMonetaryNetwork scoped_monetary(
                m_monetary_network);
            genesis = CreateGenesisBlock(MessageBytes("Lotus regtest"),
                                         CScript() << OP_RETURN, Amount::zero(),
                                         1296688602, REGTEST_GENESIS_NONCE,
                                         0x207fffff);
            consensus.hashGenesisBlock = genesis.GetHash();
        }
        CheckGenesisTargetIsTheWorkAnchor(genesis, m_monetary_network);

        //! Regtest mode doesn't have any fixed seeds.
        vFixedSeeds.clear();
        //! Regtest mode doesn't have any DNS seeds.
        vSeeds.clear();

        fDefaultConsistencyChecks = true;
        fRequireStandard = true;
        m_is_test_chain = true;
        m_is_mockable_chain = true;

        checkpointData = CheckpointData(ChainType::REGTEST);

        m_assumeutxo_data = {
            {.height = 110,
             .hash_serialized =
                 AssumeutxoHash{uint256S("0x11193ef556ada5d5b48998cd9ac97327f083199424657daaaf473092b6451849")},
             .m_chain_tx_count = 111,
             .blockhash =
                 BlockHash{uint256S("0x8ef4f64ed1116550b630f35d1136ffa6864d52f1573dbe50c4e0212bd9a5535a")},
             .native_monetary_state = RegtestMonetaryStateAt(110)},
            {// For use by test/functional/feature_assumeutxo.py
             .height = 299,
             .hash_serialized =
                 AssumeutxoHash{uint256S("0x8cf7976c94608b950b3fff5555ecf9645fd7"
                                         "4caebcc100bc6052f7cfcf49fc48")},
             .m_chain_tx_count = 334,
             .blockhash =
                 BlockHash{uint256S("0xeac39f0124ee099fca067b41248d910f5250"
                                    "4d56347dbca8ffed9e71c2527e08")},
             .native_monetary_state = RegtestMonetaryStateAt(299)},
        };

        chainTxData = ChainTxData{0, 0, 0};

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<uint8_t>(1, 111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<uint8_t>(1, 196);
        base58Prefixes[SECRET_KEY] = std::vector<uint8_t>(1, 239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};
        cashaddrPrefix = opts.ecash ? "ecregtest" : "bchreg";
    }
};

std::unique_ptr<const CChainParams>
CChainParams::RegTest(const ChainOptions &options) {
    return std::make_unique<const CRegTestParams>(options);
}

std::unique_ptr<const CChainParams>
CChainParams::Main(const ChainOptions &options) {
    return std::make_unique<const CMainParams>(options);
}

std::unique_ptr<const CChainParams>
CChainParams::TestNet(const ChainOptions &options) {
    return std::make_unique<const CTestNetParams>(options);
}

std::vector<int> CChainParams::GetAvailableSnapshotHeights() const {
    std::vector<int> heights;
    heights.reserve(m_assumeutxo_data.size());

    for (const auto &data : m_assumeutxo_data) {
        heights.emplace_back(data.height);
    }
    return heights;
}

std::optional<ChainType>
GetNetworkForMagic(const CMessageHeader::MessageMagic &message) {
    CChainParams::ChainOptions opts{};
    const auto mainnet_msg = CChainParams::Main(opts)->DiskMagic();
    const auto testnet_msg = CChainParams::TestNet(opts)->DiskMagic();
    const auto regtest_msg = CChainParams::RegTest(opts)->DiskMagic();

    if (std::equal(message.begin(), message.end(), mainnet_msg.data())) {
        return ChainType::MAIN;
    } else if (std::equal(message.begin(), message.end(), testnet_msg.data())) {
        return ChainType::TESTNET;
    } else if (std::equal(message.begin(), message.end(), regtest_msg.data())) {
        return ChainType::REGTEST;
    }
    return std::nullopt;
}
