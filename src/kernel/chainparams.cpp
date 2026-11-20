// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/chainparams.h>

#include <primitives/v2_outputs.h>

#include <chainparamsconstants.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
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
#include <stdexcept>

static std::vector<uint8_t> MessageBytes(const char *message) {
    return std::vector<uint8_t>((const uint8_t *)message,
                                (const uint8_t *)message + strlen(message));
}

static CBlock CreateGenesisBlock(const CScript &coinbaseScriptSig,
                                 const CScript &genesisOutputScript,
                                 uint64_t nTime, uint64_t nNonce,
                                 uint32_t nBits, uint32_t nVersion,
                                 const Amount genesisReward,
                                 std::vector<CTransactionRef> extraTxs = {},
                                 bool find_nonce = false) {
    // A V2 coinbase. Its coinbase data is the classic genesis scriptSig and
    // its output is a burn output whose one branch is the V0 leaf over the
    // classic genesis script. Genesis pays nothing spendable, so the height 0
    // tree is empty and no coinbase coins wait for block 1.
    CMutableTransaction txNew;
    txNew.nVersion = 7;
    txNew.vin.resize(1);
    txNew.vin[0].nFlags = 2;
    txNew.vin[0].fHasCoinbaseData = true;
    txNew.vin[0].vCoinbaseData.assign(coinbaseScriptSig.begin(),
                                      coinbaseScriptSig.end());
    lotus::v2::Output burn;
    burn.flags = 2;
    burn.value = static_cast<uint64_t>(genesisReward / SATOSHI);
    burn.branches = {lotus::v2::BranchLeaf(std::span<const uint8_t>(
        genesisOutputScript.data(), genesisOutputScript.size()))};
    txNew.vout.push_back(CTxOut::FromV2Output(burn));

    CBlock genesis;
    genesis.SetBlockTime(nTime);
    genesis.nBits = nBits;
    genesis.nNonce = nNonce;
    genesis.nHeaderVersion = nVersion;
    genesis.nHeight = 0;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    for (auto &tx : extraTxs) {
        genesis.vtx.push_back(std::move(tx));
    }
    genesis.hashPrevBlock.SetNull();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    genesis.hashStateRoot =
        ComputeV2BlockStateRoot(genesis, BlockHash(), 0, 0, false);
    genesis.SetSize(GetSerializeSize(genesis));
    if (find_nonce) {
        lotus::v2::Hash pow_limit{};
        pow_limit.fill(0xff);
        lotus::v2::Hash target{};
        if (!lotus::v2::DecodeTarget(nBits, pow_limit, target)) {
            throw std::logic_error("Invalid proof-of-work target for indexed regtest");
        }
        for (;;) {
            const auto hash = genesis.GetHash();
            lotus::v2::Hash digest{};
            std::copy(hash.begin(), hash.end(), digest.begin());
            if (lotus::v2::MeetsTarget(digest, target)) break;
            if (genesis.nNonce == UINT64_MAX) {
                throw std::logic_error("Indexed regtest genesis nonce exhausted");
            }
            ++genesis.nNonce;
        }
    }
    RecordV2BlockState(genesis, genesis.GetHash(), BlockHash(), 0, 0);
    return genesis;
}

/**
 * Build the genesis block. Note that the output of its generation transaction
 * cannot be spent since it did not originally exist in the database.
 */
static CBlock CreateGenesisBlock(uint64_t nTime, uint64_t nNonce,
                                 uint32_t nBits, uint32_t nVersion,
                                 const Amount genesisReward,
                                 bool find_nonce = false) {
    const char *pszTimestamp =
        "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
    const CScript genesisOutputScript =
        CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909"
                              "a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112"
                              "de5c384df7ba0b8d578a4c702b6bf11d5f")
                  << OP_CHECKSIG;
    return CreateGenesisBlock(CScript() << 486604799 << CScriptNum(4)
                                        << MessageBytes(pszTimestamp),
                              genesisOutputScript, nTime, nNonce, nBits,
                              nVersion, genesisReward, {}, find_nonce);
}

/**
 * PLACEHOLDER Lotus V2 genesis blocks for mainnet and testnet, so those
 * networks can start before launch. They are replaced at launch, which resets
 * both chains; nodes warn at startup while they are in use.
 *
 * - The coinbase answers Bitcoin's genesis headline and records the genesis
 *   block hash of the Lotus V1 network of the same type, in digest order.
 * - A second transaction spends Bitcoin's genesis coinbase output
 *   (4a5e1e4b...a33b:0) and pays the 50 coins back to Satoshi's genesis key.
 *   Genesis transactions are never validated or added to the coin set, so it
 *   is symbolic only.
 */
static constexpr bool V2_GENESIS_IS_PLACEHOLDER = true;
// Not mined: a node refuses to start on a genesis without valid proof of
// work. The nonces are found once the launch constants are final.
static constexpr uint64_t MAINNET_GENESIS_NONCE = 0;
static constexpr uint64_t TESTNET_GENESIS_NONCE = 0;
// Set A genesis target (W_g = 1,800,000,641,450,944), pending the owner.
static constexpr uint32_t V2_GENESIS_BITS = 0x1a280830;

static CBlock CreateLotusV2GenesisBlock(const char *pszTimestamp,
                                        const char *v1GenesisHash,
                                        uint64_t nTime, uint64_t nNonce,
                                        uint32_t nBits) {
    const CScript satoshiGenesisScript =
        CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909"
                              "a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112"
                              "de5c384df7ba0b8d578a4c702b6bf11d5f")
                  << OP_CHECKSIG;
    const BlockHash v1Genesis = *BlockHash::FromHex(v1GenesisHash);
    const CScript coinbaseScriptSig =
        CScript() << 486604799 << CScriptNum(4) << MessageBytes(pszTimestamp)
                  << std::vector<uint8_t>(v1Genesis.begin(), v1Genesis.end());

    // A plain version 1 (Bitcoin-format) transaction spending Bitcoin's
    // genesis coinbase output, named by its SHA256d.
    CMutableTransaction returnToSender;
    returnToSender.nVersion = 1;
    returnToSender.vin.resize(1);
    returnToSender.vin[0].prevout =
        COutPoint(TxId(uint256S("3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a"
                                "51323a9fb8aa4b1e5e4a")),
                  0);
    returnToSender.vin[0].scriptSig =
        CScript() << MessageBytes(
            "Satoshi's genesis coins, spent at last. Returned to sender.");
    returnToSender.vout.resize(1);
    // Bitcoin's 50 BTC, written in atoms rather than in COIN.
    returnToSender.vout[0].nValue = int64_t(5'000'000'000) * SATOSHI;
    returnToSender.vout[0].scriptPubKey = satoshiGenesisScript;

    return CreateGenesisBlock(
        coinbaseScriptSig, satoshiGenesisScript, nTime, nNonce, nBits,
        lotus::v2::kHeaderVersion, /*genesisReward=*/Amount::zero(),
        {MakeTransactionRef(std::move(returnToSender))});
}

namespace {
/**
 * Lotus V2 chain ids. Block ids, state roots and proof of work all commit to
 * the chain id, so blocks, headers and work from one network are never valid
 * on another. Each id is SHA256 of the network's name ("Lotus V2 mainnet",
 * "Lotus V2 testnet"). Regtest keeps the all-zero id that its fixtures were
 * generated with.
 */
lotus::v2::ChainId ChainIdFromHex(const char *hex) {
    lotus::v2::ChainId id{};
    const std::vector<uint8_t> bytes = ParseHex(hex);
    assert(bytes.size() == id.size());
    std::copy(bytes.begin(), bytes.end(), id.begin());
    return id;
}

const lotus::v2::ChainId V2_MAINNET_CHAIN_ID = ChainIdFromHex(
    "960da6d7e4c6f4fe0b639f08e7c344a2c654610aed4b3377149666406a0d1597");
const lotus::v2::ChainId V2_TESTNET_CHAIN_ID = ChainIdFromHex(
    "5f5e904cc5dfab62a8b62ee22551bca02e47a6d92d0de1f73c150e906bc3851b");
const lotus::v2::ChainId V2_REGTEST_CHAIN_ID{};
// SHA256("Lotus V2 indexed fee regtest").
const lotus::v2::ChainId V2_INDEXED_REGTEST_CHAIN_ID = ChainIdFromHex(
    "a5c8254d2ba65c7ccc33ad87cdf6fe39cadfb9428e0afc343ce5b6feeff7c039");
constexpr CMessageHeader::MessageMagic INDEXED_REGTEST_DISK_MAGIC{
    0xa5, 0xc8, 0x25, 0x4d};
constexpr CMessageHeader::MessageMagic INDEXED_REGTEST_NET_MAGIC{
    0x2b, 0xa6, 0x5c, 0x7c};

} // namespace

/**
 * The slate a staker's empty treasury vote is for, on networks that have
 * not chosen one: none. An empty vote then counts for no slate, so no part
 * of the reward goes to an address that nobody holds.
 */
static std::vector<std::pair<CScript, uint32_t>> NoDefaultTreasuryOutputs() {
    return {};
}

/**
 * Regtest's default slate, for the tests: two anyone-can-spend scripts,
 * weighted 7000 and 3000.
 */
static std::vector<std::pair<CScript, uint32_t>>
RegtestDefaultTreasuryOutputs() {
    return {
        {CScript() << OP_1, 7000},
        {CScript() << OP_2, 3000},
    };
}

/**
 * Main network
 */
class CMainParams : public CChainParams {
public:
    explicit CMainParams(const ChainOptions &opts) {
        m_chain_type = ChainType::MAIN;
        consensus.nSubsidyHalvingInterval = 210000;
        consensus.BIP16Height = 0;
        consensus.BIP34Height = 0;
        consensus.BIP34Hash = BlockHash();
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 0;
        consensus.powLimit = NumericUint256S(
            "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // two weeks
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2 * 60;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;

        // two days
        consensus.nDAAHalfLife = 2 * 24 * 60 * 60;

        // The staking rewards are enabled by default on mainnet.
        consensus.enableStakingRewards = true;

        // The default treasury slate, which a staker's empty treasury vote
        // is for, is not chosen yet: it must be set here before launch.
        consensus.defaultTreasuryOutputs = NoDefaultTreasuryOutputs();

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

        m_v2_chain_id = V2_MAINNET_CHAIN_ID;
        m_v2_monetary = &lotus::v2::MainnetMonetaryConstants;
        {
            const ScopedV2ChainId scoped_chain_id(m_v2_chain_id);
            const lotus::v2::ScopedV2MonetaryNetwork scoped_monetary(
                *m_v2_monetary);
            // 2026-10-19T00:00:00Z
            genesis = CreateLotusV2GenesisBlock(
                "19/Oct/2026 Chancellor on brink of second Lotus",
                "70f458d989ac4e4bd1d51fdd4a84e683e14d3d9d917eee58de0cbc0a00000000",
                1792368000, MAINNET_GENESIS_NONCE, V2_GENESIS_BITS);
            consensus.hashGenesisBlock = genesis.GetHash();
        }
        m_is_placeholder_genesis = V2_GENESIS_IS_PLACEHOLDER;

        // Lotus V2 has no DNS seeders yet. The inherited eCash seeders and
        // fixed seeds would only ever return eCash nodes.
        vSeeds.clear();

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<uint8_t>(1, 0);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<uint8_t>(1, 5);
        base58Prefixes[SECRET_KEY] = std::vector<uint8_t>(1, 128);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x88, 0xB2, 0x1E};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x88, 0xAD, 0xE4};
        cashaddrPrefix = opts.ecash ? "ecash" : "bitcoincash";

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
        consensus.nSubsidyHalvingInterval = 210000;
        consensus.BIP16Height = 0;
        consensus.BIP34Height = 0;
        consensus.BIP34Hash = BlockHash();
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 0;
        consensus.powLimit = NumericUint256S(
            "00007fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // two weeks
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2 * 60;
        // P04: no minimum-difficulty exception.
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;

        // two days
        consensus.nDAAHalfLife = 2 * 24 * 60 * 60;

        // The staking rewards are disabled by default on testnet.
        consensus.enableStakingRewards = false;

        // The default treasury slate, which a staker's empty treasury vote
        // is for, is not chosen yet: it must be set here before launch.
        consensus.defaultTreasuryOutputs = NoDefaultTreasuryOutputs();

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

        m_v2_chain_id = V2_TESTNET_CHAIN_ID;
        m_v2_monetary = &lotus::v2::TestnetMonetaryConstants;
        {
            const ScopedV2ChainId scoped_chain_id(m_v2_chain_id);
            const lotus::v2::ScopedV2MonetaryNetwork scoped_monetary(
                *m_v2_monetary);
            // 2026-10-19T00:00:00Z
            genesis = CreateLotusV2GenesisBlock(
                "19/Oct/2026 testnet: Chancellor on brink of second Lotus",
                "d1baa78cd198970614a77a8e026b7e0da1cd9a4bd2e9aa33966c0a0800000000",
                1792368000, TESTNET_GENESIS_NONCE, V2_GENESIS_BITS);
            consensus.hashGenesisBlock = genesis.GetHash();
        }
        m_is_placeholder_genesis = V2_GENESIS_IS_PLACEHOLDER;

        // Lotus V2 testnet has no DNS seeders or fixed seeds yet.
        vFixedSeeds.clear();
        vSeeds.clear();

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<uint8_t>(1, 111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<uint8_t>(1, 196);
        base58Prefixes[SECRET_KEY] = std::vector<uint8_t>(1, 239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};
        cashaddrPrefix = opts.ecash ? "ectest" : "bchtest";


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
        consensus.nSubsidyHalvingInterval = 150;
        consensus.BIP16Height = 0;
        consensus.BIP34Height = 0;
        consensus.BIP34Hash = BlockHash();
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 0;
        consensus.powLimit = NumericUint256S(
            "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // two weeks
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.enableV2IndexedFee = opts.indexed_v2_regtest;
        consensus.allowNullStateRoot = !opts.indexed_v2_regtest;
        consensus.allowLegacyCoinbase = !opts.indexed_v2_regtest;
        consensus.fPowNoRetargeting = true;

        // two days
        consensus.nDAAHalfLife = 2 * 24 * 60 * 60;

        // The staking rewards are disabled by default on regtest.
        consensus.enableStakingRewards = false;

        // A staker's empty treasury vote is for this test slate.
        consensus.defaultTreasuryOutputs = RegtestDefaultTreasuryOutputs();

        // The best chain should have at least this much work.
        consensus.nMinimumChainWork = NumericUint256S("0x00");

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
        if (opts.utxo_min_lifespan_blocks) {
            m_utxo_min_lifespan_blocks = *opts.utxo_min_lifespan_blocks;
        }
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

        m_v2_chain_id = V2_REGTEST_CHAIN_ID;
        m_v2_monetary = &lotus::v2::RegtestMonetaryConstants;
        if (opts.indexed_v2_regtest) {
            m_v2_chain_id = V2_INDEXED_REGTEST_CHAIN_ID;
            m_v2_monetary = &lotus::v2::IndexedRegtestMonetaryConstants;
            diskMagic = INDEXED_REGTEST_DISK_MAGIC;
            netMagic = INDEXED_REGTEST_NET_MAGIC;
        }
        {
            const ScopedV2ChainId scoped_chain_id(m_v2_chain_id);
            const lotus::v2::ScopedV2MonetaryNetwork scoped_monetary(
                *m_v2_monetary);
            // The existing regtest genesis is pinned to nonce 2. The
            // private profile derives its own genesis in its own domain.
            genesis = CreateGenesisBlock(
                1296688602, opts.indexed_v2_regtest ? 0 : 2, 0x207fffff,
                lotus::v2::kHeaderVersion, Amount::zero(), opts.indexed_v2_regtest);
            consensus.hashGenesisBlock = genesis.GetHash();
        }
        if (!opts.indexed_v2_regtest) {
            assert(consensus.hashGenesisBlock ==
                   uint256S("0xfe7a9139937396ffbc37b1fdf51b58a37460d23c1dce73dc6f0"
                            "a1fd031af7419"));
            assert(genesis.hashMerkleRoot ==
                   uint256S("0x6b15cfe4630e9efc6c2bfcbc584c1f1a635a69500204fc4d3293"
                            "bd11a1ed6bd8"));
        }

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
                 AssumeutxoHash{uint256S("0x6bb946b8155a4f54ab46e94cb3ca1bc9b1a95172fe73f9a7327a964653ce419f")},
             .m_chain_tx_count = 111,
             .blockhash =
                 BlockHash{uint256S("0xb425373dfdafb47aa18a41087891fd5a4e78b1b75c395c4f873c932e80c0c763")},
             .native_monetary_state = lotus::v2::MonetaryState{0, 5'000'000'000, lotus::v2::Hash{2}, 58912}},
            {// For use by test/functional/feature_assumeutxo.py
             .height = 299,
             .hash_serialized =
                 AssumeutxoHash{uint256S("0x5deca48df52a11c7ab963f742f597f96b7a0"
                                         "1eb759e12d45ff5325fcbd2b59e3")},
             .m_chain_tx_count = 334,
             .blockhash =
                 BlockHash{uint256S("0xd17b2282b608bc0e9c735ce791d24f8624cf"
                                    "b0466edf2a098ca46aa2cf02b470")},
             .native_monetary_state = lotus::v2::MonetaryState{0, 5'000'000'000, lotus::v2::Hash{2}, 49064}},
        };

        if (opts.indexed_v2_regtest) {
            checkpointData = {};
            m_assumeutxo_data.clear();
        }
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
    } else if (std::equal(message.begin(), message.end(), regtest_msg.data()) ||
               message == INDEXED_REGTEST_NET_MAGIC) {
        return ChainType::REGTEST;
    }
    return std::nullopt;
}
