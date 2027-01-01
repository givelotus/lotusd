// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Read inputs (input kind 05): a transaction names coins it reads without
// spending them. A read coin stands in the coin set of the block's parent:
// it was created in an earlier block, and a spend of it in the same block
// does not matter. A waiting transaction reads only confirmed coins and is
// evicted when a block spends one of them.

#include <avalanche/processor.h>
#include <chain.h>
#include <interfaces/chain.h>
#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <key.h>
#include <lotus_v2/signing.h>
#include <lotus_v2/vm.h>
#include <policy/reader_budget.h>
#include <rpc/native_psbt.h>
#include <rpc/request.h>
#include <timedata.h>
#include <txmempool.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>

using namespace lotus::v2;

namespace {

struct ReadInputsSetup : TestChain100Setup {
    CScript program;

    ReadInputsSetup() {
        const auto public_key = coinbaseKey.GetPubKey();
        std::vector<uint8_t> bytes{0x20};
        bytes.insert(bytes.end(), public_key.begin() + 1, public_key.end());
        bytes.push_back(0xbb); // BIP340 CHECKSIG
        program = CScript(bytes.begin(), bytes.end());
        m_coinbase_txns.clear();
        m_coinbase_version = 7;
        // The first COINBASE_MATURITY coinbases, all mature.
        for (int i = 0; i < 2 * COINBASE_MATURITY; ++i) {
            const auto block = CreateAndProcessBlock({}, program);
            if (i < COINBASE_MATURITY) m_coinbase_txns.push_back(block.vtx[0]);
        }
    }

    struct Spent {
        CTransactionRef parent;
        uint32_t index;
        // The branch script the coin pays to; empty: the key program.
        std::vector<uint8_t> script{};
        std::vector<std::vector<uint8_t>> arguments{};
    };
    struct Paid {
        Amount value;
        // The branch script of the output; empty: the key program.
        std::vector<uint8_t> script{};
        bool burn{false};
    };

    static Output OutputTo(Amount value, const std::vector<uint8_t> &script) {
        Output output;
        output.value = value / SATOSHI;
        output.branches = {BranchLeaf(std::span<const uint8_t>(script))};
        output.paths = {{0}};
        return output;
    }
    std::vector<uint8_t> Program() const {
        return {program.begin(), program.end()};
    }

    CMutableTransaction Tx(const std::vector<Spent> &spent,
                           const std::vector<Paid> &paid,
                           const std::vector<COutPoint> &reads = {},
                           uint8_t mode = 0) {
        CMutableTransaction tx;
        tx.nVersion = 7;
        ResolvedCoins resolved;
        for (const Spent &s : spent) {
            CTxIn input(COutPoint(s.parent->GetId(), s.index));
            input.nFlags = 1;
            input.nPathIndex = 0;
            BranchWitness witness;
            witness.script = s.script.empty() ? Program() : s.script;
            witness.arguments = s.arguments;
            input.vWitnesses = {witness};
            tx.vin.push_back(std::move(input));
            resolved.emplace_back(s.parent->vout[s.index].ToV2Output());
        }
        for (const Paid &p : paid) {
            auto output = OutputTo(p.value, p.script.empty() ? Program() : p.script);
            if (p.burn) {
                output.flags = 2;
                output.paths.clear();
            }
            tx.vout.push_back(CTxOut::FromV2Output(output));
        }
        tx.vread = reads;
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
            if (!spent[i].script.empty()) continue;
            lotus::v2::Hash message{};
            BOOST_REQUIRE_MESSAGE(SigningMessage(prepared, i, 0, mode,
                                                 std::nullopt, message, error),
                                  error);
            std::vector<uint8_t> signature;
            BOOST_REQUIRE_MESSAGE(
                SignBip340Message(secret, message, mode, aux, signature, error),
                error);
            tx.vin[i].vWitnesses[0].arguments = {std::move(signature)};
        }
        return tx;
    }

    bool Tip(const CBlock &block) {
        LOCK(cs_main);
        return m_node.chainman->ActiveTip()->GetBlockHash() ==
               block.GetHash();
    }
    bool Unspent(const COutPoint &outpoint) {
        LOCK(cs_main);
        return m_node.chainman->ActiveChainstate().CoinsTip().HaveCoin(
            outpoint);
    }
    MempoolAcceptResult Submit(const CMutableTransaction &tx) {
        LOCK(cs_main);
        return m_node.chainman->ProcessTransaction(MakeTransactionRef(tx));
    }
    // "" when the pool takes the transaction, else why it refuses it.
    std::string Admit(const CMutableTransaction &tx) {
        const auto result = Submit(tx);
        return result.m_result_type == MempoolAcceptResult::ResultType::VALID
                   ? std::string{}
                   : result.m_state.ToString();
    }
    bool InPool(const CMutableTransaction &tx) {
        return m_node.mempool->exists(tx.GetId());
    }
    // A block of `txns` built on the tip and offered to the node.
    CBlock Mine(const std::vector<CMutableTransaction> &txns) {
        return CreateAndProcessBlock(txns, program);
    }
    // Why the node refused a block of `txns`.
    std::string Refusal(const std::vector<CMutableTransaction> &txns) {
        CBlock block = CreateBlock(txns, program,
                                   m_node.chainman->ActiveChainstate());
        LOCK(cs_main);
        BlockValidationState state;
        TestBlockValidity(state, m_node.chainman->GetParams(),
                          m_node.chainman->ActiveChainstate(), block,
                          m_node.chainman->ActiveTip(), GetAdjustedTime,
                          BlockValidationOptions(GetConfig())
                              .withCheckPoW(false)
                              .withCheckMerkleRoot(false));
        return state.GetRejectReason();
    }
};

// The script of a coin that pays whoever spends it while reading read 0 at
// the given value: READCOIN 0 1 (the read coin's value) must equal `price`. A real contract
// also checks the read coin's token id, which no one else can mint.
std::vector<uint8_t> PriceScript(Amount price) {
    // Numbers are 16 bytes: push 0 (the read) and 1 (its value).
    std::vector<uint8_t> script{0x10};
    script.insert(script.end(), 16, 0x00);
    script.push_back(0x10);
    script.push_back(0x01);
    script.insert(script.end(), 15, 0x00);
    script.insert(script.end(), {0x86, 0x10});
    const uint64_t atoms = price / SATOSHI;
    for (size_t i = 0; i < 16; ++i) {
        script.push_back(i < 8 ? uint8_t(atoms >> (8 * i)) : 0);
    }
    script.insert(script.end(), {0x92, 0x4e}); // EQUALVERIFY ONE
    return script;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(read_inputs_tests, ReadInputsSetup)

BOOST_AUTO_TEST_CASE(package_reader_budget) {
    PackageReaderBudget budget;
    const COutPoint a(m_coinbase_txns[0]->GetId(), 0);
    const COutPoint b(m_coinbase_txns[1]->GetId(), 0);
    const size_t waiting = MAX_MEMPOOL_READERS_PER_COIN - 1;
    BOOST_CHECK(budget.Reserve(a, waiting));
    BOOST_CHECK(!budget.Reserve(a, waiting));
    BOOST_CHECK(budget.Reserve(b, waiting));
    BOOST_CHECK(!budget.Reserve(b, MAX_MEMPOOL_READERS_PER_COIN));
}

BOOST_AUTO_TEST_CASE(coinbase_cannot_include_reads) {
    auto tx = m_coinbase_txns[0]->ToV2Transaction();
    std::string error;
    std::vector<uint8_t> wire;
    BOOST_REQUIRE(EncodeTransaction(tx, DefaultTxProfile, wire, error));
    ReadInput read;
    read.prev_txid.fill(0x42);
    read.prev_index = 0;
    tx.reads.push_back(read);
    BOOST_CHECK(!EncodeTransaction(tx, DefaultTxProfile, wire, error));
    BOOST_CHECK_EQUAL(error, "coinbase shape");
}

BOOST_AUTO_TEST_CASE(null_read_is_rejected_before_coin_lookup) {
    const auto reader =
        Tx({{m_coinbase_txns[0], 0}}, {{10 * COIN}}, {COutPoint()});
    TxValidationState state;
    BOOST_CHECK(!CheckRegularTransaction(CTransaction(reader), state));
    BOOST_CHECK(state.GetResult() == TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-prevout-null");
}

BOOST_AUTO_TEST_CASE(decodepsbt_shows_read_outpoints) {
    const COutPoint read(m_coinbase_txns[1]->GetId(), 7);
    auto reader = Tx({{m_coinbase_txns[0], 0}}, {{10 * COIN}}, {read});
    reader.vin[0].vWitnesses[0].arguments.clear();
    JSONRPCRequest request;
    request.params = UniValue(UniValue::VARR);
    request.params.push_back(rpc::ConvertNativePsbtRPC(reader));
    const auto decoded = rpc::DecodeNativePsbtRPC(request);
    const auto &reads = decoded["tx"]["reads"];
    BOOST_REQUIRE_EQUAL(reads.size(), 1U);
    BOOST_CHECK_EQUAL(reads[0]["txid"].get_str(), read.GetTxId().GetHex());
    BOOST_CHECK_EQUAL(reads[0]["vout"].getInt<uint32_t>(), read.GetN());
}

BOOST_AUTO_TEST_CASE(legacy_coin_cannot_be_read) {
    const COutPoint read(m_coinbase_txns[0]->GetId(), 0);
    const ::Coin coin(CTxOut(COIN, CScript() << OP_TRUE), 1, false);
    TxValidationState state;
    BOOST_CHECK(!Consensus::CheckReadCoin(read, coin, 2, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-read-legacy-coin");
}

BOOST_AUTO_TEST_CASE(expired_coin_remains_readable) {
    const COutPoint read(m_coinbase_txns[0]->GetId(), 0);
    const ::Coin coin(m_coinbase_txns[0]->vout[0], 1, true, 0, 1000);
    BOOST_REQUIRE(!coin.IsExpired(999));
    BOOST_REQUIRE(coin.IsExpired(1000));
    for (int height : {999, 1000, 1001}) {
        TxValidationState state;
        BOOST_CHECK_MESSAGE(Consensus::CheckReadCoin(read, coin, height, state),
                            state.ToString());
    }
}

BOOST_AUTO_TEST_CASE(burn_output_never_becomes_readable) {
    const auto parent = Tx({{m_coinbase_txns[0], 0}},
                           {{10 * COIN}, {COIN, {}, true}});
    BOOST_REQUIRE(Tip(Mine({parent})));
    const COutPoint burn(parent.GetId(), 1);
    BOOST_CHECK(Unspent(COutPoint(parent.GetId(), 0)));
    BOOST_CHECK(!Unspent(burn));
    const auto reader = Tx({{m_coinbase_txns[1], 0}}, {{COIN}}, {burn});
    BOOST_CHECK_EQUAL(Refusal({reader}), "bad-txns-read-missing");
    BOOST_CHECK_EQUAL(Submit(reader).m_state.GetRejectReason(),
                      "bad-txns-read-missing");
}

BOOST_AUTO_TEST_CASE(a_read_coin_stays_in_the_coin_set) {
    const COutPoint read(m_coinbase_txns[1]->GetId(), 0);
    const auto reader =
        Tx({{m_coinbase_txns[0], 0}}, {{10 * COIN}}, {read});
    BOOST_CHECK(CTransaction(reader).vread.size() == 1);
    BOOST_CHECK_EQUAL(Admit(reader), "");
    const CBlock block = Mine({reader});
    BOOST_REQUIRE(Tip(block));
    BOOST_CHECK(Unspent(read));
    BOOST_CHECK(!Unspent(COutPoint(m_coinbase_txns[0]->GetId(), 0)));
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

BOOST_AUTO_TEST_CASE(a_coin_created_in_the_block_cannot_be_read) {
    const auto parent = Tx({{m_coinbase_txns[0], 0}}, {{10 * COIN}});
    const COutPoint created(parent.GetId(), 0);
    const auto reader =
        Tx({{m_coinbase_txns[1], 0}}, {{10 * COIN}}, {created});
    BOOST_CHECK_EQUAL(Refusal({parent, reader}), "bad-txns-read-missing");
    // Nor can a waiting transaction read a waiting transaction's coin.
    BOOST_CHECK_EQUAL(Admit(parent), "");
    BOOST_CHECK_EQUAL(Submit(reader).m_state.GetRejectReason(),
                      "bad-txns-read-missing");
    // Once the coin is confirmed, it can.
    BOOST_REQUIRE(Tip(Mine({parent})));
    BOOST_CHECK_EQUAL(Admit(reader), "");
    BOOST_REQUIRE(Tip(Mine({reader})));
}

BOOST_AUTO_TEST_CASE(finalization_waits_for_the_read_coins_block) {
    const COutPoint read(m_coinbase_txns[1]->GetId(), 0);
    const auto reader = Tx({{m_coinbase_txns[0], 0}}, {{10 * COIN}}, {read});
    BOOST_REQUIRE_EQUAL(Admit(reader), "");
    bilingual_str error;
    auto processor = avalanche::Processor::MakeProcessor(
        *m_node.args, *m_node.chain, m_node.connman.get(), *m_node.chainman,
        m_node.mempool.get(), *m_node.scheduler, error);
    BOOST_REQUIRE(processor);
    auto &pool = *m_node.mempool;
    auto &chain = m_node.chainman->ActiveChainstate();
    LOCK2(cs_main, pool.cs);
    const auto it = pool.mapTx.find(reader.GetId());
    BOOST_REQUIRE(it != pool.mapTx.end());
    const auto &params = m_node.chainman->GetConsensus();
    const auto &tip = *chain.m_chain.Tip();
    const auto read_height = chain.CoinsTip().AccessCoin(read).GetHeight();
    auto *block = chain.m_chain[read_height];
    BOOST_REQUIRE(chain.AvalancheFinalizeBlock(block->pprev, *processor));
    std::vector<TxId> finalized;
    BOOST_CHECK(!pool.setAvalancheFinalized(*it, params, tip, chain, finalized));
    BOOST_CHECK(finalized.empty());
    BOOST_REQUIRE(chain.AvalancheFinalizeBlock(block, *processor));
    BOOST_CHECK(pool.setAvalancheFinalized(*it, params, tip, chain, finalized));
    BOOST_REQUIRE_EQUAL(finalized.size(), 1U);
    BOOST_CHECK(finalized.front() == reader.GetId());
}

BOOST_AUTO_TEST_CASE(a_coin_spent_in_the_same_block_can_be_read) {
    const COutPoint coin(m_coinbase_txns[2]->GetId(), 0);
    const auto spender = Tx({{m_coinbase_txns[2], 0}}, {{10 * COIN}});
    // Several readers, so that some sort before the spender and some after.
    std::vector<CMutableTransaction> txns{spender};
    for (int i = 0; i < 4; ++i) {
        txns.push_back(Tx({{m_coinbase_txns[3 + i], 0}},
                          {{10 * COIN + i * SATOSHI}}, {coin}));
    }
    // A reader and a spender are not in conflict while they wait.
    for (const auto &tx : txns) {
        BOOST_CHECK_EQUAL(Admit(tx), "");
    }
    BOOST_REQUIRE(Tip(Mine(txns)));
    BOOST_CHECK(!Unspent(coin));
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    // In a later block, the coin is gone.
    const auto late =
        Tx({{m_coinbase_txns[8], 0}}, {{10 * COIN}}, {coin});
    BOOST_CHECK_EQUAL(Refusal({late}), "bad-txns-read-missing");
    BOOST_CHECK_EQUAL(Submit(late).m_state.GetRejectReason(),
                      "bad-txns-read-missing");
}

BOOST_AUTO_TEST_CASE(a_block_spending_a_read_coin_evicts_its_readers) {
    const COutPoint coin(m_coinbase_txns[2]->GetId(), 0);
    const auto reader =
        Tx({{m_coinbase_txns[3], 0}}, {{10 * COIN}}, {coin});
    const auto child = Tx({{MakeTransactionRef(reader), 0}}, {{9 * COIN}});
    const auto spender = Tx({{m_coinbase_txns[2], 0}}, {{10 * COIN}});
    const auto bystander = Tx({{m_coinbase_txns[4], 0}}, {{10 * COIN}});
    BOOST_REQUIRE_EQUAL(Admit(reader), "");
    BOOST_REQUIRE_EQUAL(Admit(child), "");
    BOOST_REQUIRE_EQUAL(Admit(bystander), "");
    {
        LOCK(m_node.mempool->cs);
        BOOST_CHECK_EQUAL(m_node.mempool->GetReaders(coin).size(), 1U);
    }
    // A block with the spender and not the reader: the reader and its
    // child go, the bystander stays.
    BOOST_REQUIRE(Tip(Mine({spender})));
    BOOST_CHECK(!InPool(reader));
    BOOST_CHECK(!InPool(child));
    BOOST_CHECK(InPool(bystander));
    LOCK(m_node.mempool->cs);
    BOOST_CHECK(!m_node.mempool->HasReaders());
}

BOOST_AUTO_TEST_CASE(reads_count_toward_the_input_cap) {
    std::vector<COutPoint> reads;
    for (uint32_t i = 0; i + 1 < MAX_V2_TX_INPUTS; ++i) {
        reads.emplace_back(TxId(uint256S("22")), i);
    }
    CMutableTransaction tx =
        Tx({{m_coinbase_txns[0], 0}}, {{10 * COIN}}, reads);
    {
        TxValidationState state;
        BOOST_CHECK(CheckRegularTransaction(CTransaction(tx), state));
    }
    tx.vread.emplace_back(TxId(uint256S("33")), 0);
    TxValidationState state;
    BOOST_CHECK(!CheckRegularTransaction(CTransaction(tx), state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-too-many-inputs");
}

BOOST_AUTO_TEST_CASE(an_immature_coinbase_cannot_be_read) {
    const CBlock fresh = Mine({});
    const COutPoint young(fresh.vtx[0]->GetId(), 0);
    const auto reader =
        Tx({{m_coinbase_txns[0], 0}}, {{10 * COIN}}, {young});
    BOOST_CHECK_EQUAL(Refusal({reader}),
                      "bad-txns-premature-read-of-coinbase");
    BOOST_CHECK_EQUAL(Submit(reader).m_state.GetRejectReason(),
                      "bad-txns-premature-read-of-coinbase");
}

BOOST_AUTO_TEST_CASE(reads_are_signed) {
    const COutPoint a(m_coinbase_txns[1]->GetId(), 0);
    const COutPoint b(m_coinbase_txns[2]->GetId(), 0);
    for (uint8_t mode : {uint8_t(0), uint8_t(1), uint8_t(2)}) {
        auto tx = Tx({{m_coinbase_txns[0], 0}}, {{10 * COIN}}, {a}, mode);
        // Adding, removing or changing a read breaks the signature.
        for (const std::vector<COutPoint> &other :
             {std::vector<COutPoint>{}, std::vector<COutPoint>{a, b},
              std::vector<COutPoint>{b}}) {
            auto changed = tx;
            changed.vread = other;
            const auto result = Submit(changed);
            BOOST_CHECK(result.m_result_type !=
                        MempoolAcceptResult::ResultType::VALID);
        }
        BOOST_CHECK_EQUAL(Admit(tx), "");
        m_node.mempool->clear();
    }
}

BOOST_AUTO_TEST_CASE(an_oracle_contract_refuses_a_stale_price) {
    // The oracle's price coin: a coin of the oracle's key whose value is
    // the price.
    const auto publish = Tx({{m_coinbase_txns[0], 0}}, {{100 * COIN}});
    // A contract coin that pays out against a price of 100.
    const auto bet = Tx({{m_coinbase_txns[1], 0}},
                        {{10 * COIN, PriceScript(100 * COIN)}});
    BOOST_REQUIRE_EQUAL(Refusal({publish, bet}), "");
    BOOST_REQUIRE(Tip(Mine({publish, bet})));
    const COutPoint price100(publish.GetId(), 0);
    const auto settle = Tx({{MakeTransactionRef(bet), 0,
                             PriceScript(100 * COIN)}},
                           {{9 * COIN}}, {price100});
    // While the price is 100 the contract settles; reading some other coin
    // as the price does not.
    const auto wrong = Tx({{MakeTransactionRef(bet), 0,
                            PriceScript(100 * COIN)}},
                          {{9 * COIN}},
                          {COutPoint(m_coinbase_txns[2]->GetId(), 0)});
    BOOST_CHECK(Submit(wrong).m_result_type !=
                MempoolAcceptResult::ResultType::VALID);
    BOOST_REQUIRE_EQUAL(Admit(settle), "");
    // The oracle moves the price: it spends the coin that said 100.
    const auto update = Tx({{MakeTransactionRef(publish), 0}},
                           {{50 * COIN}});
    BOOST_REQUIRE(Tip(Mine({update})));
    // The settlement read a price that is no longer current: it is gone
    // from the pool, and no block may carry it.
    BOOST_CHECK(!InPool(settle));
    BOOST_CHECK_EQUAL(Submit(settle).m_state.GetRejectReason(),
                      "bad-txns-read-missing");
    BOOST_CHECK_EQUAL(Refusal({settle}), "bad-txns-read-missing");
}

// A read coin is not spent, so it takes no part in mint accounting: the mint
// script receives outputs minus spent inputs, whatever the transaction reads.
BOOST_AUTO_TEST_CASE(a_read_coin_does_not_change_the_mint_delta) {
    // The mint script: the delta on top of the stack must equal `atoms`.
    const auto mints_exactly = [](uint64_t atoms) {
        std::vector<uint8_t> script{0x10};
        for (size_t i = 0; i < 16; ++i) {
            script.push_back(i < 8 ? uint8_t(atoms >> (8 * i)) : 0);
        }
        script.insert(script.end(), {0x92, 0x4e}); // EQUALVERIFY ONE
        return script;
    };
    constexpr uint64_t ALLOWED = 1000;
    const std::vector<uint8_t> policy = mints_exactly(ALLOWED);
    const Hash32 token = BranchLeaf(std::span<const uint8_t>(policy));
    // Spends a native coin and mints `atoms` of the token.
    const auto mint = [&](const CTransactionRef &funding, uint64_t atoms,
                          const std::vector<COutPoint> &reads) {
        CMutableTransaction tx;
        tx.nVersion = 7;
        CTxIn spend(COutPoint(funding->GetId(), 0));
        spend.nFlags = 1;
        spend.nPathIndex = 0;
        BranchWitness key;
        key.script = Program();
        spend.vWitnesses = {key};
        CTxIn minting(COutPoint(
            TxId(uint256(std::vector<uint8_t>(token.begin(), token.end()))),
            0));
        minting.nFlags = 3;
        minting.nSequence = CTxIn::SEQUENCE_FINAL;
        BranchWitness witness;
        witness.script = policy;
        minting.vWitnesses = {witness};
        tx.vin = {spend, minting};
        Output minted = OutputTo(int64_t(atoms) * SATOSHI, Program());
        minted.flags = 1;
        minted.token_id = token;
        tx.vout = {CTxOut::FromV2Output(minted),
                   CTxOut::FromV2Output(OutputTo(COIN, Program()))};
        tx.vread = reads;
        const ResolvedCoins resolved{funding->vout[0].ToV2Output(),
                                     std::nullopt};
        PreparedSigningContext prepared;
        std::string error;
        BOOST_REQUIRE_MESSAGE(
            PrepareSigningContext(tx.ToV2Transaction(), DefaultTxProfile,
                                  GetActiveV2ChainId(), resolved, prepared,
                                  error),
            error);
        std::array<uint8_t, 32> secret{}, aux{};
        std::copy(coinbaseKey.begin(), coinbaseKey.end(), secret.begin());
        lotus::v2::Hash message{};
        BOOST_REQUIRE_MESSAGE(SigningMessage(prepared, 0, 0, 0, std::nullopt,
                                             message, error),
                              error);
        std::vector<uint8_t> signature;
        BOOST_REQUIRE_MESSAGE(
            SignBip340Message(secret, message, 0, aux, signature, error),
            error);
        tx.vin[0].vWitnesses[0].arguments = {std::move(signature)};
        return tx;
    };

    // The policy without reads: exactly the allowed amount.
    const auto first = mint(m_coinbase_txns[0], ALLOWED, {});
    BOOST_CHECK(!Refusal({mint(m_coinbase_txns[0], ALLOWED + 1, {})}).empty());
    BOOST_REQUIRE_EQUAL(Refusal({first}), "");
    BOOST_REQUIRE(Tip(Mine({first})));
    const COutPoint holding(first.GetId(), 0);

    // Reading a coin of the token does not hide newly minted units.
    const auto inflated =
        mint(m_coinbase_txns[1], 2 * ALLOWED, {holding});
    BOOST_CHECK(!Refusal({inflated}).empty());
    BOOST_CHECK(!Admit(inflated).empty());
    BOOST_CHECK(!Tip(Mine({inflated})));

    // Nor does it refuse a mint the policy allows.
    const auto honest = mint(m_coinbase_txns[2], ALLOWED, {holding});
    BOOST_CHECK_EQUAL(Refusal({honest}), "");
    BOOST_CHECK_EQUAL(Admit(honest), "");
}

BOOST_AUTO_TEST_CASE(a_reorg_rechecks_waiting_readers) {
    const auto parent = Tx({{m_coinbase_txns[0], 0}}, {{10 * COIN}});
    const CBlock with_parent = Mine({parent});
    BOOST_REQUIRE(Tip(with_parent));
    const COutPoint coin(parent.GetId(), 0);
    const auto reader = Tx({{m_coinbase_txns[1], 0}}, {{10 * COIN}}, {coin});
    BOOST_REQUIRE_EQUAL(Admit(reader), "");
    // Disconnect the block that created the read coin: the parent waits
    // again, so the reader reads a coin that is not confirmed.
    {
        BlockValidationState state;
        CBlockIndex *index = WITH_LOCK(
            cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(
                         with_parent.GetHash()));
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(
            state, index));
    }
    BOOST_CHECK(InPool(parent));
    BOOST_CHECK(!InPool(reader));
    BOOST_CHECK(!Unspent(coin));
}

BOOST_AUTO_TEST_SUITE_END()
