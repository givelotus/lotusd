// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Which sequence numbers set a relative lock. In a version 7 transaction
// only 0xffffffff sets none, and the lock function holds that itself: it
// does not rely on the transaction decoder having refused other values.

#include <chain.h>
#include <consensus/consensus.h>
#include <consensus/tx_verify.h>
#include <primitives/transaction.h>
#include <primitives/v2_outputs.h>
#include <script/script.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(relative_lock_tests, BasicTestingSetup)

namespace {
// Twenty blocks whose times step by 600 seconds.
struct Chain {
    std::vector<std::unique_ptr<CBlockIndex>> blocks;
    Chain() {
        for (int height = 0; height < 20; ++height) {
            auto index = std::make_unique<CBlockIndex>();
            index->nHeight = height;
            index->nTime = 1'000'000 + 600 * height;
            index->pprev = height ? blocks.back().get() : nullptr;
            blocks.push_back(std::move(index));
        }
    }
    const CBlockIndex &At(int height) const { return *blocks.at(height); }
};

constexpr int COIN_HEIGHT = 10;

// A transaction with one input. A version 7 transaction is built with a
// sequence number its encoding allows and then given the one under test in
// memory, because neither the encoder nor the decoder lets through a
// sequence number with a stray bit: the lock function is tested on what it
// is handed, whatever the decoder would have said.
CTransactionRef Tx(int32_t version, uint8_t input_flags, uint32_t sequence) {
    CMutableTransaction mtx;
    mtx.nVersion = version;
    if (version != 7) {
        mtx.vin.emplace_back(COutPoint(TxId(uint256::ONE), 0),
                             CScript() << OP_TRUE, sequence);
        mtx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
        return MakeTransactionRef(mtx);
    }
    CTxIn in(COutPoint(TxId(uint256::ONE), 0), CScript(),
             CTxIn::SEQUENCE_FINAL);
    in.nFlags = 1;
    lotus::v2::BranchWitness witness;
    witness.script = {V2_OP_TRUE};
    in.vWitnesses = {witness};
    mtx.vin.push_back(in);
    mtx.vout.push_back(OpTrueOutput(1000 * SATOSHI));
    CTransactionRef tx = MakeTransactionRef(mtx);
    CTxIn &input = const_cast<CTxIn &>(tx->vin[0]);
    input.nFlags = input_flags;
    input.nSequence = sequence;
    return tx;
}

struct Lock {
    int height;
    int64_t time;
    // The coin height left for the input: 0 when it has no lock.
    int coin_height;
    bool operator==(const Lock &other) const {
        return height == other.height && time == other.time &&
               coin_height == other.coin_height;
    }
};
std::ostream &operator<<(std::ostream &os, const Lock &lock) {
    return os << "{" << lock.height << ", " << lock.time << ", "
              << lock.coin_height << "}";
}

Lock LockOf(const Chain &chain, const CTransactionRef &tx, int flags) {
    std::vector<int> heights{COIN_HEIGHT};
    const auto [height, time] =
        CalculateSequenceLocks(*tx, flags, heights, chain.At(19));
    return {height, time, heights[0]};
}

const Lock NO_LOCK{-1, -1, 0};
} // namespace

BOOST_AUTO_TEST_CASE(version_7_only_ffffffff_sets_no_lock) {
    const Chain chain;
    // A lock of 5 blocks on a coin of height 10 holds through block 14.
    const Lock five_blocks{COIN_HEIGHT + 5 - 1, -1, COIN_HEIGHT};
    // A lock of 2 units of 512 seconds counts from the median time past of
    // the block before the coin's.
    const Lock two_units{
        -1, chain.At(COIN_HEIGHT - 1).GetMedianTimePast() + 2 * 512 - 1,
        COIN_HEIGHT};

    // With or without the deployment flag the legacy versions wait for.
    for (const int flags : {0, int(LOCKTIME_VERIFY_SEQUENCE)}) {
        BOOST_CHECK_EQUAL(LockOf(chain, Tx(7, 1, 0xffffffff), flags), NO_LOCK);
        BOOST_CHECK_EQUAL(LockOf(chain, Tx(7, 1, 5), flags), five_blocks);
        BOOST_CHECK_EQUAL(LockOf(chain, Tx(7, 1, 0x00400002), flags),
                          two_units);

        // Bit 31 does not turn the lock off.
        BOOST_CHECK_EQUAL(LockOf(chain, Tx(7, 1, 0x80000005), flags),
                          five_blocks);
        BOOST_CHECK_EQUAL(LockOf(chain, Tx(7, 1, 0xc0400002), flags),
                          two_units);
        BOOST_CHECK_EQUAL(LockOf(chain, Tx(7, 1, 0xfffffffe), flags),
                          (Lock{-1,
                                chain.At(COIN_HEIGHT - 1).GetMedianTimePast() +
                                    (int64_t{0xfffe} << 9) - 1,
                                COIN_HEIGHT}));

        // A mint input spends no coin and has no lock.
        BOOST_CHECK_EQUAL(LockOf(chain, Tx(7, 3, 5), flags), NO_LOCK);
    }

    {
        const CTransactionRef final_input = Tx(7, 1, 0xffffffff);
        BOOST_CHECK(InputHasNoRelativeLock(*final_input, final_input->vin[0]));
    }
    for (const uint32_t sequence :
         {uint32_t{0}, uint32_t{5}, uint32_t{0x80000000}, uint32_t{0x80000005},
          uint32_t{0xfffffffe}}) {
        const CTransactionRef tx = Tx(7, 1, sequence);
        BOOST_CHECK(!InputHasNoRelativeLock(*tx, tx->vin[0]));
    }

    // The lock is enforced: the transaction cannot be in block 14 and can
    // be in block 15.
    for (const uint32_t sequence : {uint32_t{5}, uint32_t{0x80000005}}) {
        std::vector<int> heights{COIN_HEIGHT};
        BOOST_CHECK(!SequenceLocks(*Tx(7, 1, sequence), 0, heights,
                                   chain.At(COIN_HEIGHT + 4)));
        heights = {COIN_HEIGHT};
        BOOST_CHECK(SequenceLocks(*Tx(7, 1, sequence), 0, heights,
                                  chain.At(COIN_HEIGHT + 5)));
    }
}

// The legacy versions, which only regtest accepts, keep the inherited rule.
BOOST_AUTO_TEST_CASE(legacy_versions_keep_the_inherited_rule) {
    const Chain chain;
    const Lock five_blocks{COIN_HEIGHT + 5 - 1, -1, COIN_HEIGHT};
    // What the function leaves untouched when it does not look at inputs.
    const Lock not_enforced{-1, -1, COIN_HEIGHT};
    const int on = LOCKTIME_VERIFY_SEQUENCE;

    BOOST_CHECK_EQUAL(LockOf(chain, Tx(2, 0, 5), on), five_blocks);
    // Bit 31 turns the lock off.
    BOOST_CHECK_EQUAL(LockOf(chain, Tx(2, 0, 0x80000005), on), NO_LOCK);
    BOOST_CHECK_EQUAL(LockOf(chain, Tx(2, 0, 0xffffffff), on), NO_LOCK);
    // Not before the deployment, and not in version 1.
    BOOST_CHECK_EQUAL(LockOf(chain, Tx(2, 0, 5), 0), not_enforced);
    BOOST_CHECK_EQUAL(LockOf(chain, Tx(1, 0, 5), on), not_enforced);

    const CTransactionRef disabled = Tx(2, 0, 0x80000005);
    BOOST_CHECK(InputHasNoRelativeLock(*disabled, disabled->vin[0]));
    const CTransactionRef locked = Tx(2, 0, 5);
    BOOST_CHECK(!InputHasNoRelativeLock(*locked, locked->vin[0]));
}

BOOST_AUTO_TEST_SUITE_END()
