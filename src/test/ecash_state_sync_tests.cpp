// eCash state-transfer invariants: legacy scripts and consensus stay unchanged.
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/legacy_coin.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <txdb.h>
#include <boost/test/unit_test.hpp>

// Lotus leaves SnapSync and reverse sync off by default; these tests need
// them on.
struct EcashStateSyncSetup : TestChain100Setup {
    EcashStateSyncSetup()
        : TestChain100Setup(ChainType::REGTEST,
                            {"-snapsync=1", "-reversesync=1"}) {}
};

BOOST_FIXTURE_TEST_SUITE(ecash_state_sync_tests, EcashStateSyncSetup)

BOOST_AUTO_TEST_CASE(legacy_state_coin_roundtrip_preserves_arbitrary_scripts) {
    for (size_t size : {size_t(0), size_t(1), size_t(25), size_t(10000)}) {
        std::vector<uint8_t> bytes(size, OP_NOP);
        CTxOut out(12345 * SATOSHI, CScript(bytes.begin(), bytes.end()));
        lotus::v2::Coin coin{};
        coin.creation_height = 1;
        coin.output = lotus::v2::LegacyStateOutput(out);
        std::vector<uint8_t> encoded;
        BOOST_REQUIRE(lotus::v2::EncodeCoin(coin, encoded));
        lotus::v2::Coin decoded;
        BOOST_REQUIRE(lotus::v2::DecodeCoinBytes(encoded, decoded));
        BOOST_CHECK(lotus::v2::LegacyTxOutput(decoded.output) == out);
        std::string error;
        BOOST_CHECK(!lotus::v2::EncodeOutput(decoded.output, encoded, error));
    }
    lotus::v2::Output wrong;
    wrong.legacy_script.emplace(10001, OP_NOP);
    BOOST_CHECK_THROW(lotus::v2::LegacyTxOutput(wrong), std::invalid_argument);
    wrong.legacy_script.emplace(); wrong.flags = 1;
    BOOST_CHECK_THROW(lotus::v2::LegacyTxOutput(wrong), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(state_index_matches_abc_utxo_set_and_rejects_corrupt_transfer) {
    LOCK(cs_main);
    auto &chainstate = m_node.chainman->ActiveChainstate();
    Chainstate::FastSyncBlockState state;
    std::string error;
    auto *tip = chainstate.m_chain.Tip();
    BOOST_REQUIRE(chainstate.ExportV2BlockStateCoinsAndMonetary(tip, state, error));
    BOOST_CHECK_EQUAL(state.utxo.Coins().size(), 100);
    for (const auto &coin : state.utxo.Coins()) {
        BOOST_CHECK_GT(coin.creation_height, 0);
        // Compare exact bytes without interpreting the internal hash as display hex.
        uint256 id; std::copy(coin.outpoint.tx_id.begin(), coin.outpoint.tx_id.end(), id.begin());
        auto op = COutPoint(TxId(id), coin.outpoint.index);
        const auto &legacy = chainstate.CoinsTip().AccessCoin(op);
        BOOST_REQUIRE(!legacy.IsSpent());
        BOOST_CHECK(lotus::v2::LegacyTxOutput(coin.output) == legacy.GetTxOut());
    }
    lotus::v2::Hash pivot{};
    std::copy_n(tip->GetBlockHash().begin(), 32, pivot.begin());
    lotus::v2::UtxoRootsMessage roots;
    BOOST_REQUIRE(lotus::v2::ExportUtxoRootsForBlock(state.utxo, pivot, tip->nHeight, state.monetary, roots, error));
    std::vector<lotus::v2::UtxoShardMessage> shards;
    BOOST_REQUIRE(lotus::v2::ExportAdaptiveUtxoShards(state.utxo, pivot, shards, error));
    lotus::v2::UtxoSet verified;
    lotus::v2::MonetaryState meta;
    BOOST_REQUIRE(lotus::v2::AssembleAndVerifyFastSyncPivot(pivot, tip->nHeight, state.utxo_root, roots, shards, verified, meta, error));
    BOOST_CHECK(verified.Root() == state.utxo_root);
    BOOST_CHECK(!lotus::v2::AssembleAndVerifyFastSyncPivot(pivot, tip->nHeight, std::nullopt, roots, shards, verified, meta, error));
    BOOST_REQUIRE(!shards.empty());
    BOOST_REQUIRE(!shards.front().coins.empty());
    shards.front().coins.front().output.value++;
    const auto best_before = chainstate.CoinsTip().GetBestBlock();
    BOOST_CHECK(!chainstate.ActivateVerifiedFastSyncPivot(tip, roots, shards, error));
    BOOST_CHECK(chainstate.CoinsTip().GetBestBlock() == best_before);
    BOOST_CHECK(chainstate.m_chain.Tip() == tip);
}
BOOST_AUTO_TEST_CASE(atomic_pivot_restart_and_full_reverse_history) {
    LOCK(cs_main);
    auto &cs = m_node.chainman->ActiveChainstate();
    cs.SetFastSyncMaxPeelBlocks(0);
    auto *tip = cs.m_chain.Tip();
    Chainstate::FastSyncBlockState state;
    std::string error;
    BOOST_REQUIRE(cs.ExportV2BlockStateCoinsAndMonetary(tip, state, error));
    lotus::v2::Hash id{};
    std::copy_n(tip->GetBlockHash().begin(), 32, id.begin());
    lotus::v2::UtxoRootsMessage roots;
    BOOST_REQUIRE(lotus::v2::ExportUtxoRootsForBlock(state.utxo, id, tip->nHeight, state.monetary, roots, error));
    std::vector<lotus::v2::UtxoShardMessage> shards;
    BOOST_REQUIRE(lotus::v2::ExportAdaptiveUtxoShards(state.utxo, id, shards, error));
    BOOST_REQUIRE_MESSAGE(cs.ActivateVerifiedFastSyncPivot(tip, roots, shards, error), error);
    BOOST_REQUIRE(cs.CoinsDB().GetFastSyncSnapshot());
    // Exercise startup reconstruction from the committed database marker.
    cs.m_chain.SetTip(*cs.m_chain.Genesis());
    BOOST_REQUIRE(cs.LoadChainTip());
    BOOST_CHECK(cs.m_chain.Tip() == tip);
    BOOST_CHECK_EQUAL(cs.GetEarliestVerifiedHeight(), 100);
    BOOST_REQUIRE(cs.IsFastSyncActive());
    while (cs.GetEarliestVerifiedHeight() > 0) {
        auto *index = const_cast<CBlockIndex *>(cs.GetEarliestVerifiedBlock());
        CBlock block;
        BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlock(block, *index));
        BOOST_REQUIRE_MESSAGE(cs.PeelFastSyncBlock(block, index, {}, error), error);
    }
    BOOST_CHECK(!cs.IsFastSyncActive());
    BOOST_CHECK(!cs.CoinsDB().GetFastSyncSnapshot());
    BOOST_CHECK(cs.CoinsTip().GetBestBlock() == tip->GetBlockHash());
    BOOST_CHECK(cs.SnapshotBase() == nullptr);
    m_node.chainman->CheckBlockIndex();
}
BOOST_AUTO_TEST_CASE(snapshot_database_commit_and_failed_replacement_survive_reopen) {
    const DBParams params{.path = m_path_root / "snapshot-atomic", .cache_bytes = 1 << 20,
                          .memory_only = false, .wipe_data = false, .obfuscate = true};
    const BlockHash first{uint256{101}}, second{uint256{102}};
    const uint256 root{103};
    const COutPoint outpoint{TxId(uint256{104}), 0};
    const Coin coin{CTxOut(10 * SATOSHI, CScript() << OP_TRUE), 1, false};
    {
        CCoinsViewDB db(params, {});
        db.InstallFastSyncSnapshot(first, root, {{outpoint, coin}});
        BOOST_CHECK_THROW(db.InstallFastSyncSnapshot(second, root,
            {{outpoint, coin}, {COutPoint{TxId(uint256{105}), 0}, Coin{}}}), std::invalid_argument);
        BOOST_CHECK(db.GetBestBlock() == first);
        BOOST_REQUIRE(db.GetCoin(outpoint));
    }
    {
        CCoinsViewDB db(params, {});
        BOOST_CHECK(db.GetBestBlock() == first);
        BOOST_CHECK(!db.NeedsUpgrade());
        auto marker = db.GetFastSyncSnapshot();
        BOOST_REQUIRE(marker);
        BOOST_CHECK(marker->first == first);
        BOOST_CHECK(marker->second == root);
        const auto progress = db.GetFastSyncProgress();
        BOOST_REQUIRE(progress);
        BOOST_CHECK(progress->first == first);
        BOOST_CHECK(progress->second == root);
        db.SetFastSyncProgress(second, uint256{106});
        BOOST_REQUIRE(db.GetFastSyncProgress());
        BOOST_CHECK(db.GetFastSyncProgress()->first == second);
        BOOST_REQUIRE(db.GetCoin(outpoint));
        BOOST_CHECK(db.GetCoin(outpoint)->GetTxOut() == coin.GetTxOut());
        db.ClearFastSyncSnapshot();
    }
    {
        CCoinsViewDB db(params, {});
        BOOST_CHECK(!db.GetFastSyncSnapshot());
        BOOST_CHECK(!db.GetFastSyncProgress());
        BOOST_CHECK(db.GetBestBlock() == first);
    }
}
BOOST_AUTO_TEST_CASE(coins_checkpoint_scan_pins_tip_and_coins) {
    const DBParams params{.path = m_path_root / "checkpoint-scan",
                          .cache_bytes = 1 << 20, .memory_only = true,
                          .wipe_data = false, .obfuscate = true};
    const BlockHash first{uint256{201}}, second{uint256{202}};
    const uint256 root{203};
    const COutPoint a{TxId(uint256{204}), 0}, b{TxId(uint256{205}), 0};
    const COutPoint c{TxId(uint256{206}), 0};
    const Coin coin{CTxOut(10 * SATOSHI, CScript() << OP_TRUE), 1, false};
    CCoinsViewDB db(params, {});
    const auto handle = db.GetBackgroundHandle();
    db.InstallFastSyncSnapshot(first, root, {{a, coin}, {b, coin}});

    const auto unexpected = [](const COutPoint &, const Coin &) {
        BOOST_ERROR("checkpoint visitor ran unexpectedly");
        return false;
    };
    BOOST_CHECK(!CCoinsViewDB::ScanCheckpoint(*handle, first, unexpected));
    db.ClearFastSyncSnapshot();
    BOOST_CHECK(!CCoinsViewDB::ScanCheckpoint(*handle, second, unexpected));

    size_t calls{0};
    BOOST_CHECK(!CCoinsViewDB::ScanCheckpoint(
        *handle, first, [&](const COutPoint &, const Coin &) {
            ++calls;
            return false;
        }));
    BOOST_CHECK_EQUAL(calls, 1);

    std::vector<COutPoint> visited;
    BOOST_REQUIRE(CCoinsViewDB::ScanCheckpoint(
        *handle, first, [&](const COutPoint &outpoint, const Coin &entry) {
            BOOST_CHECK(entry.GetTxOut() == coin.GetTxOut());
            if (visited.empty()) {
                db.InstallFastSyncSnapshot(second, root, {{c, coin}});
                db.ClearFastSyncSnapshot();
            }
            visited.push_back(outpoint);
            return true;
        }));
    BOOST_REQUIRE_EQUAL(visited.size(), 2);
    BOOST_CHECK((visited[0] == a && visited[1] == b) ||
                (visited[0] == b && visited[1] == a));
    BOOST_CHECK(!CCoinsViewDB::ScanCheckpoint(*handle, first, unexpected));
    BOOST_CHECK(db.GetBestBlock() == second);
    BOOST_REQUIRE(db.GetCoin(c));
}

BOOST_AUTO_TEST_CASE(coins_checkpoint_scan_rejects_malformed_values_and_transition) {
    const DBParams params{.path = m_path_root / "checkpoint-malformed",
                          .cache_bytes = 1 << 20, .memory_only = true,
                          .wipe_data = false, .obfuscate = true};
    const BlockHash first{uint256S("0x12d")};
    CDBWrapper db(params);
    const auto handle = db.GetBackgroundHandle();
    db.Write(uint8_t{'B'}, first);
    db.Write(uint8_t{'H'}, std::vector<BlockHash>{first, BlockHash{}});
    const auto visit = [](const COutPoint &, const Coin &) {
        BOOST_ERROR("checkpoint visitor ran unexpectedly");
        return false;
    };
    BOOST_CHECK(!CCoinsViewDB::ScanCheckpoint(*handle, first, visit));
    db.Erase(uint8_t{'H'});
    db.Write(uint8_t{'P'}, std::make_pair(first, uint256S("0x12f")));
    BOOST_CHECK(!CCoinsViewDB::ScanCheckpoint(*handle, first, visit));
    db.Erase(uint8_t{'P'});
    BOOST_CHECK(CCoinsViewDB::ScanCheckpoint(*handle, first, visit));

    // A coin key without its outpoint.
    db.Write(uint8_t{'C'}, uint8_t{0});
    BOOST_CHECK_THROW(CCoinsViewDB::ScanCheckpoint(*handle, first, visit),
                      dbwrapper_error);
    db.Erase(uint8_t{'C'});

    // A well-formed key with a deliberately truncated coin value.
    // Index zero occupies the single byte 0 in the coin key's VARINT.
    const auto coin_key = std::make_pair(
        uint8_t{'C'}, std::make_pair(TxId(uint256S("0x12e")), uint8_t{0}));
    db.Write(coin_key, uint8_t{0});
    BOOST_CHECK_THROW(CCoinsViewDB::ScanCheckpoint(*handle, first, visit),
                      dbwrapper_error);
}

BOOST_AUTO_TEST_CASE(checkpoint_tree_replays_to_tip_and_recovers_recent_roots) {
    const CBlockIndex *tip;
    const CBlockIndex *checkpoint;
    const auto &blockman = m_node.chainman->m_blockman;
    auto &active = m_node.chainman->ActiveChainstate();
    const DBParams params{.path = m_path_root / "checked-checkpoint-tree",
                          .cache_bytes = 1 << 20, .memory_only = true,
                          .wipe_data = false, .obfuscate = true};
    CCoinsViewDB db(params, {});
    std::string error;
    {
        LOCK(cs_main);
        tip = active.m_chain.Tip();
        checkpoint = tip->GetAncestor(tip->nHeight - 2);
        Chainstate::FastSyncBlockState eager;
        BOOST_REQUIRE_MESSAGE(active.ExportV2BlockStateCoinsAndMonetary(
                                  checkpoint, eager, error), error);
        std::vector<std::pair<COutPoint, Coin>> coins;
        for (const auto &coin : eager.utxo.Coins()) {
            uint256 id;
            std::copy(coin.outpoint.tx_id.begin(), coin.outpoint.tx_id.end(), id.begin());
            coins.emplace_back(COutPoint(TxId(id), coin.outpoint.index),
                Coin(lotus::v2::LegacyTxOutput(coin.output),
                     static_cast<uint32_t>(coin.creation_height), coin.coinbase));
        }
        db.InstallFastSyncSnapshot(checkpoint->GetBlockHash(), uint256S("0x136"), coins);
        db.ClearFastSyncSnapshot();
    }

    const auto handle = db.GetBackgroundHandle();
    const auto keep_running = [] { return false; };
    std::vector<std::pair<BlockHash, Chainstate::FastSyncBlockState>> states;
    BOOST_REQUIRE_MESSAGE(Chainstate::BuildFastSyncCheckpoint(
                              *handle, blockman, *checkpoint, *tip->pprev,
                              keep_running, states, error, [tip] { return tip; }), error);
    BOOST_REQUIRE_EQUAL(states.size(), Chainstate::MAX_CACHED_FAST_SYNC_STATES + 1);
    {
        LOCK(cs_main);
        for (size_t depth = 0; depth < states.size(); ++depth) {
            const auto *index = tip->GetAncestor(tip->nHeight - int(depth));
            const auto &[hash, state] = states[depth];
            BOOST_CHECK(hash == index->GetBlockHash());
            BOOST_CHECK_EQUAL(state.height, index->nHeight);
            BOOST_CHECK(!state.authenticated_anchor);
            Chainstate::FastSyncBlockState eager;
            BOOST_REQUIRE_MESSAGE(active.ExportV2BlockStateCoinsAndMonetary(
                                      index, eager, error, /*populate_utxo_set=*/false),
                                  error);
            BOOST_CHECK(state.utxo_root == eager.utxo_root);
            BOOST_CHECK(lotus::v2::EncodeMonetaryState(state.monetary) ==
                        lotus::v2::EncodeMonetaryState(eager.monetary));
        }
    }

    // Failure leaves the previous complete result intact.
    BOOST_CHECK(!Chainstate::BuildFastSyncCheckpoint(
        *handle, blockman, *checkpoint, *tip, [] { return true; }, states, error));
    BOOST_CHECK(!Chainstate::BuildFastSyncCheckpoint(
        *handle, blockman, *tip->GetAncestor(1), *tip, keep_running, states, error));
    BOOST_REQUIRE_EQUAL(states.size(), Chainstate::MAX_CACHED_FAST_SYNC_STATES + 1);
    BOOST_CHECK(states.front().first == tip->GetBlockHash());
}

BOOST_AUTO_TEST_CASE(reverse_cache_is_not_an_authenticated_parent_anchor) {
    LOCK(cs_main);
    auto &active = m_node.chainman->ActiveChainstate();
    auto *tip = active.m_chain.Tip();
    Chainstate::FastSyncBlockState state;
    std::string error;
    BOOST_REQUIRE(active.ExportV2BlockStateCoinsAndMonetary(tip, state, error));
    lotus::v2::Hash id{};
    std::copy_n(tip->GetBlockHash().begin(), 32, id.begin());
    lotus::v2::UtxoRootsMessage roots;
    std::vector<lotus::v2::UtxoShardMessage> shards;
    BOOST_REQUIRE(lotus::v2::ExportUtxoRootsForBlock(state.utxo, id, tip->nHeight, state.monetary, roots, error));
    BOOST_REQUIRE(lotus::v2::ExportAdaptiveUtxoShards(state.utxo, id, shards, error));
    Chainstate isolated(nullptr, m_node.chainman->m_blockman, *m_node.chainman);
    isolated.InitCoinsDB(1 << 20, true, true, "isolated-state");
    isolated.InitCoinsCache(1 << 20);
    isolated.m_chain.SetTip(*active.m_chain.Genesis());
    isolated.CoinsTip().SetBestBlock(active.m_chain.Genesis()->GetBlockHash());
    isolated.SetFastSyncStateAnchor(tip->GetBlockHash(), state.utxo_root);
    BOOST_REQUIRE_MESSAGE(isolated.ActivateVerifiedFastSyncPivot(tip, roots, shards, error), error);
    BOOST_CHECK(!isolated.GetFastSyncStateAnchor(tip->pprev->GetBlockHash()));
    CBlock block;
    BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlock(block, *tip));
    BOOST_REQUIRE_MESSAGE(isolated.PeelFastSyncBlock(block, tip, {}, error), error);
    BOOST_CHECK(!isolated.GetFastSyncStateAnchor(tip->pprev->GetBlockHash()));
    BOOST_CHECK(isolated.SnapshotBase() == tip);
    isolated.CoinsTip().Flush();
}
BOOST_AUTO_TEST_CASE(reverse_peel_binds_exact_legacy_output_script) {
    lotus::v2::Coin coin{};
    coin.creation_height = 1;
    coin.coinbase = true;
    coin.output = lotus::v2::LegacyStateOutput(CTxOut(10 * SATOSHI, CScript() << OP_TRUE));
    lotus::v2::UtxoSet state;
    BOOST_REQUIRE(state.Insert(coin));
    const auto before = state.Root();
    lotus::v2::BlockCreatedOutput created{coin.outpoint,
        lotus::v2::LegacyStateOutput(CTxOut(10 * SATOSHI, CScript() << OP_FALSE)), true};
    lotus::v2::Hash parent{};
    std::string error;
    BOOST_CHECK(!lotus::v2::VerifyAndPeelReverseBlock(1, 0, {created}, {}, {}, state,
        lotus::v2::EmptyUtxoRoot(), parent, error));
    BOOST_CHECK(state.Root() == before);
}
BOOST_AUTO_TEST_SUITE_END()

struct DeferredEcashTreeSetup : TestChain100Setup {
    DeferredEcashTreeSetup()
        : TestChain100Setup(ChainType::REGTEST,
                            {"-snapsync=1", "-reversesync=1",
                             "-defersnapsynctree=1", "-assumevalid=0",
                             "-maxtipage=2147483647"}) {}
};

BOOST_FIXTURE_TEST_SUITE(ecash_deferred_tree_tests, DeferredEcashTreeSetup)

BOOST_AUTO_TEST_CASE(serving_waits_for_verified_recent_history_and_rebuilds_after_disconnect) {
    auto &manager = *m_node.chainman;
    auto &active = manager.ActiveChainstate();
    const auto keep_running = [] { return false; };
    std::string error;
    Chainstate::FastSyncBlockState fetched;
    CBlockIndex *tip;
    BlockStatus saved_status;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(manager.AssumedValidBlock().IsNull());
        BOOST_REQUIRE(active.UsesDeferredFastSyncTree());
        tip = active.m_chain.Tip();
        BOOST_CHECK(!active.GetFastSyncBlockState(tip->GetBlockHash()));
        BOOST_CHECK(!active.ExportServableFastSyncBlockState(tip, fetched, error));
        BOOST_CHECK(!manager.CanAdvertiseFastSyncService());
        saved_status = tip->nStatus;
        tip->nStatus = saved_status.withUndo(false);
    }
    BOOST_CHECK(manager.WarmDeferredFastSyncTree(keep_running));
    BOOST_CHECK(!manager.CanAdvertiseFastSyncService());
    {
        LOCK(cs_main);
        tip->nStatus = saved_status;
    }
    manager.m_blockman.m_importing = true;
    BOOST_CHECK(!manager.WarmDeferredFastSyncTree(keep_running));
    manager.m_blockman.m_importing = false;
    BOOST_CHECK(!manager.CanAdvertiseFastSyncService());

    int stop_checks{0};
    BOOST_CHECK(manager.WarmDeferredFastSyncTree([&] { return ++stop_checks >= 3; }));
    BOOST_CHECK(!manager.CanAdvertiseFastSyncService());

    BOOST_CHECK(!manager.WarmDeferredFastSyncTree(keep_running));
    BOOST_REQUIRE(manager.CanAdvertiseFastSyncService());
    {
        LOCK(cs_main);
        const auto *oldest_parent =
            tip->GetAncestor(tip->nHeight - int(Chainstate::MAX_CACHED_FAST_SYNC_STATES));
        BOOST_REQUIRE(active.ExportServableFastSyncBlockState(oldest_parent, fetched, error));
        BOOST_CHECK_EQUAL(fetched.height, oldest_parent->nHeight);
        BOOST_CHECK(!active.ExportServableFastSyncBlockState(oldest_parent->pprev, fetched, error));
    }

    mineBlocks(1);
    BOOST_CHECK(manager.CanAdvertiseFastSyncService());
    {
        LOCK(cs_main);
        tip = active.m_chain.Tip();
        BOOST_REQUIRE(active.ExportServableFastSyncBlockState(tip, fetched, error));
        BOOST_CHECK_EQUAL(fetched.height, tip->nHeight);
    }
    BlockValidationState invalidation;
    BOOST_REQUIRE(active.InvalidateBlock(invalidation, tip));
    BOOST_CHECK(!manager.CanAdvertiseFastSyncService());
    BOOST_CHECK(!manager.WarmDeferredFastSyncTree(keep_running));
    BOOST_CHECK(manager.CanAdvertiseFastSyncService());
}

BOOST_AUTO_TEST_CASE(provisional_activation_still_requires_anchor_and_keeps_eager_state) {
    auto &manager = *m_node.chainman;
    auto &active = manager.ActiveChainstate();
    const auto keep_running = [] { return false; };
    BOOST_CHECK(!manager.WarmDeferredFastSyncTree(keep_running));
    {
        LOCK(cs_main);
        auto *tip = active.m_chain.Tip();
        Chainstate::FastSyncBlockState state;
        std::string error;
        BOOST_REQUIRE(active.ExportV2BlockStateCoinsAndMonetary(tip, state, error));
        lotus::v2::Hash id;
        std::copy_n(tip->GetBlockHash().begin(), id.size(), id.begin());
        lotus::v2::UtxoRootsMessage roots;
        std::vector<lotus::v2::UtxoShardMessage> shards;
        BOOST_REQUIRE(lotus::v2::ExportUtxoRootsForBlock(
            state.utxo, id, tip->nHeight, state.monetary, roots, error));
        BOOST_REQUIRE(lotus::v2::ExportAdaptiveUtxoShards(state.utxo, id, shards, error));
        BOOST_CHECK(!active.ActivateVerifiedFastSyncPivot(tip, roots, shards, error));
        active.SetFastSyncStateAnchor(tip->GetBlockHash(), state.utxo_root);
        BOOST_REQUIRE_MESSAGE(active.ActivateVerifiedFastSyncPivot(tip, roots, shards, error), error);
        BOOST_CHECK(active.IsFastSyncActive());
        BOOST_CHECK(!active.UsesDeferredFastSyncTree());
        BOOST_REQUIRE(active.ExportServableFastSyncBlockState(tip, state, error));
        BOOST_REQUIRE(active.CoinsDB().GetFastSyncSnapshot());
    }
    BOOST_CHECK(!manager.WarmDeferredFastSyncTree(keep_running));
    {
        LOCK(cs_main);
        BOOST_CHECK(active.IsFastSyncActive());
        BOOST_CHECK(!active.DeferredFastSyncTreeReady());
    }
}

BOOST_AUTO_TEST_SUITE_END()
