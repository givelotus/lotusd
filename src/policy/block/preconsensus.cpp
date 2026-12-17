// Copyright (c) 2024 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/block/preconsensus.h>

#include <avalanche/preconsensus.h>
#include <avalanche/processor.h>
#include <blockindex.h>
#include <consensus/merkle.h>
#include <kernel/disconnected_transactions.h>
#include <util/hasher.h>

#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <stdexcept>

bool PreConsensusPolicy::operator()(BlockPolicyValidationState &state) {
    if (!m_blockIndex.pprev) {
        return true;
    }
    if (!m_avalanche.isQuorumEstablished() ||
        !m_avalanche.isPreconsensusActivated(m_blockIndex.pprev)) {
        return true;
    }

    // Verify block compliance against any finalized pre-consensus mempool
    // batches for m_blockIndex.pprev->GetBlockHash().
    const auto finalizedBatches = m_avalanche.getFinalizedMempoolBatches(
        m_blockIndex.pprev->GetBlockHash());
    bool matchedFinalizedBatch = false;
    if (!finalizedBatches.empty()) {
        if (m_block.vtx.empty() || !m_block.vtx[0]) {
            return state.Invalid(BlockPolicyValidationResult::POLICY_VIOLATION,
                                 "finalized-batch-missing-coinbase",
                                 "Block is missing coinbase transaction");
        }
        // Match any finalized batch for this parent, independent of the
        // latest batch's size. Native headers commit coinbase plus SubtreeA.
        uint256 blockMerkleRoot;
        try {
            blockMerkleRoot = m_block.hashMerkleRoot.IsNull()
                                  ? BlockMerkleRoot(m_block)
                                  : m_block.hashMerkleRoot;
        } catch (const std::invalid_argument &) {
            return state.Invalid(BlockPolicyValidationResult::POLICY_VIOLATION,
                                 "finalized-batch-mismatch",
                                 "Block contains duplicate transaction identifiers");
        }
        for (const auto &batch : finalizedBatches) {
            const uint256 expectedRoot = avalanche::ComputeV2TxRootFromSubtreeA(
                *m_block.vtx[0], batch.subtree_a_root);
            if (expectedRoot == blockMerkleRoot) {
                matchedFinalizedBatch = true;
                break;
            }
        }
        if (!matchedFinalizedBatch) {
            return state.Invalid(
                BlockPolicyValidationResult::POLICY_VIOLATION,
                "finalized-batch-mismatch",
                strprintf("Block %s merkle root does not match finalized "
                          "mempool batch subtree_a_root",
                          m_block.GetHash().ToString()));
        }
    }

    if (!m_mempool) {
        return true;
    }

    AssertLockHeld(m_mempool->cs);

    // Finalized txs mined into a non-finalized block are removed from
    // mapNextTx, so GetConflictTx alone cannot see them during a reorg.
    // Build an outpoint index from disconnectpool entries that are still
    // preconsensus-finalized.
    std::unordered_map<COutPoint, TxId, SaltedOutpointHasher>
        finalizedDisconnectedSpends;
    // The same for finalized readers mined into a disconnected block.
    std::unordered_multimap<COutPoint, TxId, SaltedOutpointHasher>
        finalizedDisconnectedReads;
    if (m_disconnectpool) {
        for (const CTransactionRef &tx : m_disconnectpool->GetQueuedTx()) {
            const TxId txid = tx->GetId();
            // A coinbase tx can't be finalized, but this saves a lookup
            if (tx->IsCoinBase() ||
                !m_mempool->isAvalancheFinalizedPreConsensus(txid)) {
                continue;
            }
            for (const CTxIn &txin : tx->vin) {
                // Mint inputs identify tokens, not spent coins.
                if (txin.nFlags == 3) continue;
                finalizedDisconnectedSpends.emplace(txin.prevout, txid);
            }
            for (const COutPoint &read : tx->vread) {
                finalizedDisconnectedReads.emplace(read, txid);
            }
        }
    }

    auto rejectConflict = [&](const TxId &txid, const TxId &conflictingId) {
        return state.Invalid(BlockPolicyValidationResult::POLICY_VIOLATION,
                             "finalized-tx-conflict",
                             strprintf("Block %s contains tx %s that conflicts "
                                       "with finalized tx %s",
                                       m_block.GetHash().ToString(),
                                       txid.ToString(),
                                       conflictingId.ToString()));
    };

    // TODO Use a CoinViewCache
    for (const auto &tx : m_block.vtx) {
        const TxId txid = tx->GetId();
        for (const auto &txin : tx->vin) {
            if (txin.nFlags == 3) continue;
            const CTransactionRef ptxConflicting =
                m_mempool->GetConflictTx(txin.prevout);

            // Only allow for the exact txid for each coin spent
            if (ptxConflicting && ptxConflicting->GetId() != txid &&
                m_mempool->isAvalancheFinalizedPreConsensus(
                    ptxConflicting->GetId())) {
                return rejectConflict(txid, ptxConflicting->GetId());
            }

            auto it = finalizedDisconnectedSpends.find(txin.prevout);
            if (it != finalizedDisconnectedSpends.end() && it->second != txid) {
                return rejectConflict(txid, it->second);
            }
        }
    }

    // A finalized reader of a coin that this block spends must be in this
    // block: the block after it has no such coin to read, so leaving the
    // reader out would invalidate it. A block matching a finalized batch is
    // already decided; the batch, not a later reader, governs it.
    if (!matchedFinalizedBatch &&
        (m_mempool->HasReaders() || !finalizedDisconnectedReads.empty())) {
        std::optional<std::unordered_set<TxId, SaltedTxIdHasher>> in_block;
        auto in_this_block = [&](const TxId &reader) {
            if (!in_block) {
                in_block.emplace();
                for (const auto &btx : m_block.vtx) {
                    in_block->insert(btx->GetId());
                }
            }
            return in_block->count(reader) != 0;
        };
        for (const auto &tx : m_block.vtx) {
            for (const auto &txin : tx->vin) {
                if (txin.nFlags == 3) continue;
                for (const TxId &reader : m_mempool->GetReaders(txin.prevout)) {
                    if (m_mempool->isAvalancheFinalizedPreConsensus(reader) &&
                        !in_this_block(reader)) {
                        return rejectConflict(tx->GetId(), reader);
                    }
                }
                auto [lo, hi] = finalizedDisconnectedReads.equal_range(txin.prevout);
                for (auto it = lo; it != hi; ++it) {
                    if (!in_this_block(it->second)) {
                        return rejectConflict(tx->GetId(), it->second);
                    }
                }
            }
        }
    }

    return true;
}
