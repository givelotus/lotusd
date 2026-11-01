// Copyright (c) 2026 The Lotus developers
// Standalone ordinary-block connect/disconnect model. Not lotusd ConnectTip,
// not a disk chainstate, and not mining, ASERT, or coinbase consensus.
#ifndef LOTUS_V2_BLOCK_H
#define LOTUS_V2_BLOCK_H

#include "block_cost.h"
#include "block_wire.h"
#include "header_context.h"
#include "header_history.h"
#include "incremental_utxo.h"
#include "monetary.h"

#include <array>
#include <map>
#include <string>
#include <vector>

namespace lotus::v2 {

// Parent header plus the monetary record committed at that header. The child
// block header and PoW are not represented. A leading development-profile
// coinbase is a candidate that feeds the existing AdvanceMonetary fields.
// Its input names the parent BlockId and the candidate height. It is not a
// frozen mainnet entitlement, not ConnectTip, and not a block accepted by
// lotusd.
//
// A block's coinbase outputs enter the UTXO tree one block late: block h's
// tree holds block h-1's spendable coinbase outputs, and block h's own enter
// at h+1. So a block's UtxoRoot follows from its parent and its ordinary
// transactions alone. pending_coinbase is the parent's coinbase coins, which
// the parent's state root doesn't commit: the caller authenticates them
// against the parent's TxRoot. history_frontier is the parent's header
// history frontier, over the parent's ancestors; its root is the parent's
// monetary history root.
struct OrdinaryParentContext {
    Header header;
    ChainId chain_id{};
    MonetaryState monetary{};
    HeaderHistoryFrontier history_frontier{};
    std::vector<Coin> pending_coinbase;
};

// One UTXO change, in application order. created=false is a coin removed by
// a spend; created=true is a coin inserted for a non-burn output.
struct OrdinaryUndoStep {
    bool created = false;
    Coin coin;
};

struct OrdinaryBlockUndo {
    std::vector<OrdinaryUndoStep> steps;
    MonetaryState prior_monetary{};
    Hash prior_utxo_root{};
    std::array<uint8_t, 56> prior_monetary_bytes{};
};

// monetary is AdvanceMonetary's result for this block and the parent work
// integer. With no coinbase, the existing coinbase fields stay zero. A
// development coinbase fills those fields and does not freeze a mainnet
// entitlement or choose a new work value.
//
// pending_coinbase is this block's coinbase coins, which its child inserts.
// history_frontier extends the parent's by the parent's BlockId.
struct OrdinaryBlockConnected {
    std::vector<Coin> pending_coinbase;
    HeaderHistoryFrontier history_frontier{};
    Hash utxo_root{};
    Hash state_root{};
    std::array<uint8_t, 56> monetary_bytes{};
    MonetaryTransition monetary{};
    OrdinaryBlockUndo undo;
    VmCostUnits invocation_cost{};
};

// Phase 1 of a block's ordinary transitions. Every spendable output the
// block's ordinary transactions create, keyed by outpoint, with the record it
// is created with: the block's height and parent median time past, and its
// transaction's fee share and expiration height. A transaction's fee follows
// from the outputs it spends, which are pre-block coins or other outputs of
// the block; a spend that resolves to neither leaves its fee at zero, and
// phase 2 then rejects the block. txids[i] is transactions[i]'s TxID; a
// coinbase among them takes part only in the TxID check. A repeated TxID, or
// an output on the outpoint of a coin pre_block holds, is Invalid, even when
// the block spends that coin.
// pre_block reads the parent's coins with the parent's coinbase coins in.
using BlockOutputs = std::map<Outpoint, Coin, OutpointLess>;
CandidateCheckResult RegisterBlockOutputs(
    const std::vector<Transaction> &transactions, const std::vector<Hash> &txids,
    uint64_t height, uint64_t parent_mtp, const CoinLookup &pre_block,
    BlockOutputs &outputs, std::string &error);

// Checks the parent's history frontier against its height and monetary
// history root and the shape of its pending coinbase coins, and gives the
// child's frontier: the parent's, extended by the parent's BlockId.
bool CheckParentPipeline(const OrdinaryParentContext &parent,
                         HeaderHistoryFrontier &child_frontier,
                         std::string &error);

// Apply transactions in order. The running invocation-cost sum rejects when
// it exceeds profile.max_total_invocation_cost; equal to the cap is accepted.
// Any rejection leaves the view, incremental root, and monetary bytes as
// they were. profile.candidate_height must be parent.header.height+1, and
// profile.parent_mtp is the parent's median time past, which the caller
// computes. The parent state_root must already commit the supplied UTXO root
// and monetary record. Inputs resolve in two phases: every output the block
// creates is available before any input is resolved, so a transaction may
// spend an output of one that comes after it.
// This does not accept a block and is not ConnectTip.
bool ConnectOrdinaryBlock(const std::vector<Transaction> &transactions,
                          const OrdinaryParentContext &parent,
                          const OrdinaryCandidateProfile &profile,
                          const MonetaryProfile &monetary_profile,
                          DevelopmentUtxoView &view, IncrementalUtxoSet &utxo,
                          MonetaryState &monetary,
                          OrdinaryBlockConnected &connected,
                          std::string &error);

// Complete, in-memory framed-block acceptance under the genesis allocation.
// Atomic across all header, framing, VM, monetary and state checks. No stores
// are written. History's oldest entry must be authenticated by the caller.
// Staging copies/rebuilds the in-memory oracle view; this is not a production
// storage algorithm or a bound on implementation resource use.
// This remains an isolated candidate boundary, not lotusd ConnectTip.
bool ConnectCompleteBlock(const std::vector<uint8_t> &wire,
                          const OrdinaryParentContext &parent,
                          const std::vector<Header> &history,
                          const HeaderChainProfile &header_profile,
                          const OrdinaryCandidateProfile &ordinary_profile,
                          const MonetaryProfile &monetary_profile,
                          const BlockCostProfile &cost_profile,
                          DevelopmentUtxoView &view, IncrementalUtxoSet &utxo,
                          MonetaryState &monetary,
                          OrdinaryBlockConnected &connected,
                          std::string &error);

// Reverse undo.steps, then restore the prior monetary record. Success leaves
// the incremental UTXO root and the 56-byte monetary record byte-for-byte.
bool DisconnectOrdinaryBlock(const OrdinaryBlockUndo &undo,
                             DevelopmentUtxoView &view,
                             IncrementalUtxoSet &utxo, MonetaryState &monetary,
                             std::string &error);

// In-memory coin image plus the monetary record StateRoot commits: 56 bytes
// while the header history root is null (genesis), 88 with it after; an
// 88-byte record with a null root is refused. Same process only. Not a database, snapshot trust
// model, or undo log. Reload rebuilds the incremental root from the encoded
// coins. It holds the tree's coins only: the tip's pending coinbase coins are
// in the tip block.
bool WriteInMemorySnapshot(const DevelopmentUtxoView &view,
                           const MonetaryState &monetary,
                           std::vector<uint8_t> &bytes, std::string &error);
bool LoadInMemorySnapshot(const std::vector<uint8_t> &bytes,
                          DevelopmentUtxoView &view, IncrementalUtxoSet &utxo,
                          MonetaryState &monetary, std::string &error);

} // namespace lotus::v2
#endif
