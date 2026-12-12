// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#ifndef LOTUS_V2_PSBT_SIGNING_H
#define LOTUS_V2_PSBT_SIGNING_H

#include "psbt.h"
#include "sparse_state.h"
#include "vm.h"

#include <functional>
#include <string>

namespace lotus::v2 {

// The transaction and script parameters, and the chain position, that a
// native PSBT is shaped and reviewed against.
struct OrdinaryCandidateProfile {
    TxProfile transaction;
    VmProfile vm;
    VmCostProfile vm_cost;
    uint64_t candidate_height;
    uint64_t parent_mtp;
    uint64_t coinbase_maturity;
    uint64_t dust_limit;
    VmCostUnits max_total_invocation_cost;
    // What a fee buys the coins this candidate creates: the rent rate of the
    // block it is a candidate for (IndexedRentPerBlock of that block's parent). One
    // block per atom unless the caller says otherwise.
    RentRate rent{static_cast<unsigned __int128>(1) << INDEXED_RENT_SHIFT};
};

// Read-only backend boundary. Error is operational, never evidence of an
// invalid transaction. The callback must read one stable transaction view and
// return the complete authenticated coin on Found. No full-set scan is needed.
enum class CoinReadResult { Found, Missing, Error };
using CoinLookup = std::function<CoinReadResult(const Outpoint &, Coin &,
                                               std::string &)>;

// All context here is provisioned independently of the transported document.
// A proof root is an authenticated snapshot, not a claim of future
// availability.
struct NativePsbtContext {
    ChainId chain_id{};
    OrdinaryCandidateProfile profile{};
    CoinLookup lookup;
    std::optional<Hash> trusted_utxo_root;
    bool allow_partial_modes = false;
    // On a chain whose relay fee follows the subsidy index: the fee the node
    // asks of a signed transaction of this linear cost, L(tx), this many
    // token outputs and this many inputs that spend a coin. All ones when it
    // cannot be priced. Empty keeps the fixed floors of one atom per byte
    // and the token-output burn.
    std::function<__uint128_t(uint64_t linear_cost, size_t token_outputs,
                              size_t coins_spent)>
        indexed_fee;
    // The fee a wallet pays for such a transaction: the same price at the
    // rate the node publishes, which is at least the rate it asks. Set
    // whenever indexed_fee is.
    std::function<__uint128_t(uint64_t linear_cost, size_t token_outputs,
                              size_t coins_spent)>
        indexed_fee_to_pay;
    // The least a spendable native output may hold in the next block: the
    // chain's dust limit there. A wallet creates no smaller output or
    // change. profile.dust_limit is the fixed constant of the token burn.
    uint64_t native_output_minimum{0};
};

struct NativePsbtReview {
    VmAssetTotalsMap assets;
    __uint128_t native_fee{};
    uint64_t signed_wire_bytes{};
};

// The provider must only return keys whose use the wallet policy authorizes.
// The signer verifies key ownership and supported program placement itself.
using NativePsbtKeyLookup =
    std::function<bool(std::span<const uint8_t>, std::array<uint8_t, 32> &)>;

// context.indexed_fee of `shaped`, a transaction whose witness arguments
// already have the sizes they will have when signed; their bytes do not
// matter. Requires context.indexed_fee.
bool NativePsbtIndexedFee(const Transaction &shaped,
                          const NativePsbtContext &context, __uint128_t &fee,
                          std::string &error);
// The same with context.indexed_fee_to_pay: what to fund `shaped` with.
bool NativePsbtIndexedFeeToPay(const Transaction &shaped,
                               const NativePsbtContext &context,
                               __uint128_t &fee, std::string &error);
bool UpdateNativePsbt(NativePsbt &psbt, const NativePsbtContext &context,
                      std::string &error);
bool ReviewNativePsbt(const NativePsbt &psbt, const NativePsbtContext &context,
                      NativePsbtReview &review, std::string &error);
bool SignNativePsbt(NativePsbt &psbt, const NativePsbtContext &context,
                    const NativePsbtKeyLookup &keys,
                    const std::array<uint8_t, 32> &aux_randomness,
                    size_t &signed_slots, std::string &error);
bool FinalizeNativePsbt(NativePsbt &psbt, const NativePsbtContext &context,
                        Transaction &extracted, std::string &error);

} // namespace lotus::v2
#endif
