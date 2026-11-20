// Copyright (c) 2026 The Lotus developers
#include "block_cost.h"
#include "block_wire.h"

#include <algorithm>
#include <limits>
#include <stdexcept>
namespace lotus::v2 {
namespace {
    using Int = MonetaryInteger;
    void Require(bool v, const char *why) {
        if (!v) throw std::invalid_argument(why);
    }
    void Profile(const BlockCostProfile &p) {
        Require(p.hash_base && p.hash_byte && p.resolve_byte &&
                    p.asset_comparison,
                "nonpositive block cost schedule");
    }
    Int HashCost(const Int &bytes, const BlockCostProfile &p) {
        return p.hash_base + (bytes + 64) * p.hash_byte;
    }
    struct OuterSchedule {
        const BlockCostProfile *development;
        uint64_t wire_byte;
        uint64_t invocation_setup;
        uint64_t coin_read;
        uint64_t resolved_byte;
        uint64_t state_key_read;
        Int path_match;
        uint64_t mint_lookup;

        Int HashCharge(const Int &bytes) const {
            if (development) return HashCost(bytes, *development);
            // Frozen BLAKE3 charge: 64 tag bytes and one CU per 64-byte block.
            return (bytes + 64 + 63) / 64;
        }

        Int AssetRecords(const Int &records, size_t spends) const {
            if (development)
                return (records * records + records + spends) *
                       development->asset_comparison;
            return records + spends;
        }
    };

    Int Tree(size_t n, const OuterSchedule &schedule) {
        // At most 2*n internal digests, even with odd-layer padding; empty root
        // and single-leaf cases are conservatively charged as well.
        return Int(2) * std::max<size_t>(n, 1) * schedule.HashCharge(66);
    }
    uint64_t Narrow(const Int &v) {
        Require(v >= 0 && v <= std::numeric_limits<uint64_t>::max(),
                "transaction linear cost width");
        return v.convert_to<uint64_t>();
    }
    Int StateKey(const Coin &coin, const OuterSchedule &schedule) {
        std::vector<uint8_t> raw;
        Require(EncodeCoin(coin, raw), "cost coin encoding");
        return schedule.state_key_read + schedule.HashCharge(36) +
               schedule.HashCharge(33 + CompactSizeWidth(raw.size()) +
                                   raw.size()) +
               Int(27) * schedule.HashCharge(67);
    }

uint64_t TransactionLinearCost(
    const Transaction &tx, const TxProfile &profile,
    const std::vector<Coin> &resolved_spends, uint64_t height, uint64_t mtp,
    VmCostUnits invocation, const OuterSchedule &schedule,
    const uint64_t *precomputed_wire_bytes) {
    std::string error;
    Int total = 0;
    if (precomputed_wire_bytes != nullptr) {
        Require(!tx.inputs.empty() && !tx.outputs.empty(),
                "cost transaction encoding");
        total = *precomputed_wire_bytes;
    } else {
        std::vector<uint8_t> raw;
        Require(EncodeTransaction(tx, profile, raw, error),
                "cost transaction encoding");
        total = raw.size();
    }
    Int vm = static_cast<uint64_t>(invocation >> 64);
    vm <<= 64;
    vm += static_cast<uint64_t>(invocation);
    total *= schedule.wire_byte;
    total += vm;
    // All identity and signing commitments are charged even when cached/lazy.
    total += 2 * schedule.HashCharge(112);
    size_t spends = 0;
    for (const auto &input : tx.inputs) {
        std::vector<uint8_t> core, full;
        Require(EncodeInputCore(input, profile, core, error) &&
                    EncodeInputFull(input, profile, full, error),
                "cost input encoding");
        total += schedule.HashCharge(core.size()) + schedule.HashCharge(full.size());
        for (const auto &w : input.witnesses)
            total += schedule.invocation_setup +
                     schedule.HashCharge(1 + CompactSizeWidth(w.script.size()) +
                                   w.script.size()) +
                     Int(w.siblings.size()) * schedule.HashCharge(65);
        if (input.flags == 1) {
            Require(spends < resolved_spends.size(), "cost unresolved coin");
            const Coin &coin_record = resolved_spends[spends++];
            Require(coin_record.outpoint == Outpoint{input.prev_txid, input.prev_index},
                    "cost resolved outpoint mismatch");
            std::vector<uint8_t> output, coin;
            Require(EncodeCoinOutput(coin_record.output, output, error) &&
                        EncodeCoin(coin_record, coin),
                    "cost resolved encoding");
            total += schedule.coin_read +
                     Int(coin.size()) * schedule.resolved_byte;
            const size_t framed_output =
                CompactSizeWidth(output.size()) + output.size();
            total += schedule.HashCharge(framed_output) +
                     schedule.HashCharge(core.size() + framed_output);
            total += schedule.path_match + StateKey(coin_record, schedule);
        } else if (input.flags == 3)
            total += schedule.HashCharge(0) + schedule.mint_lookup;
    }
    Require(spends == resolved_spends.size(), "cost extra resolved coin");
    const bool coinbase = tx.inputs.front().flags == 2;
    total += (coinbase ? 2 : 3) * Tree(tx.inputs.size(), schedule) +
             Tree(tx.outputs.size(), schedule);
    for (size_t j = 0; j < tx.outputs.size(); ++j) {
        const auto &output = tx.outputs[j];
        std::vector<uint8_t> bytes;
        Require(EncodeOutput(output, bytes, error), "cost output encoding");
        total += schedule.HashCharge(CompactSizeWidth(bytes.size()) + bytes.size());
        if (!output.IsBurn()) {
            Coin coin;
            coin.output = output;
            coin.outpoint.index = j;
            coin.creation_height = height;
            coin.creation_parent_mtp = mtp;
            coin.coinbase = tx.inputs.front().flags == 2;
            total += StateKey(coin, schedule);
        }
    }
    // Native/token additions and asset-map records are charged once.
    total += schedule.AssetRecords(Int(tx.inputs.size()) + tx.outputs.size(),
                                   spends);
    return Narrow(total);
}
} // namespace

TransactionCosts AuthenticatedTransactionCostsResolved(
    const Transaction &tx, const TxProfile &profile,
    const std::vector<Coin> &resolved_spends, uint64_t height, uint64_t mtp,
    VmCostUnits invocation, const BlockCostProfile &p,
    const uint64_t *precomputed_wire_bytes) {
    Profile(p);
    const OuterSchedule schedule{&p, 1, 0, 0, p.resolve_byte, 0,
                                 Int(256) * p.asset_comparison, 0};
    const auto result = TransactionLinearCost(
        tx, profile, resolved_spends, height, mtp, invocation, schedule,
        precomputed_wire_bytes);
    return {result, result};
}

uint64_t P05TransactionLinearCost(
    const Transaction &tx, const TxProfile &profile,
    const std::vector<Coin> &resolved_spends, P05InvocationCost invocation,
    const uint64_t *precomputed_wire_bytes) {
    const OuterSchedule schedule{/*development=*/nullptr,
                                 /*wire_byte=*/2,
                                 /*invocation_setup=*/6,
                                 /*coin_read=*/64,
                                 /*resolved_byte=*/1,
                                 /*state_key_read=*/64,
                                 /*path_match=*/2,
                                 /*mint_lookup=*/2};
    // All created-coin metadata has fixed width. Prices depend on output
    // shape, not on a hypothetical block height or median time.
    return TransactionLinearCost(tx, profile, resolved_spends, 0, 0,
                                 invocation.script_and_bridge, schedule,
                                 precomputed_wire_bytes);
}

P05PricedTransaction PriceP05Transaction(
    const Transaction &tx, const TxProfile &profile, const ChainId &chain_id,
    const std::vector<Coin> &resolved_spends, const VmProfile &vm_profile,
    const VmCostProfile &preparation_cost) {
    std::string error;
    std::vector<uint8_t> wire;
    if (!EncodeTransaction(tx, profile, wire, error)) {
        throw std::invalid_argument(error);
    }
    const uint64_t bytes = wire.size();
    VmCostUnits invocation_cost = 0;
    if (tx.inputs.front().flags != 2) {
        ResolvedCoins resolved(tx.inputs.size());
        size_t next_spend = 0;
        for (size_t i = 0; i < tx.inputs.size(); ++i) {
            const Input &input = tx.inputs[i];
            if (input.flags != 1) continue;
            Require(next_spend < resolved_spends.size(), "cost unresolved coin");
            const Coin &coin = resolved_spends[next_spend++];
            Require(coin.outpoint == Outpoint{input.prev_txid, input.prev_index},
                    "cost resolved outpoint mismatch");
            if (coin.output.legacy_script) {
                throw std::domain_error("P05 legacy bridge charge is unavailable");
            }
            Require(!coin.output.IsBurn(), "cost resolved burn output");
            resolved[i] = coin.output;
        }
        Require(next_spend == resolved_spends.size(), "cost extra resolved coin");

        PreparedVmTransaction prepared;
        const auto status = prepared.PrepareChecked(tx, profile, chain_id, resolved,
                                                    preparation_cost, error);
        if (status == SigningPreparationStatus::InvalidWitness) {
            throw std::invalid_argument(error);
        }
        if (status != SigningPreparationStatus::Ready) {
            throw std::runtime_error(error);
        }
        for (size_t i = 0; i < tx.inputs.size(); ++i) {
            for (size_t j = 0; j < tx.inputs[i].witnesses.size(); ++j) {
                const auto estimate =
                    EstimateApprovedVmStaticCost(prepared, vm_profile, i, j, error);
                if (!estimate) throw std::invalid_argument(error);
                Require(*estimate <= ~VmCostUnits{0} - invocation_cost,
                        "transaction invocation cost width");
                invocation_cost += *estimate;
            }
        }
    }
    const uint64_t linear = P05TransactionLinearCost(
        tx, profile, resolved_spends, {invocation_cost}, &bytes);
    return {bytes, {linear, linear}};
}

TransactionCosts AuthenticatedTransactionCosts(
    const Transaction &tx, const TxProfile &profile,
    const DevelopmentUtxoView &view, uint64_t height, uint64_t mtp,
    VmCostUnits invocation, const BlockCostProfile &p) {
    std::vector<Coin> resolved;
    for (const auto &input : tx.inputs) {
        if (input.flags != 1) continue;
        const auto found = view.find(Outpoint{input.prev_txid, input.prev_index});
        Require(found != view.end(), "cost unresolved coin");
        resolved.push_back(found->second);
    }
    return AuthenticatedTransactionCostsResolved(tx, profile, resolved, height,
                                                 mtp, invocation, p);
}
MonetaryInteger AuthenticatedEnvelopeCost(uint64_t frames, uint32_t count,
                                          const BlockCostProfile &p) {
    Profile(p);
    Require(count > 0, "empty block cost");
    Int cost = Int(134) + 4 + frames;
    // Block-wide ordered TxID uniqueness lookup, independent of live outputs.
    cost += (Int(count) * count + count) * p.asset_comparison;
    // Ordered transaction-tree: n leaves, n-1 interior nodes, count wrapper.
    cost += (Int(2) * count - 1) * HashCost(65, p) + HashCost(37, p);
    // StateRoot plus header body/work/block-ID domains.
    cost +=
        HashCost(130, p) + HashCost(116, p) + HashCost(50, p) + HashCost(64, p);
    Require(cost < (Int(1) << 128), "envelope cost width");
    return cost;
}

MonetaryInteger P05EnvelopeCost(uint64_t frame_prefix_bytes, uint32_t count) {
    Require(count > 0, "empty block cost");
    // Includes the header/count, transaction tree, and the three header
    // hashes plus StateRoot. Transaction bytes are charged in L(tx).
    return Int(286) + 2 * Int(frame_prefix_bytes) + 7 * Int(count);
}

P05BlockCosts ComputeP05BlockCosts(
    std::span<const P05PricedTransaction> transactions,
    const MonetaryProfile &profile) {
    Require(!transactions.empty(), "empty block cost");
    Require(transactions.size() <= std::numeric_limits<uint32_t>::max(),
            "block transaction count width");
    uint64_t frames = 0;
    Int account = 0;
    Int enforce = 0;
    uint64_t coinbase_enforce = 0;
    for (size_t i = 0; i < transactions.size(); ++i) {
        const auto &tx = transactions[i];
        Require(tx.serialized_bytes != 0, "empty transaction cost");
        const auto &linear = tx.linear_costs;
        Require(linear.enforce_linear >= linear.account_linear,
                "transaction enforcement below accounting");
        const uint64_t tx_account =
            TransactionEffectiveCost(linear.account_linear, profile);
        const uint64_t tx_enforce = linear.enforce_linear == linear.account_linear
            ? tx_account : TransactionEffectiveCost(linear.enforce_linear, profile);
        if (i == 0) coinbase_enforce = tx_enforce;
        frames += CompactSizeWidth(tx.serialized_bytes);
        account += tx_account;
        enforce += tx_enforce;
    }
    const Int envelope =
        P05EnvelopeCost(frames, static_cast<uint32_t>(transactions.size()));
    account += envelope;
    enforce += envelope;
    Require(enforce <= std::numeric_limits<uint64_t>::max(), "block cost width");
    const Int own = coinbase_enforce + P05EnvelopeCost(
        CompactSizeWidth(transactions.front().serialized_bytes), 1);
    return {frames, account.convert_to<uint64_t>(), enforce.convert_to<uint64_t>(),
            own.convert_to<uint64_t>()};
}
} // namespace lotus::v2
