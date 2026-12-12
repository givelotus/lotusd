// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include <wallet/rpc/native_psbt.h>

#include <map>

#include <interfaces/chain.h>
#include <key_io.h>
#include <outputtype.h>
#include <lotus_v2/address.h>
#include <lotus_v2/multisig.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/spend.h>
#include <util/result.h>
#include <key.h>
#include <random.h>
#include <rpc/native_psbt.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <support/cleanse.h>
#include <util/moneystr.h>
#include <validation.h>
#include <wallet/rpc/util.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <array>
#include <set>

#include <univalue.h>

/**
 * Sign every slot of `psbt` this wallet holds the key of. Returns how many
 * it signed. Throws JSONRPCError when the wallet is locked, has no key store
 * or the signer refuses.
 */
static size_t SignNativePsbtWithWallet(const CWallet &wallet,
                                       lotus::v2::NativePsbt &psbt,
                                       const lotus::v2::NativePsbtContext &context) {
    using namespace lotus::v2;
    EnsureWalletIsUnlocked(&wallet);
    LOCK(wallet.cs_wallet);
    auto manager = wallet.GetLegacyScriptPubKeyMan();
    if (!manager) {
        throw JSONRPCError(RPC_WALLET_ERROR,
                           "native PSBT key lookup currently requires a "
                           "legacy key-store wallet");
    }
    NativePsbtKeyLookup keys = [manager](std::span<const uint8_t> xonly,
                                         std::array<uint8_t, 32> &secret) {
        // Try both SEC parities. The x-only policy and BIP340 helper
        // verify the key relation and apply scalar normalization.
        for (uint8_t parity : {2, 3}) {
            std::vector<uint8_t> encoded{parity};
            encoded.insert(encoded.end(), xonly.begin(), xonly.end());
            const CPubKey public_key(encoded);
            CKey key;
            if (manager->GetKey(public_key.GetID(), key)) {
                std::copy(key.begin(), key.end(), secret.begin());
                return true;
            }
        }
        return false;
    };
    std::array<uint8_t, 32> aux;
    GetStrongRandBytes(aux);
    size_t slots = 0;
    std::string error;
    if (!SignNativePsbt(psbt, context, keys, aux, slots, error)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    }
    return slots;
}

UniValue WalletProcessNativePsbtRPC(const JSONRPCRequest &request,
                                    const CWallet &wallet) {
    using namespace lotus::v2;
    auto psbt = rpc::DecodeNativePsbtBase64(request.params[0].get_str());
    // Wallet RPC requests carry WalletContext rather than NodeContext.
    // Resolve the wallet's in-process chain before using node validation.
    auto *node = wallet.chain().context();
    if (!node) {
        throw JSONRPCError(RPC_WALLET_ERROR,
                           "native PSBT requires an in-process node chain");
    }
    JSONRPCRequest node_request = request;
    node_request.context = node;
    auto context = rpc::NativePsbtNodeContext(node_request);
    const bool sign =
        request.params[1].isNull() || request.params[1].get_bool();
    const bool finalize =
        request.params[4].isNull() || request.params[4].get_bool();
    std::string error;
    if (!UpdateNativePsbt(psbt, context, error)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error);
    }
    if (!request.params[2].isNull()) {
        const std::string scope = request.params[2].get_str();
        uint8_t mode;
        if (scope == "DEFAULT")
            mode = 0;
        else if (scope == "OWN_INPUT_ALL_OUTPUTS")
            mode = 1;
        else if (scope == "OWN_INPUT_PAIRED_OUTPUT")
            mode = 2;
        else
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "native PSBT sighashtype must be DEFAULT, "
                "OWN_INPUT_ALL_OUTPUTS or OWN_INPUT_PAIRED_OUTPUT");
        NativePsbtData data;
        if (!psbt.Inspect(data, error))
            throw JSONRPCError(RPC_DESERIALIZATION_ERROR, error);
        for (const auto &input : data.inputs) {
            for (const auto &[slot, signing] : input.requests) {
                (void)slot;
                if (signing.mode != mode) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER,
                                       "native PSBT request scope differs from "
                                       "explicit authorization");
                }
            }
        }
        context.allow_partial_modes = mode != 0;
    }

    size_t slots = 0;
    if (!sign && request.params[2].isNull()) context.allow_partial_modes = true;
    if (sign) {
        slots = SignNativePsbtWithWallet(wallet, psbt, context);
    }
    Transaction extracted;
    // Check completeness even when cleanup/final marker insertion is not
    // requested, matching the existing walletprocesspsbt contract.
    auto checked = psbt;
    const bool complete =
        FinalizeNativePsbt(checked, context, extracted, error) &&
        rpc::ValidateNativePsbtNode(node_request, extracted, error);
    if (complete && finalize) psbt = std::move(checked);
    UniValue result(UniValue::VOBJ);
    result.pushKV("psbt", rpc::EncodeNativePsbtBase64(psbt));
    result.pushKV("complete", complete);
    result.pushKV("signed_slots", slots);
    if (!complete) result.pushKV("error", error);
    return result;
}

namespace {
using namespace lotus::v2;

Output NativePaymentOutput(const NativeDestination &destination, uint64_t value) {
    Output output;
    output.value = value;
    output.branches = {NativeDestinationRoot(destination)};
    output.paths = {{0}};
    return output;
}

// The funding policies supported here are an owned, plain XPI type-1 keyhash
// coin and a plain XPI coin of a multisig address the wallet has added.
// Other scripts, tokens, covenant state and other watch-only coins remain
// excluded rather than using the legacy signer or guessing a witness.
struct FundingCoin {
    lotus::v2::Coin coin;
    PsbtBytes program;
    //! The witness arguments before signing: empty where a signature goes.
    PsbtArguments arguments;
    //! The same with every signature at its final size, for the fee.
    PsbtArguments signed_shape;
    //! The keys asked to sign, each with the slot of its request.
    std::vector<std::pair<PsbtSlot, PsbtBytes>> signers;
    //! Created by a transaction of this wallet that is in the mempool.
    bool unconfirmed{false};
};

// The fee the node will ask of the transaction once signed. `indexed` is the
// part of it that follows the subsidy index, absent on a chain with fixed
// floors.
struct RequiredFee {
    uint64_t fee{0};
    std::optional<Amount> indexed;
};

RequiredFee SignedFee(const CWallet &wallet, Transaction tx,
                      const std::vector<FundingCoin> &selected,
                      const NativePsbtContext &context) {
    for (size_t i = 0; i < selected.size(); ++i) {
        tx.inputs[i].witnesses.front().arguments = selected[i].signed_shape;
    }
    PsbtBytes wire;
    std::string error;
    if (!EncodeTransaction(tx, context.profile.transaction, wire, error)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    }
    if (!context.indexed_fee) {
        throw JSONRPCError(RPC_WALLET_ERROR,
                           "the node cannot price the native fee");
    }
    RequiredFee required{0, std::nullopt};
    {
        // Price by cost at the rate the node publishes, which mempool
        // admission accepts. This is the only fee rule on such a network.
        __uint128_t indexed = 0;
        if (!NativePsbtIndexedFeeToPay(tx, context, indexed, error)) {
            throw JSONRPCError(RPC_WALLET_ERROR, error);
        }
        if (indexed > static_cast<uint64_t>(MAX_MONEY / SATOSHI)) {
            throw JSONRPCError(RPC_WALLET_ERROR,
                               "the node cannot price the native fee");
        }
        required.indexed = int64_t(indexed) * SATOSHI;
        required.fee = uint64_t(indexed);
    }
    return required;
}
// A funded, unsigned native payment.
struct FundedNativePayment {
    NativePsbt psbt;
    NativePsbtContext context;
    uint64_t fee{0};
    //! Index of the change output, or -1.
    int change_position{-1};
    //! What each recipient receives, in request order, after any fee taken
    //! from it.
    std::vector<uint64_t> recipient_atoms;
};

/**
 * The one builder of the wallet's version 7 payments: pay each address its
 * amount from confirmed native key-hash coins this wallet owns, at the fee
 * the node asks of the signed transaction, with native change. `subtract`
 * holds the indices of the payments the fee is taken from. Signs nothing and
 * reserves nothing. Throws JSONRPCError.
 *
 * With `from`, a multisig address the wallet has added (addmultisigaddress),
 * it spends the coins of that address instead and returns the change to it.
 * Each input then asks every key of the script; the fee is that of the
 * witness with the m signatures the script requires, whichever keys sign.
 *
 * With `spend_own_unconfirmed`, when the confirmed coins do not cover the
 * payment it also spends outputs of this wallet's own transactions that are
 * in the mempool: change of a payment it just made. The mempool accepts a
 * transaction that spends an output of one it holds, so a wallet that has
 * sent need not wait for a block to send again. The returned context then
 * resolves those coins too, for the signer; nobody else can check them
 * against the chain, so a PSBT handed out for others to sign never has them.
 */
FundedNativePayment
FundNativePayment(const JSONRPCRequest &request, CWallet &wallet,
                  const std::vector<std::pair<std::string, Amount>> &payments,
                  const std::set<size_t> &subtract,
                  bool spend_own_unconfirmed,
                  const std::optional<std::string> &from = std::nullopt) {
    auto *node = wallet.chain().context();
    if (!node) {
        throw JSONRPCError(RPC_WALLET_ERROR,
                           "native funding requires an in-process node chain");
    }
    if (payments.empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           "native outputs must be a nonempty array");
    }

    wallet.BlockUntilSyncedToCurrentChain();
    JSONRPCRequest node_request = request;
    node_request.context = node;
    // Take the node's authenticated confirmed UTXO snapshot before acquiring
    // cs_wallet. The PSBT signer/finalizer reauthenticate on use; a stale
    // review can never be silently re-funded or spend a different input.
    auto context = rpc::NativePsbtNodeContext(node_request);
    LOCK(wallet.cs_wallet);
    auto *manager = wallet.GetLegacyScriptPubKeyMan();
    if (!manager || wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        throw JSONRPCError(RPC_WALLET_ERROR,
                           "native funding requires a legacy key-store wallet with private keys");
    }

    using namespace lotus::v2;
    Transaction tx;
    uint64_t total = 0;
    const uint64_t max_money = MAX_MONEY / SATOSHI;
    const uint64_t dust = context.profile.dust_limit;
    std::set<lotus::v2::Hash> destinations;
    for (const auto &[address, amount] : payments) {
        const auto dest = DecodeDestination(address, wallet.GetChainParams());
        const auto *native = std::get_if<NativeDestination>(&dest);
        if (!native) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                               "native funding requires a native address on this network");
        }
        const auto atoms = static_cast<uint64_t>(amount / SATOSHI);
        if (amount <= Amount::zero() || atoms < dust ||
            atoms > max_money - total) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                               "native output amount below dust or outside money range");
        }
        if (!destinations.insert(NativeDestinationRoot(*native)).second) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                               "duplicate native output policy");
        }
        tx.outputs.push_back(NativePaymentOutput(*native, atoms));
        total += atoms;
    }
    if (tx.outputs.size() >= context.profile.transaction.max_outputs) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "too many native outputs");
    }

    for (const size_t index : subtract) {
        if (index >= tx.outputs.size()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                               "invalid subtractFeeFromOutputs index");
        }
    }
    const auto recipients = tx.outputs;

    // The multisig address the payment is funded from, if one is named.
    struct MultisigSource {
        NativeDestination address;
        PsbtBytes program;
        MultisigPolicy policy;
    };
    std::optional<MultisigSource> source;
    if (from) {
        const auto dest = DecodeDestination(*from, wallet.GetChainParams());
        if (const auto *native = std::get_if<NativeDestination>(&dest)) {
            const auto root = NativeDestinationRoot(*native);
            uint256 branch;
            std::copy(root.begin(), root.end(), branch.begin());
            if (const auto script = manager->GetScriptForV2Branch(branch)) {
                PsbtBytes program(script->begin(), script->end());
                if (auto policy = ParseMultisigProgram(program)) {
                    source = MultisigSource{*native, std::move(program),
                                            std::move(*policy)};
                }
            }
        }
        if (!source) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                               *from + " is not a multisig address of this "
                                       "wallet (see addmultisigaddress)");
        }
    }

    CCoinControl coin_control;
    coin_control.m_min_depth = spend_own_unconfirmed ? 0 : 1;
    std::vector<COutput> coins;
    AvailableCoins(wallet, coins, &coin_control);
    // Native ownership is recorded separately from legacy solvability. Only
    // select safe coins whose complete policy is authenticated and for which
    // the ordinary in-wallet native PSBT signer has the key, or the coins of
    // the multisig address named. An unconfirmed
    // coin is safe when this wallet made the transaction that creates it,
    // from coins of its own, and the mempool holds it.
    std::vector<FundingCoin> candidates;
    for (const auto &available : coins) {
        if (!available.fSafe || available.nDepth < 0) continue;
        const auto &out = available.tx->tx->vout[available.i];
        if (out.IsLegacy() || out.nFlags != 0 || out.vBranches.size() != 1 ||
            out.vPaths != std::vector<std::vector<uint8_t>>{{0}}) continue;
        NativeDestination policy;
        FundingCoin candidate;
        if (source) {
            if (out.vBranches.front() != NativeDestinationRoot(source->address))
                continue;
            policy = source->address;
            candidate.program = source->program;
            candidate.arguments = PsbtArguments(1 + source->policy.required);
            candidate.signed_shape =
                MultisigArgumentShape(source->policy, 64);
            for (size_t k = 0; k < source->policy.keys.size(); ++k) {
                const auto &key = source->policy.keys[k];
                candidate.signers.emplace_back(
                    PsbtSlot{0, uint16_t(k)},
                    PsbtBytes(key.begin(), key.end()));
            }
        } else {
            if (wallet.IsMine(out) != ISMINE_SPENDABLE) continue;
            uint256 branch;
            std::copy(out.vBranches.front().begin(),
                      out.vBranches.front().end(), branch.begin());
            const auto script = manager->GetScriptForV2Branch(branch);
            CTxDestination owner;
            if (!script || !ExtractDestination(*script, owner)) continue;
            const auto *keyhash = std::get_if<PKHash>(&owner);
            CPubKey pubkey;
            if (!keyhash || !manager->HaveKey(ToKeyID(*keyhash)) ||
                !manager->GetPubKey(ToKeyID(*keyhash), pubkey) ||
                !pubkey.IsFullyValid() || !pubkey.IsCompressed()) continue;
            policy = NativeKeyHashDestination(pubkey);
            const PsbtBytes public_key(pubkey.begin() + 1, pubkey.end());
            candidate.program = KeyHashProgram(NativeKeyHash(
                std::span<const uint8_t, 32>(public_key.data(), 32)));
            candidate.arguments = {{}, public_key};
            candidate.signed_shape = {PsbtBytes(64), public_key};
            candidate.signers.emplace_back(PsbtSlot{0, 0}, public_key);
        }
        Outpoint point;
        const auto txid = available.tx->GetId();
        std::copy(txid.begin(), txid.end(), point.tx_id.begin());
        point.index = available.i;
        if (available.nDepth == 0) {
            // Not in the chain's coin tree yet: the coin is the output of
            // the wallet's own transaction, created by the next block at the
            // earliest.
            candidate.unconfirmed = true;
            candidate.coin.outpoint = point;
            candidate.coin.output = out.ToV2Output();
            candidate.coin.creation_height = context.profile.candidate_height;
            candidate.coin.creation_parent_mtp = context.profile.parent_mtp;
        } else {
            std::string error;
            const auto read = context.lookup(point, candidate.coin, error);
            if (read == CoinReadResult::Missing) continue;
            if (read != CoinReadResult::Found) {
                throw JSONRPCError(
                    RPC_WALLET_ERROR,
                    "unable to authenticate native funding coin");
            }
        }
        const auto &coin = candidate.coin;
        if (coin.outpoint != point || coin.output != out.ToV2Output() ||
            coin.output != NativePaymentOutput(policy, coin.output.value)) continue;
        candidates.push_back(std::move(candidate));
    }
    // Confirmed coins first. Among equals, largest first bounds input
    // count/fees. Ties use stable outpoint order.
    std::sort(candidates.begin(), candidates.end(), [](const auto &a, const auto &b) {
        if (a.unconfirmed != b.unconfirmed) {
            return !a.unconfirmed;
        }
        if (a.coin.output.value != b.coin.output.value) {
            return a.coin.output.value > b.coin.output.value;
        }
        return OutpointLess{}(a.coin.outpoint, b.coin.outpoint);
    });

    std::vector<FundingCoin> selected;
    uint64_t input_total = 0, fee = 0;
    std::optional<Amount> indexed_fee;
    bool funded = false, change = false;
    for (const auto &candidate : candidates) {
        if (selected.size() >= context.profile.transaction.max_inputs ||
            candidate.coin.output.value > max_money - input_total) break;
        input_total += candidate.coin.output.value;
        selected.push_back(candidate);
        Input input;
        input.flags = 1;
        input.sequence = 0xffffffff;
        input.prev_txid = candidate.coin.outpoint.tx_id;
        input.prev_index = candidate.coin.outpoint.index;
        input.witnesses = {{candidate.program, {}, {}}};
        tx.inputs.push_back(std::move(input));
        if (input_total < total) continue;

        // Native change, to a key hash or to the multisig address, has
        // exactly the same serialized size as the placeholder simple
        // recipient policy. Generate the real internal change destination
        // only after the selection has succeeded.
        tx.outputs = recipients;
        const auto no_change = SignedFee(wallet, tx, selected, context);
        const auto no_change_fee = no_change.fee;
        tx.outputs.push_back(recipients.front());
        const auto with_change = SignedFee(wallet, tx, selected, context);
        const auto change_fee = with_change.fee;
        const auto excess = input_total - total;
        const auto required = subtract.empty() ? change_fee : 0;
        if (excess >= required && excess - required >= dust) {
            change = true;
            fee = change_fee;
            indexed_fee = with_change.indexed;
            tx.outputs.back().value = excess - required;
        } else if (subtract.empty() && excess >= no_change_fee) {
            // No dust change; report the actual fee including the remainder.
            tx.outputs = recipients;
            fee = excess;
            indexed_fee = no_change.indexed;
        } else if (!subtract.empty() && excess == 0) {
            tx.outputs = recipients;
            fee = no_change_fee;
            indexed_fee = no_change.indexed;
        } else {
            continue;
        }
        funded = true;
        break;
    }
    if (!funded) {
        if (selected.size() == context.profile.transaction.max_inputs &&
            selected.size() < candidates.size()) {
            uint64_t covered = std::min(input_total, total);
            for (size_t i = selected.size(); i < candidates.size() &&
                                             covered < total; ++i) {
                covered += std::min(candidates[i].coin.output.value,
                                    total - covered);
            }
            if (covered == total) {
                // Quote the amount delivered by one output, after the fee and
                // without change, using the same coins and pricing as funding.
                tx.outputs.assign(1, recipients.front());
                tx.outputs.front().value = input_total;
                const auto fee_for_one =
                    SignedFee(wallet, tx, selected, context).fee;
                const auto maximum = input_total >= fee_for_one + dust
                                         ? input_total - fee_for_one
                                         : 0;
                throw JSONRPCError(
                    RPC_WALLET_INSUFFICIENT_FUNDS,
                    strprintf("This payment needs more than %u coins. The "
                              "most you can send in one payment now is %s %s. "
                              "Send less or combine coins first.",
                              context.profile.transaction.max_inputs,
                              FormatMoney(int64_t(maximum) * SATOSHI),
                              Currency::getTicker()));
            }
        }
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS,
                           spend_own_unconfirmed
                               ? "insufficient native spendable funds"
                               : "insufficient confirmed native spendable "
                                 "funds");
    }
    // The signer resolves each input through the context: let it find the
    // wallet's own unconfirmed coins this payment spends.
    {
        std::map<Outpoint, lotus::v2::Coin, OutpointLess> own;
        for (const FundingCoin &coin : selected) {
            if (coin.unconfirmed) {
                own.emplace(coin.coin.outpoint, coin.coin);
            }
        }
        if (!own.empty()) {
            context.lookup = [confirmed = context.lookup, own = std::move(own)](
                                 const Outpoint &outpoint,
                                 lotus::v2::Coin &coin, std::string &error) {
                const auto found = own.find(outpoint);
                if (found == own.end()) {
                    return confirmed(outpoint, coin, error);
                }
                coin = found->second;
                return CoinReadResult::Found;
            };
        }
    }
    // The wallet's fixed maximum cannot follow an indexed fee, so there the
    // cap is the same multiple of the required fee that broadcast applies.
    const std::optional<Amount> max_fee = MaxAdmissionFee(
        MempoolAdmissionLimits{wallet.m_default_max_tx_fee,
                               DEFAULT_MAX_INDEXED_FEE_MULTIPLE},
        indexed_fee);
    if (max_fee && fee > static_cast<uint64_t>(*max_fee / SATOSHI)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "native fee exceeds wallet maximum");
    }

    if (!subtract.empty()) {
        uint64_t remainder = fee % subtract.size();
        for (const auto i : subtract) {
            const auto deduction = fee / subtract.size() +
                                   (remainder ? 1 : 0);
            if (remainder) --remainder;
            if (tx.outputs[i].value < deduction ||
                tx.outputs[i].value - deduction < dust) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "native recipient amount below dust after fee deduction");
            }
            tx.outputs[i].value -= deduction;
        }
    }
    if (change && source) {
        tx.outputs.back() =
            NativePaymentOutput(source->address, tx.outputs.back().value);
    } else if (change) {
        const auto legacy = wallet.GetNewChangeDestination(OutputType::LEGACY);
        if (!legacy) {
            throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT,
                               util::ErrorString(legacy).original);
        }
        const auto *keyhash = std::get_if<PKHash>(&*legacy);
        CPubKey pubkey;
        if (!keyhash || !manager->GetPubKey(ToKeyID(*keyhash), pubkey) ||
            !pubkey.IsFullyValid() || !pubkey.IsCompressed()) {
            throw JSONRPCError(RPC_WALLET_ERROR,
                               "native change requires a known compressed public key");
        }
        tx.outputs.back() = NativePaymentOutput(
            NativeKeyHashDestination(pubkey), tx.outputs.back().value);
    }

    NativePsbt psbt;
    std::string error;
    if (!CreateNativePsbt(tx, context.chain_id, psbt, error)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    }
    for (size_t i = 0; i < selected.size(); ++i) {
        psbt.inputs[i][NativePsbtKey(2, EncodePsbtWitness(0))] =
            EncodePsbtArguments(selected[i].arguments);
        for (const auto &[slot, pubkey] : selected[i].signers) {
            PsbtBytes signing{0, 0}; // native scheme, FULL mode only
            signing.insert(signing.end(), pubkey.begin(), pubkey.end());
            psbt.inputs[i][NativePsbtKey(3, EncodePsbtSlot(slot))] =
                std::move(signing);
        }
    }
    NativePsbtReview review;
    if (!UpdateNativePsbt(psbt, context, error) ||
        !ReviewNativePsbt(psbt, context, review, error) ||
        review.native_fee != fee) {
        throw JSONRPCError(RPC_WALLET_ERROR,
                           error.empty() ? "native funding review mismatch" : error);
    }
    FundedNativePayment result;
    result.psbt = std::move(psbt);
    result.context = context;
    result.fee = fee;
    result.change_position = change ? int(tx.outputs.size() - 1) : -1;
    for (size_t i = 0; i < recipients.size(); ++i) {
        result.recipient_atoms.push_back(tx.outputs[i].value);
    }
    return result;
}
} // namespace

UniValue WalletCreateFundedNativePsbtRPC(const JSONRPCRequest &request,
                                         CWallet &wallet) {
    if (!request.params[0].isArray() || request.params[0].empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           "native outputs must be a nonempty array");
    }
    std::vector<std::pair<std::string, Amount>> payments;
    for (const auto &entry : request.params[0].get_array().getValues()) {
        if (!entry.isObject() || entry.size() != 1) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                               "each native output must contain one address and amount");
        }
        const auto &address = entry.getKeys().front();
        payments.emplace_back(address, AmountFromValue(entry[address]));
    }
    std::set<size_t> subtract;
    if (!request.params[1].isNull()) {
        for (const auto &entry : request.params[1].get_array().getValues()) {
            const auto index = entry.getInt<int64_t>();
            if (index < 0 || !subtract.insert(size_t(index)).second) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "invalid subtractFeeFromOutputs index");
            }
        }
    }
    const FundedNativePayment funded = FundNativePayment(
        request, wallet, payments, subtract, /*spend_own_unconfirmed=*/false,
        request.params[2].isNull()
            ? std::nullopt
            : std::make_optional(request.params[2].get_str()));
    UniValue result(UniValue::VOBJ);
    result.pushKV("psbt", rpc::EncodeNativePsbtBase64(funded.psbt));
    result.pushKV("fee", int64_t(funded.fee) * SATOSHI);
    result.pushKV("changepos", funded.change_position);
    UniValue recipient_amounts(UniValue::VARR);
    for (const uint64_t atoms : funded.recipient_atoms) {
        recipient_amounts.push_back(UniValue(int64_t(atoms) * SATOSHI));
    }
    result.pushKV("recipient_amounts", std::move(recipient_amounts));
    return result;
}

CTransactionRef
SendNativePayment(const JSONRPCRequest &request, CWallet &wallet,
                  const std::vector<std::pair<std::string, Amount>> &payments,
                  const std::set<size_t> &subtract, mapValue_t map_value) {
    using namespace lotus::v2;
    // A version 7 output is a native output. An address of the inherited
    // form names a script that no version 7 transaction can carry.
    for (const auto &[address, amount] : payments) {
        const CTxDestination dest =
            DecodeDestination(address, wallet.GetChainParams());
        if (!IsValidDestination(dest)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                               "Invalid address: " + address);
        }
        if (!std::holds_alternative<NativeDestination>(dest)) {
            throw JSONRPCError(
                RPC_INVALID_ADDRESS_OR_KEY,
                address + " is an address of the inherited form. "
                          "Transactions pay native addresses only.");
        }
    }
    FundedNativePayment funded =
        FundNativePayment(request, wallet, payments, subtract,
                          /*spend_own_unconfirmed=*/true);
    SignNativePsbtWithWallet(wallet, funded.psbt, funded.context);
    Transaction signed_tx;
    std::string error;
    if (!FinalizeNativePsbt(funded.psbt, funded.context, signed_tx, error)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    }
    const CTransactionRef tx{
        MakeTransactionRef(CMutableTransaction::FromV2Transaction(signed_tx))};
    const auto committed = WITH_LOCK(
        wallet.cs_wallet,
        return wallet.CommitTransaction(tx, std::move(map_value), {}));
    if (!committed) {
        throw JSONRPCError(RPC_TRANSACTION_REJECTED,
                           util::ErrorString(committed).original);
    }
    return tx;
}
