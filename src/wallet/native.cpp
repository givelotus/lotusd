// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include <wallet/native.h>

#include <coins.h>
#include <key_io.h>
#include <lotus_v2/address.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/node_profile.h>
#include <lotus_v2/signing.h>
#include <lotus_v2/transaction.h>
#include <primitives/block.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>

#include <algorithm>

namespace {
using lotus::v2::XOnlyKey;

bool SameRoot(const lotus::v2::Hash32 &a, const lotus::v2::Hash32 &b) {
    return a == b;
}

XOnlyKey XOnly(const CPubKey &pubkey) {
    XOnlyKey key;
    std::copy(pubkey.begin() + 1, pubkey.begin() + 33, key.begin());
    return key;
}

bool IsPlainNativePolicy(const CTxOut &out) {
    return !out.IsLegacy() && out.nFlags == 0 && out.tokenId.IsNull() &&
           out.stateRoot.IsNull() && out.vBranches.size() == 1 &&
           out.vPaths == std::vector<std::vector<uint8_t>>{{0}};
}

// The witness program and signer order of `info`, for one input.
struct NativeTemplate {
    std::vector<uint8_t> script;
    std::vector<lotus::v2::Hash32> siblings;
    // signers[position] signs argument slots[position].
    std::vector<XOnlyKey> signers;
    std::vector<size_t> slots;
    size_t argument_count{};
    // Non-signature arguments (keyhash: the x-only key at index 1).
    std::map<size_t, std::vector<uint8_t>> fixed;
};

bool TemplateFor(const NativeSpendInfo &info,
                 const std::optional<std::vector<XOnlyKey>> &requested,
                 NativeTemplate &out, std::string &error) {
    if (info.key) {
        out.script = lotus::v2::KeyHashProgram(lotus::v2::NativeKeyHash(
            std::span<const uint8_t, 32>(info.key->data(), 32)));
        out.siblings.clear();
        out.signers = {*info.key};
        out.slots = {0};
        out.argument_count = 2;
        out.fixed = {
            {1, std::vector<uint8_t>(info.key->begin(), info.key->end())}};
        return true;
    }
    if (!info.multisig) {
        error = "unsupported native policy";
        return false;
    }
    const auto &policy = *info.multisig;
    std::vector<XOnlyKey> signers;
    if (requested) {
        std::vector<XOnlyKey> wanted = *requested;
        std::sort(wanted.begin(), wanted.end());
        for (const auto &key : wanted) {
            if (std::binary_search(policy.keys.begin(), policy.keys.end(),
                                   key) &&
                std::find(signers.begin(), signers.end(), key) ==
                    signers.end() &&
                signers.size() < policy.threshold) {
                signers.push_back(key);
            }
        }
        if (signers.size() != policy.threshold) {
            error = strprintf("native multisig input needs %u requested "
                              "signers from its policy; %u given",
                              policy.threshold, signers.size());
            return false;
        }
    } else if (info.held.size() >= policy.threshold) {
        // A leaf of keys the wallet holds, so that it can sign alone.
        signers.assign(info.held.begin(),
                       info.held.begin() + policy.threshold);
    } else {
        signers = lotus::v2::DefaultMultisigSigners(policy);
    }
    lotus::v2::MultisigSpend spend;
    if (!lotus::v2::MultisigSpendFor(policy, signers, spend, error)) {
        return false;
    }
    out.script = std::move(spend.script);
    out.siblings = std::move(spend.siblings);
    out.signers = spend.signers;
    out.slots.clear();
    for (size_t i = 0; i < spend.signers.size(); ++i) {
        out.slots.push_back(
            lotus::v2::MultisigArgumentIndex(spend.signers.size(), i));
    }
    out.argument_count = spend.signers.size();
    out.fixed.clear();
    return true;
}

// Recover the template already committed by `in` for policy `info`: the
// wallet only signs a witness it reconstructs itself.
bool ExistingTemplate(const NativeSpendInfo &info, const CTxIn &in,
                      NativeTemplate &out, std::string &error) {
    if (in.nFlags != 1 || in.nPathIndex != 0 || in.vWitnesses.size() != 1) {
        error = "native input does not select the policy's only path";
        return false;
    }
    const auto &witness = in.vWitnesses[0];
    if (info.key) {
        if (!TemplateFor(info, std::nullopt, out, error)) return false;
        if (witness.script != out.script || !witness.siblings.empty()) {
            error = "native input script is not this wallet's keyhash program";
            return false;
        }
        return true;
    }
    if (!info.multisig) {
        error = "unsupported native policy";
        return false;
    }
    const auto signers = lotus::v2::ParseMultisigLeafScript(witness.script);
    if (!signers || signers->size() != info.multisig->threshold) {
        error = "native input script is not a leaf of this multisig policy";
        return false;
    }
    if (!TemplateFor(info, *signers, out, error)) return false;
    if (out.script != witness.script || out.siblings != witness.siblings) {
        error = "native input leaf or proof differs from this multisig policy";
        return false;
    }
    return true;
}

void ApplyTemplate(const NativeTemplate &tmpl, bool dummy_signatures,
                   CTxIn &in) {
    in.nFlags = 1;
    in.nPathIndex = 0;
    in.scriptSig.clear();
    lotus::v2::BranchWitness witness;
    witness.script = tmpl.script;
    witness.siblings = tmpl.siblings;
    if (dummy_signatures) {
        witness.arguments.assign(tmpl.argument_count, {});
        for (size_t slot : tmpl.slots) {
            witness.arguments[slot].assign(64, 0);
        }
        for (const auto &[index, bytes] : tmpl.fixed) {
            witness.arguments[index] = bytes;
        }
    }
    in.vWitnesses = {std::move(witness)};
}
} // namespace

std::optional<NativeSpendInfo> GetNativeSpendInfo(const CWallet &wallet,
                                                  const CTxOut &out) {
    AssertLockHeld(wallet.cs_wallet);
    if (!IsPlainNativePolicy(out)) return std::nullopt;
    NativeSpendInfo info;
    std::copy(out.vBranches[0].begin(), out.vBranches[0].end(),
              info.root.begin());
    const CScript lookup = wallet.GetScriptForOutput(out);
    if (lookup == out.scriptPubKey) return std::nullopt;

    uint8_t threshold;
    std::vector<NativeXOnlyKey> keys;
    if (ParseNativeMultisigLookupScript(lookup, threshold, keys)) {
        lotus::v2::MultisigPolicy policy;
        lotus::v2::Hash root;
        std::string error;
        if (!lotus::v2::MakeMultisigPolicy(threshold, keys, policy, error) ||
            !lotus::v2::MultisigRoot(policy, root, error) ||
            !SameRoot(root, info.root)) {
            return std::nullopt;
        }
        for (const auto &key : policy.keys) {
            for (ScriptPubKeyMan *spk_man : wallet.GetAllScriptPubKeyMans()) {
                if (spk_man->HaveNativeKey(key)) {
                    info.held.push_back(key);
                    break;
                }
            }
        }
        info.multisig = std::move(policy);
        return info;
    }

    CTxDestination owner;
    if (!ExtractDestination(lookup, owner)) return std::nullopt;
    const auto *keyhash = std::get_if<PKHash>(&owner);
    if (!keyhash) return std::nullopt;
    const auto provider = wallet.GetSolvingProvider(lookup);
    CPubKey pubkey;
    if (!provider || !provider->GetPubKey(ToKeyID(*keyhash), pubkey) ||
        !pubkey.IsFullyValid() || !pubkey.IsCompressed()) {
        return std::nullopt;
    }
    // Re-derive the committed root from the key rather than trusting the
    // ownership index.
    if (!SameRoot(NativeDestinationRoot(NativeKeyHashDestination(pubkey)),
                  info.root)) {
        return std::nullopt;
    }
    info.key = XOnly(pubkey);
    return info;
}

bool NativeWalletCanSign(const CWallet &wallet, const NativeSpendInfo &info) {
    const auto held = [&wallet](const XOnlyKey &key) {
        for (ScriptPubKeyMan *spk_man : wallet.GetAllScriptPubKeyMans()) {
            if (spk_man->HaveNativeKey(key)) return true;
        }
        return false;
    };
    if (info.key) return held(*info.key);
    if (!info.multisig) return false;
    size_t count = 0;
    for (const auto &key : info.multisig->keys) {
        count += held(key);
    }
    return count >= info.multisig->threshold;
}

std::optional<CTxOut> NativeOutputForDestination(const CTxDestination &dest,
                                                 Amount value) {
    const auto *native = std::get_if<NativeDestination>(&dest);
    if (!native || value < Amount::zero()) return std::nullopt;
    lotus::v2::Output policy;
    policy.value = uint64_t(value / SATOSHI);
    policy.branches = {NativeDestinationRoot(*native)};
    policy.paths = {{0}};
    return CTxOut::FromV2Output(policy);
}

CTxOut WithNativeValue(const CTxOut &policy, Amount value) {
    auto output = policy.ToV2Output();
    output.value = uint64_t(std::max(value, Amount::zero()) / SATOSHI);
    CTxOut result = CTxOut::FromV2Output(output);
    // Keep a negative intermediate visible to the caller's dust checks.
    if (value < Amount::zero()) result.nValue = value;
    return result;
}

std::optional<CTxDestination>
NativeDestinationForWalletKey(const CWallet &wallet,
                              const CTxDestination &legacy) {
    AssertLockHeld(wallet.cs_wallet);
    const auto *keyhash = std::get_if<PKHash>(&legacy);
    if (!keyhash) return std::nullopt;
    const CScript script = GetScriptForDestination(legacy);
    const auto provider = wallet.GetSolvingProvider(script);
    CPubKey pubkey;
    if (!provider || !provider->GetPubKey(ToKeyID(*keyhash), pubkey) ||
        !pubkey.IsFullyValid() || !pubkey.IsCompressed()) {
        return std::nullopt;
    }
    return CTxDestination{NativeKeyHashDestination(pubkey)};
}

Amount NativeDustLimit() {
    return int64_t(NodeV2MonetaryProfile().dust_limit) * SATOSHI;
}

Amount NativeMinimumFee(size_t wire_bytes) {
    // C14b ByteFee(b) = ceil(MIN_FEE_PER_KB * b / 1000), from the node's own
    // consensus profile so the wallet never undercuts what validation checks.
    const uint64_t per_kb = NodeV2MonetaryProfile().min_fee_per_kb;
    return int64_t((per_kb * wire_bytes + 999) / 1000) * SATOSHI;
}

size_t NativeOutputSize(const CTxOut &out) {
    std::vector<uint8_t> wire;
    std::string error;
    if (!lotus::v2::EncodeOutput(out.ToV2Output(), wire, error)) return 0;
    // Each output is framed by its own length in OutputsRoot only; on the
    // wire it is concatenated without a prefix.
    return wire.size();
}

size_t NativeInputSize(const CTxIn &in) {
    std::vector<uint8_t> wire;
    std::string error;
    if (!lotus::v2::EncodeInputFull(in.ToV2Input(), lotus::v2::DefaultTxProfile,
                                    wire, error)) {
        return 0;
    }
    return wire.size();
}

bool MakeNativeInput(const NativeSpendInfo &info,
                     const std::optional<std::vector<XOnlyKey>> &signers,
                     bool dummy_signatures, CTxIn &in, std::string &error) {
    NativeTemplate tmpl;
    if (!TemplateFor(info, signers, tmpl, error)) return false;
    ApplyTemplate(tmpl, dummy_signatures, in);
    return true;
}

static bool SignWithWallet(const CWallet &wallet, const XOnlyKey &key,
                           const lotus::v2::Hash &message, uint8_t mode,
                           std::vector<uint8_t> &signature) {
    for (ScriptPubKeyMan *spk_man : wallet.GetAllScriptPubKeyMans()) {
        if (spk_man->SignNativeDigest(key, message, mode, signature) ==
            SigningResult::OK) {
            return true;
        }
    }
    return false;
}

bool SignNativeTransaction(const CWallet &wallet, CMutableTransaction &tx,
                           const std::map<COutPoint, Coin> &coins,
                           SigHashType sighash,
                           std::map<int, std::string> &input_errors) {
    AssertLockHeld(wallet.cs_wallet);
    if (tx.nVersion != 7) {
        input_errors[0] = "not a native (version 7) transaction";
        return false;
    }
    const bool mode0 = sighash == SigHashType().withForkId();

    // 1. Fix every wallet-known witness template. The template is part of
    //    TxID, so this precedes the signing context.
    std::vector<std::optional<NativeSpendInfo>> infos(tx.vin.size());
    std::vector<NativeTemplate> templates(tx.vin.size());
    lotus::v2::ResolvedCoins resolved;
    bool coins_complete = true;
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        CTxIn &in = tx.vin[i];
        const auto coin = coins.find(in.prevout);
        if (coin == coins.end() || coin->second.IsSpent()) {
            input_errors[i] = "Input not found or already spent";
            coins_complete = false;
            continue;
        }
        const CTxOut &out = coin->second.GetTxOut();
        resolved.push_back(out.ToV2Output());
        if (out.IsLegacy()) {
            input_errors[i] =
                "Legacy-bridge inputs are not signed by the native wallet";
            continue;
        }
        infos[i] = GetNativeSpendInfo(wallet, out);
        if (!infos[i]) {
            input_errors[i] = "Unable to sign input: unknown native policy";
            continue;
        }
        if (!mode0) {
            input_errors[i] = "Native inputs are signed only in the default "
                              "(ALL|FORKID, native mode 0) scope";
            infos[i].reset();
            continue;
        }
        std::string error;
        const bool placeholder =
            in.vWitnesses.empty() ||
            (in.vWitnesses.size() == 1 && in.vWitnesses[0].script.empty() &&
             in.vWitnesses[0].siblings.empty() &&
             in.vWitnesses[0].arguments.empty());
        if (placeholder) {
            if (!TemplateFor(*infos[i], std::nullopt, templates[i], error)) {
                input_errors[i] = error;
                infos[i].reset();
                continue;
            }
            ApplyTemplate(templates[i], false, in);
        } else if (!ExistingTemplate(*infos[i], in, templates[i], error)) {
            input_errors[i] = error;
            infos[i].reset();
            continue;
        }
    }
    if (!coins_complete) return false;

    lotus::v2::PreparedSigningContext prepared;
    std::string error;
    const lotus::v2::Transaction v2 = tx.ToV2Transaction();
    if (!lotus::v2::PrepareSigningContext(v2, lotus::v2::DefaultTxProfile,
                                          GetActiveV2ChainId(), resolved,
                                          prepared, error)) {
        input_errors[0] = "Native signing context: " + error;
        return false;
    }

    // 2. Fill signature slots. Arguments are outside TxID and the message.
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (!infos[i]) continue;
        const NativeTemplate &tmpl = templates[i];
        auto &arguments = tx.vin[i].vWitnesses[0].arguments;
        if (arguments.empty()) arguments.assign(tmpl.argument_count, {});
        if (arguments.size() != tmpl.argument_count) {
            input_errors[i] = "native input has the wrong argument count";
            continue;
        }
        bool fixed_ok = true;
        for (const auto &[index, bytes] : tmpl.fixed) {
            if (arguments[index].empty()) arguments[index] = bytes;
            fixed_ok &= arguments[index] == bytes;
        }
        if (!fixed_ok) {
            input_errors[i] = "native input argument differs from its policy";
            continue;
        }
        lotus::v2::Hash message;
        if (!lotus::v2::SigningMessage(prepared, i, 0, 0, std::nullopt, message,
                                       error)) {
            input_errors[i] = "Native signing message: " + error;
            continue;
        }
        bool complete = true;
        for (size_t position = 0; position < tmpl.signers.size(); ++position) {
            auto &slot = arguments[tmpl.slots[position]];
            const auto &key = tmpl.signers[position];
            if (!slot.empty() &&
                lotus::v2::VerifyBip340Signature(key, slot, message, false) ==
                    lotus::v2::SignatureStatus::Valid) {
                continue;
            }
            // An empty slot, or a stale signature (one made before the
            // transaction changed): sign it if the wallet holds the key.
            const bool stale = !slot.empty();
            std::vector<uint8_t> signature;
            if (SignWithWallet(wallet, key, message, 0, signature)) {
                slot = std::move(signature);
            } else {
                if (stale) {
                    input_errors[i] = "Native signature does not verify";
                }
                complete = false;
            }
        }
        if (!complete && !input_errors.count(i)) {
            input_errors[i] = "Missing native signature (key not available "
                              "or wallet locked)";
        }
    }
    return input_errors.empty();
}

lotus::v2::NativePsbtSigner WalletNativePsbtSigner(const CWallet &wallet) {
    return [&wallet](std::span<const uint8_t> xonly,
                     const lotus::v2::Hash &message, uint8_t mode,
                     std::vector<uint8_t> &signature) {
        if (xonly.size() != 32) return false;
        XOnlyKey key;
        std::copy(xonly.begin(), xonly.end(), key.begin());
        LOCK(wallet.cs_wallet);
        return SignWithWallet(wallet, key, message, mode, signature);
    };
}

bool AddNativePsbtRequests(const CWallet &wallet, lotus::v2::NativePsbt &psbt,
                           const CMutableTransaction &tx, std::string &error) {
    AssertLockHeld(wallet.cs_wallet);
    if (psbt.inputs.size() != tx.vin.size()) {
        error = "native PSBT input count differs from its transaction";
        return false;
    }
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const auto it = wallet.mapWallet.find(tx.vin[i].prevout.GetTxId());
        if (it == wallet.mapWallet.end() ||
            tx.vin[i].prevout.GetN() >= it->second.tx->vout.size()) {
            continue;
        }
        const CTxOut &out = it->second.tx->vout[tx.vin[i].prevout.GetN()];
        const auto info = GetNativeSpendInfo(wallet, out);
        if (!info) continue;
        NativeTemplate tmpl;
        if (!ExistingTemplate(*info, tx.vin[i], tmpl, error)) return false;
        lotus::v2::PsbtArguments arguments(tmpl.argument_count);
        for (const auto &[index, bytes] : tmpl.fixed) {
            arguments[index] = bytes;
        }
        // Never replace records another participant already wrote: a
        // document's arguments may hold their signatures.
        psbt.inputs[i].emplace(
            lotus::v2::NativePsbtKey(2, lotus::v2::EncodePsbtWitness(0)),
            lotus::v2::EncodePsbtArguments(arguments));
        for (size_t position = 0; position < tmpl.signers.size(); ++position) {
            std::vector<uint8_t> request{0, 0};
            request.insert(request.end(), tmpl.signers[position].begin(),
                           tmpl.signers[position].end());
            psbt.inputs[i].emplace(
                lotus::v2::NativePsbtKey(
                    3, lotus::v2::EncodePsbtSlot(
                           {0, uint16_t(tmpl.slots[position])})),
                std::move(request));
        }
    }
    lotus::v2::NativePsbtData checked;
    return psbt.Inspect(checked, error);
}
