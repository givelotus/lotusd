// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_WALLET_NATIVE_H
#define BITCOIN_WALLET_NATIVE_H

#include <consensus/amount.h>
#include <lotus_v2/multisig.h>
#include <lotus_v2/psbt_signing.h>
#include <primitives/transaction.h>
#include <script/sighashtype.h>
#include <script/standard.h>
#include <wallet/wallet.h>

#include <map>
#include <optional>
#include <string>
#include <vector>

class Coin;

/**
 * Native (Lotus V2, version 7) spending for the ordinary CWallet.
 *
 * The wallet spends only the native policies it fully understands:
 *  - the type-1 keyhash template `DUP BLAKE3 PUSH32(keyhash) EQUALVERIFY
 *    CHECKSIG`, arguments [signature, xonly_key];
 *  - the xpimulti/1 m-of-n policy (lotus_v2/multisig.h), arguments
 *    [sig_m, ..., sig_1].
 * Both are single-branch, single-path, untokened, stateless outputs. Every
 * signature is a mode-0 (FULL) BIP340 signature over the P01 message, made by
 * the existing lotus::v2::SigningMessage; keys never leave their key store.
 */
struct NativeSpendInfo {
    lotus::v2::Hash32 root{};
    std::optional<lotus::v2::XOnlyKey> key;
    std::optional<lotus::v2::MultisigPolicy> multisig;
    /** The multisig keys whose private keys the wallet holds, ascending. */
    std::vector<lotus::v2::XOnlyKey> held;
};

/** The policy of a native output this wallet can spend, or nullopt. */
std::optional<NativeSpendInfo> GetNativeSpendInfo(const CWallet &wallet,
                                                  const CTxOut &out)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

/**
 * Whether the wallet alone can complete a spend of `info`: it holds the
 * keyhash key, or at least `threshold` of the multisig keys.
 */
bool NativeWalletCanSign(const CWallet &wallet, const NativeSpendInfo &info);

/** A canonical untokened native output paying `dest`, or nullopt. */
std::optional<CTxOut> NativeOutputForDestination(const CTxDestination &dest,
                                                 Amount value);
/** `policy` with its value replaced (and its V2 projection recomputed). */
CTxOut WithNativeValue(const CTxOut &policy, Amount value);
/** Native keyhash destination of a wallet PKHash key, if the key is known. */
std::optional<CTxDestination>
NativeDestinationForWalletKey(const CWallet &wallet,
                              const CTxDestination &legacy)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

/** C14c: the node's consensus minimum of a spendable native output. */
Amount NativeDustLimit();
/** C14b: the node's consensus fee floor for `wire_bytes` complete bytes. */
Amount NativeMinimumFee(size_t wire_bytes);
size_t NativeOutputSize(const CTxOut &out);
/** Serialized size of one v7 input, including its witness arguments. */
size_t NativeInputSize(const CTxIn &in);

/**
 * Fill `in` as a spend of an output with policy `info`: flags 1, path 0 and
 * the canonical witness (script and membership proof). For a multisig the
 * leaf is the subset of `signers` that belong to the policy (its first
 * `threshold` keys in ascending order). With nullopt it is the first
 * `threshold` keys the wallet holds, or the first `threshold` policy keys
 * when it holds fewer (a PSBT for other signers). With `dummy_signatures` every
 * signature slot holds 64 zero bytes (exact size for mode 0); otherwise
 * slots are empty. The outpoint and sequence are left unchanged.
 */
bool MakeNativeInput(
    const NativeSpendInfo &info,
    const std::optional<std::vector<lotus::v2::XOnlyKey>> &signers,
    bool dummy_signatures, CTxIn &in, std::string &error);

/**
 * Sign every native input of a version-7 transaction whose coin policy the
 * wallet understands, in mode 0 only. Inputs with an empty (placeholder)
 * script receive the wallet's canonical template first. Existing nonempty
 * signature arguments are verified and kept. Returns true if every input is
 * complete; per-input problems are written to `input_errors`.
 */
bool SignNativeTransaction(const CWallet &wallet, CMutableTransaction &tx,
                           const std::map<COutPoint, Coin> &coins,
                           SigHashType sighash,
                           std::map<int, std::string> &input_errors)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

/** A PSBT signer backed by every key store of the wallet. */
lotus::v2::NativePsbtSigner WalletNativePsbtSigner(const CWallet &wallet);

/**
 * Add wallet-known ARGUMENTS and SIGN_REQUEST records (mode 0) to a native
 * PSBT document for the inputs whose coin policy the wallet understands.
 */
bool AddNativePsbtRequests(const CWallet &wallet, lotus::v2::NativePsbt &psbt,
                           const CMutableTransaction &tx, std::string &error)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

#endif // BITCOIN_WALLET_NATIVE_H
