// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_io.h>

#include <common/system.h>
#include <config.h>
#include <consensus/amount.h>
#include <key_io.h>
#include <primitives/blockhash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/script_flags.h>
#include <script/sigencoding.h>
#include <script/solver.h>
#include <serialize.h>
#include <streams.h>
#include <undo.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <univalue.h>

std::string FormatScript(const CScript &script) {
    std::string ret;
    CScript::const_iterator it = script.begin();
    opcodetype op;
    while (it != script.end()) {
        CScript::const_iterator it2 = it;
        std::vector<uint8_t> vch;
        if (script.GetOp(it, op, vch)) {
            if (op == OP_0) {
                ret += "0 ";
                continue;
            }

            if ((op >= OP_1 && op <= OP_16) || op == OP_1NEGATE) {
                ret += strprintf("%i ", op - OP_1NEGATE - 1);
                continue;
            }

            if (op >= OP_NOP && op < FIRST_UNDEFINED_OP_VALUE) {
                std::string str(GetOpName(op));
                if (str.substr(0, 3) == std::string("OP_")) {
                    ret += str.substr(3, std::string::npos) + " ";
                    continue;
                }
            }

            if (vch.size() > 0) {
                ret += strprintf(
                    "0x%x 0x%x ",
                    HexStr(std::vector<uint8_t>(it2, it - vch.size())),
                    HexStr(std::vector<uint8_t>(it - vch.size(), it)));
            } else {
                ret +=
                    strprintf("0x%x ", HexStr(std::vector<uint8_t>(it2, it)));
            }

            continue;
        }

        ret +=
            strprintf("0x%x ", HexStr(std::vector<uint8_t>(it2, script.end())));
        break;
    }

    return ret.substr(0, ret.size() - 1);
}

const std::map<uint8_t, std::string> mapSigHashTypes = {
    {SIGHASH_ALL, "ALL"},
    {SIGHASH_ALL | SIGHASH_ANYONECANPAY, "ALL|ANYONECANPAY"},
    {SIGHASH_ALL | SIGHASH_FORKID, "ALL|FORKID"},
    {SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_ANYONECANPAY,
     "ALL|FORKID|ANYONECANPAY"},
    {SIGHASH_NONE, "NONE"},
    {SIGHASH_NONE | SIGHASH_ANYONECANPAY, "NONE|ANYONECANPAY"},
    {SIGHASH_NONE | SIGHASH_FORKID, "NONE|FORKID"},
    {SIGHASH_NONE | SIGHASH_FORKID | SIGHASH_ANYONECANPAY,
     "NONE|FORKID|ANYONECANPAY"},
    {SIGHASH_SINGLE, "SINGLE"},
    {SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, "SINGLE|ANYONECANPAY"},
    {SIGHASH_SINGLE | SIGHASH_FORKID, "SINGLE|FORKID"},
    {SIGHASH_SINGLE | SIGHASH_FORKID | SIGHASH_ANYONECANPAY,
     "SINGLE|FORKID|ANYONECANPAY"},
};

std::string SighashToStr(uint8_t sighash_type) {
    const auto &it = mapSigHashTypes.find(sighash_type);
    if (it == mapSigHashTypes.end()) {
        return "";
    }
    return it->second;
}

/**
 * Create the assembly string representation of a CScript object.
 * @param[in] script    CScript object to convert into the asm string
 * representation.
 * @param[in] fAttemptSighashDecode    Whether to attempt to decode sighash
 * types on data within the script that matches the format of a signature. Only
 * pass true for scripts you believe could contain signatures. For example, pass
 * false, or omit the this argument (defaults to false), for scriptPubKeys.
 */
std::string ScriptToAsmStr(const CScript &script,
                           const bool fAttemptSighashDecode) {
    std::string str;
    opcodetype opcode;
    std::vector<uint8_t> vch;
    CScript::const_iterator pc = script.begin();
    while (pc < script.end()) {
        if (!str.empty()) {
            str += " ";
        }

        if (!script.GetOp(pc, opcode, vch)) {
            str += "[error]";
            return str;
        }

        if (0 <= opcode && opcode <= OP_PUSHDATA4) {
            if (CScriptNum::IsMinimallyEncoded(vch, MAX_SCRIPTNUM_BYTE_SIZE)) {
                // Only render decimal number if minimally encoded and <8 bytes.
                // Avoids rendering legitimate byte strings as decimal number.
                str += strprintf(
                    "%d",
                    CScriptNum(vch, false, MAX_SCRIPTNUM_BYTE_SIZE).getint());
            } else {
                // the IsUnspendable check makes sure not to try to decode
                // OP_RETURN data that may match the format of a signature
                if (fAttemptSighashDecode && !script.IsUnspendable()) {
                    std::string strSigHashDecode;
                    // goal: only attempt to decode a defined sighash type from
                    // data that looks like a signature within a scriptSig. This
                    // won't decode correctly formatted public keys in Pubkey or
                    // Multisig scripts due to the restrictions on the pubkey
                    // formats (see IsCompressedOrUncompressedPubKey) being
                    // incongruous with the checks in
                    // CheckTransactionSignatureEncoding.
                    uint32_t flags = SCRIPT_VERIFY_STRICTENC;
                    if (vch.back() & SIGHASH_FORKID) {
                        // If the transaction is using SIGHASH_FORKID, we need
                        // to set the appropriate flag.
                        // TODO: Remove after the Hard Fork.
                        flags |= SCRIPT_ENABLE_SIGHASH_FORKID;
                    }
                    if (CheckTransactionSignatureEncoding(vch, flags,
                                                          nullptr)) {
                        const uint8_t chSigHashType = vch.back();
                        const auto it = mapSigHashTypes.find(chSigHashType);
                        if (it != mapSigHashTypes.end()) {
                            strSigHashDecode = "[" + it->second + "]";
                            // remove the sighash type byte. it will be replaced
                            // by the decode.
                            vch.pop_back();
                        }
                    }

                    str += HexStr(vch) + strSigHashDecode;
                } else {
                    str += HexStr(vch);
                }
            }
        } else {
            str += GetOpName(opcode);
        }
    }

    return str;
}

std::string EncodeHexTx(const CTransaction &tx) {
    DataStream ssTx{};
    ssTx << tx;
    return HexStr(ssTx);
}

void ScriptToUniv(const CScript &script, UniValue &out, bool include_address) {
    out.pushKV("asm", ScriptToAsmStr(script));
    out.pushKV("hex", HexStr(script));

    std::vector<std::vector<uint8_t>> solns;
    TxoutType type = Solver(script, solns);
    out.pushKV("type", GetTxnOutputType(type));

    CTxDestination address;
    if (include_address && ExtractDestination(script, address) &&
        type != TxoutType::PUBKEY) {
        out.pushKV("address", EncodeDestination(address, GetConfig()));
    }
}

void ScriptPubKeyToUniv(const CScript &scriptPubKey, UniValue &out,
                        bool fIncludeHex) {
    TxoutType type;
    std::vector<CTxDestination> addresses;
    int nRequired;

    out.pushKV("asm", ScriptToAsmStr(scriptPubKey));
    if (fIncludeHex) {
        out.pushKV("hex", HexStr(scriptPubKey));
    }

    if (!ExtractDestinations(scriptPubKey, type, addresses, nRequired) ||
        type == TxoutType::PUBKEY) {
        out.pushKV("type", GetTxnOutputType(type));
        return;
    }

    out.pushKV("reqSigs", nRequired);
    out.pushKV("type", GetTxnOutputType(type));

    UniValue a(UniValue::VARR);
    for (const CTxDestination &addr : addresses) {
        a.push_back(EncodeDestination(addr, GetConfig()));
    }
    out.pushKV("addresses", a);
}

UniValue OutputFieldsToUniv(const CTxOut &txout) {
    const lotus::v2::Output out = txout.ToV2Output();
    UniValue fields(UniValue::VOBJ);
    if (out.legacy_script) {
        fields.pushKV("is_legacy", true);
        fields.pushKV("value", out.value);
        fields.pushKV("legacy_script", HexStr(*out.legacy_script));
        return fields;
    }
    fields.pushKV("flags", uint64_t(out.flags));
    fields.pushKV("value", out.value);
    fields.pushKV("has_token", out.HasToken());
    if (out.HasToken()) {
        fields.pushKV("token_id",
                      uint256(Span<const uint8_t>(out.token_id)).GetHex());
    }
    fields.pushKV("is_burn", out.IsBurn());
    fields.pushKV("has_state", out.HasState());
    if (out.HasState()) {
        fields.pushKV("state_root",
                      uint256(Span<const uint8_t>(out.state_root)).GetHex());
    }
    UniValue branches(UniValue::VARR);
    for (const auto &branch : out.branches) {
        branches.push_back(uint256(Span<const uint8_t>(branch)).GetHex());
    }
    fields.pushKV("branches", std::move(branches));
    UniValue paths(UniValue::VARR);
    for (const auto &path : out.paths) {
        UniValue indices(UniValue::VARR);
        for (const uint8_t index : path) {
            indices.push_back(uint64_t(index));
        }
        paths.push_back(std::move(indices));
    }
    fields.pushKV("paths", std::move(paths));
    return fields;
}

void TxToUniv(const CTransaction &tx, const BlockHash &hashBlock,
              UniValue &entry, bool include_hex, const CTxUndo *txundo,
              TxVerbosity verbosity,
              std::function<bool(const CTxOut &)> is_change_func) {
    entry.pushKV("txid", tx.GetId().GetHex());
    entry.pushKV("hash", tx.GetHash().GetHex());
    entry.pushKV("version", tx.nVersion);
    entry.pushKV("size", (int)::GetSerializeSize(tx));
    entry.pushKV("locktime", (int64_t)tx.nLockTime);

    UniValue vin{UniValue::VARR};

    // If available, use Undo data to calculate the fee. Note that
    // txundo == nullptr for coinbase transactions and for transactions where
    // undo data is unavailable.
    const bool have_undo = txundo != nullptr;
    Amount amt_total_in = Amount::zero();
    Amount amt_total_out = Amount::zero();

    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        const CTxIn &txin = tx.vin[i];
        UniValue in(UniValue::VOBJ);
        if (tx.IsCoinBase()) {
            // A version 7 coinbase input carries its data as coinbase data;
            // its scriptSig is empty.
            in.pushKV("coinbase", HexStr(tx.nVersion == 7
                                             ? Span{txin.vCoinbaseData}
                                             : Span{txin.scriptSig}));
        } else {
            in.pushKV("txid", txin.prevout.GetTxId().GetHex());
            in.pushKV("vout", int64_t(txin.prevout.GetN()));
            UniValue o(UniValue::VOBJ);
            o.pushKV("asm", ScriptToAsmStr(txin.scriptSig, true));
            o.pushKV("hex", HexStr(txin.scriptSig));
            in.pushKV("scriptSig", std::move(o));
        }
        // A token mint input (flags 3) spends no coin: its undo record is a
        // placeholder, so it has no prevout.
        if (have_undo && txin.nFlags != 3) {
            const Coin &prev_coin = txundo->vprevout[i];
            const CTxOut &prev_txout = prev_coin.GetTxOut();

            amt_total_in += prev_txout.NativeValue();
            switch (verbosity) {
                case TxVerbosity::SHOW_TXID:
                case TxVerbosity::SHOW_DETAILS:
                    break;

                case TxVerbosity::SHOW_DETAILS_AND_PREVOUT:
                    UniValue o_script_pub_key(UniValue::VOBJ);
                    ScriptPubKeyToUniv(prev_txout.scriptPubKey,
                                       o_script_pub_key, /*fIncludeHex=*/true);

                    UniValue p(UniValue::VOBJ);
                    p.pushKV("generated", bool(prev_coin.IsCoinBase()));
                    p.pushKV("height", uint64_t(prev_coin.GetHeight()));
                    p.pushKV("value", prev_txout.nValue);
                    p.pushKV("scriptPubKey", std::move(o_script_pub_key));
                    in.pushKV("prevout", std::move(p));
                    break;
            }
        }
        in.pushKV("sequence", (int64_t)txin.nSequence);
        vin.push_back(std::move(in));
    }

    entry.pushKV("vin", std::move(vin));
    if (!tx.vread.empty()) {
        // Read inputs: coins the transaction reads without spending.
        UniValue reads(UniValue::VARR);
        for (const COutPoint &read : tx.vread) {
            UniValue r(UniValue::VOBJ);
            r.pushKV("txid", read.GetTxId().GetHex());
            r.pushKV("vout", int64_t(read.GetN()));
            reads.push_back(std::move(r));
        }
        entry.pushKV("reads", std::move(reads));
    }

    UniValue vout(UniValue::VARR);
    for (unsigned int i = 0; i < tx.vout.size(); i++) {
        const CTxOut &txout = tx.vout[i];

        UniValue out(UniValue::VOBJ);

        out.pushKV("value", txout.nValue);
        out.pushKV("n", int64_t(i));

        UniValue o(UniValue::VOBJ);
        ScriptPubKeyToUniv(txout.scriptPubKey, o, true);
        out.pushKV("scriptPubKey", std::move(o));
        if (tx.nVersion == 7) {
            const lotus::v2::Output v2out = txout.ToV2Output();
            if (v2out.HasState()) {
                out.pushKV("stateRoot",
                           uint256(Span<const uint8_t>(v2out.state_root))
                               .GetHex());
            }
            out.pushKV("output", OutputFieldsToUniv(txout));
        }

        if (is_change_func && is_change_func(txout)) {
            out.pushKV("ischange", true);
        }

        vout.push_back(std::move(out));

        if (have_undo) {
            amt_total_out += txout.NativeValue();
        }
    }

    entry.pushKV("vout", std::move(vout));

    if (have_undo) {
        const Amount fee = amt_total_in - amt_total_out;
        CHECK_NONFATAL(MoneyRange(fee));
        entry.pushKV("fee", fee);
    }

    if (!hashBlock.IsNull()) {
        entry.pushKV("blockhash", hashBlock.GetHex());
    }

    if (include_hex) {
        // The hex-encoded transaction. Used the name "hex" to be consistent
        // with the verbose output of "getrawtransaction".
        entry.pushKV("hex", EncodeHexTx(tx));
    }
}
