// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CORE_IO_H
#define BITCOIN_CORE_IO_H

#include <script/sighashtype.h>

#include <functional>
#include <string>
#include <vector>

struct Amount;
struct BlockHash;
class CBlock;
class CBlockHeader;
class CMutableTransaction;
class CScript;
class CTransaction;
class uint256;
class UniValue;
class CTxUndo;
class CTxOut;

/**
 * Verbose level for block's transaction
 */
enum class TxVerbosity {
    /// Only TXID for each block's transaction
    SHOW_TXID,
    /// Include TXID, inputs, outputs, and other common block's transaction
    /// information
    SHOW_DETAILS,
    /// The same as previous option with information about prevouts if available
    SHOW_DETAILS_AND_PREVOUT,
};

// core_read.cpp
CScript ParseScript(const std::string &s);
std::string ScriptToAsmStr(const CScript &script,
                           const bool fAttemptSighashDecode = false);
[[nodiscard]] bool DecodeHexTx(CMutableTransaction &tx,
                               const std::string &strHexTx);
/** As DecodeHexTx; on failure, error is the decoder's reason, if any. */
[[nodiscard]] bool DecodeHexTx(CMutableTransaction &tx,
                               const std::string &strHexTx,
                               std::string &error);
[[nodiscard]] bool DecodeHexBlk(CBlock &, const std::string &strHexBlk);
bool DecodeHexBlockHeader(CBlockHeader &, const std::string &hex_header);

std::vector<uint8_t> ParseHexUV(const UniValue &v, const std::string &strName);
SigHashType ParseSighashString(const UniValue &sighash);

// core_write.cpp
std::string FormatScript(const CScript &script);
std::string EncodeHexTx(const CTransaction &tx);
std::string SighashToStr(uint8_t sighash_type);
void ScriptPubKeyToUniv(const CScript &scriptPubKey, UniValue &out,
                        bool fIncludeHex);
/**
 * Describe an output's scriptPubKey. A legacy output is described by its
 * script. A V2 output's scriptPubKey is its wire encoding, not a script: its
 * type is "native" for a spendable native output (no HAS_TOKEN, no IS_BURN),
 * "token" for a token output (HAS_TOKEN) and "burn" for a burn output
 * (IS_BURN). Its lock is an opaque branch root, so it has no address.
 */
void ScriptPubKeyToUniv(const CTxOut &txout, UniValue &out, bool fIncludeHex);
void ScriptToUniv(const CScript &script, UniValue &out, bool include_address);
/**
 * The V2 fields of an output or coin: flags, value in atoms (an integer),
 * token id, state root, branch roots and paths; for a legacy coin its value
 * and script.
 */
UniValue V2OutputToUniv(const CTxOut &txout);
void TxToUniv(const CTransaction &tx, const BlockHash &hashBlock,
              UniValue &entry, bool include_hex = true,
              const CTxUndo *txundo = nullptr,
              TxVerbosity verbosity = TxVerbosity::SHOW_DETAILS,
              std::function<bool(const CTxOut &)> is_change_func = {});

#endif // BITCOIN_CORE_IO_H
