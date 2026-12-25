// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_TRANSACTION_H
#define BITCOIN_PRIMITIVES_TRANSACTION_H

#include <consensus/amount.h>
#include <feerate.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/header.h>
#include <lotus_v2/output.h>
#include <lotus_v2/sparse_state.h>
#include <lotus_v2/transaction.h>
#include <primitives/txid.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <support/allocators/chunked_slab.h>
#include <atomic>
#include <concepts>
#include <cstddef>
#include <memory>
#include <limits>
#include <vector>

/**
 * An outpoint - a combination of a transaction hash and an index n into its
 * vout.
 */
class COutPoint {
private:
    TxId txid;
    uint32_t n;

public:
    static constexpr uint32_t NULL_INDEX = std::numeric_limits<uint32_t>::max();

    COutPoint() : txid(), n(NULL_INDEX) {}
    COutPoint(TxId txidIn, uint32_t nIn) : txid(txidIn), n(nIn) {}

    SERIALIZE_METHODS(COutPoint, obj) { READWRITE(obj.txid, obj.n); }

    bool IsNull() const { return txid.IsNull() && n == NULL_INDEX; }

    const TxId &GetTxId() const { return txid; }
    uint32_t GetN() const { return n; }

    friend bool operator<(const COutPoint &a, const COutPoint &b) {
        int cmp = a.txid.Compare(b.txid);
        return cmp < 0 || (cmp == 0 && a.n < b.n);
    }

    friend bool operator==(const COutPoint &a, const COutPoint &b) {
        return (a.txid == b.txid && a.n == b.n);
    }

    friend bool operator!=(const COutPoint &a, const COutPoint &b) {
        return !(a == b);
    }

    std::string ToString() const;
};

/**
 * An input of a transaction. It contains the location of the previous
 * transaction's output that it claims and a signature that matches the output's
 * public key.
 */
class CTxIn {
public:
    // nSequence follows prevout so that it fills prevout's tail padding.
    COutPoint prevout;
    uint32_t nSequence;
    CScript scriptSig;

    // Lotus V2 input fields (flags: 0 = auto-infer, 1 = spend, 2 = coinbase, 3 = mint)
    uint8_t nFlags{0};
    uint8_t nPathIndex{0};
    std::vector<lotus::v2::BranchWitness> vWitnesses{};
    bool fHasCoinbaseData{false};
    std::vector<uint8_t> vCoinbaseData{};

    /**
     * Setting nSequence to this value for every input in a transaction disables
     * nLockTime.
     */
    static const uint32_t SEQUENCE_FINAL = 0xffffffff;

    /* Below flags apply in the context of BIP 68*/
    /**
     * If this flag set, CTxIn::nSequence is NOT interpreted as a relative
     * lock-time.
     */
    static const uint32_t SEQUENCE_LOCKTIME_DISABLE_FLAG = (1U << 31);

    /**
     * If CTxIn::nSequence encodes a relative lock-time and this flag is set,
     * the relative lock-time has units of 512 seconds, otherwise it specifies
     * blocks with a granularity of 1.
     */
    static const uint32_t SEQUENCE_LOCKTIME_TYPE_FLAG = (1 << 22);

    /**
     * If CTxIn::nSequence encodes a relative lock-time, this mask is applied to
     * extract that lock-time from the sequence field.
     */
    static const uint32_t SEQUENCE_LOCKTIME_MASK = 0x0000ffff;

    /**
     * In order to use the same number of bits to encode roughly the same
     * wall-clock duration, and because blocks are naturally limited to occur
     * every 600s on average, the minimum granularity for time-based relative
     * lock-time is fixed at 512 seconds. Converting from CTxIn::nSequence to
     * seconds is performed by multiplying by 512 = 2^9, or equivalently
     * shifting up by 9 bits.
     */
    static const int SEQUENCE_LOCKTIME_GRANULARITY = 9;

    CTxIn() { nSequence = SEQUENCE_FINAL; }

    explicit CTxIn(COutPoint prevoutIn, CScript scriptSigIn = CScript(),
                   uint32_t nSequenceIn = SEQUENCE_FINAL)
        : prevout(prevoutIn), nSequence(nSequenceIn),
          scriptSig(std::move(scriptSigIn)) {}
    CTxIn(TxId prevTxId, uint32_t nOut, CScript scriptSigIn = CScript(),
          uint32_t nSequenceIn = SEQUENCE_FINAL)
        : CTxIn(COutPoint(prevTxId, nOut), scriptSigIn, nSequenceIn) {}

    SERIALIZE_METHODS(CTxIn, obj) {
        READWRITE(obj.prevout, obj.scriptSig, obj.nSequence);
    }

    lotus::v2::Input ToV2Input() const;
    static CTxIn FromV2Input(const lotus::v2::Input &in);
    static CTxIn FromV2Input(lotus::v2::Input &&in);

    /**
     * A legacy input (of a version 1 or 2 transaction) has only prevout,
     * scriptSig and nSequence. A V2 input (of a version 7 transaction) has
     * nFlags 1 (spend), 2 (coinbase), 3 (mint) or 4 (expired spend) and no
     * scriptSig. The serializer refuses any other combination.
     */
    bool IsLegacy() const { return nFlags == 0; }
    /**
     * An expired spend: the input of a version 7 transaction that spends a
     * coin whose expiry height has passed. Anyone may make one, so it has no
     * witness and no script runs for it. The coin's value enters the
     * transaction as any spent coin's does.
     */
    bool IsExpiredSpend() const { return nFlags == 4; }

    friend bool operator==(const CTxIn &a, const CTxIn &b) {
        return a.prevout == b.prevout && a.scriptSig == b.scriptSig &&
               a.nSequence == b.nSequence && a.nFlags == b.nFlags &&
               a.nPathIndex == b.nPathIndex && a.vWitnesses == b.vWitnesses &&
               a.fHasCoinbaseData == b.fHasCoinbaseData &&
               a.vCoinbaseData == b.vCoinbaseData;
    }

    friend bool operator!=(const CTxIn &a, const CTxIn &b) { return !(a == b); }

    std::string ToString() const;
};

/**
 * An output of a transaction.  It contains the public key that the next input
 * must be able to sign with to claim it.
 */
class CTxOut {
public:
    Amount nValue;
    CScript scriptPubKey;

    // Lotus V2 output fields
    uint8_t nFlags{0};
    uint256 tokenId{};
    // Nonzero iff nFlags has HAS_STATE (0x04).
    uint256 stateRoot{};
    std::vector<lotus::v2::Hash32> vBranches{};
    std::vector<std::vector<uint8_t>> vPaths{};

    CTxOut() { SetNull(); }

    CTxOut(Amount nValueIn, CScript scriptPubKeyIn)
        : nValue(nValueIn), scriptPubKey(scriptPubKeyIn) {}

    SERIALIZE_METHODS(CTxOut, obj) { READWRITE(obj.nValue, obj.scriptPubKey); }

    void SetNull() {
        nValue = -SATOSHI;
        scriptPubKey.clear();
        nFlags = 0;
        tokenId.SetNull();
        stateRoot.SetNull();
        vBranches.clear();
        vPaths.clear();
    }

    bool IsNull() const { return nValue == -SATOSHI; }

    lotus::v2::Output ToV2Output() const;
    static CTxOut FromV2Output(const lotus::v2::Output &out);
    static CTxOut FromV2Output(lotus::v2::Output &&out);

    /**
     * A legacy output (of a version 1 or 2 transaction) has only nValue and
     * scriptPubKey. A V2 output (of a version 7 transaction) has at least one
     * branch; its scriptPubKey is not part of the output but its V2 wire
     * encoding (V2ScriptPubKey), kept for display and indexing.
     */
    bool IsLegacy() const { return vBranches.empty(); }

    /**
     * Whether the output carries a token (HAS_TOKEN, flags 0x01). Its nValue
     * is then a quantity of that token, not native atoms.
     */
    bool HasToken() const { return (nFlags & 0x01) != 0; }

    /**
     * The native atoms of this output, or of the coin it becomes: nValue,
     * or zero for a token output. Every native total of a transaction or a
     * block (its value out, fee, inputs) adds this and nothing else.
     */
    Amount NativeValue() const { return HasToken() ? Amount::zero() : nValue; }

    /**
     * Whether the output becomes a coin when its transaction confirms. A
     * burn output (IS_BURN, or a legacy unspendable script) does not: its
     * value is destroyed and nothing is stored for it.
     */
    bool CreatesCoin() const {
        return !scriptPubKey.IsUnspendable() && (nFlags & 0x02) == 0;
    }

    /**
     * The scriptPubKey a V2 output carries: its V2 wire encoding (0x6a
     * prefixed for a burn output).
     */
    static CScript V2ScriptPubKey(const lotus::v2::Output &out);

    friend bool operator==(const CTxOut &a, const CTxOut &b) {
        if (a.nValue != b.nValue || a.IsLegacy() != b.IsLegacy()) {
            return false;
        }
        if (a.IsLegacy()) {
            return a.scriptPubKey == b.scriptPubKey;
        }
        return a.nFlags == b.nFlags && a.tokenId == b.tokenId &&
               a.stateRoot == b.stateRoot && a.vBranches == b.vBranches &&
               a.vPaths == b.vPaths;
    }

    friend bool operator!=(const CTxOut &a, const CTxOut &b) {
        return !(a == b);
    }

    std::string ToString() const;
};

class CMutableTransaction;

/**
 * Throw std::ios_base::failure unless every input and output of a version 1
 * or 2 transaction is legacy and it has no V2 lock.
 */
void CheckLegacyTransactionFields(const CMutableTransaction &tx);

/**
 * Throw std::ios_base::failure unless a version 7 transaction is made of V2
 * inputs and outputs only: every input has nFlags 1, 2 or 3 and an empty
 * scriptSig, every output has a branch and a scriptPubKey that is either
 * empty or its V2 wire encoding, and nLockTime is the legacy view of nV2Lock.
 * A version 7 transaction holding a legacy script is therefore never
 * serialized, so no script can silently drop out of it.
 */
void CheckV7TransactionFields(const CMutableTransaction &tx);

/**
 * The decode error of a version 7 output amount from 2^63, which no signed
 * amount holds. Every amount is at most MAX_MONEY (C16a), so callers may
 * report it as the range rejection bad-txns-vout-toolarge.
 */
inline constexpr const char *OUTPUT_AMOUNT_RANGE_ERROR =
    "output amount above MAX_MONEY";

/**
 * Transaction serialization. The version selects the grammar: 1 or 2 is the
 * legacy (eCash) grammar, 7 the V2 grammar. Any other version does not
 * decode (bad-txns-version).
 */
template <typename Stream, typename TxType>
inline void UnserializeTransaction(TxType &tx, Stream &s) {
    uint32_t raw_version = 0;
    s >> raw_version;
    tx.vin.clear();
    tx.vout.clear();
    tx.vread.clear();
    tx.nV2Lock = 0;
    if (raw_version == 1 || raw_version == 2) {
        // Legacy grammar: (vin[prevout, scriptSig, nSequence],
        // vout[nValue, scriptPubKey], nLockTime), as in eCash.
        tx.nVersion = raw_version;
        s >> tx.vin;
        s >> tx.vout;
        s >> tx.nLockTime;
        return;
    }
    if (raw_version == 7) {
        tx.nVersion = 7;
        uint64_t lock = 0;
        uint16_t in_count = 0;
        uint16_t out_count = 0;
        s >> lock >> in_count >> out_count;
        if ((lock & 0xffU) > 2 || ((lock & 0xffU) == 0 && lock != 0)) {
            throw std::ios_base::failure("invalid transaction lock");
        }
        if (in_count == 0) {
            throw std::ios_base::failure("invalid transaction: empty inputs");
        }
        tx.nV2Lock = lock;
        tx.nLockTime = static_cast<uint32_t>(lock >> 8);
        // The counts are claims until the inputs and outputs have been
        // read, and sixteen bytes can claim 65,535 of each. Set aside room
        // for no more than a valid transaction has; a longer one still
        // decodes, and is refused by its count when it is checked.
        tx.vin.reserve(std::min<size_t>(in_count, lotus::v2::MAX_TX_INPUTS));
        bool has_spend = false;
        bool has_coinbase = false;
        for (uint16_t i = 0; i < in_count; ++i) {
            lotus::v2::Input in;
            s.read(AsWritableBytes(Span{in.prev_txid.data(), 32}));
            s >> in.prev_index >> in.sequence >> in.flags;
            if (in.flags == 1) {
                has_spend = true;
                if (in.sequence != UINT32_MAX && (in.sequence & ~0x40ffffU)) {
                    throw std::ios_base::failure("invalid spend sequence");
                }
                const uint64_t path_idx = ReadCompactSize(s);
                if (path_idx >= lotus::v2::MAX_OUTPUT_PATHS) {
                    throw std::ios_base::failure("invalid spend path_index");
                }
                in.path_index = static_cast<uint8_t>(path_idx);
                const uint64_t wit_count = ReadCompactSize(s);
                if (wit_count == 0 ||
                    wit_count > lotus::v2::MAX_OUTPUT_BRANCHES) {
                    throw std::ios_base::failure("invalid witness count");
                }
                in.witnesses.resize(wit_count);
                for (auto &w : in.witnesses) {
                    s >> w.script;
                    if (w.script.size() >
                        lotus::v2::DefaultTxProfile.max_script_bytes) {
                        throw std::ios_base::failure("invalid script size");
                    }
                    const uint64_t sib_count = ReadCompactSize(s);
                    if (sib_count >
                        lotus::v2::DefaultTxProfile.max_branch_proof_depth) {
                        throw std::ios_base::failure("invalid sibling count");
                    }
                    w.siblings.resize(sib_count);
                    for (auto &sib : w.siblings) {
                        s.read(AsWritableBytes(Span{sib.data(), 32}));
                    }
                    const uint64_t arg_count = ReadCompactSize(s);
                    if (arg_count > lotus::v2::DefaultTxProfile.max_arguments) {
                        throw std::ios_base::failure("invalid argument count");
                    }
                    w.arguments.resize(arg_count);
                    for (auto &arg : w.arguments) {
                        s >> arg;
                        if (arg.size() >
                            lotus::v2::DefaultTxProfile.max_argument_bytes) {
                            throw std::ios_base::failure(
                                "invalid argument size");
                        }
                    }
                }
            } else if (in.flags == lotus::v2::INPUT_FLAG_READ) {
                // A read input: nothing follows the flags byte. It is kept
                // in vread, not vin; every read follows every other input.
                if (in.sequence != UINT32_MAX) {
                    throw std::ios_base::failure("invalid read input sequence");
                }
                uint256 prev_hash;
                std::memcpy(prev_hash.begin(), in.prev_txid.data(), 32);
                tx.vread.emplace_back(TxId(prev_hash), in.prev_index);
                continue;
            } else if (in.flags == 4) {
                has_spend = true;
                if (in.sequence != UINT32_MAX) {
                    throw std::ios_base::failure(
                        "invalid expired spend sequence");
                }
            } else if (in.flags == 2) {
                has_coinbase = true;
                if (in.sequence != UINT32_MAX) {
                    throw std::ios_base::failure(
                        "invalid coinbase sequence");
                }
                const uint64_t has_cb = ReadCompactSize(s);
                if (has_cb > 1) {
                    throw std::ios_base::failure("invalid coinbase flag");
                }
                in.has_coinbase_data = (has_cb == 1);
                if (in.has_coinbase_data) {
                    s >> in.coinbase_data;
                    if (in.coinbase_data.empty() ||
                        in.coinbase_data.size() >
                            lotus::v2::MAX_COINBASE_DATA_BYTES) {
                        throw std::ios_base::failure(
                            "invalid coinbase data size");
                    }
                }
            } else if (in.flags == 3) {
                if (in.prev_txid == lotus::v2::Hash32{} ||
                    in.prev_index != 0 || in.sequence != UINT32_MAX) {
                    throw std::ios_base::failure(
                        "invalid mint pseudo-outpoint");
                }
                in.witnesses.resize(1);
                auto &w = in.witnesses[0];
                s >> w.script;
                if (w.script.size() >
                    lotus::v2::DefaultTxProfile.max_script_bytes) {
                    throw std::ios_base::failure("invalid script size");
                }
                const uint64_t sib_count = ReadCompactSize(s);
                if (sib_count >
                    lotus::v2::DefaultTxProfile.max_branch_proof_depth) {
                    throw std::ios_base::failure("invalid sibling count");
                }
                w.siblings.resize(sib_count);
                for (auto &sib : w.siblings) {
                    s.read(AsWritableBytes(Span{sib.data(), 32}));
                }
                const uint64_t arg_count = ReadCompactSize(s);
                if (arg_count > lotus::v2::DefaultTxProfile.max_arguments) {
                    throw std::ios_base::failure("invalid argument count");
                }
                w.arguments.resize(arg_count);
                for (auto &arg : w.arguments) {
                    s >> arg;
                    if (arg.size() >
                        lotus::v2::DefaultTxProfile.max_argument_bytes) {
                        throw std::ios_base::failure(
                            "invalid argument size");
                    }
                }
            } else {
                throw std::ios_base::failure("invalid input flags");
            }
            if (!tx.vread.empty()) {
                throw std::ios_base::failure(
                    "invalid transaction framing: read input order");
            }
            tx.vin.push_back(CTxIn::FromV2Input(std::move(in)));
            if (in_count <= 16) {
                for (size_t j = 0; j + 1 < tx.vin.size(); ++j) {
                    if (tx.vin[j].prevout == tx.vin.back().prevout) {
                        throw std::ios_base::failure(
                            "invalid transaction framing: repeated outpoint");
                    }
                }
            }
        }
        if (in_count > 16 || !tx.vread.empty()) {
            std::set<COutPoint> seen_outpoints;
            for (const auto &txin : tx.vin) {
                if (!seen_outpoints.insert(txin.prevout).second) {
                    throw std::ios_base::failure(
                        "invalid transaction framing: repeated outpoint");
                }
            }
            for (const auto &read : tx.vread) {
                if (!seen_outpoints.insert(read).second) {
                    throw std::ios_base::failure(
                        "invalid transaction framing: repeated outpoint");
                }
            }
        }
        if (has_coinbase) {
            if (in_count != 1 || lock != 0 || out_count == 0) {
                throw std::ios_base::failure(
                    "invalid transaction framing: coinbase shape");
            }
        } else if (!has_spend) {
            throw std::ios_base::failure(
                "invalid transaction framing: ordinary input mix");
        }
        tx.vout.reserve(
            std::min<size_t>(out_count, lotus::v2::MAX_TX_OUTPUTS));
        for (uint16_t i = 0; i < out_count; ++i) {
            lotus::v2::Output out;
            s >> out.flags >> out.value;
            if ((out.flags & 0xf8) || (out.HasState() && out.IsBurn())) {
                throw std::ios_base::failure("invalid output flags");
            }
            // CTxOut holds the value as a signed amount, so a value from 2^63
            // cannot be decoded. Every amount is at most MAX_MONEY = 2^62
            // (C16a), so such a value is out of range; the error says so.
            if (out.value > uint64_t(std::numeric_limits<int64_t>::max())) {
                throw std::ios_base::failure(OUTPUT_AMOUNT_RANGE_ERROR);
            }
            if (out.HasToken()) {
                if (has_coinbase) {
                    throw std::ios_base::failure(
                        "invalid transaction framing: coinbase shape");
                }
                s.read(AsWritableBytes(Span{out.token_id.data(), 32}));
            }
            if (out.HasState()) {
                // Coinbase runs no script, so it can never authorize state.
                if (has_coinbase) {
                    throw std::ios_base::failure(
                        "invalid transaction framing: coinbase shape");
                }
                s.read(AsWritableBytes(Span{out.state_root.data(), 32}));
            }
            const uint64_t branch_count = ReadCompactSize(s);
            if (branch_count == 0 ||
                branch_count > lotus::v2::MAX_OUTPUT_BRANCHES) {
                throw std::ios_base::failure("invalid branch count");
            }
            out.branches.resize(branch_count);
            for (auto &b : out.branches) {
                s.read(AsWritableBytes(Span{b.data(), 32}));
            }
            const uint64_t path_count = ReadCompactSize(s);
            if (path_count > lotus::v2::MAX_OUTPUT_PATHS) {
                throw std::ios_base::failure("invalid path count");
            }
            out.paths.resize(path_count);
            for (auto &p : out.paths) {
                const uint64_t plen = ReadCompactSize(s);
                if (plen == 0 || plen > lotus::v2::MAX_OUTPUT_BRANCHES) {
                    throw std::ios_base::failure("invalid path length");
                }
                p.resize(plen);
                for (uint64_t k = 0; k < plen; ++k) {
                    const uint64_t idx = ReadCompactSize(s);
                    if (idx >= lotus::v2::MAX_OUTPUT_BRANCHES) {
                        throw std::ios_base::failure("invalid path index");
                    }
                    p[k] = static_cast<uint8_t>(idx);
                }
            }
            tx.vout.push_back(CTxOut::FromV2Output(std::move(out)));
            if (tx.vout.back().scriptPubKey.empty()) {
                throw std::ios_base::failure(
                    "invalid transaction framing: output validation failed");
            }
        }
        return;
    }
    throw std::ios_base::failure("bad-txns-version");
}

template <typename Stream, typename TxType>
inline void SerializeTransaction(const TxType &tx, Stream &s) {
    if (tx.nVersion == 1 || tx.nVersion == 2) {
        if constexpr (std::is_same_v<TxType, CMutableTransaction>) {
            CheckLegacyTransactionFields(tx);
        }
        if (!tx.vread.empty()) {
            throw std::ios_base::failure("legacy transaction with read inputs");
        }
        s << tx.nVersion;
        WriteCompactSize(s, tx.vin.size());
        for (const auto &in : tx.vin) s << in;
        WriteCompactSize(s, tx.vout.size());
        for (const auto &out : tx.vout) s << out;
        s << tx.nLockTime;
        return;
    }
    if (tx.nVersion != 7) {
        throw std::ios_base::failure("bad-txns-version");
    }
    if constexpr (std::is_same_v<TxType, CMutableTransaction>) {
        CheckV7TransactionFields(tx);
    }
    {
        const uint32_t version = 7;
        const uint64_t lock = tx.nV2Lock;
        const uint16_t in_count =
            static_cast<uint16_t>(tx.vin.size() + tx.vread.size());
        const uint16_t out_count = static_cast<uint16_t>(tx.vout.size());
        s << version << lock << in_count << out_count;
        for (const auto &txin : tx.vin) {
            s.write(AsBytes(Span{txin.prevout.GetTxId().begin(), 32}));
            s << txin.prevout.GetN() << txin.nSequence << txin.nFlags;
            if (txin.nFlags == 1) {
                WriteCompactSize(s, txin.nPathIndex);
                WriteCompactSize(s, txin.vWitnesses.size());
                for (const auto &w : txin.vWitnesses) {
                    s << w.script;
                    WriteCompactSize(s, w.siblings.size());
                    for (const auto &sib : w.siblings) {
                        s.write(AsBytes(Span{sib.data(), 32}));
                    }
                    WriteCompactSize(s, w.arguments.size());
                    for (const auto &arg : w.arguments) {
                        s << arg;
                    }
                }
            } else if (txin.nFlags == 2) {
                WriteCompactSize(s, txin.fHasCoinbaseData ? 1 : 0);
                if (txin.fHasCoinbaseData) {
                    s << txin.vCoinbaseData;
                }
            } else if (txin.nFlags == 4) {
                // An expired spend is its outpoint, sequence and flags.
            } else {
                const auto &w = txin.vWitnesses[0];
                s << w.script;
                WriteCompactSize(s, w.siblings.size());
                for (const auto &sib : w.siblings) {
                    s.write(AsBytes(Span{sib.data(), 32}));
                }
                WriteCompactSize(s, w.arguments.size());
                for (const auto &arg : w.arguments) {
                    s << arg;
                }
            }
        }
        for (const auto &read : tx.vread) {
            // A read input: outpoint, sequence ffffffff, flags 05.
            s.write(AsBytes(Span{read.GetTxId().begin(), 32}));
            s << read.GetN() << uint32_t{CTxIn::SEQUENCE_FINAL}
              << lotus::v2::INPUT_FLAG_READ;
        }
        for (const auto &txout : tx.vout) {
            const uint64_t val = static_cast<uint64_t>(
                std::max<int64_t>(0, txout.nValue / SATOSHI));
            s << txout.nFlags << val;
            if ((txout.nFlags & 1) != 0) {
                s.write(AsBytes(Span{txout.tokenId.begin(), 32}));
            }
            if ((txout.nFlags & 4) != 0) {
                s.write(AsBytes(Span{txout.stateRoot.begin(), 32}));
            }
            WriteCompactSize(s, txout.vBranches.size());
            for (const auto &b : txout.vBranches) {
                s.write(AsBytes(Span{b.data(), 32}));
            }
            WriteCompactSize(s, txout.vPaths.size());
            for (const auto &p : txout.vPaths) {
                WriteCompactSize(s, p.size());
                for (uint8_t idx : p) {
                    WriteCompactSize(s, idx);
                }
            }
        }
    }
}

/**
 * The basic transaction that is broadcasted on the network and contained in
 * blocks. A transaction can contain multiple inputs and outputs.
 */
class CTransaction;

/** Precompute sighash midstate to avoid quadratic hashing */
struct PrecomputedTransactionData {
    uint256 hashPrevouts, hashSequence, hashOutputs;

    PrecomputedTransactionData()
        : hashPrevouts(), hashSequence(), hashOutputs() {}

    PrecomputedTransactionData(const PrecomputedTransactionData &txdata) =
        default;
    PrecomputedTransactionData &
    operator=(const PrecomputedTransactionData &txdata) = default;

    template <class T> explicit PrecomputedTransactionData(const T &tx);

    /**
     * Copy the midstate cached when the CTransaction was constructed instead
     * of hashing again.
     */
    explicit PrecomputedTransactionData(const CTransaction &tx);

    /** Hash the midstate of tx. */
    template <class T> static PrecomputedTransactionData Compute(const T &tx);
};

/**
 * The basic transaction that is broadcasted on the network and contained in
 * blocks. A transaction can contain multiple inputs and outputs.
 */
/**
 * A serialized transaction whose structure has been checked, with its input
 * and output counts. Used to build a CTransaction from these bytes.
 */
struct TransactionWire {
    Span<const uint8_t> bytes;
    uint32_t n_inputs{0};
    uint32_t n_outputs{0};
    size_t long_script_bytes{0};
    // Read inputs (vread) of a version 7 transaction.
    uint32_t n_reads{0};
    // Used only during immediate construction from an in-memory mutable tx.
    const CMutableTransaction *source{nullptr};
    // Consumed synchronously by the builder; never retained by CTransaction.
    CMutableTransaction *movable_source{nullptr};
};

/** Whether a script of this size is stored outside CScript's inline buffer. */
constexpr bool IsLongScript(uint64_t size) {
    return size > CScriptBase::STATIC_SIZE;
}

/** Per-thread scratch buffer for serialized transaction bytes. */
std::vector<uint8_t> &TransactionScratchBuffer();

/**
 * Find the serialized transaction at the start of bytes, checking its
 * structure exactly like ReadTransactionWire, without copying it.
 */
TransactionWire ScanTransactionWire(Span<const uint8_t> bytes,
                                    CMutableTransaction *decoded = nullptr);

/** Streams whose unread bytes are contiguous in memory, such as DataStream. */
template <typename Stream>
concept ContiguousReadStream = requires(Stream &s, size_t n) {
    { UCharCast(s.data()) } -> std::convertible_to<const uint8_t *>;
    { s.size() } -> std::convertible_to<size_t>;
    s.ignore(n);
};

/**
 * Read one serialized transaction from s into buf, checking its structure
 * exactly like CMutableTransaction deserialization does. buf is reused, so
 * the result is only valid until buf is next modified.
 */
template <typename Stream>
TransactionWire ReadTransactionWire(Stream &s, std::vector<uint8_t> &buf,
                                    CMutableTransaction *decoded = nullptr);

/**
 * Read one serialized transaction from s and return build(wire). Bytes of a
 * contiguous stream are used where they are, and only consumed once build
 * has returned; other streams are read into the per-thread scratch buffer.
 */
template <typename Stream, typename Build>
auto ReadTransactionWith(Stream &s, Build &&build);

/**
 * The basic transaction that is broadcasted on the network and contained in
 * blocks. A transaction can contain multiple inputs and outputs.
 *
 * A CTransaction stores its inputs and outputs in one allocation, followed by
 * the bytes of every script longer than CScript's inline capacity, which
 * those scripts borrow. A CTransactionRef also shares that allocation with
 * its reference count (see MakeTransactionRef).
 */
class CTransaction {
public:
    // Default transaction version: a legacy transaction, as in eCash. A
    // version 7 transaction is built explicitly.
    // INHERITED-FORMAT-ONLY: the default version of a transaction built in
    // code is 2, the inherited format. It needs to be 7, after every builder
    // that relies on the default sets its version or is converted.
    static constexpr uint32_t CURRENT_VERSION{2};

    // Consensus: Valid min/max for nVersion, enforced as a consensus rule after
    // Wellington.
    static constexpr uint32_t MIN_VERSION = 1, MAX_VERSION = 7;

    // The fields are const because the cached hash and size describe them; a
    // CTransaction is never modified after construction.
    const Span<const CTxIn> vin;
    const Span<const CTxOut> vout;
    // Version 7 only: the outpoints of the read inputs (flags 05), which
    // follow vin on the wire. A read coin is not spent: vin, the coin set
    // update, the fee and every conflict index ignore it.
    const Span<const COutPoint> vread;
    const uint32_t nVersion;
    // Version 1 or 2: the lock time. Version 7: the legacy view of nV2Lock
    // (its value, truncated to 32 bits), for display only.
    const uint32_t nLockTime;
    // Version 7 only: the V2 lock (value << 8 | kind).
    const uint64_t nV2Lock{0};

    /** Bytes needed to hold the inputs, outputs and long scripts of wire. */
    static size_t StorageSize(const TransactionWire &wire);

    /** Construct a CTransaction that qualifies as IsNull() */
    CTransaction();

    /** Convert a CMutableTransaction into a CTransaction. */
    explicit CTransaction(const CMutableTransaction &tx);

    /**
     * Build from wire inside caller-provided storage of StorageSize(wire)
     * bytes, which must outlive this object. Used by MakeTransactionRef.
     */
    CTransaction(const TransactionWire &wire, void *storage);

    /** Shared through CTransactionRef, never copied or moved. */
    CTransaction(const CTransaction &) = delete;
    CTransaction &operator=(const CTransaction &) = delete;

    ~CTransaction();

    template <typename Stream> inline void Serialize(Stream &s) const {
        if constexpr (std::is_same_v<std::remove_cvref_t<Stream>,
                                     SizeComputer>) {
            s.seek(m_serialize_size);
            return;
        }
        if (HasCachedWireBytes()) {
            s.write(MakeByteSpan(GetCachedWireBytes()));
            return;
        }
        s.write(MakeByteSpan(SerializeToScratch()));
    }

    bool HasCachedWireBytes() const noexcept {
        return m_wire_data != nullptr && m_serialize_size > 0;
    }

    /** Bytes of GetStorageSize() that only duplicate the decoded fields. */
    size_t RetainedWireBytes() const noexcept {
        return m_wire_data != nullptr ? m_serialize_size : 0;
    }

    Span<const uint8_t> GetCachedWireBytes() const noexcept {
        return HasCachedWireBytes()
                   ? Span<const uint8_t>{m_wire_data, m_serialize_size}
                   : Span<const uint8_t>{};
    }

    /**
     * This deserializing constructor is provided instead of an Unserialize
     * method. Unserialize is not possible, since it would require overwriting
     * const fields.
     */
    template <typename Stream>
    CTransaction(deserialize_type, Stream &s)
        : CTransaction(ReadTransactionWith(s, &CTransaction::OwnedLayout)) {}

    bool IsNull() const { return vin.empty() && vout.empty(); }

    TxId GetId() const { return TxId(hash); }
    TxHash GetHash() const { return TxHash(m_witness_hash); }
    const uint256 &GetOutputsHash() const { return m_outputs_hash; }
    /**
     * The V2 transaction of a version 7 transaction. For a version 1 or 2
     * transaction this is a projection that maps each legacy script to a V0
     * leaf; it is not the transaction and is used only by the Chronik index
     * until it indexes legacy transactions by their own form.
     */
    lotus::v2::Transaction ToV2Transaction() const;

    /** Bytes used by the inputs, outputs and long scripts. */
    size_t GetStorageSize() const;

    /**
     * Sighash midstate (hashPrevouts, hashSequence, hashOutputs), computed on
     * first call and immutable afterwards, so safe to share across threads.
     */
    const PrecomputedTransactionData &GetPrecomputedData() const {
        if (m_precomputed_state.load(std::memory_order_acquire) ==
            PRECOMPUTED_READY) {
            return m_precomputed;
        }
        return FillPrecomputedData();
    }

    // Return sum of txouts.
    Amount GetValueOut() const;

    /** The number of coins the transaction creates (CTxOut::CreatesCoin). */
    size_t CoinOutputCount() const;

    /**
     * Get the total transaction size in bytes.
     * @return Total transaction size in bytes
     */
    unsigned int GetTotalSize() const { return m_serialize_size; }

    bool IsCoinBase() const {
        return (vin.size() == 1 &&
                (nVersion == 7 ? vin[0].nFlags == 2 : vin[0].prevout.IsNull()));
    }

    friend bool operator==(const CTransaction &a, const CTransaction &b) {
        return a.GetHash() == b.GetHash();
    }

    friend bool operator!=(const CTransaction &a, const CTransaction &b) {
        return !(a == b);
    }

    std::string ToString() const;

private:
    /** Inputs, outputs, long scripts and wire bytes placed in storage. */
    struct Layout {
        Span<const CTxIn> vin;
        Span<const CTxOut> vout;
        Span<const COutPoint> vread;
        uint256 hash;
        uint32_t serialize_size;
        uint32_t long_script_bytes;
        const uint8_t *wire_data{nullptr};
        uint32_t nVersion;
        uint32_t nLockTime;
        uint64_t nV2Lock;
        bool owned;
    };
    static Layout Place(const TransactionWire &wire, void *storage,
                        bool owned);
    static Layout OwnedLayout(const TransactionWire &wire);
    explicit CTransaction(const Layout &layout);

    uint256 hash;
    uint256 m_witness_hash;
    uint256 m_outputs_hash;
    uint32_t m_serialize_size{0};
    const uint32_t m_long_script_bytes;
    const uint8_t *const m_wire_data{nullptr};
    const bool m_owns_storage;
    uint256 ComputeHash() const;
    uint256 ComputeWitnessHash() const;
    void InitHashes();

    /**
     * Sighash midstate, filled on first use. The storage lives inline so the
     * fill never allocates; m_precomputed_state publishes it exactly once.
     */
    enum : uint8_t { PRECOMPUTED_EMPTY, PRECOMPUTED_WRITING, PRECOMPUTED_READY };
    mutable std::atomic<uint8_t> m_precomputed_state{PRECOMPUTED_EMPTY};
    mutable PrecomputedTransactionData m_precomputed;

    const PrecomputedTransactionData &FillPrecomputedData() const;

    /**
     * Serialize into a per-thread buffer, valid until the next call on this
     * thread, so a stream receives the transaction in a single write.
     */
    Span<const uint8_t> SerializeToScratch() const;
};

inline PrecomputedTransactionData::PrecomputedTransactionData(const CTransaction &tx)
    : PrecomputedTransactionData(tx.GetPrecomputedData()) {}

/**
 * A mutable version of CTransaction.
 */
class CMutableTransaction {
public:
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    // Version 7 only: read inputs (see CTransaction::vread).
    std::vector<COutPoint> vread;
    uint32_t nVersion;
    // Version 1 or 2: the lock time. Version 7: must be the legacy view of
    // nV2Lock (uint32_t(nV2Lock >> 8)).
    uint32_t nLockTime;
    // Version 7 only: the V2 lock (value << 8 | kind).
    uint64_t nV2Lock{0};

    CMutableTransaction();
    explicit CMutableTransaction(const CTransaction &tx);

    template <typename Stream> inline void Serialize(Stream &s) const {
        SerializeTransaction(*this, s);
    }

    template <typename Stream> inline void Unserialize(Stream &s) {
        UnserializeTransaction(*this, s);
    }

    template <typename Stream>
    CMutableTransaction(deserialize_type, Stream &s) {
        Unserialize(s);
    }

    lotus::v2::Transaction ToV2Transaction() const;
    static CMutableTransaction
    FromV2Transaction(const lotus::v2::Transaction &tx);

    /**
     * Compute the id and hash of this CMutableTransaction. This is computed on
     * the fly, as opposed to GetId() and GetHash() in CTransaction, which uses
     * a cached result.
     */
    TxId GetId() const;
    TxHash GetHash() const;

    friend bool operator==(const CMutableTransaction &a,
                           const CMutableTransaction &b) {
        return a.GetHash() == b.GetHash();
    }
};

using CTransactionRef = std::shared_ptr<const CTransaction>;

/**
 * Transaction storage comes from process-wide thread-safe slabs, one per size
 * class (transactions are created on network/RPC threads and often released
 * on validation threads). Oversized requests use the heap.
 */
void *AllocateTransactionStorage(size_t bytes);
void DeallocateTransactionStorage(void *p, size_t bytes) noexcept;

/**
 * Storage requested from TransactionRefAllocator, which fills in its address
 * when the control block is allocated.
 */
struct TransactionStorageRequest {
    size_t storage_bytes;
    void *storage{nullptr};
};

/**
 * Allocator that places a transaction's storage directly after the shared_ptr
 * control block, in the same allocation.
 */
template <typename T> class TransactionRefAllocator {
public:
    using value_type = T;

    explicit TransactionRefAllocator(TransactionStorageRequest &request) noexcept
        : m_request(&request), m_storage_bytes(request.storage_bytes) {}
    template <typename U>
    TransactionRefAllocator(const TransactionRefAllocator<U> &other) noexcept
        : m_request(other.m_request), m_storage_bytes(other.m_storage_bytes) {}

    T *allocate(size_t n) {
        assert(n == 1);
        auto *p = static_cast<std::byte *>(
            AllocateTransactionStorage(HeadSize() + m_storage_bytes));
        m_request->storage = p + HeadSize();
        return reinterpret_cast<T *>(p);
    }
    void deallocate(T *p, size_t n) noexcept {
        DeallocateTransactionStorage(p, HeadSize() + m_storage_bytes);
    }

    template <typename U> struct rebind {
        using other = TransactionRefAllocator<U>;
    };

    friend bool operator==(const TransactionRefAllocator &a,
                           const TransactionRefAllocator &b) noexcept {
        return a.m_storage_bytes == b.m_storage_bytes;
    }
    friend bool operator!=(const TransactionRefAllocator &a,
                           const TransactionRefAllocator &b) noexcept {
        return !(a == b);
    }

private:
    template <typename U> friend class TransactionRefAllocator;

    static constexpr size_t HeadSize() noexcept {
        return (sizeof(T) + alignof(std::max_align_t) - 1) &
               ~(alignof(std::max_align_t) - 1);
    }

    /** Only used by allocate(), during MakeTransactionRef. */
    TransactionStorageRequest *m_request;
    size_t m_storage_bytes;
};

/** Build a CTransactionRef around wire in a single allocation. */
CTransactionRef MakeTransactionRef(const TransactionWire &wire);
/** A reference to a null transaction (see CTransaction()). */
CTransactionRef MakeTransactionRef();
CTransactionRef MakeTransactionRef(const CMutableTransaction &tx);

/** Keep the authoritative decode alive until placement has moved its fields. */
template <typename Stream, typename Build>
auto ReadTransactionWith(Stream &s, Build &&build) {
    CMutableTransaction decoded;
    if constexpr (ContiguousReadStream<Stream>) {
        const TransactionWire wire = ScanTransactionWire(
            {UCharCast(s.data()), size_t(s.size())}, &decoded);
        auto result = build(wire);
        s.ignore(wire.bytes.size());
        return result;
    } else {
        return build(ReadTransactionWire(s, TransactionScratchBuffer(), &decoded));
    }
}

/**
 * Deserialize transaction references (P2P tx messages, block vtx, disk) into
 * a single allocation as well.
 */
template <> struct SharedPtrDeserializer<CTransaction> {
    template <typename Stream> static CTransactionRef Make(Stream &s) {
        return ReadTransactionWith(s, [](const TransactionWire &wire) {
            return MakeTransactionRef(wire);
        });
    }
};


/** Record exact native bytes while using the authoritative native framing parser. */
template <typename Stream> class TransactionWireRecorder {
    Stream &source;
    std::vector<uint8_t> &bytes;
public:
    TransactionWireRecorder(Stream &s, std::vector<uint8_t> &b) : source(s), bytes(b) {}
    void read(Span<std::byte> out) {
        source.read(out);
        bytes.insert(bytes.end(), UCharCast(out.data()), UCharCast(out.data()) + out.size());
    }
    template <typename T> TransactionWireRecorder &operator>>(T &obj) {
        ::Unserialize(*this, obj);
        return *this;
    }
};
template <typename Stream>
TransactionWire ReadTransactionWire(Stream &s, std::vector<uint8_t> &buf,
                                    CMutableTransaction *retained) {
    buf.clear();
    TransactionWireRecorder<Stream> recorder{s, buf};
    CMutableTransaction temporary;
    CMutableTransaction &decoded = retained ? *retained : temporary;
    UnserializeTransaction(decoded, recorder);
    TransactionWire wire{buf, static_cast<uint32_t>(decoded.vin.size()),
                         static_cast<uint32_t>(decoded.vout.size())};
    wire.n_reads = static_cast<uint32_t>(decoded.vread.size());
    wire.movable_source = retained;
    for (const auto &in : decoded.vin)
        if (IsLongScript(in.scriptSig.size())) wire.long_script_bytes += in.scriptSig.size();
    for (const auto &out : decoded.vout)
        if (IsLongScript(out.scriptPubKey.size())) wire.long_script_bytes += out.scriptPubKey.size();
    return wire;
}

/**
 * The fee of a transaction that is not a coinbase: the native value it spends
 * (native_in, the sum of the values of its spent coins that carry no token)
 * less the native value of all of its outputs. A burn output is an output:
 * the value on it is destroyed and is not part of the fee, so it is neither
 * shared with the coinbase nor counted toward the lifespan of the
 * transaction's coins. This is the one definition of the fee; block
 * validation, the mempool and the state tree all take it from here.
 */
Amount TransactionFee(const CTransaction &tx, const Amount native_in);

/**
 * The fee share and expiration height of every coin `tx` creates in a block
 * at `height`, given its fee (TransactionFee; ignored for a coinbase) and the
 * rent rate of that block (V2RentRateAfter its parent).
 */
lotus::v2::CoinTerms CoinTermsOf(const CTransaction &tx, uint64_t height,
                                 const Amount fee,
                                 const lotus::v2::RentRate &rent);

#endif // BITCOIN_PRIMITIVES_TRANSACTION_H
