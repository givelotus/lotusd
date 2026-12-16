// Copyright (c) 2026 The Lotusia Stewardship
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Digest vectors for ADR 004, rules 2 and 3 (DEV-451): the chain anchor
// appended to every signature preimage, and the SIGHASH_NONE / SIGHASH_SINGLE
// refusal, both under SCRIPT_ENABLE_CHAIN_ANCHOR.
//
// The fixture is one P2PKH input worth 100000000 satoshis, two normal
// outputs (50000000 and 40000000 satoshis), and the ADR 004 split marker
// (-2 satoshis). All digests below were computed independently of this tree
// by porting the three serializers byte-for-byte; the without-anchor digests
// are the ADR 003 digests for the same fixture, and the with-anchor digests
// use the real Lotusia mainnet anchor, the block at height 1,428,771.

#include <consensus/amount.h>
#include <blockindex.h>
#include <chainparams.h>
#include <consensus/chain_anchor.h>
#include <consensus/params.h>
#include <consensus/split_marker.h>
#include <hash.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_exec_data.h>
#include <script/script_flags.h>
#include <script/sighashtype.h>
#include <sync.h>
#include <test/data/split-marker-chain-anchor-vectors.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
#include <optional>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(chain_anchor_tests, BasicTestingSetup)

namespace {

// The real Lotusia mainnet anchor: the block at height 1,428,771, in
// display (RPC) order. Internal byte order is the reverse.
const std::string MAINNET_ANCHOR_HEX =
    "00000000004111e12901565a58cf742179df60679dba1c47696ba0cff0f6927c";

// The prevout scriptPubKey: a P2PKH script that is not the marker.
const CScript PREVOUT_SCRIPT = CScript()
    << OP_DUP << OP_HASH160 << std::vector<uint8_t>(20, 0x01)
    << OP_EQUALVERIFY << OP_CHECKSIG;

constexpr Amount INPUT_AMOUNT = 100000000 * SATOSHI;
constexpr Amount RECIPIENT_VALUE = 50000000 * SATOSHI;
constexpr Amount CHANGE_VALUE = 40000000 * SATOSHI;
constexpr Amount MARKER_VALUE = -2 * SATOSHI;

// A fixed secret so the script-level vectors are reproducible.
CKey MakeTestKey() {
    CKey key;
    const std::vector<uint8_t> secret(32, 0x2a);
    key.Set(secret.begin(), secret.end(), true);
    BOOST_CHECK(key.IsValid());
    return key;
}

// The digest-vector fixture: one P2PKH input, two normal outputs, and the
// ADR 004 split marker last.
CMutableTransaction BuildVectorTx() {
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.push_back(
        CTxIn(COutPoint(TxId(uint256S(
                  "0102030405060708090a0b0c0d0e0f1011121314151617181"
                  "91a1b1c1d1e1f20")),
                  0),
              CScript(),
              0xffffffff));
    mtx.vout.push_back(
        CTxOut(RECIPIENT_VALUE,
               CScript() << OP_DUP << OP_HASH160
                         << std::vector<uint8_t>(20, 0x02)
                         << OP_EQUALVERIFY << OP_CHECKSIG));
    mtx.vout.push_back(
        CTxOut(CHANGE_VALUE,
               CScript() << OP_DUP << OP_HASH160
                         << std::vector<uint8_t>(20, 0x03)
                         << OP_EQUALVERIFY << OP_CHECKSIG));
    mtx.vout.push_back(CTxOut(MARKER_VALUE, SplitMarkerScript()));
    return mtx;
}

// Installs an anchor and rule state for the test's duration, then restores
// whatever was there before (the module is global state shared by suites).
class AnchorScope {
    uint256 previousAnchor_ = GetChainAnchorBlockHash();
    bool previousActive_ = IsChainAnchorRuleActive();

public:
    AnchorScope(const uint256 &anchor, bool active) {
        SetChainAnchorBlockHash(anchor);
        SetChainAnchorRuleActive(active);
    }
    ~AnchorScope() {
        SetChainAnchorBlockHash(previousAnchor_);
        SetChainAnchorRuleActive(previousActive_);
    }
};

uint256 ComputeDigest(const CTransaction &tx,
                      const std::optional<ScriptExecutionData> &execdata,
                      const CScript &scriptCode, SigHashType sigHashType,
                      const PrecomputedTransactionData &cache,
                      uint32_t flags) {
    uint256 sighash;
    BOOST_CHECK(SignatureHash(sighash, execdata, scriptCode, tx, 0, sigHashType,
                              INPUT_AMOUNT, &cache, flags));
    return sighash;
}

} // namespace

BOOST_AUTO_TEST_CASE(anchor_storage_roundtrip) {
    AnchorScope scope(uint256S(MAINNET_ANCHOR_HEX), true);
    BOOST_CHECK_EQUAL(GetChainAnchorBlockHash().GetHex(), MAINNET_ANCHOR_HEX);
    BOOST_CHECK(IsChainAnchorRuleActive());

    // An unset anchor is the null hash, and gated hashing must fail rather
    // than fall back to a zero anchor (tested below).
    AnchorScope unset(uint256(), false);
    BOOST_CHECK(GetChainAnchorBlockHash().IsNull());
    BOOST_CHECK(!IsChainAnchorRuleActive());
}

BOOST_AUTO_TEST_CASE(vendored_vector_file_is_pinned) {
    // The vendored conformance vectors (ADR 004, rules 2 and 3) are a
    // verbatim copy of the canonical file,
    // docs/conformance/split-marker-chain-anchor-vectors.json, which lives
    // in the private decision monorepo this tree cannot read. The SHA-256
    // below is the agreement between the two: the same hash is pinned at
    // test time by every public consumer (xpi-ts, bitcoinsuite,
    // lotus-test-suite), so each surface proves it carries the same bytes
    // without reaching the monorepo. Compare the digest bytes directly:
    // uint256::GetHex() prints the reversed display form.
    CSHA256 sha;
    sha.Write(json_tests::split_marker_chain_anchor_vectors,
              sizeof(json_tests::split_marker_chain_anchor_vectors));
    uint256 pinned;
    sha.Finalize(pinned.begin());
    const std::vector<uint8_t> expected = ParseHex(
        "ed230402df4ea48cbda891b64ce7c98a77cff8f01f66e44330a03469d848b575");
    BOOST_CHECK_EQUAL(expected.size(), uint256().size());
    BOOST_CHECK(memcmp(pinned.begin(), expected.data(), expected.size()) == 0);
}

BOOST_AUTO_TEST_CASE(digest_vectors_bip143) {
    AnchorScope scope(uint256S(MAINNET_ANCHOR_HEX), true);
    CMutableTransaction mtx = BuildVectorTx();
    CTransaction tx{mtx};
    PrecomputedTransactionData cache(tx, {CTxOut(INPUT_AMOUNT, PREVOUT_SCRIPT)});

    const uint32_t replay_flags =
        SCRIPT_ENABLE_SIGHASH_FORKID | SCRIPT_ENABLE_REPLAY_PROTECTION;
    const uint32_t anchor_flags = replay_flags | SCRIPT_ENABLE_CHAIN_ANCHOR;

    // BIP143 ALL|FORKID.
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT,
                      SigHashType().withForkId(), cache, replay_flags)
            .GetHex(),
        "d6393db8a867e934da37aa56bb5bc587f6e83c704ecec8f756ef70447f014de6");
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT,
                      SigHashType().withForkId(), cache, anchor_flags)
            .GetHex(),
        "78344d898c9ea04c5ca6d7f6bd5d97578cc648cb47d43632e36ad6236944396c");

    // BIP143 ALL|FORKID|ANYONECANPAY: accepted, carries fork id and anchor.
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT,
                      SigHashType().withForkId().withAnyoneCanPay(), cache,
                      replay_flags)
            .GetHex(),
        "311438a003b3a4755667226cd1768e60385ee6be9a0013b1fb729564d630839b");
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT,
                      SigHashType().withForkId().withAnyoneCanPay(), cache,
                      anchor_flags)
            .GetHex(),
        "0234c1b52c522fb1d6de324265b1eae89352c4e64f925c7702feae15d0cb9bca");
}

BOOST_AUTO_TEST_CASE(digest_vectors_lotus) {
    AnchorScope scope(uint256S(MAINNET_ANCHOR_HEX), true);
    CMutableTransaction mtx = BuildVectorTx();
    CTransaction tx{mtx};
    PrecomputedTransactionData cache(tx, {CTxOut(INPUT_AMOUNT, PREVOUT_SCRIPT)});

    const uint32_t replay_flags =
        SCRIPT_ENABLE_SIGHASH_FORKID | SCRIPT_ENABLE_REPLAY_PROTECTION;
    const uint32_t anchor_flags = replay_flags | SCRIPT_ENABLE_CHAIN_ANCHOR;

    // SIGHASH_LOTUS ALL|LOTUS.
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT,
                      SigHashType().withLotus(), cache, replay_flags)
            .GetHex(),
        "85274f3a10316a3f5437ce5a54a55052bd36adb09ed8323c255d7b3cb03daff6");
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT,
                      SigHashType().withLotus(), cache, anchor_flags)
            .GetHex(),
        "dd46aecfa890c7cbdcbcef1922df9a7de29ade408acd7a06d942d6082b30dd73");

    // SIGHASH_LOTUS ALL|LOTUS|ANYONECANPAY: accepted, carries fork id and
    // anchor.
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT,
                      SigHashType().withLotus().withAnyoneCanPay(), cache,
                      replay_flags)
            .GetHex(),
        "d6148f5dcfbde21db0f23b7bb8f89b4116642ec8abdb612be51864203185268d");
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT,
                      SigHashType().withLotus().withAnyoneCanPay(), cache,
                      anchor_flags)
            .GetHex(),
        "f2c0e3456e0c51e366185a697f4efea6dd65e1b72582b0e3b32975a3ea55fda8");

    // Taproot exec data variants: the anchor still lands at the end of the
    // preimage (codeseparator position 0xffffffff, executed script hash
    // 0xaaaa...aa).
    const ScriptExecutionData execdata(
        uint256S("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                 "aaaaaaaa"),
        0xffffffff);
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::optional<ScriptExecutionData>(execdata),
                      PREVOUT_SCRIPT, SigHashType().withLotus(), cache, replay_flags)
            .GetHex(),
        "150ea352acf278672f1339e21da57b9f0b61d62d656aa787dd1ffebeb817303a");
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::optional<ScriptExecutionData>(execdata),
                      PREVOUT_SCRIPT, SigHashType().withLotus(), cache, anchor_flags)
            .GetHex(),
        "d412879cfe0d1d6d6c2906b50ce5e780b3add847d380f25f459844d2e86bd8f8");
}

BOOST_AUTO_TEST_CASE(digest_vectors_legacy) {
    AnchorScope scope(uint256S(MAINNET_ANCHOR_HEX), true);
    CMutableTransaction mtx = BuildVectorTx();
    CTransaction tx{mtx};
    PrecomputedTransactionData cache(tx, {CTxOut(INPUT_AMOUNT, PREVOUT_SCRIPT)});

    const uint32_t replay_flags =
        SCRIPT_ENABLE_SIGHASH_FORKID | SCRIPT_ENABLE_REPLAY_PROTECTION;
    const uint32_t anchor_flags = replay_flags | SCRIPT_ENABLE_CHAIN_ANCHOR;

    // The legacy serializer carries the anchor too. On-chain it cannot
    // verify: SCRIPT_ENABLE_SIGHASH_FORKID is always set and
    // CheckSighashEncoding then refuses a hash type with neither FORKID nor
    // LOTUS (MUST_USE_FORKID), so this vector is for offline verifiers only.
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT, SigHashType(), cache,
                      replay_flags)
            .GetHex(),
        "d7c9e838fb228236b72d683fc1e6d3d2d40ce77aad7a8edc422e01d85b7ffa99");
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT, SigHashType(), cache,
                      anchor_flags)
            .GetHex(),
        "459b36965876c23fb2b5df95be70d207e7e24114b96a699a403f71d420a2451a");
}

BOOST_AUTO_TEST_CASE(missing_anchor_fails_gated_signature_hash) {
    // No anchor observed: every gated signature hash fails instead of
    // falling back to a zero anchor. Each serializer is covered.
    AnchorScope scope(uint256(), true);
    CMutableTransaction mtx = BuildVectorTx();
    CTransaction tx{mtx};
    PrecomputedTransactionData cache(tx, {CTxOut(INPUT_AMOUNT, PREVOUT_SCRIPT)});

    const uint32_t anchor_flags = SCRIPT_ENABLE_SIGHASH_FORKID |
                            SCRIPT_ENABLE_REPLAY_PROTECTION |
                            SCRIPT_ENABLE_CHAIN_ANCHOR;

    uint256 sighash;
    BOOST_CHECK(!SignatureHash(sighash, std::nullopt, PREVOUT_SCRIPT, tx, 0,
                               SigHashType().withForkId(), INPUT_AMOUNT,
                               &cache, anchor_flags));
    BOOST_CHECK(!SignatureHash(sighash, std::nullopt, PREVOUT_SCRIPT, tx, 0,
                               SigHashType().withLotus(), INPUT_AMOUNT, &cache,
                               anchor_flags));
    BOOST_CHECK(!SignatureHash(sighash, std::nullopt, PREVOUT_SCRIPT, tx, 0,
                               SigHashType(), INPUT_AMOUNT, &cache, anchor_flags));

    // Once the anchor is observed the same calls succeed, and they produce
    // the anchored vectors, not zero-anchored digests.
    SetChainAnchorBlockHash(uint256S(MAINNET_ANCHOR_HEX));
    BOOST_CHECK_EQUAL(
        ComputeDigest(tx, std::nullopt, PREVOUT_SCRIPT,
                      SigHashType().withForkId(), cache, anchor_flags)
            .GetHex(),
        "78344d898c9ea04c5ca6d7f6bd5d97578cc648cb47d43632e36ad6236944396c");
}

// The signing-surface refusal helper (DEV-456): the same gate and base
// types the sighash dispatch refuses, reported as a boolean so wallet, RPC
// and lotus-tx errors name the rule instead of failing a signature.
BOOST_AUTO_TEST_CASE(signing_surface_refusal_helper_matches_dispatch) {
    // Gate off: nothing is refused at the surface level, matching the
    // ungated sighash dispatch.
    AnchorScope scope(uint256S(MAINNET_ANCHOR_HEX), false);
    for (bool acp : {false, true}) {
        const SigHashType acp_flag =
            acp ? SigHashType().withAnyoneCanPay() : SigHashType();
        BOOST_CHECK(!ChainAnchorRuleRefusesSigHash(
            acp_flag.withBaseType(BaseSigHashType::NONE)));
        BOOST_CHECK(!ChainAnchorRuleRefusesSigHash(
            acp_flag.withBaseType(BaseSigHashType::SINGLE)));
        BOOST_CHECK(!ChainAnchorRuleRefusesSigHash(
            acp_flag.withBaseType(BaseSigHashType::ALL).withForkId()));
        BOOST_CHECK(!ChainAnchorRuleRefusesSigHash(
            acp_flag.withBaseType(BaseSigHashType::ALL).withLotus()));
    }

    // Gate on: NONE and SINGLE refused, with or without ANYONECANPAY and
    // for every algorithm; ALL untouched.
    SetChainAnchorRuleActive(true);
    for (bool acp : {false, true}) {
        const SigHashType acp_flag =
            acp ? SigHashType().withAnyoneCanPay() : SigHashType();
        BOOST_CHECK(ChainAnchorRuleRefusesSigHash(
            acp_flag.withBaseType(BaseSigHashType::NONE)));
        BOOST_CHECK(ChainAnchorRuleRefusesSigHash(
            acp_flag.withBaseType(BaseSigHashType::SINGLE)));
        BOOST_CHECK(ChainAnchorRuleRefusesSigHash(
            acp_flag.withBaseType(BaseSigHashType::NONE).withForkId()));
        BOOST_CHECK(ChainAnchorRuleRefusesSigHash(
            acp_flag.withBaseType(BaseSigHashType::SINGLE).withLotus()));
        BOOST_CHECK(!ChainAnchorRuleRefusesSigHash(
            acp_flag.withBaseType(BaseSigHashType::ALL).withForkId()));
        BOOST_CHECK(!ChainAnchorRuleRefusesSigHash(
            acp_flag.withBaseType(BaseSigHashType::ALL).withLotus()));
    }

    // The shared error strings name the rule and the unobserved-anchor
    // refusal.
    BOOST_CHECK(std::string(CHAIN_ANCHOR_SIGHASH_REFUSAL)
                    .find("chain anchor rule") != std::string::npos);
    BOOST_CHECK(std::string(CHAIN_ANCHOR_SIGHASH_REFUSAL)
                    .find("SIGHASH_ALL") != std::string::npos);
    BOOST_CHECK(std::string(CHAIN_ANCHOR_UNOBSERVED_REFUSAL)
                    .find("has not been observed") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(none_and_single_are_refused_after_the_gate) {
    // ADR 004, rule 3: NONE and SINGLE still verify after the marker is
    // deleted, so from the gate they are refused at the sighash dispatch,
    // for all three serializers, with and without ANYONECANPAY.
    AnchorScope scope(uint256S(MAINNET_ANCHOR_HEX), true);
    CMutableTransaction mtx = BuildVectorTx();
    CTransaction tx{mtx};
    PrecomputedTransactionData cache(tx, {CTxOut(INPUT_AMOUNT, PREVOUT_SCRIPT)});

    const uint32_t anchor_flags = SCRIPT_ENABLE_SIGHASH_FORKID |
                            SCRIPT_ENABLE_REPLAY_PROTECTION |
                            SCRIPT_ENABLE_CHAIN_ANCHOR;
    const uint32_t replay_flags =
        SCRIPT_ENABLE_SIGHASH_FORKID | SCRIPT_ENABLE_REPLAY_PROTECTION;

    for (bool acp : {false, true}) {
        const SigHashType acp_flag =
            acp ? SigHashType().withAnyoneCanPay() : SigHashType();
        for (BaseSigHashType base :
             {BaseSigHashType::NONE, BaseSigHashType::SINGLE}) {
            const SigHashType legacy = acp_flag.withBaseType(base);
            const SigHashType forkid =
                acp_flag.withBaseType(base).withForkId();
            const SigHashType lotus =
                acp_flag.withBaseType(base).withLotus();

            uint256 sighash;
            // Refused under the gate.
            BOOST_CHECK(!SignatureHash(sighash, std::nullopt, PREVOUT_SCRIPT,
                                       tx, 0, legacy, INPUT_AMOUNT, &cache,
                                       anchor_flags));
            BOOST_CHECK(!SignatureHash(sighash, std::nullopt, PREVOUT_SCRIPT,
                                       tx, 0, forkid, INPUT_AMOUNT, &cache,
                                       anchor_flags));
            BOOST_CHECK(!SignatureHash(sighash, std::nullopt, PREVOUT_SCRIPT,
                                       tx, 0, lotus, INPUT_AMOUNT, &cache,
                                       anchor_flags));

            // Still computable before the gate (their pre-gate behavior is
            // unchanged), whatever the serializer says of them.
            BOOST_CHECK(SignatureHash(sighash, std::nullopt, PREVOUT_SCRIPT,
                                      tx, 0, forkid, INPUT_AMOUNT, &cache,
                                      replay_flags));
            BOOST_CHECK(SignatureHash(sighash, std::nullopt, PREVOUT_SCRIPT,
                                      tx, 0, lotus, INPUT_AMOUNT, &cache,
                                      replay_flags));
        }
    }

    // ALL|ANYONECANPAY passes under the gate for both gated serializers.
    uint256 sighash;
    BOOST_CHECK(SignatureHash(sighash, std::nullopt, PREVOUT_SCRIPT, tx, 0,
                              SigHashType().withForkId().withAnyoneCanPay(),
                              INPUT_AMOUNT, &cache, anchor_flags));
    BOOST_CHECK(SignatureHash(sighash, std::nullopt, PREVOUT_SCRIPT, tx, 0,
                              SigHashType().withLotus().withAnyoneCanPay(),
                              INPUT_AMOUNT, &cache, anchor_flags));
}

BOOST_AUTO_TEST_CASE(ecdsa_and_schnorr_reach_the_same_dispatch) {
    // Both CHECKSIG signature shapes go through the single SignatureHash
    // dispatch: a signature over the anchored digest verifies under the gate
    // whether it is 71-byte ECDSA or 64-byte Schnorr, and a signature over
    // the anchor-less ADR 003 digest fails, proving the anchor is inside the
    // committed digest for both algorithms.
    AnchorScope scope(uint256S(MAINNET_ANCHOR_HEX), true);
    CKey key = MakeTestKey();
    CPubKey pubkey = key.GetPubKey();

    CMutableTransaction mtx = BuildVectorTx();
    CTransaction tx{mtx};
    PrecomputedTransactionData cache(tx, {CTxOut(INPUT_AMOUNT, PREVOUT_SCRIPT)});

    const uint32_t replay_flags =
        SCRIPT_ENABLE_SIGHASH_FORKID | SCRIPT_ENABLE_REPLAY_PROTECTION;
    const uint32_t anchor_flags = replay_flags | SCRIPT_ENABLE_CHAIN_ANCHOR;

    // The P2PK prevout this input spends.
    const CScript p2pk =
        CScript() << ToByteVector(pubkey) << OP_CHECKSIG;

    const uint256 anchored =
        ComputeDigest(tx, std::nullopt, p2pk, SigHashType().withForkId(),
                      cache, anchor_flags);
    const uint256 anchorless =
        ComputeDigest(tx, std::nullopt, p2pk, SigHashType().withForkId(),
                      cache, replay_flags);
    BOOST_CHECK(anchored != anchorless);

    std::vector<uint8_t> ecdsa;
    BOOST_CHECK(key.SignECDSA(anchored, ecdsa));
    ecdsa.push_back(0x41); // ALL|FORKID

    SchnorrSig schnorr;
    BOOST_CHECK(key.SignSchnorr(anchored, schnorr));
    std::vector<uint8_t> schnorr_sig(schnorr.begin(), schnorr.end());
    schnorr_sig.push_back(0x41);

    // ECDSA over the anchored digest verifies; the same signature over the
    // anchor-less digest fails.
    {
        TransactionSignatureChecker checker(&tx, 0, INPUT_AMOUNT, cache);
        ScriptError serror = ScriptError::OK;
        const CScript script_sig = CScript() << ecdsa;
        BOOST_CHECK(VerifyScript(script_sig, p2pk, anchor_flags, checker, &serror));
        std::vector<uint8_t> wrong_ecdsa;
        BOOST_CHECK(key.SignECDSA(anchorless, wrong_ecdsa));
        wrong_ecdsa.push_back(0x41);
        const CScript wrong_sig = CScript() << wrong_ecdsa;
        BOOST_CHECK(!VerifyScript(wrong_sig, p2pk, anchor_flags, checker, &serror));
        BOOST_CHECK(serror == ScriptError::SIG_NULLFAIL);
    }

    // The same two facts for Schnorr.
    {
        TransactionSignatureChecker checker(&tx, 0, INPUT_AMOUNT, cache);
        ScriptError serror = ScriptError::OK;
        const CScript script_sig = CScript() << schnorr_sig;
        BOOST_CHECK(VerifyScript(script_sig, p2pk, anchor_flags, checker, &serror));
        SchnorrSig wrong_schnorr;
        BOOST_CHECK(key.SignSchnorr(anchorless, wrong_schnorr));
        std::vector<uint8_t> wrong_schnorr_sig(wrong_schnorr.begin(),
                                               wrong_schnorr.end());
        wrong_schnorr_sig.push_back(0x41);
        const CScript wrong_sig = CScript() << wrong_schnorr_sig;
        BOOST_CHECK(!VerifyScript(wrong_sig, p2pk, anchor_flags, checker, &serror));
        BOOST_CHECK(serror == ScriptError::SIG_NULLFAIL);
    }

    // At the checker level both shapes take the same path: CheckSig computes
    // the digest through SignatureHash under the same flags.
    {
        GenericTransactionSignatureChecker<CTransaction> checker(
            &tx, 0, INPUT_AMOUNT, cache);
        BOOST_CHECK(checker.CheckSig(ecdsa, ToByteVector(pubkey), std::nullopt,
                                     p2pk, anchor_flags));
        BOOST_CHECK(checker.CheckSig(schnorr_sig, ToByteVector(pubkey),
                                     std::nullopt, p2pk, anchor_flags));
        BOOST_CHECK(!checker.CheckSig(ecdsa, ToByteVector(pubkey),
                                      std::nullopt, p2pk, replay_flags));
    }
}

BOOST_AUTO_TEST_CASE(checkdatasig_is_unaffected) {
    // OP_CHECKDATASIG verifies against SHA-256 of the message and never
    // reaches SignatureHash: the fork id and the anchor do not apply to it,
    // so a CHECKDATASIG script verifies while the anchor rules are active.
    AnchorScope scope(uint256S(MAINNET_ANCHOR_HEX), true);
    CKey key = MakeTestKey();
    CPubKey pubkey = key.GetPubKey();

    const std::vector<uint8_t> message(16, 0x11);
    uint256 message_hash;
    CSHA256().Write(message.data(), message.size()).Finalize(message_hash.begin());

    std::vector<uint8_t> sig;
    BOOST_CHECK(key.SignECDSA(message_hash, sig));

    const uint32_t flags = SCRIPT_ENABLE_SIGHASH_FORKID |
                           SCRIPT_ENABLE_REPLAY_PROTECTION |
                           SCRIPT_ENABLE_CHAIN_ANCHOR;

    CMutableTransaction mtx = BuildVectorTx();
    CTransaction tx{mtx};
    PrecomputedTransactionData cache(tx, {CTxOut(INPUT_AMOUNT, PREVOUT_SCRIPT)});
    TransactionSignatureChecker checker(&tx, 0, INPUT_AMOUNT, cache);

    // sig and message are pushes in the scriptSig; the opcode lives in the
    // scriptPubKey, as in the existing CHECKDATASIG suite.
    const CScript script_sig = CScript() << sig << message;
    const CScript script_pubkey =
        CScript() << ToByteVector(pubkey) << OP_CHECKDATASIG;
    ScriptError serror = ScriptError::OK;
    const bool plain = VerifyScript(script_sig, script_pubkey,
                                    SCRIPT_VERIFY_NONE, checker, &serror);
    ScriptError serror2 = ScriptError::OK;
    const bool gated =
        VerifyScript(script_sig, script_pubkey, flags, checker, &serror2);
    BOOST_CHECK_MESSAGE(
        plain, "CHECKDATASIG plain serror=" << ScriptErrorString(serror));
    BOOST_CHECK_MESSAGE(gated, "CHECKDATASIG gated serror="
                                   << ScriptErrorString(serror2)
                                   << " plain=" << plain);
}

// The seeding behavior needs a real chain: the anchor is this chain's own
// block at the anchor height, read from the block index at the tip.
BOOST_FIXTURE_TEST_CASE(seed_chain_anchor_write_once, TestChain100Setup) {
    LOCK(cs_main);
    const uint256 genesis =
        m_node.chainman->ActiveChain()[0]->GetBlockHash();
    const int64_t tip_mtp =
        m_node.chainman->ActiveChain().Tip()->GetMedianTimePast();

    // The fixture's own block connections already seeded the anchor (the
    // regtest anchor height is 0), so start from the unseeded state to
    // exercise the deferred paths.
    SetChainAnchorBlockHash(uint256());
    BOOST_CHECK(GetChainAnchorBlockHash().IsNull());

    Consensus::Params params = m_node.chainman->GetConsensus();

    // The rule is active at the tip's median time past: with the gate above
    // it the seed leaves the rule inactive, and with the tip below the
    // anchor height (regtest anchors height 0; anything above the tip is
    // out of reach) the anchor stays unset.
    params.secondKingsActivationTime = tip_mtp + 1000;
    params.chainAnchorHeight = 9999;
    SeedChainAnchor(params, *m_node.chainman);
    BOOST_CHECK(!IsChainAnchorRuleActive());
    BOOST_CHECK(GetChainAnchorBlockHash().IsNull());

    // Flipping the gate below the tip's median time past flips the rule.
    params.secondKingsActivationTime = tip_mtp - 1000;
    SeedChainAnchor(params, *m_node.chainman);
    BOOST_CHECK(IsChainAnchorRuleActive());
    BOOST_CHECK(GetChainAnchorBlockHash().IsNull());

    // With the anchor height covered, the first seeding call wins: the
    // anchor is the chain's genesis block, and a second call does not move
    // it.
    params.chainAnchorHeight = 0;
    SeedChainAnchor(params, *m_node.chainman);
    BOOST_CHECK(GetChainAnchorBlockHash() == genesis);
    SeedChainAnchor(params, *m_node.chainman);
    BOOST_CHECK(GetChainAnchorBlockHash() == genesis);

    // Leave the process-global anchor state as it was found, so the other
    // suites are order-independent.
    SetChainAnchorBlockHash(uint256());
    SetChainAnchorRuleActive(false);
    BOOST_CHECK(GetChainAnchorBlockHash().IsNull());
    BOOST_CHECK(!IsChainAnchorRuleActive());
}

BOOST_AUTO_TEST_SUITE_END()
