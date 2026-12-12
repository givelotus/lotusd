#include "signing.h"

#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>

using namespace lotus::v2;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition))                                                      \
            throw std::runtime_error("check failed: " #condition);             \
    } while (false)

namespace {
std::vector<uint8_t> Hex(const std::string &hex) {
    CHECK(hex.size() % 2 == 0);
    auto digit = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::runtime_error("hex");
    };
    std::vector<uint8_t> out;
    for (size_t i = 0; i < hex.size(); i += 2)
        out.push_back((digit(hex[i]) << 4) | digit(hex[i + 1]));
    return out;
}
Hash HashHex(const std::string &hex) {
    auto bytes = Hex(hex);
    CHECK(bytes.size() == 32);
    Hash result;
    std::copy(bytes.begin(), bytes.end(), result.begin());
    return result;
}
const TxProfile PROFILE{32, 32, 8, 8192, 16, 8192, 64};

void BIP340OfficialVector() {
    // bitcoin/bips bip-0340/test-vectors.csv row 0.
    std::array<uint8_t, 32> secret{};
    secret[31] = 3;
    Hash message{};
    std::array<uint8_t, 32> aux{};
    const auto pubkey =
        Hex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
    const auto expected =
        Hex("e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
            "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0");
    std::vector<uint8_t> sig;
    std::string error;
    CHECK(SignBip340Message(secret, message, 0, aux, sig, error));
    CHECK(sig == expected);
    CHECK(VerifyBip340Signature(pubkey, sig, message, false) ==
          SignatureStatus::Valid);
    message[0] = 1;
    CHECK(VerifyBip340Signature(pubkey, sig, message, false) ==
          SignatureStatus::InvalidSignature);
    message[0] = 0;
    auto bad = sig;
    bad.push_back(0);
    CHECK(VerifyBip340Signature(pubkey, bad, message, false) ==
          SignatureStatus::InvalidEncoding);
    bad.back() = 3;
    CHECK(VerifyBip340Signature(pubkey, bad, message, false) ==
          SignatureStatus::InvalidEncoding);
    bad.back() = 1;
    CHECK(VerifyBip340Signature(pubkey, bad, message, true) ==
          SignatureStatus::InvalidEncoding);
    auto invalid_key = pubkey;
    invalid_key.assign(32, 255);
    CHECK(VerifyBip340Signature(invalid_key, sig, message, false) ==
          SignatureStatus::InvalidPublicKey);
    secret.fill(0);
    CHECK(!SignBip340Message(secret, message, 0, aux, sig, error));
}

void PaymentFixture() {
    const auto wire =
        Hex("07000000000000000000000001000100"
            "1111111111111111111111111111111111111111111111111111111111111111"
            "00000000ffffffff0100012220f9308a019258c31049344f85f89d5229b531c845"
            "836f99b08601f113bce036f9bb000140"
            "09e6e53f26ae3e88e7285ccd2b575765701337b6768ba6d3101ccd313160d97850"
            "36a837fcf9870de0bf5f32bdd94a016518ada0623ccfd164ef9a0f85f63ae0"
            "00e803000000000000015a4ea0e3643f8db37b6c44cf8b43426a4b54cabaa6e460"
            "bd25f2dc9e454facd3010100");
    const auto coin_wire = Hex("00d007000000000000015a4ea0e3643f8db37b6c44cf8b4"
                               "3426a4b54cabaa6e460bd25f2dc9e454facd3010100");
    Transaction tx;
    Output coin;
    std::string error;
    CHECK(DecodeTransaction(wire, PROFILE, tx, error));
    CHECK(DecodeOutput(coin_wire, coin, error));
    ResolvedCoins resolved{coin};
    ChainId chain{};
    for (size_t i = 0; i < 32; ++i)
        chain[i] = uint8_t(i);
    IdentityDigests ids;
    CHECK(ComputeIdentities(tx, PROFILE, chain, ids, error));
    CHECK(ids.txid == HashHex("4c97b3ece1a442e294da590832a2802ee650cbf79f0126d468f13def15e9fa47"));
    CHECK(ids.txhash == HashHex("0a0dfbd034cdce04156c16f0d75a9b3485f2e85c7bf2cdb8b0f4127784d1b8c9"));
    Hash coins, own;
    CHECK(ComputeCoinsRoot(tx, resolved, coins, error));
    CHECK(coins == HashHex("a01a3f6c65b0c888f20a6937d954085273d1c64e0a241416d2203675fde34103"));
    CHECK(ComputeOwnInputHash(tx, PROFILE, resolved, 0, own, error));
    CHECK(own == HashHex("94da656a06fcb3f17afc2a942fdaf427e54fe123fbb64342c3ba05e4a36ece0a"));
    const std::array<std::string, 3> expected{
        "551c4c733bda31a7e540bda0f31461371fa904806781bc580916c0f56099fb23",
        "826bd8a58b98bf02c9d6af113a348712ca8089faa0df79aec7b86c8856668e25",
        "9cd2a435cde30597191fc4cb8193a648bcdf4fb930fd7020876777aee122e522"};
    PreparedSigningContext prepared;
    CHECK(PrepareSigningContext(tx, PROFILE, chain, resolved, prepared, error));
    CHECK(PrepareSigningContextChecked(tx, PROFILE, chain, resolved, prepared, error) ==
          SigningPreparationStatus::Ready);
    const auto saved_txid = prepared.Identities().txid;
    auto wrong_witness = tx;
    wrong_witness.inputs[0].witnesses[0].script[0] ^= 1;
    CHECK(PrepareSigningContextChecked(wrong_witness, PROFILE, chain, resolved, prepared, error) ==
          SigningPreparationStatus::InvalidWitness);
    CHECK(prepared.Identities().txid == saved_txid);
    CHECK(PrepareSigningContextChecked(tx, PROFILE, chain, {}, prepared, error) ==
          SigningPreparationStatus::OperationalError);
    auto invalid_profile = PROFILE;
    invalid_profile.max_inputs = 0;
    CHECK(PrepareSigningContextChecked(tx, invalid_profile, chain, resolved, prepared, error) ==
          SigningPreparationStatus::OperationalError);
    CHECK(prepared.Identities().txid == saved_txid);

    for (uint8_t mode = 0; mode < 3; ++mode) {
        Hash message;
        CHECK(SigningMessage(tx, PROFILE, chain, resolved, 0, 0, mode,
                             std::nullopt, message, error));
        CHECK(message == HashHex(expected[mode]));
        Hash cached_message;
        CHECK(SigningMessage(prepared, 0, 0, mode, std::nullopt,
                             cached_message, error));
        CHECK(cached_message == message);
    }
    const auto signature = tx.inputs[0].witnesses[0].arguments[0];
    const auto pubkey =
        Hex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
    Hash message;
    CHECK(SigningMessage(tx, PROFILE, chain, resolved, 0, 0, 0, std::nullopt,
                         message, error));
    CHECK(VerifyBip340Signature(pubkey, signature, message, false) ==
          SignatureStatus::Valid);
    ChainId other_chain = chain;
    other_chain[0] ^= 1;
    Hash cross_chain_message;
    CHECK(SigningMessage(tx, PROFILE, other_chain, resolved, 0, 0, 0,
                         std::nullopt, cross_chain_message, error));
    CHECK(cross_chain_message != message);
    CHECK(VerifyBip340Signature(pubkey, signature, cross_chain_message,
                                false) == SignatureStatus::InvalidSignature);
    const auto original_id = ids.txid;
    const auto original_hash = ids.txhash;
    tx.inputs[0].witnesses[0].arguments[0] = {'x'};
    CHECK(ComputeIdentities(tx, PROFILE, chain, ids, error));
    CHECK(ids.txid == original_id && ids.txhash != original_hash);
    Hash mutated_message;
    CHECK(SigningMessage(tx, PROFILE, chain, resolved, 0, 0, 0, std::nullopt,
                         mutated_message, error));
    CHECK(mutated_message == message);
    tx.outputs.clear();
    CHECK(!SigningMessage(tx, PROFILE, chain, resolved, 0, 0, 2, std::nullopt,
                          mutated_message, error));
    CHECK(!SigningMessage(tx, PROFILE, chain, resolved, 0, 0, 3, std::nullopt,
                          mutated_message, error));
}

void MintMessage() {
    const auto wire =
        Hex("07000000000000000000000001000100"
            "1111111111111111111111111111111111111111111111111111111111111111"
            "00000000ffffffff0100012220f9308a019258c31049344f85f89d5229b531c845"
            "836f99b08601f113bce036f9bb000140"
            "09e6e53f26ae3e88e7285ccd2b575765701337b6768ba6d3101ccd313160d97850"
            "36a837fcf9870de0bf5f32bdd94a016518ada0623ccfd164ef9a0f85f63ae0"
            "00e803000000000000015a4ea0e3643f8db37b6c44cf8b43426a4b54cabaa6e460"
            "bd25f2dc9e454facd3010100");
    const auto coin_wire = Hex("00d007000000000000015a4ea0e3643f8db37b6c44cf8b4"
                               "3426a4b54cabaa6e460bd25f2dc9e454facd3010100");
    Transaction tx;
    Output coin;
    std::string error;
    CHECK(DecodeTransaction(wire, PROFILE, tx, error));
    CHECK(DecodeOutput(coin_wire, coin, error));
    Input mint;
    mint.flags = 3;
    mint.sequence = UINT32_MAX;
    mint.prev_txid = HashHex(
        "469dd82cc01ad4caaecfdcd5e079d365862f1c2f94052b7729cc36a59f53863e");
    mint.witnesses.push_back(BranchWitness{{0x4e}, {}, {{'x'}}});
    tx.inputs.push_back(mint);
    ResolvedCoins resolved{coin, std::nullopt};
    ChainId chain{};
    for (size_t i = 0; i < 32; ++i)
        chain[i] = uint8_t(i);
    PositiveDelta delta{};
    delta[0] = 1;
    PreparedSigningContext prepared;
    CHECK(PrepareSigningContext(tx, PROFILE, chain, resolved, prepared, error));
    Hash message;
    CHECK(SigningMessage(tx, PROFILE, chain, resolved, 1, 0, 0, delta, message,
                         error));
    CHECK(message == HashHex("5ebacf5faed79ca071c80ce035ce42cd4bd6e1cda622473bb36df0fb46bc6fa1"));
    Hash cached_message;
    CHECK(SigningMessage(prepared, 1, 0, 0, delta, cached_message, error));
    CHECK(cached_message == message);
    CHECK(!SigningMessage(prepared, 1, 0, 1, delta, cached_message, error));
    CHECK(!SigningMessage(prepared, 1, 0, 0, std::nullopt, cached_message,
                          error));
    CHECK(!SigningMessage(tx, PROFILE, chain, resolved, 1, 0, 1, delta, message,
                          error));
    CHECK(!SigningMessage(tx, PROFILE, chain, resolved, 1, 0, 2, delta, message,
                          error));
    delta[0] = 0;
    CHECK(!SigningMessage(tx, PROFILE, chain, resolved, 1, 0, 0, delta, message,
                          error));
    delta[0] = 1;
    tx.inputs[1].witnesses.clear();
    CHECK(!SigningMessage(tx, PROFILE, chain, resolved, 1, 0, 0, delta, message,
                          error));
    tx.inputs[1].flags = 0;
    Hash coins;
    CHECK(!ComputeCoinsRoot(tx, resolved, coins, error));
}

void BatchSigCollectorVerificationAndBisection() {
    std::array<uint8_t, 32> secret{};
    secret[31] = 3;
    std::array<uint8_t, 32> aux{};
    const auto pubkey =
        Hex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");

    constexpr size_t kBatchCount = 256;
    BatchSigCollector collector;
    collector.Reserve(kBatchCount);
    std::vector<Hash> messages(kBatchCount);
    std::vector<std::vector<uint8_t>> sigs(kBatchCount);
    std::string error;

    for (size_t i = 0; i < kBatchCount; ++i) {
        messages[i].fill(0);
        messages[i][0] = uint8_t(i & 0xff);
        messages[i][1] = uint8_t((i >> 8) & 0xff);
        messages[i][2] = 0x5a;
        aux[0] = uint8_t(i & 0xff);
        CHECK(SignBip340Message(secret, messages[i], 0, aux, sigs[i], error));
        CHECK(collector.Add(pubkey, sigs[i], messages[i]));
    }
    CHECK(collector.Size() == kBatchCount);
    CHECK(collector.VerifyAll(1));
    CHECK(collector.VerifyAll(4));
    CHECK(!collector.FirstFailingIndex(1).has_value());
    CHECK(!collector.FirstFailingIndex(4).has_value());

    // Reject malformed public key or short signature in Add()
    auto bad_key = pubkey;
    bad_key.assign(32, 0xff);
    CHECK(!collector.Add(bad_key, sigs[0], messages[0]));
    CHECK(!collector.Add(pubkey, std::span<const uint8_t>(sigs[0].data(), 63),
                        messages[0]));

    // Single-bit-flip detection and exact failing index bisection
    for (size_t bad_idx : {size_t(0), size_t(1), size_t(73), size_t(128),
                           size_t(255)}) {
        BatchSigCollector corrupted;
        corrupted.Reserve(kBatchCount);
        for (size_t i = 0; i < kBatchCount; ++i) {
            auto s = sigs[i];
            if (i == bad_idx) {
                s[37] ^= (1u << (bad_idx % 8));
            }
            CHECK(corrupted.Add(pubkey, s, messages[i]));
        }
        CHECK(!corrupted.VerifyAll(1));
        CHECK(!corrupted.VerifyAll(4));
        const auto found_st = corrupted.FirstFailingIndex(1);
        const auto found_mt = corrupted.FirstFailingIndex(4);
        CHECK(found_st.has_value() && *found_st == bad_idx);
        CHECK(found_mt.has_value() && *found_mt == bad_idx);
    }
}
// A mode 01 signature is for one input and all of the outputs: its message
// names the input it signs, the coin that input spends and every output, and
// nothing about the other inputs. Whoever holds such a signature can add,
// change or remove other inputs and it still verifies; any change to its own
// input, to its own coin or to an output makes it a signature of another
// message. Mode 00 signs the whole transaction and is the contrast.
void ModeOneSignsOwnInputAndAllOutputs() {
    const auto wire =
        Hex("07000000000000000000000001000100"
            "1111111111111111111111111111111111111111111111111111111111111111"
            "00000000ffffffff0100012220f9308a019258c31049344f85f89d5229b531c845"
            "836f99b08601f113bce036f9bb000140"
            "09e6e53f26ae3e88e7285ccd2b575765701337b6768ba6d3101ccd313160d97850"
            "36a837fcf9870de0bf5f32bdd94a016518ada0623ccfd164ef9a0f85f63ae0"
            "00e803000000000000015a4ea0e3643f8db37b6c44cf8b43426a4b54cabaa6e460"
            "bd25f2dc9e454facd3010100");
    const auto coin_wire = Hex("00d007000000000000015a4ea0e3643f8db37b6c44cf8b4"
                               "3426a4b54cabaa6e460bd25f2dc9e454facd3010100");
    Transaction base;
    Output coin;
    std::string error;
    CHECK(DecodeTransaction(wire, PROFILE, base, error));
    CHECK(DecodeOutput(coin_wire, coin, error));
    // A second input spending a coin like the first.
    base.inputs.push_back(base.inputs[0]);
    base.inputs[1].prev_txid.fill(0x22);
    const ResolvedCoins base_coins{coin, coin};
    ChainId chain{};
    chain.fill(7);
    const auto message = [&](const Transaction &tx, const ResolvedCoins &coins,
                             uint8_t mode) {
        Hash result;
        std::string failure;
        if (!SigningMessage(tx, PROFILE, chain, coins, 0, 0, mode,
                            std::nullopt, result, failure))
            throw std::runtime_error("signing message: " + failure);
        return result;
    };
    const Hash whole = message(base, base_coins, 0);
    const Hash own = message(base, base_coins, 1);
    CHECK(whole != own);

    // The other input: its outpoint, its sequence, its coin, its presence.
    using Change = void (*)(Transaction &, ResolvedCoins &);
    const Change others[] = {
        [](Transaction &tx, ResolvedCoins &) { tx.inputs[1].prev_index = 5; },
        [](Transaction &tx, ResolvedCoins &) {
            tx.inputs[1].prev_txid.fill(0x33);
        },
        [](Transaction &tx, ResolvedCoins &) { tx.inputs[1].sequence = 1; },
        [](Transaction &, ResolvedCoins &coins) { coins[1]->value += 1; },
        [](Transaction &tx, ResolvedCoins &coins) {
            tx.inputs.pop_back();
            coins.pop_back();
        },
        [](Transaction &tx, ResolvedCoins &coins) {
            tx.inputs.push_back(tx.inputs[1]);
            tx.inputs[2].prev_txid.fill(0x44);
            coins.push_back(coins[1]);
        },
    };
    for (const Change change : others) {
        Transaction tx = base;
        ResolvedCoins coins = base_coins;
        change(tx, coins);
        CHECK(message(tx, coins, 1) == own);
        CHECK(message(tx, coins, 0) != whole);
    }

    // Its own input, its own coin, the outputs and the lock.
    const Change signed_parts[] = {
        [](Transaction &tx, ResolvedCoins &) { tx.inputs[0].prev_index = 5; },
        [](Transaction &tx, ResolvedCoins &) {
            tx.inputs[0].prev_txid.fill(0x33);
        },
        [](Transaction &tx, ResolvedCoins &) { tx.inputs[0].sequence = 1; },
        [](Transaction &, ResolvedCoins &coins) { coins[0]->value += 1; },
        [](Transaction &tx, ResolvedCoins &) { tx.outputs[0].value += 1; },
        [](Transaction &tx, ResolvedCoins &) {
            tx.outputs.push_back(tx.outputs[0]);
        },
        [](Transaction &tx, ResolvedCoins &) { tx.lock = (500 << 8) | 1; },
    };
    for (const Change change : signed_parts) {
        Transaction tx = base;
        ResolvedCoins coins = base_coins;
        change(tx, coins);
        CHECK(message(tx, coins, 1) != own);
    }
}

} // namespace

int main() {
    BIP340OfficialVector();
    PaymentFixture();
    ModeOneSignsOwnInputAndAllOutputs();
    MintMessage();
    BatchSigCollectorVerificationAndBisection();
    std::cout << "Lotus V2 signing identities and BIP340 vectors pass\n";
}

