// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "psbt_signing.h"

#include "address.h"
#include "commitment.h"
#include "multisig.h"

#include <algorithm>
#include <iostream>
#include <stdexcept>

using namespace lotus::v2;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition))                                                      \
            throw std::runtime_error("check failed: " #condition);             \
    } while (false)

namespace {
PsbtBytes Hex(const char *text) {
    auto digit = [](char c) -> uint8_t {
        return c <= '9' ? c - '0' : c - 'a' + 10;
    };
    PsbtBytes result;
    for (size_t i = 0; text[i]; i += 2) {
        result.push_back(uint8_t(digit(text[i]) * 16 + digit(text[i + 1])));
    }
    return result;
}

OrdinaryCandidateProfile Profile() {
    OrdinaryCandidateProfile result{
        DefaultTxProfile,
        VmProfile{10000, 65535, 8192, 65535, 65535, 1048576, 64, 100000},
        VmCostProfile{},
        100,
        50000,
        2,
        100,
        10000000};
    result.vm_cost.max_invocation_cost = 1000000;
    result.vm_cost.structural_byte_cost = 1;
    for (auto &opcode : result.vm_cost.opcode)
        opcode = {1, 1, 1};
    return result;
}

struct Fixture {
    std::vector<PsbtBytes> public_keys{
        Hex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"),
        Hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179"
            "8")};
    std::vector<Coin> coins;
    NativePsbt psbt;
    ChainId chain{};

    explicit Fixture(uint8_t mode = 0, bool keyhash = false,
                     bool with_reads = false) {
        chain.fill(0x42);
        Transaction tx;
        for (size_t i = 0; i < 2; ++i) {
            const std::span<const uint8_t, 32> key(public_keys[i].data(), 32);
            PsbtBytes script;
            if (keyhash) {
                script = KeyHashProgram(NativeKeyHash(key));
            } else {
                script = {32};
                script.insert(script.end(), key.begin(), key.end());
                script.push_back(0xbb);
            }
            Hash sibling{};
            sibling.fill(0x50 + uint8_t(i));
            Input input;
            input.prev_txid.fill(0x11 + uint8_t(i));
            input.flags = 1;
            input.sequence = 0xffffffff;
            input.path_index = 1;
            input.witnesses = {{script, {sibling}, {}}};
            tx.inputs.push_back(input);
            Output output;
            output.value = 90000;
            output.branches = {BranchLeaf(PsbtBytes{0x4e}),
                               BranchNode(BranchLeaf(script), sibling)};
            output.paths = {{0}, {1}};
            tx.outputs.push_back(output);
            Coin coin;
            coin.outpoint = {input.prev_txid, 0};
            coin.output = output;
            coin.output.value = 100000;
            coin.output.flags = OUTPUT_FLAG_HAS_STATE;
            coin.output.state_root.fill(0x70 + uint8_t(i));
            coin.creation_height = 1;
            coin.creation_parent_mtp = 1000;
            coin.fee_per_output = 10;
            coins.push_back(coin);
        }
        if (with_reads) {
            ReadInput read;
            read.prev_txid.fill(0x33);
            read.prev_index = 2;
            tx.reads = {read};
        }
        std::string error;
        CHECK(CreateNativePsbt(tx, chain, psbt, error));
        for (size_t i = 0; i < coins.size(); ++i) {
            CHECK(EncodeCoin(coins[i], psbt.inputs[i][NativePsbtKey(1)]));
            PsbtArguments args{{}};
            if (keyhash) args.push_back(public_keys[i]);
            psbt.inputs[i][NativePsbtKey(2, EncodePsbtWitness(0))] =
                EncodePsbtArguments(args);
            PsbtBytes request{0, mode};
            request.insert(request.end(), public_keys[i].begin(),
                           public_keys[i].end());
            psbt.inputs[i][NativePsbtKey(3, EncodePsbtSlot({0, 0}))] = request;
            psbt.inputs[i][NativePsbtKey(0x80)] = {0, 0xff};
        }
    }

    NativePsbtContext Context() {
        return {chain, Profile(),
                [this](const Outpoint &outpoint, Coin &coin, std::string &) {
                    for (const auto &trusted : coins) {
                        if (trusted.outpoint == outpoint) {
                            coin = trusted;
                            return CoinReadResult::Found;
                        }
                    }
                    return CoinReadResult::Missing;
                },
                std::nullopt, false};
    }

    NativePsbtKeyLookup Keys(size_t index) {
        return [this, index](std::span<const uint8_t> key,
                             std::array<uint8_t, 32> &secret) {
            if (!std::ranges::equal(key, public_keys[index])) return false;
            secret.fill(0);
            secret[31] = index == 0 ? 3 : 1;
            return true;
        };
    }
};

void TwoSigners(uint8_t mode, bool keyhash) {
    Fixture fixture(mode, keyhash);
    auto context = fixture.Context();
    std::string error;
    size_t slots;
    std::array<uint8_t, 32> aux{}; // Fixed test entropy only.
    auto first = fixture.psbt;
    auto second = fixture.psbt;
    const auto template_wire = first.global.at(NativePsbtKey(2));
    if (mode != 0) {
        CHECK(!SignNativePsbt(first, context, fixture.Keys(0), aux, slots,
                              error));
        context.allow_partial_modes = true;
    }
    NativePsbtReview review;
    CHECK(ReviewNativePsbt(first, context, review, error));
    CHECK(review.native_fee == 20000);
    CHECK(SignNativePsbt(first, context, fixture.Keys(0), aux, slots, error) &&
          slots == 1);
    Transaction extracted;
    CHECK(!FinalizeNativePsbt(first, context, extracted, error));
    CHECK(SignNativePsbt(second, context, fixture.Keys(1), aux, slots, error) &&
          slots == 1);
    CHECK(first.Merge(second, error));
    CHECK(FinalizeNativePsbt(first, context, extracted, error));
    CHECK(first.global.at(NativePsbtKey(2)) == template_wire);
    CHECK(first.inputs[0].at(NativePsbtKey(0x80)) == PsbtBytes({0, 0xff}));
    CHECK(extracted.inputs[0].witnesses[0].siblings.size() == 1);
    CHECK(extracted.inputs[0].path_index == 1);
    CHECK(!extracted.outputs[0].HasState());
    CHECK(extracted.inputs[0].witnesses[0].arguments[0].size() ==
          (mode ? 65 : 64));
    NativePsbtData data;
    CHECK(first.Inspect(data, error));
    CHECK(data.inputs[0].coin->output.HasState());
    IdentityDigests before, after;
    CHECK(ComputeIdentities(data.tx_template, DefaultTxProfile, fixture.chain,
                            before, error));
    CHECK(ComputeIdentities(extracted, DefaultTxProfile, fixture.chain, after,
                            error));
    CHECK(before.txid == after.txid && before.txhash != after.txhash);
    CHECK(FinalizeNativePsbt(first, context, extracted, error));

    auto tampered = first;
    auto &signature =
        tampered.inputs[0][NativePsbtKey(4, EncodePsbtSlot({0, 0}))];
    signature[0] ^= 1;
    CHECK(!FinalizeNativePsbt(tampered, context, extracted, error));
    tampered = first;
    tampered.inputs[0][NativePsbtKey(5, EncodePsbtWitness(0))].back() ^= 1;
    CHECK(!FinalizeNativePsbt(tampered, context, extracted, error));
    tampered = fixture.psbt;
    context.chain_id[0] ^= 1;
    CHECK(
        !SignNativePsbt(tampered, context, fixture.Keys(0), aux, slots, error));
}

// A template's read inputs travel in the template: INPUT_COUNT and the
// input maps cover the spends, and every mode signs over the reads.
void ReadsTravelInTheTemplate(uint8_t mode) {
    Fixture fixture(mode, false, true);
    auto context = fixture.Context();
    context.allow_partial_modes = true;
    std::string error;
    size_t slots;
    std::array<uint8_t, 32> aux{}; // Fixed test entropy only.
    auto first = fixture.psbt;
    auto second = fixture.psbt;
    CHECK(first.inputs.size() == 2);
    CHECK(SignNativePsbt(first, context, fixture.Keys(0), aux, slots, error));
    CHECK(SignNativePsbt(second, context, fixture.Keys(1), aux, slots, error));
    CHECK(first.Merge(second, error));
    Transaction extracted;
    CHECK(FinalizeNativePsbt(first, context, extracted, error));
    CHECK(extracted.reads.size() == 1 && extracted.reads[0].prev_index == 2);
    // The signatures commit to the read: dropping it breaks them.
    Transaction unread = extracted;
    unread.reads.clear();
    ResolvedCoins resolved;
    for (const auto &coin : fixture.coins) resolved.push_back(coin.output);
    Hash with{}, without{};
    CHECK(SigningMessage(extracted, DefaultTxProfile, fixture.chain, resolved,
                         0, 0, mode, std::nullopt, with, error));
    CHECK(SigningMessage(unread, DefaultTxProfile, fixture.chain, resolved, 0,
                         0, mode, std::nullopt, without, error));
    CHECK(with != without);
}

void AuthenticationAndFailures() {
    Fixture fixture;
    auto context = fixture.Context();
    std::string error;
    size_t slots;
    std::array<uint8_t, 32> aux{};
    auto psbt = fixture.psbt;
    auto counterfeit = fixture.coins[0];
    ++counterfeit.fee_per_output;
    CHECK(EncodeCoin(counterfeit, psbt.inputs[0][NativePsbtKey(1)]));
    CHECK(!SignNativePsbt(psbt, context, fixture.Keys(0), aux, slots, error));
    CHECK(slots == 0);
    psbt = fixture.psbt;
    context.lookup = {};
    CHECK(!SignNativePsbt(psbt, context, fixture.Keys(0), aux, slots, error));

    // Proofs authenticate exactly the complete Coin-v2 bytes to an external
    // root. Supplying that same root inside the PSBT alone gives no trust.
    UtxoSet set;
    for (const auto &coin : fixture.coins)
        CHECK(set.Insert(coin));
    const auto root = set.Root();
    psbt.global[NativePsbtKey(3)] = PsbtBytes(root.begin(), root.end());
    for (size_t i = 0; i < fixture.coins.size(); ++i) {
        auto proof = set.Prove(fixture.coins[i].outpoint);
        PsbtBytes wire(proof.bitmap.begin(), proof.bitmap.end());
        psbt_detail::Compact(proof.siblings.size(), wire);
        for (const auto &sibling : proof.siblings)
            wire.insert(wire.end(), sibling.begin(), sibling.end());
        psbt.inputs[i][NativePsbtKey(6)] = wire;
    }
    context = fixture.Context();
    context.lookup = {};
    CHECK(!SignNativePsbt(psbt, context, fixture.Keys(0), aux, slots, error));
    context.trusted_utxo_root = root;
    CHECK(SignNativePsbt(psbt, context, fixture.Keys(0), aux, slots, error));
    CHECK(slots == 1);
    psbt.inputs[0][NativePsbtKey(6)].back() ^= 1;
    CHECK(!SignNativePsbt(psbt, context, fixture.Keys(1), aux, slots, error));

    // Update adds authentic metadata but cannot replace coordinator-supplied
    // conflicts. Incomplete metadata is allowed in transport, not signing.
    psbt = fixture.psbt;
    psbt.inputs[0].erase(NativePsbtKey(1));
    context = fixture.Context();
    CHECK(!SignNativePsbt(psbt, context, fixture.Keys(0), aux, slots, error));
    CHECK(UpdateNativePsbt(psbt, context, error));
    CHECK(SignNativePsbt(psbt, context, fixture.Keys(0), aux, slots, error));
    psbt = fixture.psbt;
    CHECK(EncodeCoin(counterfeit, psbt.inputs[0][NativePsbtKey(1)]));
    CHECK(!UpdateNativePsbt(psbt, context, error));

    // A key provider returning the wrong private key cannot add a signature.
    psbt = fixture.psbt;
    auto wrong_key = [](std::span<const uint8_t>,
                        std::array<uint8_t, 32> &secret) {
        secret.fill(0);
        secret[31] = 9;
        return true;
    };
    CHECK(!SignNativePsbt(psbt, context, wrong_key, aux, slots, error));
    CHECK(slots == 0);
}

// A 2-of-3 CHECKMULTISIG coin spent through a native PSBT. The three keys of
// the script are those of secrets 1, 2 and 3; secret 4 is an outsider.
struct MultisigFixture {
    std::vector<PsbtBytes> public_keys{
        Hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179"
            "8"),
        Hex("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee"
            "5"),
        Hex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f"
            "9"),
        Hex("e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd1"
            "3")};
    MultisigPolicy policy;
    PsbtBytes script;
    Coin coin;
    NativePsbt psbt;
    ChainId chain{};

    MultisigFixture() {
        chain.fill(0x42);
        policy.required = 2;
        for (size_t k = 0; k < 3; ++k) {
            MultisigKey key;
            std::copy(public_keys[k].begin(), public_keys[k].end(),
                      key.begin());
            policy.keys.push_back(key);
        }
        std::string error;
        CHECK(MultisigProgram(policy, script, error));
        Transaction tx;
        Input input;
        input.prev_txid.fill(0x21);
        input.flags = 1;
        input.sequence = 0xffffffff;
        input.witnesses = {{script, {}, {}}};
        tx.inputs.push_back(input);
        Output output;
        output.value = 90000;
        output.branches = {BranchLeaf(PsbtBytes{0x4e})};
        output.paths = {{0}};
        tx.outputs.push_back(output);
        coin.outpoint = {input.prev_txid, 0};
        coin.output.value = 100000;
        coin.output.branches = {BranchLeaf(script)};
        coin.output.paths = {{0}};
        coin.creation_height = 1;
        coin.creation_parent_mtp = 1000;
        coin.fee_per_output = 10;
        CHECK(CreateNativePsbt(tx, chain, psbt, error));
        CHECK(EncodeCoin(coin, psbt.inputs[0][NativePsbtKey(1)]));
        // A bitfield and two signatures, all to come; every key is asked.
        psbt.inputs[0][NativePsbtKey(2, EncodePsbtWitness(0))] =
            EncodePsbtArguments(PsbtArguments(3));
        for (uint16_t k = 0; k < 3; ++k) {
            psbt.inputs[0][NativePsbtKey(3, EncodePsbtSlot({0, k}))] =
                Request(k);
        }
    }

    PsbtBytes Request(size_t key, uint8_t mode = 0) const {
        PsbtBytes request{0, mode};
        request.insert(request.end(), public_keys[key].begin(),
                       public_keys[key].end());
        return request;
    }

    NativePsbtContext Context() {
        return {chain, Profile(),
                [this](const Outpoint &outpoint, Coin &found, std::string &) {
                    if (coin.outpoint != outpoint)
                        return CoinReadResult::Missing;
                    found = coin;
                    return CoinReadResult::Found;
                },
                std::nullopt, false};
    }

    // The wallet that holds only the key of secret index + 1.
    NativePsbtKeyLookup Wallet(size_t index) {
        return [this, index](std::span<const uint8_t> key,
                             std::array<uint8_t, 32> &secret) {
            if (!std::ranges::equal(key, public_keys[index])) return false;
            secret.fill(0);
            secret[31] = uint8_t(index + 1);
            return true;
        };
    }

    // Whether the VM accepts the finished spend.
    bool Spends(const Transaction &tx) {
        const auto profile = Profile();
        const ResolvedCoins resolved{coin.output};
        const VmExecutionContext context{
            tx, profile.transaction, chain, resolved, 0, 0, std::nullopt};
        const auto &witness = tx.inputs[0].witnesses[0];
        return EvaluateVmWithContext(witness.script, witness.arguments,
                                     profile.vm, context)
                   .status == VmStatus::Success;
    }
};

void Multisig() {
    MultisigFixture fixture;
    auto context = fixture.Context();
    std::string error;
    size_t slots;
    std::array<uint8_t, 32> aux{}; // Fixed test entropy only.
    const auto signature_key = [](uint16_t key) {
        return NativePsbtKey(4, EncodePsbtSlot({0, key}));
    };

    // The fee is reviewed for the signed size before anyone signs: a one-byte
    // bitfield and two signatures, whichever two keys they come from.
    NativePsbtReview review;
    CHECK(ReviewNativePsbt(fixture.psbt, context, review, error));
    CHECK(review.native_fee == 10000);
    const uint64_t signed_bytes = review.signed_wire_bytes;

    // Every pair of the three signs, one wallet after the other.
    const std::vector<std::pair<uint16_t, uint16_t>> pairs{
        {0, 1}, {0, 2}, {1, 2}, {1, 0}, {2, 0}, {2, 1}};
    for (const auto &[first, second] : pairs) {
        auto psbt = fixture.psbt;
        CHECK(SignNativePsbt(psbt, context, fixture.Wallet(first), aux, slots,
                             error) &&
              slots == 1);
        // One signature of two: nothing is extracted, and the PSBT is not
        // marked final.
        Transaction extracted;
        auto single = psbt;
        CHECK(!FinalizeNativePsbt(single, context, extracted, error));
        CHECK(error == "native PSBT multisig has 1 of 2 required signatures");
        CHECK(extracted.inputs.empty());
        CHECK(!single.inputs[0].contains(
            NativePsbtKey(5, EncodePsbtWitness(0))));

        CHECK(SignNativePsbt(psbt, context, fixture.Wallet(second), aux, slots,
                             error) &&
              slots == 1);
        CHECK(FinalizeNativePsbt(psbt, context, extracted, error));
        const uint16_t low = std::min(first, second);
        const uint16_t high = std::max(first, second);
        const auto &arguments = extracted.inputs[0].witnesses[0].arguments;
        CHECK(arguments.size() == 3);
        CHECK(arguments[0] == PsbtBytes{uint8_t((1 << low) | (1 << high))});
        CHECK(arguments[1] == psbt.inputs[0].at(signature_key(low)));
        CHECK(arguments[2] == psbt.inputs[0].at(signature_key(high)));
        CHECK(fixture.Spends(extracted));
        PsbtBytes wire;
        CHECK(EncodeTransaction(extracted, DefaultTxProfile, wire, error));
        CHECK(wire.size() == signed_bytes);
        // Signatures the other way round do not spend.
        auto swapped = extracted;
        std::swap(swapped.inputs[0].witnesses[0].arguments[1],
                  swapped.inputs[0].witnesses[0].arguments[2]);
        CHECK(!fixture.Spends(swapped));
    }

    // Two wallets sign copies; the combiner merges them.
    {
        auto left = fixture.psbt, right = fixture.psbt;
        CHECK(SignNativePsbt(left, context, fixture.Wallet(2), aux, slots,
                             error));
        CHECK(SignNativePsbt(right, context, fixture.Wallet(0), aux, slots,
                             error));
        CHECK(left.Merge(right, error));
        Transaction extracted;
        CHECK(FinalizeNativePsbt(left, context, extracted, error));
        CHECK(extracted.inputs[0].witnesses[0].arguments[0] ==
              PsbtBytes{0x05});
        CHECK(fixture.Spends(extracted));
    }

    // All three sign: the two lowest keys are used.
    {
        auto psbt = fixture.psbt;
        for (size_t wallet = 0; wallet < 3; ++wallet) {
            CHECK(SignNativePsbt(psbt, context, fixture.Wallet(wallet), aux,
                                 slots, error) &&
                  slots == 1);
        }
        Transaction extracted;
        CHECK(FinalizeNativePsbt(psbt, context, extracted, error));
        CHECK(extracted.inputs[0].witnesses[0].arguments.size() == 3);
        CHECK(extracted.inputs[0].witnesses[0].arguments[0] ==
              PsbtBytes{0x03});
        CHECK(fixture.Spends(extracted));
    }

    // Finalized by keys 2 and 3, then signed by key 1 as well: it stays
    // final with the signers it had.
    {
        auto psbt = fixture.psbt;
        for (const size_t wallet : {2, 1}) {
            CHECK(SignNativePsbt(psbt, context, fixture.Wallet(wallet), aux,
                                 slots, error));
        }
        Transaction first, second;
        CHECK(FinalizeNativePsbt(psbt, context, first, error));
        CHECK(first.inputs[0].witnesses[0].arguments[0] == PsbtBytes{0x06});
        CHECK(SignNativePsbt(psbt, context, fixture.Wallet(0), aux, slots,
                             error) &&
              slots == 1);
        CHECK(FinalizeNativePsbt(psbt, context, second, error));
        CHECK(second.inputs[0].witnesses[0].arguments ==
              first.inputs[0].witnesses[0].arguments);
        CHECK(fixture.Spends(second));
    }

    // A signer outside the set has nothing to sign, and cannot ask for its
    // own key.
    {
        auto psbt = fixture.psbt;
        CHECK(SignNativePsbt(psbt, context, fixture.Wallet(0), aux, slots,
                             error));
        const auto before = psbt;
        CHECK(SignNativePsbt(psbt, context, fixture.Wallet(3), aux, slots,
                             error) &&
              slots == 0);
        CHECK(psbt.inputs == before.inputs);
        Transaction extracted;
        CHECK(!FinalizeNativePsbt(psbt, context, extracted, error));
        CHECK(error == "native PSBT multisig has 1 of 2 required signatures");

        NativePsbtData data;
        for (const uint16_t slot : {uint16_t(1), uint16_t(3)}) {
            auto forged = before;
            forged.inputs[0][NativePsbtKey(3, EncodePsbtSlot({0, slot}))] =
                fixture.Request(3);
            CHECK(!forged.Inspect(data, error));
            CHECK(error ==
                  "PSBT multisig request does not name a key of the script");
            CHECK(!SignNativePsbt(forged, context, fixture.Wallet(3), aux,
                                  slots, error));
            CHECK(!FinalizeNativePsbt(forged, context, extracted, error));
        }
        // Its signature under a slot nobody asked is refused too.
        auto forged = before;
        forged.inputs[0][signature_key(3)] = PsbtBytes(64, 1);
        CHECK(!forged.Inspect(data, error));
        CHECK(error == "PSBT signature has no signing request");
        CHECK(extracted.inputs.empty());
    }

    // The wrong key: a signature that is not by the key of its slot. Here
    // key 3's signature sits under key 2. Nobody signs on top of it and it
    // is never assembled, even though two slots are filled.
    {
        auto psbt = fixture.psbt;
        CHECK(SignNativePsbt(psbt, context, fixture.Wallet(0), aux, slots,
                             error));
        auto other = fixture.psbt;
        CHECK(SignNativePsbt(other, context, fixture.Wallet(2), aux, slots,
                             error));
        psbt.inputs[0][signature_key(1)] = other.inputs[0].at(signature_key(2));
        Transaction extracted;
        CHECK(!FinalizeNativePsbt(psbt, context, extracted, error));
        CHECK(error == "invalid native PSBT partial signature");
        CHECK(!SignNativePsbt(psbt, context, fixture.Wallet(2), aux, slots,
                              error));
        CHECK(error == "invalid native PSBT partial signature");
        CHECK(extracted.inputs.empty());

        // A wallet whose key store answers with another key's secret adds
        // nothing.
        auto wrong_secret = [](std::span<const uint8_t>,
                               std::array<uint8_t, 32> &secret) {
            secret.fill(0);
            secret[31] = 4;
            return true;
        };
        auto untouched = fixture.psbt;
        CHECK(!SignNativePsbt(untouched, context, wrong_secret, aux, slots,
                              error));
        CHECK(slots == 0 && untouched.inputs == fixture.psbt.inputs);
    }

    // The declared arguments are exactly an empty bitfield and m empty
    // signatures; requests of one witness share one mode.
    {
        NativePsbtData data;
        for (const size_t count : {2, 4}) {
            auto psbt = fixture.psbt;
            psbt.inputs[0][NativePsbtKey(2, EncodePsbtWitness(0))] =
                EncodePsbtArguments(PsbtArguments(count));
            CHECK(!psbt.Inspect(data, error));
        }
        auto psbt = fixture.psbt;
        psbt.inputs[0][NativePsbtKey(2, EncodePsbtWitness(0))] =
            EncodePsbtArguments({{0x03}, {}, {}});
        CHECK(!psbt.Inspect(data, error));
        psbt = fixture.psbt;
        psbt.inputs[0][NativePsbtKey(3, EncodePsbtSlot({0, 2}))] =
            fixture.Request(2, 1);
        CHECK(!psbt.Inspect(data, error));
        CHECK(error == "PSBT multisig requests differ in mode");
    }
}
} // namespace

int main() {
    try {
        for (uint8_t mode = 0; mode < 3; ++mode) {
            TwoSigners(mode, false);
            TwoSigners(mode, true);
            ReadsTravelInTheTemplate(mode);
        }
        AuthenticationAndFailures();
        Multisig();
        std::cout << "Lotus V2 authenticated PSBT signing tests passed\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
