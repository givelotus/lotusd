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

    explicit Fixture(uint8_t mode = 0, bool keyhash = false) {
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
    context = fixture.Context();
    context.profile.candidate_height =
        ComputeUtxoExpirationHeight(fixture.coins[0]);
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

// Native 2-of-3 wallet policy: each holder signs separately, the documents
// combine, and finalization runs the real VM over the revealed leaf.
struct MultisigFixture {
    // x-only keys of scalars 1, 2 and 3.
    std::vector<XOnlyKey> keys;
    MultisigPolicy policy;
    MultisigSpend spend;
    Coin coin;
    NativePsbt psbt;
    ChainId chain{};

    explicit MultisigFixture(std::vector<uint8_t> signer_scalars = {1, 3}) {
        const char *hex[] = {
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"};
        for (const char *text : hex) {
            const auto bytes = Hex(text);
            XOnlyKey key;
            std::copy(bytes.begin(), bytes.end(), key.begin());
            keys.push_back(key);
        }
        chain.fill(0x42);
        std::string error;
        CHECK(MakeMultisigPolicy(2, keys, policy, error));
        Hash root;
        CHECK(MultisigRoot(policy, root, error));
        std::vector<XOnlyKey> signers;
        for (uint8_t scalar : signer_scalars)
            signers.push_back(keys[scalar - 1]);
        CHECK(MultisigSpendFor(policy, signers, spend, error));

        Transaction tx;
        Input input;
        input.prev_txid.fill(0x31);
        input.flags = 1;
        input.sequence = 0xffffffff;
        input.path_index = 0;
        input.witnesses = {{spend.script, spend.siblings, {}}};
        tx.inputs.push_back(input);
        Output change;
        change.value = 90000;
        change.branches = {root};
        change.paths = {{0}};
        tx.outputs.push_back(change);
        coin.outpoint = {input.prev_txid, 0};
        coin.output = change;
        coin.output.value = 100000;
        coin.creation_height = 1;
        coin.creation_parent_mtp = 1000;
        CHECK(CreateNativePsbt(tx, chain, psbt, error));
        CHECK(EncodeCoin(coin, psbt.inputs[0][NativePsbtKey(1)]));
        psbt.inputs[0][NativePsbtKey(2, EncodePsbtWitness(0))] =
            EncodePsbtArguments(PsbtArguments(2));
        for (size_t position = 0; position < 2; ++position) {
            PsbtBytes request{0, 0};
            request.insert(request.end(), spend.signers[position].begin(),
                           spend.signers[position].end());
            const uint16_t argument =
                uint16_t(MultisigArgumentIndex(2, position));
            psbt.inputs[0][NativePsbtKey(3, EncodePsbtSlot({0, argument}))] =
                request;
        }
    }

    NativePsbtContext Context() {
        return {chain, Profile(),
                [this](const Outpoint &outpoint, Coin &found, std::string &) {
                    if (outpoint != coin.outpoint)
                        return CoinReadResult::Missing;
                    found = coin;
                    return CoinReadResult::Found;
                },
                std::nullopt, false};
    }

    // A holder of exactly one scalar signs through the provider callback;
    // the private key is never handed to the PSBT code.
    static NativePsbtSigner Holder(uint8_t scalar,
                                   std::vector<XOnlyKey> &asked) {
        return [scalar, &asked](std::span<const uint8_t> xonly,
                                const Hash &message, uint8_t mode,
                                PsbtBytes &signature) {
            XOnlyKey key;
            std::copy(xonly.begin(), xonly.end(), key.begin());
            asked.push_back(key);
            const char *hex[] = {
                "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81"
                "798",
                "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709"
                "ee5",
                "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce03"
                "6f9"};
            if (!std::ranges::equal(xonly, Hex(hex[scalar - 1]))) return false;
            std::array<uint8_t, 32> secret{};
            secret[31] = scalar;
            std::array<uint8_t, 32> aux{};
            std::string error;
            return SignBip340Message(secret, message, mode, aux, signature,
                                     error);
        };
    }
};

void MultisigSigners() {
    MultisigFixture fixture;
    const auto context = fixture.Context();
    std::string error;
    size_t slots;
    std::vector<XOnlyKey> asked;
    auto first = fixture.psbt;
    auto second = fixture.psbt;
    CHECK(SignNativePsbt(first, context, MultisigFixture::Holder(1, asked),
                         slots, error) &&
          slots == 1);
    Transaction extracted;
    // One of two signatures: not complete.
    CHECK(!FinalizeNativePsbt(first, context, extracted, error));
    // A holder whose key is not in the chosen leaf adds nothing.
    auto other = fixture.psbt;
    CHECK(SignNativePsbt(other, context, MultisigFixture::Holder(2, asked),
                         slots, error) &&
          slots == 0);
    CHECK(SignNativePsbt(second, context, MultisigFixture::Holder(3, asked),
                         slots, error) &&
          slots == 1);
    CHECK(first.Merge(second, error));
    CHECK(FinalizeNativePsbt(first, context, extracted, error));
    CHECK(extracted.inputs[0].witnesses[0].arguments.size() == 2);
    CHECK(extracted.inputs[0].witnesses[0].arguments[0].size() == 64);

    // Swapping the two signatures fails consensus execution.
    auto swapped = first;
    auto &sig0 = swapped.inputs[0][NativePsbtKey(4, EncodePsbtSlot({0, 0}))];
    auto &sig1 = swapped.inputs[0][NativePsbtKey(4, EncodePsbtSlot({0, 1}))];
    std::swap(sig0, sig1);
    CHECK(!FinalizeNativePsbt(swapped, context, extracted, error));

    // A provider that answers with a signature from the wrong key is caught.
    auto wrong = fixture.psbt;
    NativePsbtSigner liar = [](std::span<const uint8_t>, const Hash &message,
                               uint8_t mode, PsbtBytes &signature) {
        std::array<uint8_t, 32> secret{};
        secret[31] = 2;
        std::array<uint8_t, 32> aux{};
        std::string error;
        return SignBip340Message(secret, message, mode, aux, signature, error);
    };
    CHECK(!SignNativePsbt(wrong, context, liar, slots, error));

    // A request whose slot does not match the signer's leaf position, or
    // whose key is outside the leaf, is refused before any key is used.
    auto misplaced = fixture.psbt;
    auto moved =
        misplaced.inputs[0].extract(NativePsbtKey(3, EncodePsbtSlot({0, 0})));
    auto stolen =
        misplaced.inputs[0].extract(NativePsbtKey(3, EncodePsbtSlot({0, 1})));
    misplaced.inputs[0][NativePsbtKey(3, EncodePsbtSlot({0, 0}))] =
        stolen.mapped();
    misplaced.inputs[0][NativePsbtKey(3, EncodePsbtSlot({0, 1}))] =
        moved.mapped();
    asked.clear();
    CHECK(!SignNativePsbt(misplaced, context, MultisigFixture::Holder(1, asked),
                          slots, error));
    CHECK(asked.empty());
    auto outsider = fixture.psbt;
    PsbtBytes request{0, 0};
    request.insert(request.end(), fixture.keys[1].begin(),
                   fixture.keys[1].end());
    outsider.inputs[0][NativePsbtKey(3, EncodePsbtSlot({0, 0}))] = request;
    CHECK(!SignNativePsbt(outsider, context, MultisigFixture::Holder(2, asked),
                          slots, error));
    CHECK(asked.empty());

    // A leaf that the coin's root does not commit (here: a valid leaf with
    // its membership proof removed) is rejected before signing.
    NativePsbtData data;
    CHECK(fixture.psbt.Inspect(data, error));
    auto forged_tx = data.tx_template;
    forged_tx.inputs[0].witnesses[0].siblings.clear();
    NativePsbt forged;
    CHECK(CreateNativePsbt(forged_tx, fixture.chain, forged, error));
    for (const auto &[key, value] : fixture.psbt.inputs[0])
        forged.inputs[0][key] = value;
    asked.clear();
    CHECK(!SignNativePsbt(forged, context, MultisigFixture::Holder(1, asked),
                          slots, error));
    CHECK(asked.empty());
}
} // namespace

int main() {
    try {
        for (uint8_t mode = 0; mode < 3; ++mode) {
            TwoSigners(mode, false);
            TwoSigners(mode, true);
        }
        AuthenticationAndFailures();
        MultisigSigners();
        std::cout << "Lotus V2 authenticated PSBT signing tests passed\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
