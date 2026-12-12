// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snowstorm_root.h>

#include <crypto/sha256.h>
#include <lotus_v2/tx_merklix.h>

#include <algorithm>
#include <cstring>

namespace node {

namespace {

template <typename T> std::array<uint8_t, 32> Bytes32(const T &id) {
    std::array<uint8_t, 32> out;
    std::memcpy(out.data(), id.begin(), 32);
    return out;
}

class MerklixView final : public snowstorm::v2::CommitmentView {
public:
    explicit MerklixView(lotus::v2::txmerklix::Tree tree)
        : m_tree(std::move(tree)), m_root(m_tree.RootDigest()),
          m_size(m_tree.Count()) {}

    snowstorm::Root root() const noexcept override { return m_root; }
    std::uint64_t size() const noexcept override { return m_size; }
    const lotus::v2::txmerklix::Tree &tree() const noexcept { return m_tree; }

private:
    const lotus::v2::txmerklix::Tree m_tree;
    const snowstorm::Root m_root;
    const std::uint64_t m_size;
};

class MerklixCommitment final : public snowstorm::v2::CommitmentFunction {
public:
    MerklixCommitment()
        : m_empty(std::make_shared<const MerklixView>(lotus::v2::txmerklix::Tree{})) {}

    snowstorm::v2::CommitmentViewRef empty() const noexcept override {
        return m_empty;
    }

    snowstorm::v2::CommitmentViewRef
    apply(const snowstorm::v2::CommitmentViewRef &base,
          std::span<const snowstorm::v2::TxKey> inserted,
          std::span<const snowstorm::v2::TxKey> erased)
        const noexcept override {
        // Every view comes from this function. Copying a tree shares its nodes
        // and the writes below copy only the paths they touch.
        lotus::v2::txmerklix::Tree tree{
            static_cast<const MerklixView &>(*base).tree()};
        // The tree is keyed by TxId alone. The core never puts two keys of
        // one TxId into a set, a refused ID or an absent member included.
        for (const auto &key : erased) {
            tree.Erase(key.txid);
        }
        for (const auto &key : inserted) {
            tree.Insert(key.txid, key.tx_hash);
        }
        return std::make_shared<const MerklixView>(std::move(tree));
    }

private:
    const snowstorm::v2::CommitmentViewRef m_empty;
};

} // namespace

SnowstormTxBody::SnowstormTxBody(CTransactionRef tx)
    : m_tx(std::move(tx)), m_txid(Bytes32(m_tx->GetId())),
      m_tx_hash(Bytes32(m_tx->GetHash())) {
    m_inputs.reserve(m_tx->vin.size());
    for (const CTxIn &in : m_tx->vin) {
        // A mint input names a token, not a coin: it spends nothing, and two
        // transactions minting one token don't conflict for it.
        if (in.nFlags == 3) {
            continue;
        }
        m_inputs.push_back(snowstorm::v2::OutPointKey{
            Bytes32(in.prevout.GetTxId()), in.prevout.GetN()});
    }
    std::sort(m_inputs.begin(), m_inputs.end());
    m_inputs.erase(std::unique(m_inputs.begin(), m_inputs.end()),
                   m_inputs.end());
    if (m_inputs.empty()) {
        // The core requires a nonempty set. A body that spends nothing takes a
        // key derived from its TxId, which no other body has.
        snowstorm::TxId synthetic;
        CSHA256()
            .Write(m_txid.data(), m_txid.size())
            .Finalize(synthetic.data());
        m_inputs.push_back(
            snowstorm::v2::OutPointKey{synthetic, 0xFFFFFFFFu});
    }
}

const CTransactionRef &
SnowstormHandleTx(const snowstorm::v2::TxHandle &handle) {
    return static_cast<const SnowstormTxBody &>(*handle).tx();
}

std::shared_ptr<const snowstorm::v2::CommitmentFunction>
MakeSnowstormCommitment() {
    return std::make_shared<const MerklixCommitment>();
}

} // namespace node
