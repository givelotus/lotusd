// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "body.h"
#include "../oracle/common.h"
#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>

namespace snowstorm::v2::test {
namespace o = snowstorm_v2_oracle;
namespace {
std::mutex registry_lock;
std::map<TxHash, TxId> &registry() {
    static std::map<TxHash, TxId> txids;
    return txids;
}
} // namespace
TestBody::TestBody(TxId txid, TxHash hash, std::vector<OutPointKey> inputs)
    : txid_(txid), hash_(hash), inputs_(std::move(inputs)) {
    const std::lock_guard guard(registry_lock);
    registry()[hash] = txid;
}
TxId refusal_txid(const TxHash &hash) {
    const auto txid = txid_of_hash(hash);
    return txid ? *txid : TxId(hash);
}
std::optional<TxId> txid_of_hash(const TxHash &hash) {
    const std::lock_guard guard(registry_lock);
    const auto found = registry().find(hash);
    if (found == registry().end()) return std::nullopt;
    return found->second;
}
TxKey key_of(const TxHandle &body) { return {body->txid(), body->tx_hash()}; }
namespace {
std::array<Byte, 32> tagged(char tag, std::uint64_t seed) {
    Byte message[9];
    message[0] = static_cast<Byte>(tag);
    for (int i = 0; i < 8; ++i) message[1 + i] = static_cast<Byte>(seed >> (8 * i));
    return o::sha256(o::ByteView(message, 9));
}
OutPointKey unique_confirmed(std::uint64_t seed, std::uint32_t index = 0) { return {tagged('c', seed), index}; }
TxHandle build(std::uint64_t seed, std::vector<OutPointKey> inputs) {
    std::sort(inputs.begin(), inputs.end());
    inputs.erase(std::unique(inputs.begin(), inputs.end()), inputs.end());
    return std::make_shared<TestBody>(tagged('t', seed), tagged('h', seed), std::move(inputs));
}
} // namespace
TxHandle make_body(std::uint64_t seed) { return build(seed, {unique_confirmed(seed)}); }
TxHandle make_spender(std::uint64_t seed, std::vector<OutPointKey> inputs) { return build(seed, std::move(inputs)); }
TxHandle make_child(std::uint64_t seed, const std::vector<TxHandle> &parents) {
    std::vector<OutPointKey> inputs{unique_confirmed(seed)};
    for (const auto &parent : parents) inputs.push_back({parent->txid(), 0});
    return build(seed, std::move(inputs));
}
TxHandle make_conflict(std::uint64_t seed, const TxHandle &other) {
    const auto spent = other->spent_inputs();
    return build(seed, {spent.begin(), spent.end()});
}
TxHandle make_variant(std::uint64_t seed, const TxHandle &other) {
    const auto spent = other->spent_inputs();
    return std::make_shared<TestBody>(other->txid(), tagged('h', seed), std::vector<OutPointKey>(spent.begin(), spent.end()));
}
TxHandle make_malformed_body(std::uint64_t seed, std::vector<OutPointKey> inputs) {
    return std::make_shared<TestBody>(tagged('t', seed), tagged('h', seed), std::move(inputs));
}
TxHash hash_from_seed(std::uint64_t seed) { return tagged('h', seed); }

namespace {
using Sum = std::array<std::uint64_t, 4>;
Sum digest_of(const TxKey &key) {
    // A full audit recomputes roots on every call, from these same few pure digests.
    static thread_local std::map<TxKey, Sum> known;
    const auto found = known.find(key);
    if (found != known.end()) return found->second;
    if (known.size() >= (1U << 20)) known.clear();
    Byte message[65];
    message[0] = 'b';
    std::copy(key.txid.begin(), key.txid.end(), message + 1);
    std::copy(key.tx_hash.begin(), key.tx_hash.end(), message + 33);
    const auto hash = o::sha256(o::ByteView(message, 65));
    Sum out{};
    for (int w = 0; w < 4; ++w) {
        for (int b = 0; b < 8; ++b) out[w] |= std::uint64_t{hash[8 * w + b]} << (8 * b);
    }
    known.emplace(key, out);
    return out;
}
void add(Sum &sum, const Sum &value) {
    unsigned __int128 carry = 0;
    for (int w = 0; w < 4; ++w) {
        carry += static_cast<unsigned __int128>(sum[w]) + value[w];
        sum[w] = static_cast<std::uint64_t>(carry);
        carry >>= 64;
    }
}
void subtract(Sum &sum, const Sum &value) {
    Sum negated{};
    for (int w = 0; w < 4; ++w) negated[w] = ~value[w];
    add(sum, negated);
    add(sum, Sum{1, 0, 0, 0});
}
Root finalize(const Sum &sum, std::uint64_t size) {
    Byte message[41];
    for (int w = 0; w < 4; ++w) {
        for (int b = 0; b < 8; ++b) message[8 * w + b] = static_cast<Byte>(sum[w] >> (8 * b));
    }
    for (int b = 0; b < 8; ++b) message[32 + b] = static_cast<Byte>(size >> (8 * b));
    message[40] = 'r';
    return o::sha256(o::ByteView(message, 41));
}
class TestView final : public CommitmentView {
public:
    TestView(Sum sum, std::uint64_t size, std::shared_ptr<const std::map<TxKey, bool>> members)
        : sum_(sum), size_(size), root_(finalize(sum, size)), members_(std::move(members)) {}
    Root root() const noexcept override { return root_; }
    std::uint64_t size() const noexcept override { return size_; }
    const Sum &sum() const { return sum_; }
    bool contains(const TxKey &key) const { return members_->contains(key); }
    const std::shared_ptr<const std::map<TxKey, bool>> &members() const { return members_; }
private:
    Sum sum_;
    std::uint64_t size_;
    Root root_;
    // Kept only for the discipline audit: a real commitment has no such map, and its absence
    // from hashes_ is deliberate.
    std::shared_ptr<const std::map<TxKey, bool>> members_;
};
} // namespace
TestCommitment::TestCommitment()
    : empty_(std::make_shared<TestView>(Sum{}, std::uint64_t{0}, std::make_shared<const std::map<TxKey, bool>>())) {}
CommitmentViewRef TestCommitment::empty() const noexcept { return empty_; }
CommitmentViewRef TestCommitment::apply(const CommitmentViewRef &base, std::span<const TxHandle> inserted,
                                        std::span<const TxHandle> erased) const noexcept {
    std::vector<TxKey> in, out;
    for (const auto &body : inserted) in.push_back(key_of(body));
    for (const auto &body : erased) out.push_back(key_of(body));
    return apply(base, std::span<const TxKey>(in), std::span<const TxKey>(out));
}
bool view_contains(const CommitmentViewRef &view, const TxKey &key) {
    const auto *test = dynamic_cast<const TestView *>(view.get());
    return test != nullptr && test->contains(key);
}
CommitmentViewRef TestCommitment::apply(const CommitmentViewRef &base, std::span<const TxKey> inserted,
                                        std::span<const TxKey> erased) const noexcept {
    ++calls_;
    const auto delta = static_cast<std::uint64_t>(inserted.size() + erased.size());
    std::uint64_t seen = largest_.load();
    while (delta > seen && !largest_.compare_exchange_weak(seen, delta)) {}
    hashes_ += delta;
    const auto *view = dynamic_cast<const TestView *>(base.get());
    if (view == nullptr) std::abort();
    Sum sum = view->sum();
    auto members = std::make_shared<std::map<TxKey, bool>>(*view->members());
    const auto ascending = [](std::span<const TxKey> list) {
        for (std::size_t i = 1; i < list.size(); ++i) {
            if (!(list[i - 1] < list[i])) return false;
        }
        return true;
    };
    if (!ascending(inserted) || !ascending(erased)) broken_ = true;
    for (const auto &key : erased) {
        if (!view->contains(key)) broken_ = true;
        subtract(sum, digest_of(key));
        members->erase(key);
    }
    for (const auto &key : inserted) {
        if (members->contains(key)) broken_ = true;
        for (const auto &other : erased) {
            if (other == key) broken_ = true;
        }
        add(sum, digest_of(key));
        members->emplace(key, true);
    }
    // §1.6: no inserted TxId is in the result twice. Keys sort by TxId first, so a twin is a neighbour.
    for (const auto &key : inserted) {
        const auto at = members->find(key);
        if (at != members->begin() && std::prev(at)->first.txid == key.txid) broken_ = true;
        if (std::next(at) != members->end() && std::next(at)->first.txid == key.txid) broken_ = true;
    }
    return std::make_shared<TestView>(sum, static_cast<std::uint64_t>(members->size()), std::move(members));
}
Root oracle_root(const std::set<TxKey> &bodies) {
    // From scratch, over an exact byte-wise sum, without the delta code above.
    std::array<unsigned __int128, 4> words{};
    for (const auto &key : bodies) {
        const auto digest = digest_of(key);
        for (int w = 0; w < 4; ++w) words[w] += digest[w];
    }
    Sum sum{};
    unsigned __int128 carry = 0;
    for (int w = 0; w < 4; ++w) {
        carry += words[w];
        sum[w] = static_cast<std::uint64_t>(carry);
        carry >>= 64;
    }
    return finalize(sum, bodies.size());
}
} // namespace snowstorm::v2::test
