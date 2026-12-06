// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "scripted.h"
#include <algorithm>

namespace snowstorm::v2::test {
namespace o = snowstorm_v2_oracle;
oracle_wire::Header echo(const oracle_wire::Poll &poll) { return poll.header; }
Bytes match_reply(const oracle_wire::Poll &poll, const IdSet &candidates) {
    const std::vector<std::uint64_t> ids(candidates.begin(), candidates.end());
    return oracle_wire::encode(oracle_wire::Match{poll.header, o::candidate_proof(poll.nonce, ids)});
}
Bytes wrong_match_reply(const oracle_wire::Poll &poll) {
    oracle_wire::Match match;
    match.header = poll.header;
    match.proof[0] = 0x5a;
    return oracle_wire::encode(match);
}
Bytes abstain_reply(const oracle_wire::Poll &poll, std::uint8_t reason) {
    return oracle_wire::encode(oracle_wire::Abstain{poll.header, reason});
}
Bytes diff_reply(const PollRecord &record, const PeerClaim &claim, const DiffOptions &options) {
    oracle_wire::Diff diff;
    diff.header = record.poll.header;
    diff.root_vote = options.root_vote.value_or(claim.root);
    std::set_difference(claim.raw.begin(), claim.raw.end(), record.a_cap.begin(), record.a_cap.end(), std::back_inserter(diff.missing));
    std::set_difference(record.a_cap.begin(), record.a_cap.end(), claim.raw.begin(), claim.raw.end(), std::back_inserter(diff.wanted));
    diff.set_size = options.set_size.value_or(claim.raw.size());
    const std::vector<std::uint64_t> raw(claim.raw.begin(), claim.raw.end());
    diff.basis_check = options.basis_check.value_or(o::basis_check(record.poll.nonce, raw));
    std::vector<std::uint64_t> exclusions;
    std::set_difference(claim.raw.begin(), claim.raw.end(), claim.candidates.begin(), claim.candidates.end(), std::back_inserter(exclusions));
    const auto basis = o::capture::basis(record.a_cap, diff.wanted, diff.missing);
    diff.encoding = options.encoding.value_or(o::capture::choose_encoding(basis, exclusions));
    diff.exclusion_count = exclusions.size();
    diff.payload = o::capture::encode_exclusions(diff.encoding, basis, exclusions);
    return oracle_wire::encode(diff);
}
Bytes fallback_reply(const oracle_wire::Poll &poll, const PeerClaim &claim, std::uint64_t cells, std::optional<Root> root_vote) {
    oracle_wire::Reply reply;
    reply.header = poll.header;
    reply.root_vote = root_vote.value_or(claim.root);
    reply.set_size = claim.raw.size();
    std::set_difference(claim.raw.begin(), claim.raw.end(), claim.candidates.begin(), claim.candidates.end(), std::back_inserter(reply.exclusions));
    reply.cells = snowstorm_oracle::encode(std::set<std::uint64_t>(claim.raw.begin(), claim.raw.end()), 0, cells);
    return oracle_wire::encode(reply);
}
Bytes honest_reply(const PollRecord &record, const PeerClaim &claim) {
    if (record.poll.root == claim.root) return match_reply(record.poll, claim.candidates);
    return diff_reply(record, claim);
}
WireHandler honest_peer(std::shared_ptr<PeerClaim> claim, Time delay) {
    return [claim = std::move(claim), delay](const WireInput &input) -> std::vector<WireReply> {
        if (input.poll == nullptr) return {};
        return {{honest_reply(*input.poll, *claim), delay}};
    };
}
WireHandler silent_peer() {
    return [](const WireInput &) -> std::vector<WireReply> { return {}; };
}
WireHandler abstaining_peer(std::uint8_t reason, Time delay) {
    return [reason, delay](const WireInput &input) -> std::vector<WireReply> {
        if (input.poll == nullptr) return {};
        return {{abstain_reply(input.poll->poll, reason), delay}};
    };
}
Root claim_root(std::span<const TxHandle> bodies) {
    std::set<TxKey> keys;
    for (const auto &body : bodies) keys.insert(key_of(body));
    return oracle_root(keys);
}
} // namespace snowstorm::v2::test
