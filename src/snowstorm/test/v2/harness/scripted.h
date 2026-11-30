// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Scripted wire peers: literal frames built by the independent encoder, for one poll at a time.
// A scripted peer holds its own truth, and never reads a node's internal state.
#pragma once
#include "../oracle/capture_model.h"
#include "host.h"

namespace snowstorm::v2::test {
using IdSet = std::set<ShortId>;
/** What a simulated peer asserts it holds. */
struct PeerClaim {
    IdSet raw;            ///< Its selected raw set.
    IdSet candidates;     ///< IDs of its candidates; must be a subset of raw.
    Root root{};          ///< Its working root, compared with the poll's root.
};
oracle_wire::Header echo(const oracle_wire::Poll &poll);
/** REPLY_MATCH with the proof over `claim` candidates. */
Bytes match_reply(const oracle_wire::Poll &poll, const IdSet &candidates);
/** REPLY_MATCH carrying a wrong proof. */
Bytes wrong_match_reply(const oracle_wire::Poll &poll);
Bytes abstain_reply(const oracle_wire::Poll &poll, std::uint8_t reason);
/** §6.2 options for a hand-built DIFF. Defaults follow the sender's rule exactly. */
struct DiffOptions {
    std::optional<std::uint8_t> encoding;
    std::optional<std::uint64_t> basis_check;
    std::optional<std::uint64_t> set_size;
    std::optional<Root> root_vote;
};
/** REPLY_DIFF against a capture of the poller's A: missing=raw\a_cap, wanted=a_cap\raw. */
Bytes diff_reply(const PollRecord &poll, const PeerClaim &claim, const DiffOptions &options = {});
/** REPLY with `cells` prefix cells and exclusions raw\candidates. */
Bytes fallback_reply(const oracle_wire::Poll &poll, const PeerClaim &claim, std::uint64_t cells, std::optional<Root> root_vote = {});
/** What an honest peer would answer: MATCH on an equal root, else a DIFF. */
Bytes honest_reply(const PollRecord &poll, const PeerClaim &claim);
/** A handler answering every poll honestly from a claim the caller can change. */
WireHandler honest_peer(std::shared_ptr<PeerClaim> claim, Time delay = 0);
/** Handler that swallows every poll. */
WireHandler silent_peer();
/** Handler that abstains on every poll. */
WireHandler abstaining_peer(std::uint8_t reason, Time delay = 0);
/** A root over `bodies`, for a PeerClaim. */
Root claim_root(std::span<const TxHandle> bodies);
} // namespace snowstorm::v2::test
