// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net/netsize_gossip.h>

#include <chain.h>

#include <algorithm>
#include <chrono>
#include <cmath>

namespace netsize {

Estimate EstimateFromMinima(std::vector<double> minima) {
    Estimate est;
    est.blocks = minima.size();
    if (minima.size() < MIN_ESTIMATE_BLOCKS) {
        return est;
    }
    std::sort(minima.begin(), minima.end());
    const size_t n{minima.size()};
    const double m{n % 2 ? minima[n / 2]
                         : (minima[n / 2 - 1] + minima[n / 2]) / 2};
    // The smallest of T uniform ids has median 1 - 2^(-1/T).
    est.size = std::log(2.0) / -std::log1p(-std::max(m, 0x1p-256));
    return est;
}

namespace {
    Point PubKeyOf(const CKey &key) {
        Point pk{};
        const CPubKey pub{key.GetPubKey()};
        std::copy(pub.begin(), pub.end(), pk.begin());
        return pk;
    }
} // namespace

Gossip::Gossip(CKey key, SendFn send, bool claims)
    : m_key{std::move(key)}, m_pubkey{PubKeyOf(m_key)},
      m_send{std::move(send)}, m_claims{claims} {}

void Gossip::AddPeer(NodeId peer, bool inbound) {
    std::vector<std::pair<NodeId, Claim>> out;
    {
        LOCK(m_mutex);
        if (m_peer_known.try_emplace(peer).second) {
            if (inbound) {
                m_peer_inbound.insert(peer);
                ++m_peers_inbound;
            } else {
                ++m_peers_outbound;
            }
        }
        Collect(out, nullptr, peer);
    }
    Send(out);
}

void Gossip::RemovePeer(NodeId peer) {
    LOCK(m_mutex);
    if (m_peer_known.erase(peer)) {
        if (m_peer_inbound.erase(peer)) {
            --m_peers_inbound;
        } else {
            --m_peers_outbound;
        }
    }
    m_held.erase(peer);
}

void Gossip::OnTip(const CBlockIndex &tip) {
    // The window: the tip and the blocks below it on its chain
    std::vector<std::pair<BlockHash, int>> blocks;
    for (const CBlockIndex *b{&tip}; b && blocks.size() < WINDOW_BLOCKS;
         b = b->pprev) {
        blocks.emplace_back(b->GetBlockHash(), b->nHeight);
    }
    std::vector<BlockHash> entered;
    // Peers' claims held for blocks that are now in the window
    std::vector<std::pair<NodeId, Claim>> held;
    {
        LOCK(m_mutex);
        std::map<BlockHash, Slot> window;
        // A block that enters while a peer is connected is covered: the
        // peer's minimum reaches this node, now or held until now.
        const bool peers{!m_peer_known.empty()};
        for (const auto &[hash, height] : blocks) {
            auto it{m_window.find(hash)};
            if (it != m_window.end()) {
                window.emplace(hash, std::move(it->second));
            } else {
                window.emplace(hash, Slot{height, std::nullopt, {}, peers});
                entered.push_back(hash);
            }
        }
        m_window = std::move(window);
        m_tip_height = tip.nHeight;
        for (auto &[peer, known] : m_peer_known) {
            for (auto it{known.begin()}; it != known.end();) {
                it = m_window.count(it->first) ? std::next(it)
                                               : known.erase(it);
            }
        }
        for (auto &[peer, claims] : m_held) {
            for (auto it{claims.begin()}; it != claims.end();) {
                if (m_window.count(it->block)) {
                    held.emplace_back(peer, std::move(*it));
                    it = claims.erase(it);
                } else {
                    ++it;
                }
            }
        }
    }
    // Our own claims, and the check of held ones, outside the lock (curve
    // operations). A held claim with a bad proof is dropped: its sender is
    // no longer the one to blame by the time it is checked.
    std::vector<Claim> own;
    if (m_claims) {
        for (const BlockHash &hash : entered) {
            if (auto claim{MakeClaim(m_key, hash)}) {
                own.push_back(std::move(*claim));
            }
        }
    }
    std::vector<std::pair<NodeId, std::pair<Claim, arith_uint256>>> checked;
    if (!held.empty()) {
        const auto verify_start{std::chrono::steady_clock::now()};
        for (auto &[peer, claim] : held) {
            if (const auto id{VerifyClaim(claim)}) {
                checked.emplace_back(peer, std::make_pair(std::move(claim), *id));
            }
        }
        m_verify_ns += uint64_t(std::max<int64_t>(
            0, std::chrono::duration_cast<std::chrono::nanoseconds>(
                   std::chrono::steady_clock::now() - verify_start)
                   .count()));
    }
    std::vector<std::pair<NodeId, Claim>> out;
    {
        LOCK(m_mutex);
        for (const Claim &claim : own) {
            Improve(claim, ClaimId(claim.gamma));
        }
        for (const auto &[peer, claim] : checked) {
            if (m_window.count(claim.first.block)) {
                TakeChecked(peer, claim.first, claim.second, out);
            }
        }
        Collect(out, nullptr, std::nullopt);
    }
    Send(out);
}

bool Gossip::TakeChecked(NodeId from, const Claim &claim,
                         const arith_uint256 &id,
                         std::vector<std::pair<NodeId, Claim>> &out) {
    // The sender has it: never send it back
    if (auto peer{m_peer_known.find(from)}; peer != m_peer_known.end()) {
        auto [known, fresh]{peer->second.try_emplace(claim.block, id)};
        if (!fresh && id < known->second) {
            known->second = id;
        }
    }
    m_window.at(claim.block).exchanged = true;
    if (!Improve(claim, id)) return false;
    Collect(out, &claim.block, std::nullopt);
    return true;
}

ClaimResult Gossip::OnClaim(NodeId from, const Claim &claim) {
    ++m_received;
    // The id gamma carries, before any curve operation: a claim that would
    // not improve anything is not checked at all.
    const arith_uint256 id{ClaimId(claim.gamma)};
    {
        LOCK(m_mutex);
        const auto slot{m_window.find(claim.block)};
        if (slot == m_window.end()) {
            // Held, unchecked, in case the block enters the window
            if (m_peer_known.count(from)) {
                auto &held{m_held[from]};
                held.push_back(claim);
                if (held.size() > HELD_CLAIMS_PER_PEER) held.pop_front();
                ++m_held_claims;
            } else {
                ++m_unverified;
            }
            return ClaimResult::UNKNOWN_BLOCK;
        }
        // A peer has a minimum for this block: it is covered, whether or
        // not the claim is better (not checked here: a peer that lies about
        // this could equally withhold its claims)
        slot->second.exchanged = true;
        if (slot->second.best && !(id < slot->second.best_id)) {
            ++m_unverified;
            return ClaimResult::NOT_IMPROVED;
        }
    }
    const auto verify_start{std::chrono::steady_clock::now()};
    const bool good{VerifyClaim(claim)};
    m_verify_ns += uint64_t(std::max<int64_t>(
        0, std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now() - verify_start)
               .count()));
    if (!good) {
        ++m_bad_proof;
        return ClaimResult::BAD_PROOF;
    }
    ++m_verified;
    std::vector<std::pair<NodeId, Claim>> out;
    {
        LOCK(m_mutex);
        // The window may have moved, or a better claim come, meanwhile.
        if (!m_window.count(claim.block)) {
            return ClaimResult::UNKNOWN_BLOCK;
        }
        if (!TakeChecked(from, claim, id, out)) {
            return ClaimResult::NOT_IMPROVED;
        }
    }
    Send(out);
    return ClaimResult::IMPROVED;
}

bool Gossip::Improve(const Claim &claim, const arith_uint256 &id) {
    const auto it{m_window.find(claim.block)};
    if (it == m_window.end()) {
        return false;
    }
    Slot &slot{it->second};
    if (slot.best && !(id < slot.best_id)) {
        return false;
    }
    slot.best = claim;
    slot.best_id = id;
    ++m_minimum_changes;
    return true;
}

void Gossip::Collect(std::vector<std::pair<NodeId, Claim>> &out,
                     const BlockHash *only, std::optional<NodeId> peer) {
    for (auto &[id, known] : m_peer_known) {
        if (peer && id != *peer) {
            continue;
        }
        for (const auto &[hash, slot] : m_window) {
            // Not the tip itself: a peer may not have connected it yet, and
            // would drop the claim. It goes out with the next block.
            if (!slot.best || (only && hash != *only) ||
                slot.height >= m_tip_height) {
                continue;
            }
            auto [k, fresh]{known.try_emplace(hash, slot.best_id)};
            if (fresh || slot.best_id < k->second) {
                k->second = slot.best_id;
                out.emplace_back(id, *slot.best);
            }
        }
    }
}

void Gossip::Send(const std::vector<std::pair<NodeId, Claim>> &out) {
    for (const auto &[peer, claim] : out) {
        ++m_sent;
        m_send(peer, claim);
    }
}

Estimate Gossip::GetEstimate(std::optional<int> height) const {
    std::vector<double> minima;
    size_t blocks{0};
    {
        LOCK(m_mutex);
        const int tip{height.value_or(m_tip_height)};
        for (const auto &[hash, slot] : m_window) {
            const int depth{tip - slot.height};
            if (!slot.best || depth < SETTLED_DEPTH || depth >= WINDOW_BLOCKS) {
                continue;
            }
            ++blocks;
            if (slot.exchanged) minima.push_back(IdFraction(slot.best_id));
        }
    }
    Estimate est{EstimateFromMinima(std::move(minima))};
    est.covered = est.blocks;
    est.blocks = blocks;
    if (est.covered * 2 <= blocks) est.size.reset();
    return est;
}

std::vector<Gossip::BlockMinimum> Gossip::GetMinima() const {
    LOCK(m_mutex);
    std::vector<BlockMinimum> out;
    for (const auto &[hash, slot] : m_window) {
        BlockMinimum m{hash, slot.height, std::nullopt, false};
        if (slot.best) {
            m.min_id = slot.best_id;
            m.own = slot.best->pubkey == m_pubkey;
        }
        out.push_back(std::move(m));
    }
    std::sort(out.begin(), out.end(),
              [](const auto &a, const auto &b) { return a.height > b.height; });
    return out;
}

} // namespace netsize
