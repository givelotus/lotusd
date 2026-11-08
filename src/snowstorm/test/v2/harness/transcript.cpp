// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "transcript.h"
#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <type_traits>

namespace snowstorm::v2::test {
namespace {
void u64(Bytes &b, std::uint64_t x) {
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<Byte>(x >> (8 * i)));
}
template <class C> void append(Bytes &b, const C &v) { b.insert(b.end(), v.begin(), v.end()); }
void entry(Bytes &b, const AdmittedEntry &e) {
    append(b, e.tx->txid());
    append(b, e.tx->tx_hash());
    u64(b, e.incarnation);
    const auto inputs = e.tx->spent_inputs();
    u64(b, inputs.size());
    for (const auto &input : inputs) {
        append(b, input.txid);
        u64(b, input.index);
    }
}
} // namespace
void Transcript::event(std::uint8_t kind, std::uint64_t node, Time time, ByteSpan payload) {
    bytes_.push_back(kind);
    u64(bytes_, node);
    u64(bytes_, static_cast<std::uint64_t>(time));
    u64(bytes_, payload.size());
    append(bytes_, payload);
}
Bytes canonical_event(const Event &event) {
    Bytes b;
    b.push_back(static_cast<Byte>(event.index()));
    std::visit(
        [&](const auto &e) {
            using T = std::decay_t<decltype(e)>;
            if constexpr (std::is_same_v<T, TxAdmitted>) {
                entry(b, e.entry);
                u64(b, e.seq);
            } else if constexpr (std::is_same_v<T, TxRemoved>) {
                append(b, e.key.txid);
                append(b, e.key.tx_hash);
                u64(b, e.incarnation);
                b.push_back(static_cast<Byte>(e.reason));
                u64(b, e.seq);
            } else if constexpr (std::is_same_v<T, BodyOutcome>) {
                u64(b, e.fetch_id);
                b.push_back(static_cast<Byte>(e.status));
                b.push_back(static_cast<Byte>(e.binding));
                b.push_back(e.body_tx_hash ? 1 : 0);
                if (e.body_tx_hash) append(b, *e.body_tx_hash);
                b.push_back(static_cast<Byte>(e.refusal));
                u64(b, e.conflict_outpoints.size());
                for (const auto &outpoint : e.conflict_outpoints) {
                    append(b, outpoint.txid);
                    u64(b, outpoint.index);
                }
                b.push_back(e.hold_scope ? static_cast<Byte>(1 + static_cast<unsigned>(*e.hold_scope)) : 0);
            } else if constexpr (std::is_same_v<T, PeerConnected>) {
                u64(b, e.peer);
                b.push_back(e.caps.protocol_version);
                u64(b, static_cast<std::uint64_t>(e.caps.rtt));
                b.push_back(e.caps.pollable ? 1 : 0);
            } else if constexpr (std::is_same_v<T, PeerDisconnected>) {
                u64(b, e.peer);
            } else if constexpr (std::is_same_v<T, WireMessage>) {
                u64(b, e.peer);
                u64(b, e.bytes.size());
                append(b, e.bytes);
            } else if constexpr (std::is_same_v<T, TipChanged>) {
                append(b, e.context);
                u64(b, e.key.k0);
                u64(b, e.key.k1);
                u64(b, e.seq);
                b.push_back(static_cast<Byte>(e.kind));
                u64(b, e.surviving.size());
                for (const auto &survivor : e.surviving) entry(b, survivor);
            } else if constexpr (std::is_same_v<T, JournalOverflowed>) {
                append(b, e.context);
            } else if constexpr (std::is_same_v<T, MempoolResync>) {
                append(b, e.context);
                u64(b, e.seq);
                u64(b, e.entries.size());
                for (const auto &member : e.entries) entry(b, member);
            }
        },
        event);
    return b;
}
void Transcript::input(std::uint64_t node, Time time, const Event &input) {
    const auto canonical = canonical_event(input);
    event(1, node, time, canonical);
}
void Transcript::action(std::uint64_t node, Time time, const Action &action) {
    Bytes b;
    b.push_back(static_cast<Byte>(action.index()));
    std::visit(
        [&](const auto &a) {
            using T = std::decay_t<decltype(a)>;
            if constexpr (std::is_same_v<T, Send>) {
                u64(b, a.peer);
                u64(b, a.bytes.size());
                append(b, a.bytes);
            } else if constexpr (std::is_same_v<T, FetchBody>) {
                u64(b, a.peer);
                u64(b, a.short_id);
                u64(b, a.fetch_id);
                b.push_back(a.expected_tx_hash ? 1 : 0);
                if (a.expected_tx_hash) append(b, *a.expected_tx_hash);
            } else if constexpr (std::is_same_v<T, Frozen>) {
                append(b, a.tip);
                u64(b, a.tip_generation);
                u64(b, a.epoch);
                append(b, a.overlay_root);
                append(b, a.prefix_root);
                u64(b, a.batch.size());
                for (const auto &member : a.batch) {
                    append(b, member.key.txid);
                    append(b, member.key.tx_hash);
                    u64(b, member.incarnation);
                }
            } else if constexpr (std::is_same_v<T, PeerMisbehaved>) {
                u64(b, a.peer);
                b.push_back(static_cast<Byte>(a.reason));
            } else if constexpr (std::is_same_v<T, ProtocolAnomaly>) {
                b.push_back(static_cast<Byte>(a.kind));
                u64(b, a.item);
                b.push_back(a.key ? 1 : 0);
                if (a.key) {
                    append(b, a.key->txid);
                    append(b, a.key->tx_hash);
                }
            } else if constexpr (std::is_same_v<T, CutReport>) {
                u64(b, a.epoch);
                b.push_back(a.performed ? 1 : 0);
                u64(b, a.selected);
                u64(b, a.deferred);
            } else if constexpr (std::is_same_v<T, HeldEvictable> || std::is_same_v<T, HeldEvictableWithdrawn>) {
                // The variant index above tells a withdrawal from a naming.
                append(b, a.key.txid);
                append(b, a.key.tx_hash);
                u64(b, a.incarnation);
            } else {
                u64(b, static_cast<std::uint64_t>(a.at));
            }
        },
        action);
    event(128, node, time, b);
}
void Transcript::write(const std::string &path) const {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char *>(bytes_.data()), static_cast<std::streamsize>(bytes_.size()));
    if (!f) throw std::runtime_error("transcript write failed");
}
void Transcript::write_from_environment() const {
    const char *p = std::getenv("SNOWSTORM_TRANSCRIPT_FILE");
    if (!p || !*p) throw std::runtime_error("SNOWSTORM_TRANSCRIPT_FILE missing");
    write(p);
}
} // namespace snowstorm::v2::test
