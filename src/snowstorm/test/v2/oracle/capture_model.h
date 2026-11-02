// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §§6.2,6.5,6.7: the immutable decoding basis, exclusion payload decoding, the sender's
// encoding choice, and the invariant residual of an incomplete reply.
#pragma once
#include "wire_model.h"
#include <map>
#include <optional>
#include <set>

namespace snowstorm_v2_oracle::capture {
using IdSet = std::set<u64>;
/** §6.2: ascending (A_cap \ wanted) ∪ missing. */
std::vector<u64> basis(const IdSet &a_cap, std::span<const u64> wanted, std::span<const u64> missing);
/** §6.2: payload for a chosen encoding. `exclusions` ascending, subset of `basis`. */
Bytes encode_exclusions(u8 encoding, std::span<const u64> basis, std::span<const u64> exclusions);
/** §6.2: the sender's rule: the shortest, with ties to the lowest value. */
u8 choose_encoding(std::span<const u64> basis, std::span<const u64> exclusions);
/** §§6.1,6.2: decode against `basis`; nullopt on any ID or rank outside it, wrong length, count
 * mismatch, noncanonical rank or wrapping rank addition. */
std::optional<std::vector<u64>> decode_exclusions(u8 encoding, u64 count, ByteView payload, std::span<const u64> basis);

/** §6.6: the REPLY_DIFF list and set-size checks, using checked arithmetic. */
bool diff_lists_consistent(const IdSet &a_cap, std::span<const u64> wanted, std::span<const u64> missing, u64 set_size);

/** §6.7: an incomplete reply's residual, kept under net Ref changes, built only from public
 * cells and the independent cell oracle. */
class ResidualModel {
public:
    ResidualModel(std::vector<wire::Cell> raw, IdSet ref);
    /** A net Ref change: applied exactly once at scheduled indices. */
    void reference_add(u64 id);
    void reference_remove(u64 id);
    const std::vector<wire::Cell> &residual() const { return residual_; }
    /** Recomputes raw[i] - Encode_i(Ref) from scratch and compares it to the kept array. */
    bool invariant_holds() const;
    const IdSet &ref() const { return ref_; }
private:
    std::vector<wire::Cell> raw_, residual_;
    IdSet ref_;
};
/** §4.4: an independent peel of `residual` indices against `ref`. Pure model used to decide what a
 * correct poller or responder must find: nullopt when it stalls or contradicts itself; otherwise
 * the positives and negatives. Uses only the v1 oracle's verified arithmetic. */
struct Peeled {
    IdSet positive, negative;
};
struct PeelOutcome {
    std::optional<Peeled> complete;
    Peeled partial;
    bool contradiction{};
};
PeelOutcome peel(std::span<const wire::Cell> cells, std::span<const u64> indices, const IdSet &ref);
} // namespace snowstorm_v2_oracle::capture
