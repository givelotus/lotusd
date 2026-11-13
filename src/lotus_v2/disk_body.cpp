// Copyright (c) 2026 The Lotus developers
#include "disk_body.h"
#include "block_wire.h"
#include <stdexcept>
#include <algorithm>
namespace lotus::v2 {
namespace {
MonetaryInteger Integer(const Hash &hash) {
    MonetaryInteger n = 0;
    for (auto i = hash.rbegin(); i != hash.rend(); ++i) { n <<= 8; n += *i; }
    return n;
}
}
RetainedBodyStatus ReadRetainedBlockBody(
    const Hash &id, uint64_t max_body_bytes, const HeaderChainProfile &hp,
    const OrdinaryCandidateProfile &op, const MonetaryProfile &mp,
    const BlockCostProfile &cp, const DiskStateStore &store,
    std::vector<uint8_t> &out, std::string &error) {
    using Status = RetainedBodyStatus;
    auto corrupt = [&](const char *message) { error = message; return Status::StorageError; };
    try {
        if (hp.genesis_id == Hash{} ||
            !store.MatchesProfile(hp.chain_id, BlockValidationProfileDigest(hp, op, mp, cp)))
            return corrupt("retained body validator profile mismatch");
        std::optional<RetainedDiskState> retained;
        DiskStateError failure;
        if (!store.ReadRetainedState(id, retained, failure)) {
            error = failure.message; return Status::StorageError;
        }
        if (!retained) { error.clear(); return Status::Missing; }
        const auto &meta = retained->metadata;
        if (meta.tip != id) return corrupt("retained body identity mismatch");
        // The body is read from the block files only after its stored length
        // is checked against the header and the caller's response limit.
        std::vector<Header> history;
        if (!ReadDiskChainContext(meta, hp, history, error)) return Status::StorageError;
        std::vector<uint8_t> body;
        switch (ReadStoredBlockBody(store, meta, max_body_bytes, &body, error)) {
        case StoredBodyStatus::Available: break;
        case StoredBodyStatus::Missing: error.clear(); return Status::Missing;
        case StoredBodyStatus::CapacityRefused:
            error = "retained body exceeds local response capacity"; return Status::CapacityRefused;
        case StoredBodyStatus::StorageError: return Status::StorageError;
        }
        FramedBlock block;
        if (!DecodeBlockWire(body, op.transaction, hp.chain_id, block, error)) return Status::StorageError;
        Hash actual, target;
        if (!BlockId(hp.chain_id, block.header, actual) || actual != id ||
            !DecodeTarget(block.header.bits, hp.pow_limit, target) || !MeetsTarget(id, target))
            return corrupt("retained body identity or proof of work");
        if (block.header.height == 0 && id != hp.genesis_id)
            return corrupt("retained body genesis identity");
        const auto money = DecodeMonetaryState(meta.monetary);
        if (Integer(money.prev_work) != (MonetaryInteger(1) << 256) / (Integer(target) + 1))
            return corrupt("retained body monetary target work");
        if (StateRoot(hp.chain_id, block.header.height, retained->root, money) != block.header.state_root)
            return corrupt("retained body state commitment");
        out = std::move(body); error.clear(); return Status::Available;
    } catch (const std::exception &e) { error = e.what(); return Status::StorageError; }
}
} // namespace lotus::v2
