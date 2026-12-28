// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/peeler.h>
#include "cell_soa.h"
#include "claim_index.h"
namespace snowstorm::detail {
/** Borrowed for one run() only. Invoked after the complete atomic One/Two
 * transition and audit publication. Must not allocate, call the host, or reenter
 * this engine. The caller owns context and keeps it alive through run(). */
struct PeelObserver {
    void *context{};
    void (*committed)(void *, const DecodeAudit &) noexcept{};
};
enum class PeelerBuffer : std::size_t {
    reference, claims, indices, raw, residual, versions, queued, work,
    snapshot, pairs, staged, changes, cubes, inverses, inverse_scratch, count,
};
struct PeelerBufferMemory {
    std::size_t capacity{}, record_bytes{};
    std::size_t requested_bytes() const noexcept { return capacity * record_bytes; }
};
using PeelerMemory = std::array<PeelerBufferMemory, static_cast<std::size_t>(PeelerBuffer::count)>;
/** Shared engine for the fully reserved public Peeler and proportionally reserved
 * Node sessions. Only reserve_storage may allocate after construction.
 */
class PeelerEngine {
    struct Staged { SymbolIndex index; Cell raw; Cell residual; };
    struct Candidate { std::size_t pos; std::uint64_t version; Cell cell; };
    struct Change { std::size_t pos; Cell cell; std::int64_t count; };
    static constexpr std::size_t MAX_RECORD_BYTES = 128;
    static_assert(sizeof(Staged) <= MAX_RECORD_BYTES && sizeof(Candidate) <= MAX_RECORD_BYTES &&
                  sizeof(Change) <= MAX_RECORD_BYTES);
    PeelerCapacity limits_, storage_{};
    std::vector<ItemPowers> reference_;
    ClaimIndex claims_;
    std::size_t pending_additions_{}, pending_removals_{};
    std::vector<SymbolIndex> indices_;
    CellSoA raw_, residual_;
    std::vector<std::uint64_t> versions_;
    std::vector<std::uint8_t> queued_;
    std::vector<std::size_t> work_;
    std::vector<Candidate> snapshot_, pairs_;
    std::vector<Staged> staged_;
    std::vector<Change> changes_, merged_;
    std::vector<std::uint64_t> cubes_, inverses_, inverse_scratch_;
    std::uint64_t steps_{}, pass_{1};
    bool raw_valid_{true};
    std::size_t lower(SymbolIndex index) const noexcept;
    ReferenceView reference_view() const noexcept;
    void mark(std::size_t pos) noexcept;
    void mark_all() noexcept;
    Error stage_append(std::span<const IndexedCell> input) noexcept;
    Error reconstruct_raw() noexcept;
    void commit_staged() noexcept;
    Error stage_delta(const DecodeResult &decoded) noexcept;
    Error stage_item(const SignedItem &item) noexcept;
    void apply_delta(const DecodeResult &decoded) noexcept;
    void flush_reference() noexcept;
    Error commit(std::size_t pos, const DecodeResult &decoded, DecodePolicy policy,
                 std::span<SignedItem> output, std::span<DecodeAudit> audit,
                 PeelResult &result, PeelObserver observer) noexcept;
    bool current(const Candidate &candidate) const noexcept;
    Error singles(DecodePolicy policy, std::span<SignedItem> output,
                  std::span<DecodeAudit> audit, PeelResult &result, PeelObserver observer) noexcept;
    Error pairs(DecodePolicy policy, std::span<SignedItem> output,
                std::span<DecodeAudit> audit, PeelResult &result, PeelObserver observer) noexcept;
public:
    PeelerEngine(PeelerCapacity limits, PeelerCapacity storage);
    void reserve_storage(PeelerCapacity storage);
    Error reset(std::span<const ShortId> reference) noexcept;
    Error append(std::span<const IndexedCell> input) noexcept;
    /** As append, for a caller that will not read observations(): it skips rebuilding each cell's raw
     * value from the reference, which costs a schedule walk per reference item, and changes nothing a
     * run does. observations() then refuses until the next reset(). */
    Error append_residual(std::span<const IndexedCell> input) noexcept;
    Error restart_pass() noexcept;
    Error reference_change(ShortId item, Sign sign) noexcept;
    PeelResult run(std::span<SignedItem> output, std::span<DecodeAudit> audit,
                   DecodePolicy policy, PeelObserver observer = {}) noexcept;
    /** Complete between calls. A run's changes are merged in as it returns. */
    std::span<const ItemPowers> reference_items() const noexcept { return reference_; }
    PeelerCapacity storage() const noexcept { return storage_; }
    std::size_t claim_count() const noexcept { return claims_.size(); }
    bool contains(ShortId item) const noexcept;
    std::size_t symbol_count() const noexcept { return indices_.size(); }
    std::uint64_t decode_steps() const noexcept { return steps_; }
    Error observations(std::span<ResidualObservation> output, std::size_t &written) const noexcept;
    /** Actual retained buffers, excluding the engine object itself. */
    PeelerMemory memory() const noexcept;
    std::size_t allocated_bytes() const noexcept;
};
} // namespace snowstorm::detail
