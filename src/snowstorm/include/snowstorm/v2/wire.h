// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/cell.h>
#include <snowstorm/v2/types.h>
#include <variant>
/** @defgroup snowstorm_v2_wire Snowstorm wire versions 3 and 4
 * CONTRACT ONLY. §6.1 fixes the byte layouts. Two peers use the highest version both speak;
 * the v1 REQ/SYMBOLS/CLOSE grammar in <snowstorm/messages.h> is retired. A poll
 * nonce and candidate proof give correlation and consistency between the two
 * endpoints. Neither authenticates a peer to a third party.
 * @{
 */
namespace snowstorm::v2 {
/** §6.1: the version every node speaks. Its replies list each ID the sender votes against, so they grow
 * with that list. It goes in a later release, and WIRE_VERSION_DIFFERENCES is then the only one. */
inline constexpr std::uint8_t WIRE_VERSION{3};
/** §6.1 [v5.46]: a reply carries differences only, of the advertised set and of the candidate set. */
inline constexpr std::uint8_t WIRE_VERSION_DIFFERENCES{4};
/** §6.1: maximum whole-message size, B. */
inline constexpr std::size_t MAX_MESSAGE_BYTES{2097152};
/** §6.1: bytes per serialized cell (§4.1). */
inline constexpr std::size_t CELL_BYTES{28};
/** §6.1: version, kind, tip_context, epoch, prefix_root, poll_id. */
inline constexpr std::size_t COMMON_HEADER_BYTES{82};
/** §6.1: exact size of a REPLY_MATCH and a REPLY_ABSTAIN. */
inline constexpr std::size_t MATCH_BYTES{COMMON_HEADER_BYTES + 16};
inline constexpr std::size_t ABSTAIN_BYTES{COMMON_HEADER_BYTES + 1};
/** §6.1: largest fixed part of each variable message, with 9-byte CompactSizes. */
inline constexpr std::size_t POLL_HEADER_MAX{COMMON_HEADER_BYTES + 16 + 32 + 8 + 1 + 8 + 9};
inline constexpr std::size_t REPLY_HEADER_MAX{COMMON_HEADER_BYTES + 32 + 8 + 9 + 9};
inline constexpr std::size_t DIFF_HEADER_MAX{COMMON_HEADER_BYTES + 32 + 8 + 8 + 9 + 9 + 1 + 9 + 9};
/** §6.1: network-wide structural caps. A local Config can only lower what a node
 * serves; a message within these caps but beyond local limits draws an abstention,
 * never a fault. */
inline constexpr std::size_t WIRE_MAX_CELLS{(MAX_MESSAGE_BYTES - POLL_HEADER_MAX) / CELL_BYTES};
inline constexpr std::size_t WIRE_MAX_IDS{(MAX_MESSAGE_BYTES - DIFF_HEADER_MAX) / 8};
/** §6.1 [v5.46]: the fixed part of a version 4 poll, and of a version 4 reply with its two sections. */
inline constexpr std::size_t POLL_V4_HEADER_MAX{POLL_HEADER_MAX + 8 + 9};
inline constexpr std::size_t SET_REPLY_HEADER_MAX{COMMON_HEADER_BYTES + 32 + 1 + 8 + 2 * (8 + 1 + 8 + 9 + 9)};
static_assert(POLL_V4_HEADER_MAX == 173 && SET_REPLY_HEADER_MAX == 193);
static_assert(POLL_HEADER_MAX == 156 && REPLY_HEADER_MAX == 140 && DIFF_HEADER_MAX == 167);
static_assert(WIRE_MAX_CELLS == 74892 && WIRE_MAX_IDS == 262123);

/** §6.1: exact wire discriminants. */
enum class Kind : std::uint8_t { poll = 0, reply_match = 1, reply = 2, reply_diff = 3, reply_abstain = 4, repair_req = 5, repair_reply = 6 };
/** §6.1: POLL cell selection. */
enum class PollMode : std::uint8_t { prefix = 0, probe = 1 };
/** §6.1: why a responder cast no vote. Exact byte values. */
enum class AbstainReason : std::uint8_t {
    behind_epoch = 0, prefix_mismatch = 1, resource_limited = 2, tip_mismatch = 3,
};
/** §6.2: exclusion payload encoding in REPLY_DIFF. REPLY always uses raw. */
enum class ExclusionEncoding : std::uint8_t { raw = 0, bitmap = 1, rank = 2 };

/** §6.1: fields common to every message. Replies echo them from the poll. */
struct Header {
    TipContext tip_context{};
    EpochNumber epoch{};
    Root prefix_root{};
    PollId poll_id{};
    /** The version byte. Kinds 0, 1, 4, 5 and 6 are the same in both but for a poll's candidates. */
    std::uint8_t version{WIRE_VERSION};
};
/** §6.1: kind 0. */
struct Poll {
    Header header;
    Nonce nonce{};
    Root root{};
    std::uint64_t set_size{};
    PollMode mode{PollMode::prefix};
    std::uint64_t n{};
    std::vector<Cell> cells;
    /** §6.1 [v5.46], version 4 only: the poller's candidate set, as its size and a dense prefix of its
     * encoding. No cells exactly when it is the whole advertised set, whose cells are above. */
    std::uint64_t candidate_count{};
    std::vector<Cell> candidate_cells;
};
/** §6.1: kind 1. */
struct ReplyMatch {
    Header header;
    Proof proof{};
};
/** §6.1: kind 2 of version 3, a dense Ribbit prefix [0,cells.size()) with raw exclusions. */
struct Reply {
    Header header;
    Root root_vote{};
    std::uint64_t set_size{};
    std::vector<ShortId> exclusions;
    std::vector<Cell> cells;
};
/** §6.1: kind 3 of version 3, a complete difference. The exclusion payload stays encoded until
 * decode_exclusions supplies the immutable basis of §6.2. */
struct ReplyDiff {
    Header header;
    Root root_vote{};
    std::uint64_t set_size{};
    std::uint64_t basis_check{};
    std::vector<ShortId> missing;
    std::vector<ShortId> wanted;
    ExclusionEncoding encoding{ExclusionEncoding::raw};
    std::uint64_t exclusion_count{};
    Bytes exclusion_payload;
};
/** §6.1 [v5.46]: how a section of a version 4 reply gives the sender's set. */
enum class SectionForm : std::uint8_t {
    difference = 0,  ///< Against the set the poll encoded, decoded whole from its cells.
    sketch = 1,      ///< A dense prefix of the set's encoding, for the poller to decode.
    list = 2,        ///< The IDs themselves.
    same = 3,        ///< The set above it, whole. Candidates only.
};
/** §6.1 [v5.46]: one set of a version 4 reply. Its size follows the difference, never the set. */
struct SetSection {
    std::uint64_t size{};
    SectionForm form{SectionForm::difference};
    std::uint64_t check{};         ///< basis_check over the set, for a difference.
    std::vector<ShortId> added;    ///< In the sender's set and not the poll's. A list's IDs.
    std::vector<ShortId> removed;  ///< In the poll's and not the sender's.
    std::vector<Cell> cells;
};
/** §6.1 [v5.47]: the IDs whose top `split` bits are `part`, both ends included. */
struct IdRange {
    ShortId first{};
    ShortId last{UINT64_MAX};
    bool contains(ShortId id) const noexcept { return first <= id && id <= last; }
    bool operator==(const IdRange &) const = default;
};
constexpr IdRange id_range(std::uint8_t split, std::uint64_t part) noexcept {
    if (split == 0) return {};
    const auto first = part << (64 - split);
    return {first, first | (UINT64_MAX >> split)};
}
/** §6.1 [v5.46]: kind 2 of version 4, the only reply that names another root. A reply too large for one
 * message comes in several [v5.47]. Each covers a range of IDs that no other does and can be read alone:
 * both sections, their sizes and their checks are about that range. A reply is whole when its ranges
 * cover every ID. No field says how many there are. */
struct SetReply {
    Header header;
    Root root_vote{};
    std::uint8_t split{};   ///< At most 63. 0 is the whole reply in one message.
    std::uint64_t part{};   ///< Below 2^split.
    SetSection set;         ///< The advertised IDs.
    SetSection candidates;  ///< Those the sender votes for. They alone settle every vote.
};
/** §6.1: kind 4, a terminal abstention. */
struct ReplyAbstain {
    Header header;
    AbstainReason reason{AbstainReason::resource_limited};
};
/** §§6.1,6.12: one ID range of a repair request. */
struct RepairRange {
    ShortId lo{};
    ShortId hi{};
};
/** §§6.1,6.12: kind 5. */
struct RepairReq {
    Header header;
    Nonce nonce{};
    Root root{};
    std::uint8_t scope{};  // Only 0 is well formed.
    std::vector<RepairRange> ranges;
};
/** §§6.1,6.12: the answer for one range. hashes is nonempty only where lo equals hi. */
struct RepairRangeReply {
    std::uint64_t count{};
    Proof xor_value{};
    std::vector<TxHash> hashes;
};
/** §§6.1,6.12: kind 6. */
struct RepairReply {
    Header header;
    Root root_vote{};
    std::vector<RepairRangeReply> ranges;
};
/** §6.1: every wire message. */
using Message = std::variant<Poll, ReplyMatch, Reply, ReplyDiff, ReplyAbstain, RepairReq, RepairReply, SetReply>;

/** §6.1: structural parse result. No partial message escapes an error. */
enum class ParseError : std::uint8_t {
    ok, unsupported_version, unknown_kind, truncated, trailing_bytes, noncanonical_size,
    oversize, invalid_field, unordered_ids, count_overflow, invalid_set_count,
    /** A bounded allocation failed locally. Not a fault of the sender. */
    resource_limit,
};
struct ParseResult {
    ParseError error{ParseError::ok};
    std::optional<Message> message;
};
/** §6.1: whether this node reads and writes a version. */
constexpr bool speaks(std::uint8_t version) noexcept { return version == WIRE_VERSION || version == WIRE_VERSION_DIFFERENCES; }
/** §6.1: stateless and noexcept. Lengths, arithmetic and grammar are checked before
 * any message-owned allocation. Allocation is bounded by the input's own length, and an
 * allocation failure returns resource_limit. */
ParseResult parse(ByteSpan bytes) noexcept;
/** §6.5: the identity a frame claims before any parse. */
struct Correlation {
    Kind kind{Kind::poll};
    PollId poll_id{};
};
/** §6.5: reads only the fixed header bytes, allocates nothing and cannot fail on length.
 * Returns a value exactly for a frame of at least COMMON_HEADER_BYTES, a version parse() accepts
 * and a known non-POLL kind. Only a frame that correlates to a live slot is then parsed. */
std::optional<Correlation> peek_correlation(ByteSpan bytes) noexcept;
/** §6.1: canonical size, or false if the message exceeds a structural cap. */
bool serialized_size(const Message &message, std::size_t &bytes) noexcept;
/** §6.1: canonical encoding into caller storage; bytes_written=0 on failure. */
bool serialize(const Message &message, MutableByteSpan output, std::size_t &bytes_written) noexcept;

/** §6.3: the two-domain XOR proof over distinct candidate IDs. */
Proof candidate_proof(const Nonce &nonce, std::span<const ShortId> ids) noexcept;
/** §6.2: domain-2 XOR over the responder's whole sorted raw set. */
std::uint64_t basis_check(const Nonce &nonce, std::span<const ShortId> ids) noexcept;
/** §6.1: the exact probe index set for set_size, clipped to cap, ascending. */
bool probe_indices(std::uint64_t set_size, std::size_t cap, std::vector<SymbolIndex> &out);
/** §6.2: sender's encoding rule: shortest of the three, ties to the lowest value. */
ExclusionEncoding choose_encoding(std::span<const ShortId> basis,
                                  std::span<const ShortId> exclusions) noexcept;
/** §§6.1,6.2: decode exclusions against `basis`, the ascending reconstructed raw set.
 * Fails on any ID or rank outside the basis, wrong length, count mismatch, a noncanonical
 * rank CompactSize or a rank addition that wraps. */
bool decode_exclusions(const ReplyDiff &reply, std::span<const ShortId> basis,
                       std::vector<ShortId> &out);
} // namespace snowstorm::v2
/** @} */
