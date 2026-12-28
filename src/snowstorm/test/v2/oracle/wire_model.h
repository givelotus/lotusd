// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §6.1 byte layouts, written by hand: an independent encoder for hostile and honest
// scripted frames, and a strict independent validator that acceptance tests compare
// against the production parser, message by message.
#pragma once
#include "../../oracle/model.h"
#include "common.h"
#include <optional>
#include <variant>

namespace snowstorm_v2_oracle::wire {
using Cell = snowstorm_oracle::Cell;
inline constexpr std::size_t MAX_MESSAGE = 2097152;
inline constexpr std::size_t HEADER = 82;
inline constexpr std::size_t CELL = 28;
inline constexpr u64 MAX_CELLS = 74892;
inline constexpr u64 MAX_IDS = 262123;
enum Kind : u8 { POLL = 0, MATCH = 1, REPLY = 2, DIFF = 3, ABSTAIN = 4, REPAIR_REQ = 5, REPAIR_REPLY = 6 };
inline constexpr u64 MAX_REPAIR_RANGES = 16;
inline constexpr u64 MAX_REPAIR_HASHES = 4;
enum Encoding : u8 { RAW = 0, BITMAP = 1, RANK = 2 };
enum Reason : u8 { BEHIND_EPOCH = 0, PREFIX_MISMATCH = 1, RESOURCE_LIMITED = 2, TIP_MISMATCH = 3 };

struct Header {
    Hash32 tip{};
    u64 epoch{1};
    Hash32 prefix{};
    u64 poll_id{1};
    u8 version{3};
    bool operator==(const Header &) const = default;
};
struct Poll {
    Header header;
    Nonce16 nonce{};
    Hash32 root{};
    u64 set_size{};
    u8 mode{};
    u64 n{1};
    std::vector<Cell> cells;
    // Version 4 only.
    u64 candidate_count{};
    std::vector<Cell> candidate_cells;
    bool operator==(const Poll &) const = default;
};
struct Match {
    Header header;
    Proof16 proof{};
    bool operator==(const Match &) const = default;
};
struct Reply {
    Header header;
    Hash32 root_vote{};
    u64 set_size{};
    std::vector<u64> exclusions;
    std::vector<Cell> cells;
    bool operator==(const Reply &) const = default;
};
struct Diff {
    Header header;
    Hash32 root_vote{};
    u64 set_size{};
    u64 basis_check{};
    std::vector<u64> missing, wanted;
    u8 encoding{RAW};
    u64 exclusion_count{};
    Bytes payload;
    bool operator==(const Diff &) const = default;
};
struct Abstain {
    Header header;
    u8 reason{};
    bool operator==(const Abstain &) const = default;
};
struct RepairRange {
    u64 lo{}, hi{};
    bool operator==(const RepairRange &) const = default;
};
struct RepairReq {
    Header header;
    Nonce16 nonce{};
    Hash32 root{};
    u8 scope{};
    std::vector<RepairRange> ranges;
    bool operator==(const RepairReq &) const = default;
};
struct RepairRangeReply {
    u64 count{};
    Proof16 xor_value{};
    std::vector<Hash32> hashes;
    bool operator==(const RepairRangeReply &) const = default;
};
struct RepairReply {
    Header header;
    Hash32 root_vote{};
    std::vector<RepairRangeReply> ranges;
    bool operator==(const RepairReply &) const = default;
};
/** §6.1 [v5.46]: one set of a version 4 reply. */
enum Form : u8 { DIFFERENCE = 0, SKETCH = 1, LIST = 2, SAME = 3 };
struct Section {
    u64 size{};
    u8 form{};
    u64 check{};
    std::vector<u64> added, removed;
    std::vector<Cell> cells;
    bool operator==(const Section &) const = default;
};
struct SetReply {
    Header header;
    Hash32 root_vote{};
    u8 split{};
    u64 part{};
    Section set, candidates;
    bool operator==(const SetReply &) const = default;
};
using Message = std::variant<Poll, Match, Reply, Diff, Abstain, RepairReq, RepairReply, SetReply>;

/** §6.1: canonical (minimal) CompactSize. */
void put_compact(Bytes &out, u64 value);
void put_u64(Bytes &out, u64 value);
void put_header(Bytes &out, u8 kind, const Header &header, u8 version = 3);
void put_cell(Bytes &out, const Cell &cell);
/** Plain concatenation of the §6.1 fields. No validity is enforced, so a test can
 * build any structurally hostile frame out of these. */
Bytes encode(const Message &message);

enum class Verdict : u8 { ok, wrong_version, malformed };
struct Parsed {
    Verdict verdict{Verdict::malformed};
    std::optional<Message> message;
};
/** §6.1: every stateless rule, of versions 3 and 4. wrong_version is the ignored-without-penalty class. */
Parsed parse(ByteView bytes);
/** §6.1: the probe index list {0} ∪ {2^j-1 <= set_size : j>=1}, ascending. */
std::vector<u64> probe_list(u64 set_size);
/** Offsets 74..81 of a frame of at least 82 bytes. */
std::optional<u64> poll_id_of(ByteView bytes);
} // namespace snowstorm_v2_oracle::wire
