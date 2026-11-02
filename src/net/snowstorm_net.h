// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_SNOWSTORM_NET_H
#define BITCOIN_NET_SNOWSTORM_NET_H

#include <primitives/transaction.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <vector>

/**
 * The host's body transfer messages. The Snowstorm core owns its own "snowstorm"
 * frames as opaque bytes; moving a transaction body is left to the host.
 *
 * A short ID is keyed on a tip, so a request names its tip context. The
 * requester's fetch token comes back with the answer: it identifies the request,
 * and the requester still checks the body against the short ID it asked for.
 */
namespace node::snowstorm_net {

//! Most short IDs in one ssgetbody
static constexpr size_t MAX_GETBODY_ENTRIES{256};

struct BodyRequestEntry {
    uint64_t fetch_id{0};
    uint64_t short_id{0};
    SERIALIZE_METHODS(BodyRequestEntry, obj) {
        READWRITE(obj.fetch_id, obj.short_id);
    }
};

struct BodyRequest {
    uint256 context;
    std::vector<BodyRequestEntry> entries;
};

struct BodyResponse {
    uint64_t fetch_id{0};
    //! The peer says it holds no such body.
    bool not_found{false};
    //! Present unless not_found or malformed.
    CTransactionRef tx;
    //! The frame was readable, but its transaction bytes weren't.
    bool malformed_body{false};
};

std::vector<uint8_t> EncodeBodyRequest(const BodyRequest &request);
/** Nothing if the frame is malformed or over the limit. Remote bytes never throw
 * out of this and nothing is allocated before its count is checked. */
std::optional<BodyRequest> DecodeBodyRequest(DataStream &recv);

std::vector<uint8_t> EncodeBodyFound(uint64_t fetch_id,
                                     const CTransaction &tx);
std::vector<uint8_t> EncodeBodyNotFound(uint64_t fetch_id);
/** Nothing if there's no readable token. A readable token with bad transaction
 * bytes returns malformed_body, because that request has an answer to record. */
std::optional<BodyResponse> DecodeBodyResponse(DataStream &recv);

} // namespace node::snowstorm_net

#endif // BITCOIN_NET_SNOWSTORM_NET_H
