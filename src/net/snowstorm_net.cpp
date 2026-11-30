// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net/snowstorm_net.h>

#include <exception>

namespace node::snowstorm_net {

namespace {
constexpr uint8_t BODY_FOUND{0};
constexpr uint8_t BODY_NOT_FOUND{1};

template <typename Write> std::vector<uint8_t> Encode(Write write) {
    DataStream stream;
    write(stream);
    const auto *data{reinterpret_cast<const uint8_t *>(stream.data())};
    return std::vector<uint8_t>(data, data + stream.size());
}
} // namespace

std::vector<uint8_t> EncodeBodyRequest(const BodyRequest &request) {
    return Encode([&](DataStream &s) {
        s << request.context;
        WriteCompactSize(s, request.entries.size());
        for (const auto &entry : request.entries) {
            s << entry;
        }
    });
}

std::optional<BodyRequest> DecodeBodyRequest(DataStream &recv) {
    try {
        BodyRequest request;
        recv >> request.context;
        const uint64_t count{ReadCompactSize(recv)};
        if (count > MAX_GETBODY_ENTRIES) return std::nullopt;
        request.entries.resize(count);
        for (auto &entry : request.entries) {
            recv >> entry;
        }
        if (!recv.empty()) return std::nullopt;
        return request;
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

std::vector<uint8_t> EncodeBodyFound(uint64_t fetch_id,
                                     const CTransaction &tx) {
    return Encode([&](DataStream &s) {
        s << fetch_id << BODY_FOUND << tx;
    });
}

std::vector<uint8_t> EncodeBodyNotFound(uint64_t fetch_id) {
    return Encode([&](DataStream &s) { s << fetch_id << BODY_NOT_FOUND; });
}

std::optional<BodyResponse> DecodeBodyResponse(DataStream &recv) {
    BodyResponse response;
    uint8_t status{0};
    try {
        recv >> response.fetch_id >> status;
    } catch (const std::exception &) {
        return std::nullopt;
    }
    if (status == BODY_NOT_FOUND) {
        response.not_found = true;
        return recv.empty() ? std::optional{response} : std::nullopt;
    }
    if (status != BODY_FOUND) return std::nullopt;
    try {
        recv >> response.tx;
        response.malformed_body = !response.tx || !recv.empty();
    } catch (const std::exception &) {
        response.malformed_body = true;
    }
    if (response.malformed_body) response.tx = nullptr;
    return response;
}

} // namespace node::snowstorm_net
