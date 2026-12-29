// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Unified bare-root confirmed Lotus index HTTP API (Protobuf + canonical
// Proto3 JSON). Requests are parsed and bounded before any storage
// observation; every success is fenced by the authoritative node observation
// and carries a restart-safe snapshot token. Errors use the canonical
// LotusError protobuf envelope.

#include <chronik/native/extension.h>
#include <chronik/native/mem/mempool.h>
#include <chronik/native/proto.h>
#include <core/query/query.h>

#include <ext/lotus_v2/db/asset.h>
#include <ext/lotus_v2/db/branch.h>
#include <ext/lotus_v2/http/util.h>
#include <ext/lotus_v2/http/v2_http.h>
#include <ext/lotus_v2/query/explorer.h>
#include <ext/lotus_v2/service/service.h>

#include <algorithm>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <span>

namespace chronik::native::lotus_v2::http {

namespace {

using namespace detail;
namespace qb = query_branches;

constexpr size_t REQUEST_CAP = 32768;
constexpr size_t RESPONSE_CAP = 262144;
constexpr size_t TOKEN_CAP = 2048;
constexpr size_t ITEM_CAP = RESPONSE_CAP - 8192;
// Stands for an expiry height not yet read from the node.
constexpr uint64_t EXPIRY_HEIGHT_PENDING = std::numeric_limits<uint64_t>::max();

using Params = std::map<std::string, std::string>;

/** Route error (HTTP status + machine-readable code); thrown, never std::exception. */
struct Error {
    int status;
    const char *code;
};

Error Invalid() { return {400, "invalid_request"}; }
Error Limits() { return {400, "invalid_limits"}; }
Error Unavailable() { return {503, "index_unavailable"}; }
Error Missing() { return {404, "not_in_covered_chain"}; }
Error RecordLimit() { return {413, "record_limit"}; }
Error InvalidCursor() { return {400, "invalid_cursor"}; }
Error StaleCursor() { return {409, "stale_cursor"}; }

/** Storage reads: any failure is index_unavailable. */
template <typename F> auto Db(F &&f) -> decltype(f()) {
    try {
        return f();
    } catch (const std::exception &) {
        throw Unavailable();
    }
}

std::string_view Meaning(std::string_view code) {
    if (code == "not_in_covered_chain") {
        return "Absent from covered canonical history at this observation";
    }
    if (code == "stale_cursor") {
        return "The continuation belongs to a different observation or "
               "query";
    }
    if (code == "stale_snapshot") {
        return "The requested observation is no longer current";
    }
    if (code == "index_unavailable") {
        return "A coherent complete canonical index is unavailable";
    }
    if (code == "record_limit") {
        return "The complete record exceeds the response limit";
    }
    if (code == "request_limit") {
        return "The request exceeds the request limit";
    }
    if (code == "invalid_range") {
        return "The wire offset exceeds the transaction frame";
    }
    if (code == "invalid_cursor") {
        return "Malformed explorer continuation";
    }
    if (code == "invalid_limits") {
        return "Noncanonical or excessive request limits";
    }
    return "Malformed or unsupported request";
}

std::string BytesStr(const uint8_t *data, size_t len) {
    return std::string(reinterpret_cast<const char *>(data), len);
}

template <typename C> std::string BytesStr(const C &c) {
    return BytesStr(reinterpret_cast<const uint8_t *>(c.data()), c.size());
}

std::string EncodeMessage(const google::protobuf::Message &msg,
                          WireFormat format, size_t cap) {
    std::string bytes;
    if (!SerializeMessage(msg, format, bytes)) {
        throw Unavailable();
    }
    if (bytes.size() > cap) {
        throw RecordLimit();
    }
    return bytes;
}

HttpResponse WireResponse(int status, std::string bytes, WireFormat format) {
    HttpResponse resp;
    resp.status = status;
    resp.body.assign(bytes.begin(), bytes.end());
    resp.headers.emplace_back(
        "content-type",
        std::string(format == WireFormat::Json ? CONTENT_TYPE_JSON
                                               : CONTENT_TYPE_PROTOBUF));
    resp.headers.emplace_back("cache-control", "no-store");
    return resp;
}

HttpResponse Response(int status, const google::protobuf::Message &msg,
                      WireFormat format) {
    std::string bytes;
    if (!SerializeMessage(msg, format, bytes)) {
        proto::LotusError err;
        err.set_code("index_unavailable");
        err.set_message(std::string(Meaning("index_unavailable")));
        std::string fallback;
        SerializeMessage(err, format, fallback);
        return WireResponse(503, std::move(fallback), format);
    }
    if (bytes.size() > RESPONSE_CAP) {
        proto::LotusError err;
        err.set_code("record_limit");
        err.set_message(std::string(Meaning("record_limit")));
        std::string err_bytes;
        SerializeMessage(err, format, err_bytes);
        return WireResponse(413, std::move(err_bytes), format);
    }
    return WireResponse(status, std::move(bytes), format);
}

/** Lowercase-only 64-digit byte-reversed hash from a URL path. */
Hash32 ParseHash(std::string_view s) {
    if (s.size() != 64 || !IsLowerHex(s)) {
        throw Invalid();
    }
    Hash32 h;
    for (size_t i = 0; i < 32; ++i) {
        h.b[31 - i] =
            uint8_t(HexDigit(s[2 * i]) * 16 + HexDigit(s[2 * i + 1]));
    }
    return h;
}

Hash32 ParseHashBytes(const std::string &s) {
    if (s.size() != 32) {
        throw Invalid();
    }
    Hash32 h;
    std::copy_n(reinterpret_cast<const uint8_t *>(s.data()), 32, h.b.begin());
    return h;
}

uint64_t Number(std::string_view s) {
    std::optional<uint64_t> n = CanonicalU64(s);
    if (!n) {
        throw Limits();
    }
    return *n;
}

uint32_t Ordinal(std::string_view s) {
    const uint64_t n = Number(s);
    if (n > UINT32_MAX) {
        throw Limits();
    }
    return uint32_t(n);
}

/** Strict query: decimal or lowercase hex values, no escapes/duplicates. */
Params Query(const HttpRequest &req) {
    Params result;
    if (!req.has_query) {
        return result;
    }
    std::string_view raw = req.query_string;
    while (true) {
        const size_t amp = raw.find('&');
        const std::string_view pair = raw.substr(0, amp);
        const size_t eq = pair.find('=');
        if (eq == std::string_view::npos) {
            throw Invalid();
        }
        const std::string_view k = pair.substr(0, eq);
        const std::string_view v = pair.substr(eq + 1);
        if (k.empty() || v.empty() || k.size() > 32 || v.size() > TOKEN_CAP ||
            pair.find('%') != std::string_view::npos ||
            pair.find('+') != std::string_view::npos ||
            !result.emplace(std::string(k), std::string(v)).second) {
            throw Invalid();
        }
        if (amp == std::string_view::npos) {
            break;
        }
        raw = raw.substr(amp + 1);
    }
    return result;
}

void FillAnchor(const Anchor &a, proto::LotusAnchor *out) {
    out->set_block_id(BytesStr(a.block_id));
    out->set_height(a.height);
}

// A snapshot token: version, epoch, generation, chain id, genesis, profile,
// tip and height; version 2 adds whether a block is finalized and through
// which height.
constexpr size_t TOKEN_V1_HEX_SIZE = 2 * (1 + 16 + 8 + 4 * 32 + 8);
constexpr size_t TOKEN_HEX_SIZE = TOKEN_V1_HEX_SIZE + 2 * (1 + 8);

bool IsSnapshotToken(std::string_view token) {
    // A version 1 token is still well formed, so a caller holding one is
    // told it is stale and asks again, instead of being told it is invalid.
    if (token.size() == TOKEN_V1_HEX_SIZE && token.starts_with("01")) {
        return IsLowerHex(token);
    }
    if (token.size() != TOKEN_HEX_SIZE || !token.starts_with("02") ||
        !IsLowerHex(token)) {
        return false;
    }
    const std::string_view finality = token.substr(TOKEN_V1_HEX_SIZE);
    return finality.starts_with("01") || finality == "000000000000000000";
}

/**
 * The height through which the node reports blocks finalized by Avalanche,
 * when its view is of the same tip as the index's anchor. A block is final
 * by vote only: confirmation depth never makes it so.
 */
std::optional<uint64_t> FinalizedHeight(const V2HttpState &s,
                                        const Anchor &tip) {
    if (!s.node.chain_finality) {
        return std::nullopt;
    }
    const std::optional<ChainFinality> finality = s.node.chain_finality();
    if (!finality || finality->tip != tip || !finality->finalized_height ||
        *finality->finalized_height > tip.height) {
        return std::nullopt;
    }
    return finality->finalized_height;
}

struct Context {
    AuthoritativeState stamp;
    std::array<uint8_t, 16> epoch{};
    Binding binding;
    Anchor anchor;
    std::optional<uint64_t> finalized_height;

    const char *Finality(uint64_t height) const {
        return finalized_height && height <= *finalized_height ? "finalized"
                                                               : "unknown";
    }

    void FillSnapshot(proto::LotusSnapshot *out) const {
        out->set_chain_id(BytesStr(binding.chain_id));
        out->set_genesis(BytesStr(binding.genesis));
        out->set_profile_id(BytesStr(binding.profile));
        out->set_tip(BytesStr(anchor.block_id));
        out->set_height(anchor.height);
        out->set_service_epoch(BytesStr(epoch));
        out->set_generation(stamp.generation);
    }

    void FillCoverage(proto::LotusCoverage *out) const {
        out->set_from_height(0);
        out->set_through_height(anchor.height);
        out->set_complete(true);
        out->set_scope("canonical_confirmed");
    }

    std::string Token() const {
        Bytes b{2};
        b.insert(b.end(), epoch.begin(), epoch.end());
        for (int i = 7; i >= 0; --i) {
            b.push_back(uint8_t(stamp.generation >> (8 * i)));
        }
        for (const Bytes32 *h : {&binding.chain_id, &binding.genesis,
                                 &binding.profile, &anchor.block_id}) {
            b.insert(b.end(), h->begin(), h->end());
        }
        for (int i = 7; i >= 0; --i) {
            b.push_back(uint8_t(anchor.height >> (8 * i)));
        }
        // A token pins the finality boundary too: a response read under it
        // must not report a different one.
        b.push_back(finalized_height.has_value() ? 1 : 0);
        for (int i = 7; i >= 0; --i) {
            b.push_back(uint8_t(finalized_height.value_or(0) >> (8 * i)));
        }
        return Hex(b);
    }

    void CheckToken(std::string_view s) const {
        if (!IsSnapshotToken(s)) {
            throw Invalid();
        }
        if (s != Token()) {
            throw Error{409, "stale_snapshot"};
        }
    }

    template <typename RespT> void FillEnvelope(RespT &resp) const {
        resp.set_snapshot_token(Token());
        FillSnapshot(resp.mutable_snapshot());
        FillCoverage(resp.mutable_coverage());
    }

    uint64_t Confirmations(uint64_t height) const {
        if (height > anchor.height || anchor.height - height == UINT64_MAX) {
            throw Unavailable();
        }
        return anchor.height - height + 1;
    }
};

HttpResponse Failure(const Error &e, const Context *context,
                     WireFormat format) {
    proto::LotusError err;
    err.set_code(e.code);
    err.set_message(std::string(Meaning(e.code)));
    if (context) {
        context->FillSnapshot(err.mutable_snapshot());
        context->FillCoverage(err.mutable_coverage());
    }
    return Response(e.status, err, format);
}

// ---- cursors ----

struct Cursor {
    uint64_t version = 0;
    std::string token;
    std::string route;
    Params params;
    std::string filter_digest;
    std::string last;
};

void WriteParams(const Params &params, std::string &out) {
    out += '{';
    bool first = true;
    for (const auto &[k, v] : params) {
        if (!first) {
            out += ',';
        }
        first = false;
        WriteJsonString(k, out);
        out += ':';
        WriteJsonString(v, out);
    }
    out += '}';
}

std::string CapString(std::string bytes, size_t cap) {
    if (bytes.size() > cap) {
        throw RecordLimit();
    }
    return bytes;
}

std::string FilterDigest(const std::string &route, const Params &params,
                         const qb::Sha256Fn &sha256) {
    std::string json = "[";
    WriteJsonString("LotusExplorerCursor/1", json);
    json += ',';
    WriteJsonString(route, json);
    json += ',';
    WriteParams(params, json);
    json += ']';
    const std::string bytes = CapString(std::move(json), TOKEN_CAP / 2);
    uint8_t digest[32];
    sha256(ByteView(reinterpret_cast<const uint8_t *>(bytes.data()),
                    bytes.size()),
           digest);
    return Hex(digest, 32);
}

std::string CursorEncode(const Cursor &c) {
    std::string json = "{\"version\":" + std::to_string(c.version) +
                       ",\"token\":";
    WriteJsonString(c.token, json);
    json += ",\"route\":";
    WriteJsonString(c.route, json);
    json += ",\"params\":";
    WriteParams(c.params, json);
    json += ",\"filter_digest\":";
    WriteJsonString(c.filter_digest, json);
    json += ",\"last\":";
    WriteJsonString(c.last, json);
    json += '}';
    const std::string bytes = CapString(std::move(json), TOKEN_CAP / 2);
    return Hex(reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
}

Cursor CursorDecode(std::string_view s, const qb::Sha256Fn &sha256) {
    if (s.size() > TOKEN_CAP || s.size() % 2 != 0 || !IsLowerHex(s)) {
        throw InvalidCursor();
    }
    const Bytes bytes = *HexDecode(s);
    std::optional<JsonNode> doc = ParseJson(bytes);
    if (!doc) {
        throw InvalidCursor();
    }
    Cursor c;
    const std::vector<JsonField> fields = {
        {"version", false, false,
         [&](const JsonNode *n) { return DecodeUnsigned(n, 255, c.version); }},
        {"token", false, false,
         [&](const JsonNode *n) { return DecodeString(n, c.token); }},
        {"route", false, false,
         [&](const JsonNode *n) { return DecodeString(n, c.route); }},
        {"params", false, false,
         [&](const JsonNode *n) {
             if (!n || n->kind != JsonNode::Kind::Obj) {
                 return false;
             }
             for (const auto &[k, v] : n->obj) {
                 std::string value;
                 if (!DecodeString(&v, value)) {
                     return false;
                 }
                 c.params[k] = std::move(value);
             }
             return true;
         }},
        {"filter_digest", false, false,
         [&](const JsonNode *n) { return DecodeString(n, c.filter_digest); }},
        {"last", false, false,
         [&](const JsonNode *n) { return DecodeString(n, c.last); }},
    };
    if (!DecodeStruct(*doc, fields)) {
        throw InvalidCursor();
    }
    if (c.version != 1 || c.last.size() > 348 || c.route.size() > 192 ||
        c.params.size() > 8 || !IsSnapshotToken(c.token)) {
        throw InvalidCursor();
    }
    if (c.filter_digest != FilterDigest(c.route, c.params, sha256)) {
        throw InvalidCursor();
    }
    return c;
}

bool Allowed(std::span<const std::string_view> allowed, std::string_view k) {
    for (std::string_view a : allowed) {
        if (a == k) {
            return true;
        }
    }
    return false;
}

struct Request {
    std::string route;
    Params params;
    std::optional<Bytes> last;
    size_t page = 25;
    bool pinned = false;

    Request(const std::string &route_, Params params_, const Context &context,
            std::span<const std::string_view> allowed,
            const qb::Sha256Fn &sha256) {
        for (const auto &[k, v] : params_) {
            if (k != "snapshot_token" && k != "cursor" && !Allowed(allowed, k)) {
                throw Invalid();
            }
        }
        pinned = params_.count("snapshot_token") > 0;
        if (auto it = params_.find("snapshot_token"); it != params_.end()) {
            const std::string token = it->second;
            params_.erase(it);
            context.CheckToken(token);
        }
        if (route_.starts_with("/explorer/assets/") &&
            route_.ends_with("/outputs") && !params_.count("cursor")) {
            params_.emplace("view", "history");
        }
        std::optional<Cursor> continuation;
        if (auto it = params_.find("cursor"); it != params_.end()) {
            const std::string s = it->second;
            params_.erase(it);
            continuation = CursorDecode(s, sha256);
        }
        if (continuation) {
            if (continuation->token != context.Token() ||
                continuation->route != route_) {
                throw StaleCursor();
            }
            for (const auto &[k, v] : params_) {
                auto it = continuation->params.find(k);
                if (it == continuation->params.end() || it->second != v) {
                    throw StaleCursor();
                }
            }
            params_ = continuation->params;
            for (const auto &[k, v] : params_) {
                if (!Allowed(allowed, k)) {
                    throw InvalidCursor();
                }
            }
            std::optional<Bytes> decoded = HexDecode(continuation->last);
            if (!decoded) {
                throw InvalidCursor();
            }
            last = std::move(decoded);
        }
        uint64_t page_size = 25;
        if (auto it = params_.find("page_size"); it != params_.end()) {
            page_size = Number(it->second);
        }
        if (page_size == 0 || page_size > 100) {
            throw Limits();
        }
        if (Allowed(allowed, "page_size")) {
            params_["page_size"] = std::to_string(page_size);
        }
        route = route_;
        params = std::move(params_);
        page = size_t(page_size);
    }

    std::string Continuation(const Context &context, const Bytes &key,
                             const qb::Sha256Fn &sha256) const {
        Cursor c;
        c.version = 1;
        c.token = context.Token();
        c.route = route;
        c.params = params;
        c.filter_digest = FilterDigest(route, params, sha256);
        c.last = Hex(key);
        return CursorEncode(c);
    }

    std::optional<uint64_t> Integer(const std::string &name) const {
        auto it = params.find(name);
        if (it == params.end()) {
            return std::nullopt;
        }
        return Number(it->second);
    }

    std::optional<uint32_t> Index() const {
        if (!last) {
            return std::nullopt;
        }
        if (last->size() != 4) {
            throw InvalidCursor();
        }
        return uint32_t((*last)[0]) << 24 | uint32_t((*last)[1]) << 16 |
               uint32_t((*last)[2]) << 8 | uint32_t((*last)[3]);
    }
};

Bytes BigEndian(uint64_t v, size_t n) {
    Bytes b(n);
    for (size_t i = 0; i < n; ++i) {
        b[n - 1 - i] = uint8_t(v >> (8 * i));
    }
    return b;
}

uint64_t ReadBigEndian(const Bytes &b) {
    uint64_t v = 0;
    for (const uint8_t x : b) {
        v = (v << 8) | x;
    }
    return v;
}

template <typename ItemT> struct Page {
    std::vector<ItemT> items;
    size_t bytes = 0;
    std::optional<Bytes> last;
    bool exhausted = false;
    size_t examined = 0;
    size_t reads = 0;

    void Read() {
        if (reads >= 4096) {
            throw Unavailable();
        }
        ++reads;
    }

    bool Push(Bytes key, ItemT value, WireFormat format) {
        if (examined >= 1024) {
            return false;
        }
        ++examined;
        const size_t n = EncodeMessage(value, format, ITEM_CAP).size();
        if (n > ITEM_CAP - std::min(bytes, ITEM_CAP)) {
            if (items.empty()) {
                throw RecordLimit();
            }
            return false;
        }
        bytes += n;
        items.push_back(std::move(value));
        last = std::move(key);
        return true;
    }

    template <typename RespT>
    std::unique_ptr<RespT> Finish(const Request &r, const Context &c,
                                  const qb::Sha256Fn &sha256) {
        auto resp = std::make_unique<RespT>();
        c.FillEnvelope(*resp);
        for (ItemT &item : items) {
            *resp->add_items() = std::move(item);
        }
        resp->set_exhausted(exhausted);
        if (!exhausted) {
            const std::optional<Bytes> &key = last ? last : r.last;
            if (!key) {
                throw Unavailable();
            }
            resp->set_next_cursor(r.Continuation(c, *key, sha256));
        }
        return resp;
    }
};

// ---- Protobuf builders ----

void FillLocation(const TxLocation &l, proto::LotusTxLocation *out) {
    out->set_block_id(BytesStr(l.block_id.b));
    out->set_height(l.height);
    out->set_tx_index(l.tx_index);
    out->set_txid(BytesStr(l.txid.hash.b));
    out->set_txhash(BytesStr(l.txhash.hash.b));
}

void FillOutputFields(const Output &out, proto::LotusOutputRecord *pb) {
    if (out.legacy_script) {
        pb->set_is_legacy(true);
        pb->set_value(out.value);
        pb->set_legacy_script(BytesStr(*out.legacy_script));
        pb->set_is_burn(out.IsBurn());
        pb->set_has_token(false);
        pb->set_has_state(false);
        return;
    }
    pb->set_flags(out.flags);
    pb->set_value(out.value);
    pb->set_has_token(out.HasToken());
    pb->set_token_id(BytesStr(out.token_id.b));
    pb->set_is_burn(out.IsBurn());
    pb->set_has_state(out.HasState());
    pb->set_state_root(BytesStr(out.state_root.b));
    for (const Hash32 &h : out.branches) {
        pb->add_branches(BytesStr(h.b));
    }
    for (const auto &path : out.paths) {
        auto *p = pb->add_paths();
        for (const uint8_t idx : path) {
            p->add_indices(idx);
        }
    }
}

proto::LotusOutputRecord MakeOutputRecord(const OutputRecord &r) {
    proto::LotusOutputRecord pb;
    FillOutputFields(r.output, &pb);
    pb.set_txid(BytesStr(r.outpoint.txid.hash.b));
    pb.set_out_idx(r.outpoint.out_idx);
    FillLocation(r.creation, pb.mutable_creation());
    if (r.spend) {
        auto *sp = pb.mutable_spend();
        FillLocation(r.spend->transaction, sp->mutable_transaction());
        sp->set_input_index(r.spend->input_index);
        sp->set_expired(r.spend->expired);
    } else if (!r.output.IsBurn() && r.creation.height > 0) {
        // An unspent coin: hold the place of its expiry height, at the
        // field's largest encoding, so the size limits applied while the
        // database is locked allow for it. AttachCoinExpiry fills it in
        // from the node, or clears it.
        pb.set_expiry_height(EXPIRY_HEIGHT_PENDING);
    }
    pb.set_tx_status(native::query::TxStatusOf(true, false));
    return pb;
}

/** The output records a response carries. */
std::vector<proto::LotusOutputRecord *>
OutputRecordsOf(google::protobuf::Message &msg) {
    std::vector<proto::LotusOutputRecord *> records;
    if (auto *branches = dynamic_cast<proto::BranchQueryResponse *>(&msg)) {
        for (proto::BranchMatch &item : *branches->mutable_items()) {
            records.push_back(item.mutable_record());
        }
    } else if (auto *one = dynamic_cast<proto::LotusOutputResponse *>(&msg)) {
        if (one->has_output()) {
            records.push_back(one->mutable_output());
        }
    } else if (auto *tx =
                   dynamic_cast<proto::LotusTxOutputsResponse *>(&msg)) {
        for (proto::LotusOutputRecord &item : *tx->mutable_items()) {
            records.push_back(&item);
        }
    } else if (auto *asset =
                   dynamic_cast<proto::LotusAssetOutputsResponse *>(&msg)) {
        for (proto::LotusOutputRecord &item : *asset->mutable_items()) {
            records.push_back(&item);
        }
    }
    return records;
}

/**
 * Give every unspent coin in the response the expiry height in the node's
 * record of it, and no expiry height where the node holds no such coin.
 * Called without the database lock: the node answers under its own.
 */
void AttachCoinExpiry(google::protobuf::Message &msg, const V2HttpState &s) {
    std::vector<proto::LotusOutputRecord *> pending;
    std::vector<OutPoint> outpoints;
    for (proto::LotusOutputRecord *record : OutputRecordsOf(msg)) {
        if (!record->has_expiry_height()) {
            continue;
        }
        record->clear_expiry_height();
        OutPoint op;
        if (record->txid().size() != op.txid.hash.b.size()) {
            continue;
        }
        std::copy(record->txid().begin(), record->txid().end(),
                  op.txid.hash.b.begin());
        op.out_idx = record->out_idx();
        pending.push_back(record);
        outpoints.push_back(op);
    }
    if (pending.empty() || !s.node.coin_expiry_heights) {
        return;
    }
    const std::vector<std::optional<uint64_t>> heights =
        s.node.coin_expiry_heights(outpoints);
    for (size_t i = 0; i < pending.size() && i < heights.size(); ++i) {
        if (heights[i]) {
            pending[i]->set_expiry_height(*heights[i]);
        }
    }
}

/** What a /branches/* request asks of the mempool. */
struct BranchMempoolQuery {
    qb::BranchFilter filter;
    qb::QueryKind kind;
    /** No cursor: the unconfirmed matches are listed, all of them. */
    bool first_page = false;
};

/**
 * Add what the mempool knows to a /branches/* page: on every page, a mark on
 * each record a mempool tx spends; on the first, the mempool's own matching
 * outputs, found through the branch group's mempool history (the data
 * /script/branch serves) and marked the same way. Statuses are asked of the
 * node last, outside the indexer's lock. Called without the database lock.
 */
void AttachUnconfirmed(proto::BranchQueryResponse &resp, const V2HttpState &s,
                       const BranchMempoolQuery &q) {
    if (!s.node.mempool) {
        return;
    }
    std::vector<proto::LotusUnconfirmedSpend *> spends;
    std::vector<TxId> spend_txids;
    std::vector<TxId> created_txids;
    const bool read = s.node.mempool([&](const mem::Mempool &mempool,
                                         const GroupDef &branch) {
        const auto mark = [&](proto::LotusOutputRecord &record) {
            native::TxId txid;
            if (record.txid().size() != txid.b.size()) {
                return;
            }
            std::copy(record.txid().begin(), record.txid().end(),
                      txid.b.begin());
            const mem::MempoolSpentBy::Entries *entries =
                mempool.SpentBy().OutputsSpent(txid);
            if (!entries) {
                return;
            }
            const auto it = entries->find(record.out_idx());
            if (it == entries->end()) {
                return;
            }
            proto::LotusUnconfirmedSpend *spend =
                record.mutable_unconfirmed_spend();
            spend->set_txid(BytesStr(it->second.txid.b));
            spend->set_input_index(it->second.input_idx);
            spends.push_back(spend);
            spend_txids.push_back(TxId{it->second.txid});
        };
        for (proto::BranchMatch &item : *resp.mutable_items()) {
            mark(*item.mutable_record());
        }
        const mem::MempoolGroupHistory *history = mempool.ExtHistory(branch);
        if (!q.first_page || !history) {
            return;
        }
        // Every tx with an output holding a root the filter names; the
        // filter itself then decides.
        std::set<native::TxId> txids;
        const auto add = [&](const Hash32 &root) {
            const Bytes member = branch.SerMember(ByteView(root.b));
            if (const auto *txs = history->MemberHistory(member)) {
                for (const auto &[time_first_seen, txid] : *txs) {
                    txids.insert(txid);
                }
            }
        };
        for (const Hash32 &root : q.filter.any_branch) {
            add(root);
        }
        for (const qb::PositionClause &clause : q.filter.positions) {
            for (const Hash32 &root : clause.roots) {
                add(root);
            }
        }
        for (const native::TxId &txid : txids) {
            const mem::MempoolTx *entry = mempool.GetTx(txid);
            if (!entry || entry->tx->version < 7) {
                continue;
            }
            const std::vector<TxOutput> &outputs = entry->tx->outputs;
            for (size_t i = 0; i < outputs.size(); ++i) {
                const std::optional<Output> out =
                    Output::Decode(outputs[i].script);
                if (!out || out->legacy_script) {
                    continue;
                }
                const bool eligible = q.kind.utxos
                                          ? !out->IsBurn()
                                          : q.kind.include_burn ||
                                                !out->IsBurn();
                if (!eligible || !q.filter.Matches(*out)) {
                    continue;
                }
                proto::BranchMatch *item = resp.add_unconfirmed_items();
                proto::LotusOutputRecord *record = item->mutable_record();
                FillOutputFields(*out, record);
                record->set_txid(BytesStr(txid.b));
                record->set_out_idx(uint32_t(i));
                for (const uint8_t p : q.filter.MatchingPositions(*out)) {
                    item->add_matching_positions(p);
                }
                mark(*record);
                created_txids.push_back(TxId{txid});
            }
        }
    });
    if (!read) {
        throw Unavailable();
    }
    std::vector<TxId> txids = created_txids;
    txids.insert(txids.end(), spend_txids.begin(), spend_txids.end());
    std::vector<bool> frozen =
        s.node.frozen ? s.node.frozen(txids) : std::vector<bool>{};
    frozen.resize(txids.size(), false);
    for (size_t i = 0; i < created_txids.size(); ++i) {
        resp.mutable_unconfirmed_items(int(i))->mutable_record()->set_tx_status(
            native::query::TxStatusOf(false, frozen[i]));
    }
    for (size_t i = 0; i < spends.size(); ++i) {
        spends[i]->set_tx_status(native::query::TxStatusOf(
            false, frozen[created_txids.size() + i]));
    }
}

void FillWireRange(const WireRange &r, proto::LotusWireRange *out) {
    out->set_offset(r.offset);
    out->set_length(r.length);
}

void FillTxSummary(const TxMeta &t, const Context &c,
                   proto::LotusTxSummary *pb) {
    pb->set_txid(BytesStr(t.location.txid.hash.b));
    pb->set_txhash(BytesStr(t.location.txhash.hash.b));
    auto *loc = pb->mutable_location();
    loc->set_block_id(BytesStr(t.location.block_id.b));
    loc->set_height(t.location.height);
    loc->set_tx_index(t.location.tx_index);
    pb->set_status("confirmed");
    pb->set_confirmations(c.Confirmations(t.location.height));
    pb->set_input_count(t.input_count);
    pb->set_output_count(t.output_count);
    pb->set_wire_size(t.wire_size);
}

uint64_t ReadLe(const HeaderWire &w, size_t from, size_t to) {
    uint64_t v = 0;
    for (size_t i = from; i < to; ++i) {
        v |= uint64_t(w[i]) << (8 * (i - from));
    }
    return v;
}

std::string BytesRange(const HeaderWire &w, size_t from, size_t to) {
    return BytesStr(w.data() + from, to - from);
}

void FillBlockSummary(const BlockMeta &b, const Context &c,
                      proto::LotusBlockSummary *pb) {
    const HeaderWire &w = b.header_wire;
    pb->set_block_id(BytesStr(b.anchor.block_id));
    pb->set_prev_id(BytesRange(w, 0, 32));
    pb->set_height(b.anchor.height);
    pb->set_time(ReadLe(w, 36, 42));
    pb->set_size(ReadLe(w, 54, 62));
    pb->set_tx_count(b.tx_count);
    pb->set_status("confirmed");
    pb->set_confirmations(c.Confirmations(b.anchor.height));
}

void FillBlockDetail(const BlockMeta &b, const Context &c,
                     proto::LotusBlockDetail *pb) {
    const HeaderWire &w = b.header_wire;
    FillBlockSummary(b, c, pb->mutable_summary());
    pb->set_header_wire(BytesStr(w));
    pb->set_body_availability("complete");
    pb->set_finality(c.Finality(b.anchor.height));
    auto *hdr = pb->mutable_header();
    hdr->set_prev_id(BytesRange(w, 0, 32));
    hdr->set_bits(uint32_t(ReadLe(w, 32, 36)));
    hdr->set_time(ReadLe(w, 36, 42));
    hdr->set_nonce(ReadLe(w, 42, 50));
    hdr->set_version(uint32_t(ReadLe(w, 50, 54)));
    hdr->set_size(ReadLe(w, 54, 62));
    hdr->set_height(ReadLe(w, 62, 70));
    hdr->set_tx_root(BytesRange(w, 70, 102));
    hdr->set_state_root(BytesRange(w, 102, 134));
}

proto::LotusAssetSummary MakeAssetSummary(const AssetSummary &a) {
    proto::LotusAssetSummary pb;
    pb.set_token_id(BytesStr(a.token_id.b));
    FillLocation(a.first_seen, pb.mutable_first_seen());
    pb.set_event_count(a.event_count);
    pb.set_output_count(a.output_count);
    pb.mutable_metadata()->set_availability("unknown");
    pb.mutable_supply()->set_availability("unknown");
    return pb;
}

proto::LotusAssetEvent MakeAssetEvent(const AssetEvent &a) {
    using query_explorer::UnsignedDecimal;
    proto::LotusAssetEvent pb;
    pb.set_token_id(BytesStr(a.token_id.b));
    FillLocation(a.location, pb.mutable_location());
    pb.set_spent_units(UnsignedDecimal(a.spent_units));
    pb.set_output_units(UnsignedDecimal(a.output_units));
    pb.set_explicit_burn_units(UnsignedDecimal(a.explicit_burn_units));
    pb.set_minted_units(UnsignedDecimal(a.minted_units));
    pb.set_implicit_burn_units(UnsignedDecimal(a.implicit_burn_units));
    pb.set_has_mint_input(a.has_mint_input);
    return pb;
}

std::vector<std::string_view> Parts(std::string_view path) {
    std::vector<std::string_view> parts;
    size_t start = 0;
    while (start <= path.size()) {
        const size_t slash = path.find('/', start);
        const std::string_view part =
            path.substr(start, slash == std::string_view::npos
                                   ? std::string_view::npos
                                   : slash - start);
        if (!part.empty()) {
            parts.push_back(part);
        }
        if (slash == std::string_view::npos) {
            break;
        }
        start = slash + 1;
    }
    return parts;
}

using Pat = std::vector<std::string_view>;
bool Is(const std::vector<std::string_view> &p, const Pat &pat) {
    if (p.size() != pat.size()) {
        return false;
    }
    for (size_t i = 0; i < p.size(); ++i) {
        if (pat[i] != "_" && pat[i] != p[i]) {
            return false;
        }
    }
    return true;
}

void ValidateAssetKey(const std::optional<Bytes> &key,
                      std::string_view prefix,
                      const std::optional<Hash32> &token, size_t len) {
    if (!key) {
        return;
    }
    const Bytes &k = *key;
    if (k.size() != len || !std::equal(prefix.begin(), prefix.end(), k.begin(),
                                       [](char a, uint8_t b) {
                                           return uint8_t(a) == b;
                                       }) ||
        (token && !std::equal(token->b.begin(), token->b.end(),
                              k.begin() + 2))) {
        throw InvalidCursor();
    }
}

void ValidateToken(std::string_view s) {
    if (!IsSnapshotToken(s)) {
        throw Invalid();
    }
}

void ValidateParameter(std::string_view name, std::string_view value) {
    if (name == "page_size") {
        const uint64_t n = Number(value);
        if (n == 0 || n > 100) {
            throw Limits();
        }
    } else if (name == "length") {
        const uint64_t n = Number(value);
        if (n == 0 || n > 32768) {
            throw Limits();
        }
    } else if (name == "input_index") {
        Ordinal(value);
    } else if (name == "before_height" || name == "offset") {
        Number(value);
    } else if (name == "view") {
        if (value != "history" && value != "unspent") {
            throw Invalid();
        }
    } else {
        throw Invalid();
    }
}

proto::BranchQueryRequest ParseBranchRequest(const HttpRequest &req) {
    const std::optional<WireFormat> ct_fmt =
        ParseContentTypeFormat(req, WireFormat::Protobuf);
    if (!ct_fmt) {
        throw Invalid();
    }
    proto::BranchQueryRequest pb_req;
    if (!ParseMessage(req.body, *ct_fmt, pb_req)) {
        throw Invalid();
    }
    return pb_req;
}

size_t RootCount(const proto::BranchQueryRequest &r) {
    size_t n = size_t(r.any_branch_size());
    for (const auto &c : r.positions()) {
        n += size_t(c.roots_size());
    }
    return n;
}

/**
 * Parse and bound the request before any storage observation. Snapshot
 * equality is deliberately checked later, on a coherent ready view.
 */
void ValidateRequest(std::string_view path, const Params &params,
                     const HttpRequest &req, const qb::Sha256Fn &sha256) {
    const std::vector<std::string_view> parts = Parts(path);
    std::vector<std::string_view> allowed;
    std::optional<size_t> key_len;
    if (Is(parts, {"status"})) {
    } else if (Is(parts, {"outputs", "_", "_"})) {
        ParseHash(parts[1]);
        Ordinal(parts[2]);
    } else if (Is(parts, {"branches", "_"}) &&
               (parts[1] == "outputs" || parts[1] == "utxos")) {
        for (const auto &[k, v] : params) {
            if (k != "snapshot_token") {
                throw Invalid();
            }
        }
        const proto::BranchQueryRequest r = ParseBranchRequest(req);
        if (parts[1] == "utxos" && r.include_burn()) {
            throw Invalid();
        }
        if (RootCount(r) > 256 ||
            static_cast<size_t>(r.positions_size()) > MAX_OUTPUT_BRANCHES) {
            throw Limits();
        }
        for (const std::string &root : r.any_branch()) {
            ParseHashBytes(root);
        }
        for (const auto &p : r.positions()) {
            if (p.position() >= MAX_OUTPUT_BRANCHES) {
                throw Limits();
            }
            for (const std::string &root : p.roots()) {
                ParseHashBytes(root);
            }
        }
        if (r.has_page_size()) {
            if (r.page_size() == 0 || r.page_size() > 100) {
                throw Limits();
            }
        }
        if (!r.cursor().empty()) {
            const Cursor c = CursorDecode(r.cursor(), sha256);
            std::optional<Bytes> last = HexDecode(c.last);
            if (!last) {
                throw Invalid();
            }
            if (last->size() != 36) {
                throw InvalidCursor();
            }
        }
        if (auto it = params.find("snapshot_token"); it != params.end()) {
            ValidateToken(it->second);
        }
        return;
    } else if (Is(parts, {"explorer", "blocks"})) {
        allowed = {"before_height", "page_size"};
        key_len = 8;
    } else if (Is(parts, {"explorer", "blocks", "by-height", "_"})) {
        Number(parts[3]);
    } else if (Is(parts, {"explorer", "blocks", "_"})) {
        ParseHash(parts[2]);
    } else if (Is(parts, {"explorer", "blocks", "_", "transactions"})) {
        ParseHash(parts[2]);
        allowed = {"page_size"};
        key_len = 4;
    } else if (Is(parts, {"explorer", "transactions", "by-id", "_"}) ||
               Is(parts, {"explorer", "transactions", "by-hash", "_"})) {
        ParseHash(parts[3]);
    } else if (Is(parts, {"explorer", "transactions", "by-id", "_", "inputs"}) ||
               Is(parts,
                  {"explorer", "transactions", "by-id", "_", "outputs"})) {
        ParseHash(parts[3]);
        allowed = {"page_size"};
        key_len = 4;
    } else if (Is(parts,
                  {"explorer", "transactions", "by-id", "_", "witnesses"})) {
        ParseHash(parts[3]);
        if (!params.count("input_index") && !params.count("cursor")) {
            throw Invalid();
        }
        allowed = {"input_index", "page_size"};
        key_len = 4;
    } else if (Is(parts, {"explorer", "transactions", "by-id", "_", "wire"})) {
        ParseHash(parts[3]);
        allowed = {"offset", "length"};
    } else if (Is(parts, {"explorer", "assets"})) {
        allowed = {"page_size"};
        key_len = 34;
    } else if (Is(parts, {"explorer", "assets", "_"})) {
        ParseHash(parts[2]);
    } else if (Is(parts, {"explorer", "assets", "_", "events"})) {
        ParseHash(parts[2]);
        allowed = {"page_size"};
        key_len = 46;
    } else if (Is(parts, {"explorer", "assets", "_", "outputs"})) {
        ParseHash(parts[2]);
        allowed = {"view", "page_size"};
        key_len = 50;
    } else {
        throw Invalid();
    }
    if (!req.body.empty()) {
        throw Invalid();
    }
    for (const auto &[key, value] : params) {
        if (key == "snapshot_token" && path != "/status") {
            ValidateToken(value);
        } else if (key == "cursor" && key_len) {
            const Cursor c = CursorDecode(value, sha256);
            try {
                ValidateToken(c.token);
            } catch (const Error &) {
                throw InvalidCursor();
            }
            std::optional<Bytes> last = HexDecode(c.last);
            if (!last || last->size() != *key_len) {
                throw InvalidCursor();
            }
            for (const auto &[name, val] : c.params) {
                if (!Allowed(allowed, name)) {
                    throw InvalidCursor();
                }
                ValidateParameter(name, val);
            }
            if (Is(parts, {"explorer", "assets", "_", "events"}) ||
                Is(parts, {"explorer", "assets", "_", "outputs"})) {
                const Hash32 token = ParseHash(parts[2]);
                const std::string_view prefix =
                    parts[3] == "events" ? "eE" : "eP";
                ValidateAssetKey(last, prefix, token, *key_len);
            }
            if (path == "/explorer/assets") {
                ValidateAssetKey(last, "eA", std::nullopt, 34);
            }
        } else if (Allowed(allowed, key)) {
            ValidateParameter(key, value);
        } else {
            throw Invalid();
        }
    }
    if (Is(parts, {"explorer", "transactions", "by-id", "_", "wire"})) {
        uint64_t offset = 0;
        if (auto it = params.find("offset"); it != params.end()) {
            offset = Number(it->second);
        }
        if (offset > 0 && !params.count("snapshot_token")) {
            throw Invalid();
        }
        uint64_t length = 32768;
        if (auto it = params.find("length"); it != params.end()) {
            length = Number(it->second);
        }
        if (offset > UINT64_MAX - length) {
            throw Limits();
        }
    }
}

qb::Snapshot BranchSnapshot(const ReadSnapshot &v) {
    return qb::Snapshot{.chain_id = H(v.binding.chain_id),
                        .profile_id = H(v.binding.profile),
                        .tip = H(v.anchor.block_id),
                        .height = v.anchor.height};
}

Error BranchError(const qb::QueryError &e) {
    switch (e.kind()) {
        case qb::QueryError::Kind::StaleCursor:
            return StaleCursor();
        case qb::QueryError::Kind::RecordTooLarge:
            return RecordLimit();
        case qb::QueryError::Kind::InvalidLimits:
            return Limits();
        case qb::QueryError::Kind::InvalidFilter:
            return Invalid();
        case qb::QueryError::Kind::Source:
            break;
    }
    return Unavailable();
}

std::unique_ptr<google::protobuf::Message>
Branches(std::string_view path, Params params, const HttpRequest &req,
         const ReadSnapshot &v, const Context &c, const qb::Sha256Fn &sha256,
         WireFormat format, std::optional<BranchMempoolQuery> &mempool_query) {
    for (const auto &[k, val] : params) {
        if (k != "snapshot_token") {
            throw Invalid();
        }
    }
    const proto::BranchQueryRequest pb_req = ParseBranchRequest(req);
    const bool history = path == "/branches/outputs";
    if (!history && pb_req.include_burn()) {
        throw Invalid();
    }
    if (static_cast<size_t>(pb_req.positions_size()) > MAX_OUTPUT_BRANCHES ||
        RootCount(pb_req) > 256) {
        throw Limits();
    }
    qb::BranchFilter filter;
    for (const std::string &s : pb_req.any_branch()) {
        filter.any_branch.push_back(ParseHashBytes(s));
    }
    for (const auto &p : pb_req.positions()) {
        qb::PositionClause clause;
        if (p.position() >= MAX_OUTPUT_BRANCHES) {
            throw Limits();
        }
        clause.position = uint8_t(p.position());
        for (const std::string &s : p.roots()) {
            clause.roots.push_back(ParseHashBytes(s));
        }
        filter.positions.push_back(std::move(clause));
    }
    const qb::QueryKind kind =
        history ? qb::QueryKind::History(pb_req.include_burn())
                : qb::QueryKind::Utxos();
    qb::Limits caps;
    caps.page_size = 25;
    caps.work = 1024;
    caps.posting_reads = 1024;
    caps.result_bytes = 64 * 1024;
    Hash32 digest;
    try {
        digest = filter.Digest(kind, caps, sha256);
    } catch (const qb::QueryError &e) {
        throw BranchError(e);
    }
    params["filter"] = Hex(digest.b);
    if (pb_req.has_page_size()) {
        params["page_size"] = std::to_string(pb_req.page_size());
    }
    if (!pb_req.cursor().empty()) {
        params["cursor"] = pb_req.cursor();
    }
    static constexpr std::string_view kAllowed[] = {"filter", "page_size"};
    const Request r(std::string(path), std::move(params), c, kAllowed, sha256);
    caps.page_size = r.page;
    const qb::SnapshotPostingSource source(v);
    std::optional<qb::Cursor> prior;
    if (r.last) {
        if (r.last->size() != 36) {
            throw InvalidCursor();
        }
        qb::Cursor cursor;
        cursor.version = 1;
        cursor.snapshot = BranchSnapshot(v);
        cursor.filter_digest = digest;
        OutPoint op;
        std::copy_n(r.last->begin(), 32, op.txid.hash.b.begin());
        op.out_idx = uint32_t((*r.last)[32]) << 24 |
                     uint32_t((*r.last)[33]) << 16 |
                     uint32_t((*r.last)[34]) << 8 | uint32_t((*r.last)[35]);
        cursor.last_key = op;
        prior = cursor;
    }
    qb::Page page;
    try {
        page = qb::Query(source, filter, kind, caps, prior, sha256);
    } catch (const qb::QueryError &e) {
        throw BranchError(e);
    } catch (const std::exception &) {
        throw Unavailable();
    }

    mempool_query =
        BranchMempoolQuery{filter, kind, /*first_page=*/pb_req.cursor().empty()};
    auto resp = std::make_unique<proto::BranchQueryResponse>();
    c.FillEnvelope(*resp);
    for (const qb::Match &m : page.matches) {
        auto *item = resp->add_items();
        *item->mutable_record() = MakeOutputRecord(m.record);
        for (const uint8_t p : m.matching_positions) {
            item->add_matching_positions(p);
        }
    }
    if (page.continuation) {
        if (!page.continuation->last_key) {
            throw Unavailable();
        }
        const OutPoint &last = *page.continuation->last_key;
        Bytes key(last.txid.hash.b.begin(), last.txid.hash.b.end());
        const Bytes idx = BigEndian(last.out_idx, 4);
        key.insert(key.end(), idx.begin(), idx.end());
        resp->set_next_cursor(r.Continuation(c, key, sha256));
    }
    resp->set_exhausted(!page.continuation.has_value());
    resp->set_posting_reads(page.posting_reads);
    resp->set_work(page.work);
    // Check encoded response size against the response cap before the final
    // authority fence.
    EncodeMessage(*resp, format, RESPONSE_CAP);
    return resp;
}

template <typename RespT, typename ItemT, typename F>
std::unique_ptr<google::protobuf::Message>
IndexPage(const Request &r, const Context &c, uint32_t count, F &&item,
          const qb::Sha256Fn &sha256, WireFormat format) {
    uint32_t index = 0;
    if (const std::optional<uint32_t> last = r.Index()) {
        if (*last >= count) {
            throw InvalidCursor();
        }
        if (*last == UINT32_MAX) {
            throw Unavailable();
        }
        index = *last + 1;
    }
    Page<ItemT> page;
    while (index < count && page.items.size() < r.page) {
        page.Read();
        if (!page.Push(BigEndian(index, 4), item(index), format)) {
            break;
        }
        ++index;
    }
    if (index == count) {
        page.exhausted = true;
    }
    return page.template Finish<RespT>(r, c, sha256);
}

std::unique_ptr<google::protobuf::Message>
Wire(const TxId &id, const Request &r, const ReadSnapshot &v,
     const Context &c) {
    const uint64_t offset = r.Integer("offset").value_or(0);
    const uint64_t length = r.Integer("length").value_or(32768);
    if (length == 0 || length > 32768) {
        throw Limits();
    }
    // A nonzero chunk requires a token so clients cannot assemble frames
    // across changed canonical membership.
    if (offset > 0 && !r.pinned) {
        throw Invalid();
    }
    const std::optional<TxMeta> t = Db([&] { return v.ExplorerTx(id); });
    if (!t) {
        throw Missing();
    }
    if (offset > t->wire_size) {
        throw Error{416, "invalid_range"};
    }
    if (offset > UINT64_MAX - length) {
        throw Limits();
    }
    const uint64_t end = std::min(offset + length, t->wire_size);
    Bytes bytes;
    bytes.reserve(size_t(end - offset));
    uint64_t pos = offset;
    while (pos < end) {
        if (pos / 32768 > UINT32_MAX) {
            throw Unavailable();
        }
        const auto chunk_index = uint32_t(pos / 32768);
        const std::optional<Bytes> chunk =
            Db([&] { return v.ExplorerWireChunk(id, chunk_index); });
        if (!chunk) {
            throw Unavailable();
        }
        const auto expected = size_t(std::min<uint64_t>(
            t->wire_size - uint64_t(chunk_index) * 32768, 32768));
        if (chunk->size() != expected) {
            throw Unavailable();
        }
        const auto from = size_t(pos % 32768);
        const size_t n = std::min(size_t(end - pos), chunk->size() - from);
        if (n == 0) {
            throw Unavailable();
        }
        bytes.insert(bytes.end(), chunk->begin() + from,
                     chunk->begin() + from + n);
        pos += n;
    }
    auto resp = std::make_unique<proto::LotusTxWireResponse>();
    c.FillEnvelope(*resp);
    resp->set_txid(BytesStr(id.hash.b));
    resp->set_txhash(BytesStr(t->location.txhash.hash.b));
    resp->set_total_bytes(t->wire_size);
    resp->set_offset(offset);
    resp->set_wire_bytes(BytesStr(bytes));
    if (end < t->wire_size) {
        resp->set_next_offset(end);
    }
    return resp;
}

std::unique_ptr<google::protobuf::Message>
Dispatch(std::string_view path, Params params, const HttpRequest &req,
         const ReadSnapshot &v, const Context &c, AssetReadBudget &budget,
         const qb::Sha256Fn &sha256, WireFormat format,
         std::optional<BranchMempoolQuery> &mempool_query) {
    if (path.starts_with("/branches/")) {
        return Branches(path, std::move(params), req, v, c, sha256, format,
                        mempool_query);
    }
    if (!req.body.empty()) {
        throw Invalid();
    }
    const std::vector<std::string_view> p = Parts(path);
    std::vector<std::string_view> allowed;
    if (Is(p, {"explorer", "blocks"})) {
        allowed = {"before_height", "page_size"};
    } else if (Is(p, {"explorer", "blocks", "_", "transactions"}) ||
               Is(p, {"explorer", "transactions", "by-id", "_", "inputs"}) ||
               Is(p, {"explorer", "transactions", "by-id", "_", "outputs"}) ||
               Is(p, {"explorer", "assets"}) ||
               Is(p, {"explorer", "assets", "_", "events"})) {
        allowed = {"page_size"};
    } else if (Is(p,
                  {"explorer", "transactions", "by-id", "_", "witnesses"})) {
        allowed = {"input_index", "page_size"};
    } else if (Is(p, {"explorer", "transactions", "by-id", "_", "wire"})) {
        allowed = {"offset", "length"};
    } else if (Is(p, {"explorer", "assets", "_", "outputs"})) {
        allowed = {"view", "page_size"};
    }
    // Cursor is list-only. Snapshot tokens apply to every data route.
    if (params.count("cursor") && !Allowed(allowed, "page_size")) {
        throw Invalid();
    }
    Request r(std::string(path), std::move(params), c, allowed, sha256);
    if (Is(p, {"explorer", "assets", "_", "outputs"})) {
        r.params.emplace("view", "history");
    }

    if (Is(p, {"outputs", "_", "_"})) {
        const OutPoint op{TxId{ParseHash(p[1])}, Ordinal(p[2])};
        const std::optional<OutputRecord> rec =
            Db([&] { return v.GetOutput(op); });
        if (!rec) {
            throw Missing();
        }
        auto resp = std::make_unique<proto::LotusOutputResponse>();
        c.FillEnvelope(*resp);
        *resp->mutable_output() = MakeOutputRecord(*rec);
        return resp;
    }
    if (Is(p, {"explorer", "blocks"})) {
        const std::optional<uint64_t> before = r.Integer("before_height");
        if (r.last) {
            if (r.last->size() != 8) {
                throw InvalidCursor();
            }
            const uint64_t last = ReadBigEndian(*r.last);
            if (last > c.anchor.height || (before && last >= *before)) {
                throw InvalidCursor();
            }
        }
        std::optional<uint64_t> height;
        if (r.last) {
            const uint64_t last = ReadBigEndian(*r.last);
            if (last > 0) {
                height = last - 1;
            }
        } else if (before) {
            if (*before > 0) {
                height = std::min(*before - 1, c.anchor.height);
            }
        } else {
            height = c.anchor.height;
        }
        Page<proto::LotusBlockSummary> page;
        while (page.items.size() < r.page) {
            if (!height) {
                page.exhausted = true;
                break;
            }
            const uint64_t h = *height;
            page.Read();
            const std::optional<BlockMeta> b =
                Db([&] { return v.ExplorerBlockAtHeight(h); });
            if (!b) {
                throw Unavailable();
            }
            proto::LotusBlockSummary item;
            FillBlockSummary(*b, c, &item);
            if (!page.Push(BigEndian(h, 8), std::move(item), format)) {
                break;
            }
            height = h > 0 ? std::optional<uint64_t>(h - 1) : std::nullopt;
        }
        if (!height) {
            page.exhausted = true;
        }
        return page.Finish<proto::LotusBlocksResponse>(r, c, sha256);
    }
    if (Is(p, {"explorer", "blocks", "by-height", "_"})) {
        const uint64_t height = Number(p[3]);
        const std::optional<BlockMeta> b =
            Db([&] { return v.ExplorerBlockAtHeight(height); });
        if (!b) {
            throw Missing();
        }
        auto resp = std::make_unique<proto::LotusBlockResponse>();
        c.FillEnvelope(*resp);
        FillBlockDetail(*b, c, resp->mutable_block());
        return resp;
    }
    if (Is(p, {"explorer", "blocks", "_"})) {
        const Hash32 id = ParseHash(p[2]);
        const std::optional<BlockMeta> b =
            Db([&] { return v.ExplorerBlock(id); });
        if (!b) {
            throw Missing();
        }
        auto resp = std::make_unique<proto::LotusBlockResponse>();
        c.FillEnvelope(*resp);
        FillBlockDetail(*b, c, resp->mutable_block());
        return resp;
    }
    if (Is(p, {"explorer", "blocks", "_", "transactions"})) {
        const Hash32 id = ParseHash(p[2]);
        const std::optional<BlockMeta> b =
            Db([&] { return v.ExplorerBlock(id); });
        if (!b) {
            throw Missing();
        }
        return IndexPage<proto::LotusBlockTxsResponse, proto::LotusTxSummary>(
            r, c, b->tx_count,
            [&](uint32_t index) {
                const auto ids =
                    Db([&] { return v.ExplorerBlockTx(id, index); });
                if (!ids) {
                    throw Unavailable();
                }
                const std::optional<TxMeta> t =
                    Db([&] { return v.ExplorerTx(ids->first); });
                if (!t) {
                    throw Unavailable();
                }
                if (t->location.txhash != ids->second ||
                    t->location.block_id != id ||
                    t->location.tx_index != index) {
                    throw Unavailable();
                }
                proto::LotusTxSummary item;
                FillTxSummary(*t, c, &item);
                return item;
            },
            sha256, format);
    }
    if (Is(p, {"explorer", "transactions", "by-id", "_"}) ||
        Is(p, {"explorer", "transactions", "by-hash", "_"})) {
        const Hash32 h = ParseHash(p[3]);
        const std::optional<TxMeta> t = Db([&] {
            return p[2] == "by-id" ? v.ExplorerTx(TxId{h})
                                   : v.ExplorerTxByHash(TxHash{h});
        });
        if (!t) {
            throw Missing();
        }
        auto resp = std::make_unique<proto::LotusTxResponse>();
        c.FillEnvelope(*resp);
        auto *tx = resp->mutable_tx();
        FillTxSummary(*t, c, tx->mutable_summary());
        tx->set_lock(t->lock);
        tx->set_core_available(true);
        tx->set_witness_available(true);
        tx->set_wire_available(true);
        tx->set_finality(c.Finality(t->location.height));
        tx->set_accounting_availability("unknown");
        return resp;
    }
    if (Is(p, {"explorer", "transactions", "by-id", "_", "inputs"})) {
        const TxId id{ParseHash(p[3])};
        const std::optional<TxMeta> t = Db([&] { return v.ExplorerTx(id); });
        if (!t) {
            throw Missing();
        }
        return IndexPage<proto::LotusTxInputsResponse,
                         proto::LotusTxInputRecord>(
            r, c, t->input_count,
            [&](uint32_t index) {
                const std::optional<InputMeta> i =
                    Db([&] { return v.ExplorerInput(id, index); });
                if (!i) {
                    throw Unavailable();
                }
                proto::LotusTxInputRecord pb;
                pb.set_input_index(index);
                pb.set_flags(i->flags);
                pb.set_prev_txid(BytesStr(i->prev_txid));
                pb.set_prev_index(i->prev_index);
                pb.set_sequence(i->sequence);
                pb.set_witness_count(i->witness_count);
                auto *cb = pb.mutable_coinbase_data();
                cb->set_present(i->has_coinbase_data);
                if (i->has_coinbase_data) {
                    FillWireRange(i->coinbase_data, cb->mutable_wire_ref());
                }
                auto *resolved = pb.mutable_resolved_coin();
                switch (i->flags) {
                    case 1:
                    case 4:
                    case INPUT_EXPIRED_SPEND: {
                        if (!i->resolved_creation) {
                            throw Unavailable();
                        }
                        const ResolvedCreation &coin = *i->resolved_creation;
                        pb.set_kind(i->flags == INPUT_EXPIRED_SPEND
                                        ? "expired_spend"
                                        : i->flags == 4 ? "legacy_spend"
                                                        : "spend");
                        if (i->flags == 1) {
                            pb.set_path_index(i->path_index);
                        }
                        resolved->set_availability("complete");
                        auto *out = resolved->mutable_output();
                        FillOutputFields(coin.output, out);
                        out->set_txid(BytesStr(coin.outpoint.txid.hash.b));
                        out->set_out_idx(coin.outpoint.out_idx);
                        FillLocation(coin.creation, out->mutable_creation());
                        break;
                    }
                    case 2:
                    case 5:
                        pb.set_kind(i->flags == 5 ? "legacy_coinbase"
                                                  : "coinbase");
                        resolved->set_availability("not_applicable");
                        break;
                    case 3:
                        pb.set_kind("mint");
                        resolved->set_availability("not_applicable");
                        break;
                    case INPUT_READ:
                        // A read consumes nothing; its coin is the outpoint's
                        // output, which the outputs route serves.
                        pb.set_kind("read");
                        resolved->set_availability("not_applicable");
                        break;
                    default:
                        throw Unavailable();
                }
                return pb;
            },
            sha256, format);
    }
    if (Is(p, {"explorer", "transactions", "by-id", "_", "outputs"})) {
        const TxId id{ParseHash(p[3])};
        const std::optional<TxMeta> t = Db([&] { return v.ExplorerTx(id); });
        if (!t) {
            throw Missing();
        }
        return IndexPage<proto::LotusTxOutputsResponse,
                         proto::LotusOutputRecord>(
            r, c, t->output_count,
            [&](uint32_t index) {
                const std::optional<OutputRecord> rec =
                    Db([&] { return v.GetOutput(OutPoint{id, index}); });
                if (!rec) {
                    throw Unavailable();
                }
                return MakeOutputRecord(*rec);
            },
            sha256, format);
    }
    if (Is(p, {"explorer", "transactions", "by-id", "_", "witnesses"})) {
        const TxId id{ParseHash(p[3])};
        const std::optional<TxMeta> t = Db([&] { return v.ExplorerTx(id); });
        if (!t) {
            throw Missing();
        }
        const std::optional<uint64_t> index64 = r.Integer("input_index");
        if (!index64) {
            throw Invalid();
        }
        if (*index64 > UINT32_MAX) {
            throw Limits();
        }
        const auto index = uint32_t(*index64);
        if (index >= t->input_count) {
            throw Missing();
        }
        const std::optional<InputMeta> input =
            Db([&] { return v.ExplorerInput(id, index); });
        if (!input) {
            throw Unavailable();
        }
        return IndexPage<proto::LotusTxWitnessesResponse,
                         proto::LotusWitnessRecord>(
            r, c, input->witness_count,
            [&](uint32_t w) {
                const std::optional<WitnessFact> fact =
                    Db([&] { return v.ExplorerWitness(id, index, w); });
                if (!fact) {
                    throw Unavailable();
                }
                proto::LotusWitnessRecord pb;
                pb.set_witness_index(w);
                FillWireRange(fact->script, pb.mutable_script());
                auto *sib = pb.mutable_siblings();
                sib->set_count(fact->siblings_count);
                FillWireRange(fact->siblings_table, sib->mutable_table_ref());
                auto *args = pb.mutable_arguments();
                args->set_count(fact->arguments_count);
                FillWireRange(fact->arguments_table, args->mutable_table_ref());
                return pb;
            },
            sha256, format);
    }
    if (Is(p, {"explorer", "transactions", "by-id", "_", "wire"})) {
        return Wire(TxId{ParseHash(p[3])}, r, v, c);
    }
    if (Is(p, {"explorer", "assets"})) {
        Page<proto::LotusAssetSummary> page;
        std::optional<Bytes> after = r.last;
        ValidateAssetKey(after, "eA", std::nullopt, 34);
        while (page.items.size() < r.page && budget.Remaining() >= 4) {
            page.Read();
            auto next = Db([&] {
                return v.NextAssetSummaryCounted(
                    after ? std::optional<ByteView>(*after) : std::nullopt,
                    budget);
            });
            if (!next) {
                page.exhausted = true;
                break;
            }
            if (!page.Push(next->first, MakeAssetSummary(next->second),
                           format)) {
                break;
            }
            after = next->first;
        }
        return page.Finish<proto::LotusAssetsResponse>(r, c, sha256);
    }
    if (Is(p, {"explorer", "assets", "_"})) {
        const Hash32 id = ParseHash(p[2]);
        const std::optional<AssetSummary> a =
            Db([&] { return v.AssetSummaryCounted(id, budget); });
        if (!a) {
            throw Missing();
        }
        auto resp = std::make_unique<proto::LotusAssetResponse>();
        c.FillEnvelope(*resp);
        *resp->mutable_asset() = MakeAssetSummary(*a);
        return resp;
    }
    if (Is(p, {"explorer", "assets", "_", "events"})) {
        const Hash32 id = ParseHash(p[2]);
        if (!Db([&] { return v.AssetSummaryCounted(id, budget); })) {
            throw Missing();
        }
        Page<proto::LotusAssetEvent> page;
        std::optional<Bytes> after = r.last;
        ValidateAssetKey(after, "eE", id, 46);
        while (page.items.size() < r.page && budget.Remaining() >= 4) {
            page.Read();
            auto next = Db([&] {
                return v.NextAssetEventCounted(
                    id, after ? std::optional<ByteView>(*after) : std::nullopt,
                    budget);
            });
            if (!next) {
                page.exhausted = true;
                break;
            }
            if (!page.Push(next->first, MakeAssetEvent(next->second), format)) {
                break;
            }
            after = next->first;
        }
        return page.Finish<proto::LotusAssetEventsResponse>(r, c, sha256);
    }
    if (Is(p, {"explorer", "assets", "_", "outputs"})) {
        const Hash32 id = ParseHash(p[2]);
        if (!Db([&] { return v.AssetSummaryCounted(id, budget); })) {
            throw Missing();
        }
        std::string view = "history";
        if (auto it = r.params.find("view"); it != r.params.end()) {
            view = it->second;
        }
        if (view != "history" && view != "unspent") {
            throw Invalid();
        }
        Page<proto::LotusOutputRecord> page;
        std::optional<Bytes> after = r.last;
        ValidateAssetKey(after, "eP", id, 50);
        while (page.items.size() < r.page && page.examined < 1024 &&
               budget.Remaining() >= 7) {
            page.Read();
            auto next = Db([&] {
                return v.NextAssetOutputCounted(
                    id, after ? std::optional<ByteView>(*after) : std::nullopt,
                    budget);
            });
            if (!next) {
                page.exhausted = true;
                break;
            }
            const Bytes key = next->first;
            const OutPoint op = next->second;
            page.Read();
            const std::optional<OutputRecord> out =
                Db([&] { return v.OutputCounted(op, budget); });
            if (!out) {
                throw Unavailable();
            }
            if (out->outpoint != op || out->creation.txid != op.txid ||
                !out->output.HasToken() || out->output.token_id != id ||
                AssetOutputKey(id, out->creation, op.out_idx) != key) {
                throw Unavailable();
            }
            if (view == "unspent" &&
                (out->output.IsBurn() || out->spend.has_value() ||
                 out->creation.height == 0)) {
                ++page.examined;
                page.last = key;
                after = key;
                continue;
            }
            if (!page.Push(key, MakeOutputRecord(*out), format)) {
                break;
            }
            after = key;
        }
        return page.Finish<proto::LotusAssetOutputsResponse>(r, c, sha256);
    }
    throw Invalid();
}

HttpResponse StatusRoute(const V2HttpState &s,
                         const std::optional<AuthoritativeState> &stamp,
                         const std::optional<RelayFeeRate> &fee_rate,
                         const std::optional<BlockSizeLimit> &size_limit,
                         const std::optional<CoinLifespan> &coin_lifespan,
                         SharedV2Db &db, WireFormat format) {
    const Binding binding = db.db.GetBinding();
    std::optional<Anchor> indexed;
    try {
        indexed = db.db.Checkpoint();
    } catch (const std::exception &) {
        return Failure(Unavailable(), nullptr, format);
    }
    if (Observe(s) != stamp) {
        return Failure(Unavailable(), nullptr, format);
    }
    const std::optional<Anchor> authority =
        stamp ? stamp->anchor : std::nullopt;
    const bool index_error = s.index_error && s.index_error->load();
    const bool ready = !index_error && indexed && indexed == authority;
    std::string_view reason;
    if (index_error) {
        reason = "index_error";
    } else if (!authority) {
        reason = "authority_unknown";
    } else if (!indexed) {
        reason = "initializing";
    } else if (!ready) {
        reason = "catching_up";
    } else {
        reason = "ready";
    }

    proto::LotusStatusResponse resp;
    resp.set_ready(ready);
    resp.set_reason(std::string(reason));
    if (indexed) {
        FillAnchor(*indexed, resp.mutable_indexed_anchor());
    }
    if (authority) {
        FillAnchor(*authority, resp.mutable_authoritative_anchor());
    }
    resp.set_service_epoch(BytesStr(s.service_epoch));
    if (stamp) {
        resp.set_generation(stamp->generation);
    }
    auto *b = resp.mutable_binding();
    b->set_chain_id(BytesStr(binding.chain_id));
    b->set_genesis(BytesStr(binding.genesis));
    b->set_profile_id(BytesStr(binding.profile));
    if (indexed) {
        auto *cov = resp.mutable_coverage();
        cov->set_from_height(0);
        cov->set_through_height(indexed->height);
        cov->set_complete(ready);
        cov->set_scope("canonical_confirmed");
    }
    auto *caps = resp.mutable_capabilities();
    caps->set_blocks(true);
    caps->set_transactions(true);
    caps->set_transaction_wire(true);
    caps->set_outputs(true);
    caps->set_assets(true);
    caps->set_asset_events(true);
    caps->set_branches(true);
    caps->set_accepted_pool(false);
    caps->set_detached_history(false);
    caps->set_finality(bool(s.node.chain_finality));
    auto *lims = resp.mutable_limits();
    lims->set_request_bytes(REQUEST_CAP);
    lims->set_response_bytes(RESPONSE_CAP);
    lims->set_page_size(100);
    lims->set_cursor_bytes(TOKEN_CAP);
    lims->set_wire_chunk_bytes(32768);
    lims->set_examined_records(1024);
    lims->set_key_reads(4096);
    // Absent when the node cannot price.
    if (fee_rate) {
        auto *rate = resp.mutable_fee_rate();
        rate->set_atoms_per_kcu(fee_rate->atoms_per_kcu);
        rate->set_height(fee_rate->height);
        rate->set_floor_atoms_per_kcu(fee_rate->floor_atoms_per_kcu);
        rate->set_block_id(std::string(fee_rate->block_id.begin(),
                                       fee_rate->block_id.end()));
        resp.set_dust_limit_atoms(fee_rate->dust_limit_atoms);
        resp.set_rent_atoms_per_block_q32(fee_rate->rent_atoms_per_block_q32);
    }
    // Absent when the node has no chain tip.
    if (size_limit) {
        auto *limit = resp.mutable_block_size_limit();
        limit->set_limit(size_limit->limit);
        limit->set_median(size_limit->median);
        limit->set_window(size_limit->window);
        limit->set_height(size_limit->height);
    }
    // Absent when the node's coins do not expire.
    if (coin_lifespan) {
        auto *life = resp.mutable_coin_lifespan();
        life->set_height(coin_lifespan->height);
        life->set_target_block_interval_seconds(
            coin_lifespan->target_block_interval_seconds);
        life->set_min_blocks(coin_lifespan->min_blocks);
        life->set_max_blocks(coin_lifespan->max_blocks);
    }

    HttpResponse result = Response(200, resp, format);
    return Observe(s) == stamp ? std::move(result)
                               : Failure(Unavailable(), nullptr, format);
}

HttpResponse Handle(const std::optional<V2HttpState> &state,
                    const HttpRequest &req) {
    const WireFormat format = NegotiateFormat(req);
    const std::string target = req.Target();
    if (target.size() > REQUEST_CAP) {
        return Failure({413, "request_limit"}, nullptr, format);
    }
    Params params;
    try {
        params = Query(req);
    } catch (const Error &e) {
        return Failure(e, nullptr, format);
    }
    const std::string_view path(req.path);
    if (path.find('%') != std::string_view::npos) {
        return Failure(Invalid(), nullptr, format);
    }
    if (req.body_too_large || req.body.size() > REQUEST_CAP ||
        target.size() + req.body.size() > REQUEST_CAP) {
        return Failure({413, "request_limit"}, nullptr, format);
    }
    static const qb::Sha256Fn kNoSha256 = [](ByteView, uint8_t out[32]) {
        std::fill_n(out, 32, uint8_t{0});
    };
    const qb::Sha256Fn &sha256 =
        state && state->sha256 ? state->sha256 : kNoSha256;
    try {
        ValidateRequest(path, params, req, sha256);
    } catch (const Error &e) {
        return Failure(e, nullptr, format);
    }
    if (!state) {
        return Failure(Unavailable(), nullptr, format);
    }
    const V2HttpState &s = *state;
    // The node prices under its own lock, so ask before taking the
    // database's.
    std::optional<RelayFeeRate> fee_rate;
    std::optional<BlockSizeLimit> size_limit;
    std::optional<CoinLifespan> coin_lifespan;
    if (path == "/status") {
        if (s.node.fee_rate) {
            fee_rate = s.node.fee_rate();
        }
        if (s.node.block_size_limit) {
            size_limit = s.node.block_size_limit();
        }
        if (s.node.coin_lifespan) {
            coin_lifespan = s.node.coin_lifespan();
        }
    }
    // Another read, or a block being indexed, holds the database for a moment;
    // neither waits for a request, and this thread holds no other lock. The
    // node's anchor is observed after the wait, which it may have moved in.
    std::unique_lock<std::mutex> lock(s.db->mutex);
    const std::optional<AuthoritativeState> observed = Observe(s);
    if (path == "/status") {
        if (!params.empty() || !req.body.empty()) {
            return Failure(Invalid(), nullptr, format);
        }
        return StatusRoute(s, observed, fee_rate, size_limit, coin_lifespan,
                           *s.db, format);
    }
    const auto index_error = [&] {
        return s.index_error && s.index_error->load();
    };
    if (index_error() || !observed || !observed->anchor) {
        return Failure(Unavailable(), nullptr, format);
    }
    AssetReadBudget budget(4096);
    try {
        budget.Charge();
    } catch (const std::exception &) {
        return Failure(Unavailable(), nullptr, format);
    }
    std::optional<ReadSnapshot> view;
    try {
        view.emplace(s.db->db.Snapshot());
    } catch (const std::exception &) {
        return Failure(Unavailable(), nullptr, format);
    }
    const AuthoritativeState stamp = *observed;
    if (Observe(s) != stamp || stamp.anchor != view->anchor) {
        return Failure(Unavailable(), nullptr, format);
    }
    const std::optional<uint64_t> finalized_height =
        FinalizedHeight(s, view->anchor);
    const Context context{stamp, s.service_epoch, view->binding, view->anchor,
                          finalized_height};
    std::unique_ptr<google::protobuf::Message> msg;
    std::optional<BranchMempoolQuery> mempool_query;
    HttpResponse result;
    try {
        msg = Dispatch(path, std::move(params), req, *view, context, budget,
                       sha256, format, mempool_query);
        // The capped encoder runs before the final stamp observation.
        EncodeMessage(*msg, format, RESPONSE_CAP);
    } catch (const Error &e) {
        msg.reset();
        result = Failure(e, &context, format);
    }
    // A boundary that moved while the response was built would describe two
    // finality states; the caller retries.
    if (index_error() || Observe(s) != stamp ||
        FinalizedHeight(s, view->anchor) != finalized_height) {
        return Failure(Unavailable(), nullptr, format);
    }
    if (!msg) {
        return result;
    }
    // The node reads its coins under its own lock, so the database's is
    // released first. The node's tip was the index's anchor before the read
    // and must still be after it, so both describe the same coins.
    view.reset();
    lock.unlock();
    AttachCoinExpiry(*msg, s);
    if (mempool_query) {
        try {
            AttachUnconfirmed(
                static_cast<proto::BranchQueryResponse &>(*msg), s,
                *mempool_query);
            EncodeMessage(*msg, format, RESPONSE_CAP);
        } catch (const Error &e) {
            return Failure(e, &context, format);
        } catch (const std::exception &) {
            return Failure(Unavailable(), nullptr, format);
        }
    }
    if (index_error() || Observe(s) != stamp) {
        return Failure(Unavailable(), nullptr, format);
    }
    return Response(200, *msg, format);
}

} // namespace

void RegisterV2ExplorerRoutes(Router &router, V2HttpStateProvider provider) {
    auto handler = [provider](const HttpRequest &req, const PathParams &) {
        return Handle(provider(), req);
    };
    for (std::string_view path : {
             "/status",
             "/outputs/:txid/:out_idx",
             "/explorer/blocks",
             "/explorer/blocks/by-height/:height",
             "/explorer/blocks/:block_id",
             "/explorer/blocks/:block_id/transactions",
             "/explorer/transactions/by-id/:txid",
             "/explorer/transactions/by-hash/:txhash",
             "/explorer/transactions/by-id/:txid/inputs",
             "/explorer/transactions/by-id/:txid/outputs",
             "/explorer/transactions/by-id/:txid/witnesses",
             "/explorer/transactions/by-id/:txid/wire",
             "/explorer/assets",
             "/explorer/assets/:token_id",
             "/explorer/assets/:token_id/events",
             "/explorer/assets/:token_id/outputs",
         }) {
        router.Get(path, handler, Router::PathExtraction::Raw);
    }
    for (std::string_view path : {"/branches/outputs", "/branches/utxos"}) {
        router.Post(path, handler, Router::PathExtraction::Raw);
    }
}

} // namespace chronik::native::lotus_v2::http
