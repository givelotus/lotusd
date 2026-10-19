// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// HttpRequest/HttpResponse helpers and the port of chronik-http error.rs.

#include <chronik/native/error.h>
#include <chronik/native/http.h>
#include <chronik/native/proto.h>

#include <google/protobuf/descriptor.h>
#include <google/protobuf/message.h>
#include <google/protobuf/message_lite.h>
#include <google/protobuf/util/json_util.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <memory>

namespace chronik::native {

namespace {

bool IEquals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

const std::string *FindHeader(const std::vector<HttpHeader> &headers,
                              std::string_view name) {
    for (const auto &[key, value] : headers) {
        if (IEquals(key, name)) {
            return &value;
        }
    }
    return nullptr;
}

int HexVal(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/** Append `cp` as UTF-8. */
void AppendUtf8(std::string &out, uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(char(cp));
    } else if (cp < 0x800) {
        out.push_back(char(0xC0 | (cp >> 6)));
        out.push_back(char(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(char(0xE0 | (cp >> 12)));
        out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(char(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(char(0xF0 | (cp >> 18)));
        out.push_back(char(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(char(0x80 | (cp & 0x3F)));
    }
}

/**
 * Rust String::from_utf8_lossy: invalid sequences become U+FFFD, with the
 * "maximal subpart" rule (each invalid sequence prefix is one replacement).
 */
std::string Utf8Lossy(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    const auto *s = reinterpret_cast<const uint8_t *>(in.data());
    size_t i = 0, n = in.size();
    while (i < n) {
        uint8_t b = s[i];
        if (b < 0x80) {
            out.push_back(char(b));
            ++i;
            continue;
        }
        size_t need;
        uint8_t lo = 0x80, hi = 0xBF;
        if (b >= 0xC2 && b <= 0xDF) {
            need = 1;
        } else if (b >= 0xE0 && b <= 0xEF) {
            need = 2;
            if (b == 0xE0) {
                lo = 0xA0;
            } else if (b == 0xED) {
                hi = 0x9F;
            }
        } else if (b >= 0xF0 && b <= 0xF4) {
            need = 3;
            if (b == 0xF0) {
                lo = 0x90;
            } else if (b == 0xF4) {
                hi = 0x8F;
            }
        } else {
            out += "\xEF\xBF\xBD";
            ++i;
            continue;
        }
        size_t j = 1;
        bool ok = true;
        for (; j <= need; ++j) {
            if (i + j >= n) {
                ok = false;
                break;
            }
            uint8_t c = s[i + j];
            uint8_t l = j == 1 ? lo : 0x80, h = j == 1 ? hi : 0xBF;
            if (c < l || c > h) {
                ok = false;
                break;
            }
        }
        if (ok) {
            out.append(in.substr(i, need + 1));
            i += need + 1;
        } else {
            out += "\xEF\xBF\xBD";
            i += j;
        }
    }
    return out;
}

/** form_urlencoded byte decoding: '+' -> ' ', %XX -> byte. */
std::string FormDecode(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        char c = in[i];
        if (c == '+') {
            out.push_back(' ');
        } else if (c == '%' && i + 2 < in.size() &&
                   HexVal(in[i + 1]) >= 0 && HexVal(in[i + 2]) >= 0) {
            out.push_back(char(HexVal(in[i + 1]) * 16 + HexVal(in[i + 2])));
            i += 2;
        } else {
            out.push_back(c);
        }
    }
    return Utf8Lossy(out);
}

std::string_view TrimAscii(std::string_view s) {
    while (!s.empty() &&
           (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' ||
            s.front() == '\n')) {
        s.remove_prefix(1);
    }
    while (!s.empty() &&
           (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' ||
            s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return s;
}

template <typename Opts> void SetAlwaysPrintNoPresence(Opts &opts) {
    if constexpr (requires {
                      opts.always_print_fields_with_no_presence = true;
                  }) {
        opts.always_print_fields_with_no_presence = true;
    } else {
        opts.always_print_primitive_fields = true;
    }
}

/** Parse a media-type q-value in [0.0, 1.0]; returns -1.0 if malformed. */
double ParseQValue(std::string_view s) {
    s = TrimAscii(s);
    if (s.empty() || s.size() > 5) {
        return -1.0;
    }
    std::string tmp(s);
    char *end = nullptr;
    const double v = std::strtod(tmp.c_str(), &end);
    if (end != tmp.c_str() + tmp.size() || v < 0.0 || v > 1.0) {
        return -1.0;
    }
    return v;
}

/**
 * Standalone 32-byte hash fields encoded as `bytes` in protobuf.
 *
 * Binary protobuf keeps raw digest bytes; Proto3 JSON text forms reverse
 * these fields before base64 encoding (and reverse them back when parsing
 * JSON requests). Serialized structures (header_wire, wire_bytes, raw_header,
 * raw_tx, scripts) and network/domain constants (chain_id, profile_id,
 * service_epoch) are never reversed.
 */
bool IsJsonHashField(const google::protobuf::FieldDescriptor *fd) {
    const std::string_view msg = fd->containing_type()->full_name();
    const std::string_view name = fd->name();
    if (msg == "chronik.LotusAnchor") {
        return name == "block_id";
    }
    if (msg == "chronik.LotusBinding") {
        return name == "genesis";
    }
    if (msg == "chronik.LotusSnapshot") {
        return name == "genesis" || name == "tip";
    }
    if (msg == "chronik.LotusFeeRate") {
        return name == "block_id";
    }
    if (msg == "chronik.LotusTxLocation") {
        return name == "block_id" || name == "txid" || name == "txhash";
    }
    if (msg == "chronik.LotusUnconfirmedSpend") {
        return name == "txid";
    }
    if (msg == "chronik.LotusOutputRecord") {
        return name == "txid" || name == "token_id" || name == "state_root" ||
               name == "branches";
    }
    if (msg == "chronik.BranchPositionClause") {
        return name == "roots";
    }
    if (msg == "chronik.BranchQueryRequest") {
        return name == "any_branch";
    }
    if (msg == "chronik.LotusBlockHeader") {
        return name == "prev_id" || name == "tx_root" || name == "state_root";
    }
    if (msg == "chronik.LotusBlockSummary") {
        return name == "block_id" || name == "prev_id";
    }
    if (msg == "chronik.LotusBlockTxLocation") {
        return name == "block_id";
    }
    if (msg == "chronik.LotusTxSummary") {
        return name == "txid" || name == "txhash";
    }
    if (msg == "chronik.LotusTxInputRecord") {
        return name == "prev_txid";
    }
    if (msg == "chronik.LotusTxWireResponse") {
        return name == "txid" || name == "txhash";
    }
    if (msg == "chronik.LotusAssetSummary" ||
        msg == "chronik.LotusAssetEvent") {
        return name == "token_id";
    }
    if (msg == "chronik.BlockHeader") {
        return name == "root" || name == "branch";
    }
    if (msg == "chronik.BlockchainInfo") {
        return name == "tip_hash";
    }
    if (msg == "chronik.BlockInfo") {
        return name == "hash" || name == "prev_hash";
    }
    if (msg == "chronik.Tx" || msg == "chronik.OutPoint" ||
        msg == "chronik.SpentBy" || msg == "chronik.BroadcastTxResponse" ||
        msg == "chronik.MsgTx") {
        return name == "txid";
    }
    if (msg == "chronik.BroadcastTxsResponse") {
        return name == "txids";
    }
    if (msg == "chronik.TxOutput") {
        return name == "state_root";
    }
    if (msg == "chronik.BlockMetadata") {
        return name == "hash";
    }
    if (msg == "chronik.MsgBlock") {
        return name == "block_hash";
    }
    return false;
}

void ReverseJsonHashFields(google::protobuf::Message &msg) {
    const google::protobuf::Reflection *refl = msg.GetReflection();
    const google::protobuf::Descriptor *desc = msg.GetDescriptor();
    for (int i = 0; i < desc->field_count(); ++i) {
        const google::protobuf::FieldDescriptor *fd = desc->field(i);
        if (fd->cpp_type() ==
            google::protobuf::FieldDescriptor::CPPTYPE_MESSAGE) {
            if (fd->is_map()) {
                continue;
            }
            if (fd->is_repeated()) {
                const int n = refl->FieldSize(msg, fd);
                for (int j = 0; j < n; ++j) {
                    ReverseJsonHashFields(
                        *refl->MutableRepeatedMessage(&msg, fd, j));
                }
            } else if (refl->HasField(msg, fd)) {
                ReverseJsonHashFields(*refl->MutableMessage(&msg, fd));
            }
        } else if (fd->type() ==
                       google::protobuf::FieldDescriptor::TYPE_BYTES &&
                   IsJsonHashField(fd)) {
            if (fd->is_repeated()) {
                const int n = refl->FieldSize(msg, fd);
                for (int j = 0; j < n; ++j) {
                    std::string s = refl->GetRepeatedString(msg, fd, j);
                    if (s.size() == 32) {
                        std::reverse(s.begin(), s.end());
                        refl->SetRepeatedString(&msg, fd, j, std::move(s));
                    }
                }
            } else if (refl->HasField(msg, fd)) {
                std::string s = refl->GetString(msg, fd);
                if (s.size() == 32) {
                    std::reverse(s.begin(), s.end());
                    refl->SetString(&msg, fd, std::move(s));
                }
            }
        }
    }
}

} // namespace

const std::string *HttpRequest::Header(std::string_view name) const {
    return FindHeader(headers, name);
}

std::string HttpRequest::Target() const {
    if (!has_query) {
        return path;
    }
    return path + "?" + query_string;
}

std::map<std::string, std::string> HttpRequest::QueryParams() const {
    std::map<std::string, std::string> params;
    std::string_view qs = query_string;
    while (!qs.empty()) {
        size_t amp = qs.find('&');
        std::string_view pair = qs.substr(0, amp);
        qs = amp == std::string_view::npos ? std::string_view{}
                                           : qs.substr(amp + 1);
        if (pair.empty()) {
            continue;
        }
        size_t eq = pair.find('=');
        std::string key = FormDecode(pair.substr(0, eq));
        std::string value = eq == std::string_view::npos
                                ? std::string{}
                                : FormDecode(pair.substr(eq + 1));
        params[std::move(key)] = std::move(value);
    }
    return params;
}

const std::string *HttpResponse::Header(std::string_view name) const {
    return FindHeader(headers, name);
}

void HttpResponse::SetHeader(std::string name, std::string value) {
    for (auto &[key, val] : headers) {
        if (IEquals(key, name)) {
            val = std::move(value);
            return;
        }
    }
    headers.emplace_back(std::move(name), std::move(value));
}

std::string HttpResponse::ContentType() const {
    const std::string *ct = Header("content-type");
    return ct ? *ct : std::string{};
}

HttpResponse HttpResponse::Protobuf(const google::protobuf::MessageLite &msg,
                                    int status) {
    HttpResponse resp;
    resp.status = status;
    std::string out;
    (void)msg.SerializeToString(&out);
    resp.body.assign(out.begin(), out.end());
    resp.headers.emplace_back("content-type",
                              std::string(CONTENT_TYPE_PROTOBUF));
    return resp;
}

HttpResponse HttpResponse::ProtoOrJson(const google::protobuf::Message &msg,
                                       WireFormat format, int status) {
    HttpResponse resp;
    resp.status = status;
    std::string out;
    SerializeMessage(msg, format, out);
    resp.body.assign(out.begin(), out.end());
    resp.headers.emplace_back(
        "content-type",
        std::string(format == WireFormat::Json ? CONTENT_TYPE_JSON
                                               : CONTENT_TYPE_PROTOBUF));
    return resp;
}

WireFormat NegotiateFormat(const HttpRequest &req) {
    const std::string *accept = req.Header("accept");
    if (!accept || accept->empty()) {
        return WireFormat::Protobuf;
    }
    double q_proto = -1.0;
    double q_json = -1.0;
    double q_any = -1.0;

    std::string_view rest(*accept);
    while (!rest.empty()) {
        const size_t comma = rest.find(',');
        std::string_view item = TrimAscii(rest.substr(0, comma));
        rest = comma == std::string_view::npos ? std::string_view{}
                                               : rest.substr(comma + 1);
        if (item.empty()) {
            continue;
        }
        const size_t semi = item.find(';');
        const std::string_view media = TrimAscii(item.substr(0, semi));
        double q = 1.0;
        if (semi != std::string_view::npos) {
            std::string_view params = item.substr(semi + 1);
            while (!params.empty()) {
                const size_t next_semi = params.find(';');
                std::string_view param = TrimAscii(params.substr(0, next_semi));
                params = next_semi == std::string_view::npos
                             ? std::string_view{}
                             : params.substr(next_semi + 1);
                const size_t eq = param.find('=');
                if (eq != std::string_view::npos &&
                    IEquals(TrimAscii(param.substr(0, eq)), "q")) {
                    const double parsed = ParseQValue(param.substr(eq + 1));
                    if (parsed >= 0.0) {
                        q = parsed;
                    }
                }
            }
        }
        if (IEquals(media, CONTENT_TYPE_PROTOBUF)) {
            if (q > q_proto) {
                q_proto = q;
            }
        } else if (IEquals(media, CONTENT_TYPE_JSON)) {
            if (q > q_json) {
                q_json = q;
            }
        } else if (IEquals(media, "*/*") || IEquals(media, "application/*")) {
            if (q > q_any) {
                q_any = q;
            }
        }
    }

    if (q_json > 0.0 && q_json > q_proto &&
        (q_proto >= 0.0 || q_json >= q_any)) {
        return WireFormat::Json;
    }
    return WireFormat::Protobuf;
}

std::optional<WireFormat>
ParseContentTypeFormat(const HttpRequest &req, WireFormat default_format) {
    const std::string *ct = req.Header("content-type");
    if (!ct || TrimAscii(*ct).empty()) {
        return default_format;
    }
    const size_t semi = ct->find(';');
    const std::string_view media = TrimAscii(std::string_view(*ct).substr(0, semi));
    if (IEquals(media, CONTENT_TYPE_PROTOBUF)) {
        return WireFormat::Protobuf;
    }
    if (IEquals(media, CONTENT_TYPE_JSON)) {
        return WireFormat::Json;
    }
    return std::nullopt;
}

bool SerializeMessage(const google::protobuf::Message &msg, WireFormat format,
                      std::string &out) {
    out.clear();
    if (format == WireFormat::Protobuf) {
        return msg.SerializeToString(&out);
    }
    std::unique_ptr<google::protobuf::Message> copy(msg.New());
    copy->CopyFrom(msg);
    ReverseJsonHashFields(*copy);
    google::protobuf::util::JsonPrintOptions opts;
    SetAlwaysPrintNoPresence(opts);
    opts.preserve_proto_field_names = true;
    return google::protobuf::util::MessageToJsonString(*copy, &out, opts).ok();
}

bool ParseMessage(ByteView body, WireFormat format,
                  google::protobuf::Message &out) {
    out.Clear();
    if (format == WireFormat::Protobuf) {
        return out.ParseFromArray(body.data(), int(body.size()));
    }
    google::protobuf::util::JsonParseOptions opts;
    opts.ignore_unknown_fields = false;
    const std::string_view sv(reinterpret_cast<const char *>(body.data()),
                              body.size());
    if (!google::protobuf::util::JsonStringToMessage(sv, &out, opts).ok()) {
        return false;
    }
    ReverseJsonHashFields(out);
    return true;
}

HttpResponse HttpResponse::Text(int status, std::string_view text) {
    HttpResponse resp;
    resp.status = status;
    resp.body.assign(text.begin(), text.end());
    resp.headers.emplace_back("content-type", std::string(CONTENT_TYPE_TEXT));
    return resp;
}

HttpResponse HttpResponse::Empty(int status) {
    HttpResponse resp;
    resp.status = status;
    return resp;
}

StatusError ReportStatusError(std::string_view error_msg,
                              const HttpLogFn &log) {
    const std::string msg(error_msg);
    const std::optional<int> status = ParseErrorStatus(msg);
    if (!status) {
        if (log) {
            log(msg + "\n", true);
            log("Chronik HTTP server got an unknown error: " + msg + "\n",
                false);
        }
        return {500, "Unknown error, contact admins"};
    }
    if (*status >= 500 && *status <= 599) {
        if (log) {
            log(msg + "\n", true);
            log("Chronik HTTP server got an internal server error: " + msg +
                    "\n",
                false);
        }
    }
    return {*status, msg};
}

HttpResponse ErrorResponse(std::string_view error_msg, const HttpLogFn &log) {
    StatusError err = ReportStatusError(error_msg, log);
    proto::Error proto;
    proto.set_msg(err.msg);
    return HttpResponse::Protobuf(proto, err.status);
}

HttpResponse ExceptionResponse(const std::exception &err,
                               const HttpLogFn &log) {
    if (const auto *rejection = dynamic_cast<const HttpRejection *>(&err)) {
        return HttpResponse::Text(rejection->Status(), rejection->Body());
    }
    return ErrorResponse(err.what(), log);
}

} // namespace chronik::native
