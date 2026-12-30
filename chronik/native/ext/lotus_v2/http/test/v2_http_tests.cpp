// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests for the bare-root confirmed-index routes (/status, /branches/utxos,
// /branches/outputs, /outputs/:txid/:out_idx) and Protobuf/Proto3 JSON
// content negotiation.

#include <chronik/native/codec/hex.h>
#include <ext/lotus_v2/http/test/v2_http_test_util.h>
#include <ext/lotus_v2/http/util.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <functional>
#include <future>

using chronik::native::Bytes;
using chronik::native::CONTENT_TYPE_JSON;
using chronik::native::CONTENT_TYPE_PROTOBUF;
using chronik::native::HttpHeader;
using chronik::native::HttpResponse;
using chronik::native::Router;
namespace proto = chronik::native::proto;
using namespace chronik::native::lotus_v2;
using namespace chronik::native::lotus_v2::http;
using namespace chronik::native::lotus_v2::http::test;

namespace {

const Anchor kGenesis{B32(2), 0};
const Anchor kParent{B32(3), 1};
const Anchor kChild{B32(6), 2};

TxLocation Loc(const Bytes32 &block, uint64_t height, uint8_t id) {
    return TxLocation{H(block), height, 0, TxId{Fill(id)},
                      TxHash{Fill(uint8_t(id + 1))}};
}

Output TestOutputMax() {
    Output o;
    o.value = UINT64_MAX;
    o.branches = {Fill(9)};
    o.paths = {{0}};
    return o;
}

ExplorerTxFacts Facts(const std::vector<OutPoint> &spends) {
    ExplorerTxFacts f;
    f.wire = {0};
    for (const OutPoint &op : spends) {
        InputFact i;
        i.prev_txid = op.txid.hash.b;
        i.prev_index = op.out_idx;
        i.flags = 1;
        i.witnesses = {FixtureWitness()};
        f.inputs.push_back(std::move(i));
    }
    return f;
}

struct Fixture : RouterFixture {
    V2TempDir dir{"http"};
    Fixture() {
        auto db =
            std::make_shared<SharedV2Db>(dir.path, TestBinding(), TestBounds());
        db->db.InitializeGenesis(CommittedBlock{
            kGenesis, kGenesis, {}, FixtureHeader(kGenesis, kGenesis)});
        db->db.Connect(CommittedBlock{
            kParent,
            kGenesis,
            {ConfirmedTx{Loc(B32(3), 1, 4),
                         {TestOutputMax(), TestOutputMax()},
                         {},
                         Facts({})}},
            FixtureHeader(kParent, kGenesis)});
        std::array<uint8_t, 16> epoch;
        epoch.fill(1);
        *state = MakeState(db, epoch);
        state->node_anchor = FixedAnchor(Stamp(2, 1, kParent));
    }
};

std::string MakeBranchReq(uint32_t page, std::optional<std::string> cursor) {
    proto::BranchQueryRequest req;
    req.add_any_branch(BytesFill(9));
    req.set_page_size(page);
    if (cursor) {
        req.set_cursor(*cursor);
    }
    return EncodeProto(req);
}

HttpResponse Branches(const Router &r, const std::string &body, bool history,
                      std::vector<HttpHeader> headers = {
                          {"content-type", std::string(CONTENT_TYPE_PROTOBUF)}}) {
    return Call(r, "POST",
                history ? "/branches/outputs" : "/branches/utxos", body,
                std::move(headers));
}

HttpResponse OutputCall(const Router &r, const std::string &idx,
                        std::vector<HttpHeader> headers = {}) {
    return Call(r, "GET", "/outputs/" + HexFill(4) + "/" + idx, {},
                std::move(headers));
}

} // namespace

BOOST_AUTO_TEST_SUITE(lotus_v2_http_tests)

BOOST_AUTO_TEST_CASE(actual_db_output_paging_spends_reorg_and_stale_cursor) {
    Fixture f;
    const Router r = f.MakeRouter();
    const auto p =
        DecodeProto<proto::BranchQueryResponse>(Branches(r, MakeBranchReq(1, std::nullopt), true));
    BOOST_REQUIRE_EQUAL(p.items_size(), 1);
    BOOST_CHECK_EQUAL(p.items(0).record().value(), UINT64_MAX);
    BOOST_CHECK(!p.exhausted());
    const std::string cursor = p.next_cursor();
    BOOST_REQUIRE(!cursor.empty());

    const auto second =
        DecodeProto<proto::BranchQueryResponse>(Branches(r, MakeBranchReq(1, cursor), true));
    BOOST_REQUIRE_EQUAL(second.items_size(), 1);
    BOOST_CHECK_EQUAL(second.items(0).record().out_idx(), 1u);

    const OutPoint op{TxId{Fill(4)}, 0};
    f.state->db->db.Connect(CommittedBlock{
        kChild,
        kParent,
        {ConfirmedTx{Loc(B32(6), 2, 7), {}, {SpentInput{op, 0}}, Facts({op})}},
        FixtureHeader(kChild, kParent)});
    f.state->node_anchor = FixedAnchor(Stamp(2, 2, kChild));
    const HttpResponse stale = Branches(r, MakeBranchReq(1, cursor), true);
    BOOST_CHECK_EQUAL(stale.status, 409);
    BOOST_CHECK_EQUAL(DecodeProto<proto::LotusError>(stale).code(),
                      "stale_cursor");

    const auto history = DecodeProto<proto::BranchQueryResponse>(
        Branches(r, MakeBranchReq(100, std::nullopt), true));
    BOOST_REQUIRE_EQUAL(history.items_size(), 2);
    BOOST_CHECK(history.items(0).record().has_spend());

    const auto coins = DecodeProto<proto::BranchQueryResponse>(
        Branches(r, MakeBranchReq(100, std::nullopt), false));
    BOOST_CHECK_EQUAL(coins.items_size(), 1);

    f.state->db->db.Disconnect(kChild);
    f.state->node_anchor = FixedAnchor(Stamp(2, 3, kParent));
    const auto coins2 = DecodeProto<proto::BranchQueryResponse>(
        Branches(r, MakeBranchReq(100, std::nullopt), false));
    BOOST_CHECK_EQUAL(coins2.items_size(), 2);

    BOOST_CHECK(
        DecodeProto<proto::LotusStatusResponse>(Call(r, "GET", "/status"))
            .ready());
    f.state->node_anchor = FixedAnchor(Stamp(2, 1, kParent));
    BOOST_CHECK(
        DecodeProto<proto::LotusStatusResponse>(Call(r, "GET", "/status"))
            .ready());
    f.state->node_anchor = FixedAnchor(Stamp(2, 2, kChild));
    BOOST_CHECK(
        !DecodeProto<proto::LotusStatusResponse>(Call(r, "GET", "/status"))
             .ready());
}

// GET /status carries the node's relay fee rate in field 11, and leaves the
// field out when the node cannot price.
BOOST_AUTO_TEST_CASE(status_reports_the_relay_fee_rate) {
    Fixture f;
    const Router r = f.MakeRouter();
    // No source of a rate: absent.
    {
        const HttpResponse resp = Call(r, "GET", "/status");
        BOOST_REQUIRE_EQUAL(resp.status, 200);
        BOOST_CHECK(
            !DecodeProto<proto::LotusStatusResponse>(resp).has_fee_rate());
        const HttpResponse json =
            Call(r, "GET", "/status", {}, {{"Accept", "application/json"}});
        const std::string text(json.body.begin(), json.body.end());
        BOOST_CHECK(text.find("fee_rate") == std::string::npos);
    }
    // A node that cannot price just now: absent.
    f.state->node.fee_rate = []() -> std::optional<RelayFeeRate> {
        return std::nullopt;
    };
    BOOST_CHECK(
        !DecodeProto<proto::LotusStatusResponse>(Call(r, "GET", "/status"))
             .has_fee_rate());
    // A rate: its fields, on the wire as field 11 and in Proto3 JSON.
    f.state->node.fee_rate = []() -> std::optional<RelayFeeRate> {
        return RelayFeeRate{7190, 115, 1798, 531, "4176193536"};
    };
    const HttpResponse resp = Call(r, "GET", "/status");
    BOOST_REQUIRE_EQUAL(resp.status, 200);
    const auto status = DecodeProto<proto::LotusStatusResponse>(resp);
    BOOST_REQUIRE(status.has_fee_rate());
    BOOST_CHECK_EQUAL(status.fee_rate().atoms_per_kcu(), 7190u);
    BOOST_CHECK_EQUAL(status.fee_rate().height(), 115u);
    BOOST_CHECK_EQUAL(status.fee_rate().floor_atoms_per_kcu(), 1798u);
    BOOST_CHECK_EQUAL(proto::LotusFeeRate::descriptor()
                          ->FindFieldByName("floor_atoms_per_kcu")
                          ->number(),
                      3);
    // The dust limit and the rent rate of the same tip, fields 14 and 15.
    BOOST_CHECK_EQUAL(status.dust_limit_atoms(), 531u);
    BOOST_CHECK_EQUAL(status.rent_atoms_per_block_q32(), "4176193536");
    BOOST_CHECK_EQUAL(proto::LotusStatusResponse::descriptor()
                          ->FindFieldByName("dust_limit_atoms")
                          ->number(),
                      14);
    BOOST_CHECK_EQUAL(proto::LotusStatusResponse::descriptor()
                          ->FindFieldByName("rent_atoms_per_block_q32")
                          ->number(),
                      15);
    BOOST_CHECK(status.ready());
    BOOST_CHECK_EQUAL(
        proto::LotusStatusResponse::descriptor()
            ->FindFieldByName("fee_rate")
            ->number(),
        11);
    BOOST_CHECK_EQUAL(proto::LotusFeeRate::descriptor()
                          ->FindFieldByName("atoms_per_kcu")
                          ->number(),
                      1);
    BOOST_CHECK_EQUAL(
        proto::LotusFeeRate::descriptor()->FindFieldByName("height")->number(),
        2);
    const HttpResponse jresp =
        Call(r, "GET", "/status", {}, {{"Accept", "application/json"}});
    BOOST_REQUIRE_EQUAL(jresp.status, 200);
    const JsonNode jv = Value(jresp);
    BOOST_CHECK_EQUAL(Str(At(jv, "fee_rate", "atoms_per_kcu")), "7190");
    BOOST_CHECK_EQUAL(Str(At(jv, "fee_rate", "height")), "115");
    BOOST_CHECK_EQUAL(Str(At(jv, "fee_rate", "floor_atoms_per_kcu")), "1798");
    BOOST_CHECK_EQUAL(Str(At(jv, "dust_limit_atoms")), "531");
    BOOST_CHECK_EQUAL(Str(At(jv, "rent_atoms_per_block_q32")), "4176193536");

    // The size limit of the next block: absent until the node gives one,
    // then field 13 with its four numbers.
    BOOST_CHECK(!status.has_block_size_limit());
    f.state->node.block_size_limit = []() -> std::optional<BlockSizeLimit> {
        return BlockSizeLimit{128'000'000, 32'000'000, 5040, 115};
    };
    const auto sized = DecodeProto<proto::LotusStatusResponse>(
        Call(r, "GET", "/status"));
    BOOST_REQUIRE(sized.has_block_size_limit());
    BOOST_CHECK_EQUAL(sized.block_size_limit().limit(), 128'000'000u);
    BOOST_CHECK_EQUAL(sized.block_size_limit().median(), 32'000'000u);
    BOOST_CHECK_EQUAL(sized.block_size_limit().window(), 5040u);
    BOOST_CHECK_EQUAL(sized.block_size_limit().height(), 115u);
    BOOST_CHECK_EQUAL(proto::LotusStatusResponse::descriptor()
                          ->FindFieldByName("block_size_limit")
                          ->number(),
                      13);
    const JsonNode sized_json = Value(
        Call(r, "GET", "/status", {}, {{"Accept", "application/json"}}));
    BOOST_CHECK_EQUAL(Str(At(sized_json, "block_size_limit", "limit")),
                      "128000000");
    BOOST_CHECK_EQUAL(Str(At(sized_json, "block_size_limit", "median")),
                      "32000000");
}

// GET /status carries the node's coin lifespan rule in field 12, and leaves
// the field out when the node reports none.
BOOST_AUTO_TEST_CASE(status_reports_the_coin_lifespan) {
    Fixture f;
    const Router r = f.MakeRouter();
    BOOST_CHECK(
        !DecodeProto<proto::LotusStatusResponse>(Call(r, "GET", "/status"))
             .has_coin_lifespan());
    f.state->node.coin_lifespan = []() -> std::optional<CoinLifespan> {
        return std::nullopt;
    };
    BOOST_CHECK(
        !DecodeProto<proto::LotusStatusResponse>(Call(r, "GET", "/status"))
             .has_coin_lifespan());
    f.state->node.coin_lifespan = []() -> std::optional<CoinLifespan> {
        return CoinLifespan{115, 120, 262980, 21024000};
    };
    const auto status =
        DecodeProto<proto::LotusStatusResponse>(Call(r, "GET", "/status"));
    BOOST_REQUIRE(status.has_coin_lifespan());
    BOOST_CHECK_EQUAL(status.coin_lifespan().height(), 115u);
    BOOST_CHECK_EQUAL(status.coin_lifespan().target_block_interval_seconds(),
                      120u);
    BOOST_CHECK_EQUAL(status.coin_lifespan().min_blocks(), 262980u);
    BOOST_CHECK_EQUAL(status.coin_lifespan().max_blocks(), 21024000u);
    const auto number = [](const google::protobuf::Descriptor *d,
                           const char *name) {
        return d->FindFieldByName(name)->number();
    };
    BOOST_CHECK_EQUAL(
        number(proto::LotusStatusResponse::descriptor(), "coin_lifespan"), 12);
    const auto *life = proto::LotusCoinLifespan::descriptor();
    BOOST_CHECK_EQUAL(number(life, "height"), 1);
    BOOST_CHECK_EQUAL(number(life, "target_block_interval_seconds"), 2);
    BOOST_CHECK_EQUAL(number(life, "min_blocks"), 3);
    BOOST_CHECK_EQUAL(number(life, "max_blocks"), 4);
    BOOST_CHECK_EQUAL(life->field_count(), 4);
    const JsonNode jv =
        Value(Call(r, "GET", "/status", {}, {{"Accept", "application/json"}}));
    BOOST_CHECK_EQUAL(Str(At(jv, "coin_lifespan", "min_blocks")), "262980");
    BOOST_CHECK_EQUAL(Str(At(jv, "coin_lifespan", "height")), "115");
}

// Every route that returns an output record gives an unspent coin the expiry
// height in the node's record of it, read after the database is released,
// and gives none to a spent output or a coin the node does not hold.
BOOST_AUTO_TEST_CASE(output_records_carry_the_nodes_expiry_height) {
    Fixture f;
    const Router r = f.MakeRouter();
    BOOST_CHECK_EQUAL(proto::LotusOutputRecord::descriptor()
                          ->FindFieldByName("expiry_height")
                          ->number(),
                      16);
    BOOST_CHECK_EQUAL(
        proto::LotusSpendInfo::descriptor()->FindFieldByName("expired")->number(),
        3);

    // No node to ask: no expiry height, and no placeholder left behind.
    {
        const auto coins = DecodeProto<proto::BranchQueryResponse>(
            Branches(r, MakeBranchReq(100, std::nullopt), false));
        BOOST_REQUIRE_EQUAL(coins.items_size(), 2);
        BOOST_CHECK(!coins.items(0).record().has_expiry_height());
        BOOST_CHECK(!coins.items(1).record().has_expiry_height());
        BOOST_CHECK(!DecodeProto<proto::LotusOutputResponse>(OutputCall(r, "0"))
                         .output()
                         .has_expiry_height());
    }

    // The node holds output 0 with expiry 1234 and does not hold output 1.
    std::vector<std::vector<OutPoint>> asked;
    bool locked_when_asked = false;
    f.state->node.coin_expiry_heights =
        [&](const std::vector<OutPoint> &ops) {
            asked.push_back(ops);
            std::unique_lock<std::mutex> lock(f.state->db->mutex,
                                              std::try_to_lock);
            locked_when_asked = locked_when_asked || !lock;
            std::vector<std::optional<uint64_t>> out;
            for (const OutPoint &op : ops) {
                out.push_back(op.out_idx == 0 ? std::optional<uint64_t>{1234}
                                              : std::nullopt);
            }
            return out;
        };
    const OutPoint op0{TxId{Fill(4)}, 0};
    const OutPoint op1{TxId{Fill(4)}, 1};
    const auto coins = DecodeProto<proto::BranchQueryResponse>(
        Branches(r, MakeBranchReq(100, std::nullopt), false));
    BOOST_REQUIRE_EQUAL(coins.items_size(), 2);
    BOOST_REQUIRE(coins.items(0).record().has_expiry_height());
    BOOST_CHECK_EQUAL(coins.items(0).record().expiry_height(), 1234u);
    BOOST_CHECK(!coins.items(1).record().has_expiry_height());
    BOOST_REQUIRE_EQUAL(asked.size(), 1u);
    BOOST_CHECK(asked[0] == (std::vector<OutPoint>{op0, op1}));
    BOOST_CHECK(!locked_when_asked);

    const auto one = DecodeProto<proto::LotusOutputResponse>(OutputCall(r, "0"));
    BOOST_CHECK_EQUAL(one.output().expiry_height(), 1234u);
    BOOST_CHECK(!DecodeProto<proto::LotusOutputResponse>(OutputCall(r, "1"))
                     .output()
                     .has_expiry_height());
    const auto tx_outputs = DecodeProto<proto::LotusTxOutputsResponse>(
        Call(r, "GET",
             "/explorer/transactions/by-id/" + HexFill(4) + "/outputs"));
    BOOST_REQUIRE_EQUAL(tx_outputs.items_size(), 2);
    BOOST_CHECK_EQUAL(tx_outputs.items(0).expiry_height(), 1234u);
    BOOST_CHECK(!tx_outputs.items(1).has_expiry_height());
    const JsonNode jv =
        Value(OutputCall(r, "0", {{"Accept", "application/json"}}));
    BOOST_CHECK_EQUAL(Str(At(jv, "output", "expiry_height")), "1234");

    // Spent in a confirmed block: the node is not asked about it, and the
    // history record has no expiry height.
    asked.clear();
    f.state->db->db.Connect(CommittedBlock{
        kChild,
        kParent,
        {ConfirmedTx{Loc(B32(6), 2, 7), {}, {SpentInput{op0, 0}}, Facts({op0})}},
        FixtureHeader(kChild, kParent)});
    f.state->node_anchor = FixedAnchor(Stamp(2, 2, kChild));
    const auto history = DecodeProto<proto::BranchQueryResponse>(
        Branches(r, MakeBranchReq(100, std::nullopt), true));
    BOOST_REQUIRE_EQUAL(history.items_size(), 2);
    BOOST_REQUIRE(history.items(0).record().has_spend());
    BOOST_CHECK(!history.items(0).record().spend().expired());
    BOOST_CHECK(!history.items(0).record().has_expiry_height());
    BOOST_REQUIRE_EQUAL(asked.size(), 1u);
    BOOST_CHECK(asked[0] == (std::vector<OutPoint>{op1}));

    // The node's tip moves while its coins are read: the answer is refused
    // rather than pairing one block's coins with another's records.
    auto tip = Stamp(2, 2, kChild);
    f.state->node_anchor = [&] { return tip; };
    f.state->node.coin_expiry_heights =
        [&](const std::vector<OutPoint> &ops) {
            tip = Stamp(2, 3, kParent);
            return std::vector<std::optional<uint64_t>>(ops.size(), 99);
        };
    BOOST_CHECK_EQUAL(Branches(r, MakeBranchReq(100, std::nullopt), false).status,
                      503);
}

BOOST_AUTO_TEST_CASE(content_negotiation_protobuf_default_and_proto3_json) {
    Fixture f;
    const Router r = f.MakeRouter();

    // Default (omitted Accept), Accept: */*, and Accept: application/x-protobuf -> binary Protobuf.
    for (const std::vector<HttpHeader> &hdrs :
         std::vector<std::vector<HttpHeader>>{
             {},
             {{"Accept", "*/*"}},
             {{"Accept", "application/x-protobuf"}},
             {{"Accept", "application/x-protobuf, application/json;q=0.9"}},
         }) {
        const HttpResponse resp = Call(r, "GET", "/status", {}, hdrs);
        BOOST_REQUIRE_EQUAL(resp.status, 200);
        BOOST_CHECK_EQUAL(resp.ContentType(), std::string(CONTENT_TYPE_PROTOBUF));
        const auto st = DecodeProto<proto::LotusStatusResponse>(resp);
        BOOST_CHECK(st.ready());
        BOOST_CHECK_EQUAL(st.reason(), "ready");
        BOOST_CHECK_EQUAL(st.generation(), 1u);
        BOOST_CHECK_EQUAL(st.binding().chain_id(), BytesFill(1));
    }

    // Accept: application/json -> canonical Proto3 JSON.
    const HttpResponse jresp =
        Call(r, "GET", "/status", {}, {{"Accept", "application/json"}});
    BOOST_REQUIRE_EQUAL(jresp.status, 200);
    BOOST_CHECK_EQUAL(jresp.ContentType(), std::string(CONTENT_TYPE_JSON));
    const JsonNode jv = Value(jresp);
    BOOST_CHECK(Bool(At(jv, "ready")));
    BOOST_CHECK_EQUAL(Str(At(jv, "reason")), "ready");
    // preserve_proto_field_names = true (snake_case) and uint64 as decimal string.
    BOOST_CHECK_EQUAL(Str(At(jv, "generation")), "1");
    BOOST_CHECK_EQUAL(Str(At(jv, "limits", "request_bytes")), "32768");
    BOOST_CHECK_EQUAL(Str(At(jv, "limits", "response_bytes")), "262144");
    // always_print_fields_with_no_presence = true (false booleans present).
    BOOST_CHECK(!Bool(At(jv, "capabilities", "accepted_pool")));

    // POST accepts application/json body and returns application/json when requested.
    proto::BranchQueryRequest pb_req;
    pb_req.add_any_branch(BytesFill(9));
    pb_req.set_page_size(1);
    std::string req_json;
    BOOST_REQUIRE(chronik::native::SerializeMessage(
        pb_req, chronik::native::WireFormat::Json, req_json));
    const HttpResponse post_json = Branches(
        r, req_json, false,
        {{"Content-Type", "application/json"}, {"Accept", "application/json"}});
    BOOST_REQUIRE_EQUAL(post_json.status, 200);
    BOOST_CHECK_EQUAL(post_json.ContentType(), std::string(CONTENT_TYPE_JSON));
    const JsonNode pj = Value(post_json);
    BOOST_CHECK_EQUAL(Len(At(pj, "items")), 1u);
    BOOST_CHECK_EQUAL(Str(At(pj, "items", 0, "record", "value")),
                      std::to_string(UINT64_MAX));
}

BOOST_AUTO_TEST_CASE(rejects_malformed_unknown_and_caps_before_queries) {
    Fixture f;
    const Router r = f.MakeRouter();
    const std::vector<HttpHeader> json_hdrs{
        {"Content-Type", "application/json"}};
    for (const std::string s :
         {"{", "{\"unknown\":1}", "{\"any_branch\":[\"!!!\"]}",
          "{\"page_size\":101}",
          "{\"positions\":[{\"position\":4,\"roots\":[]}]}",
          "{\"cursor\":\"00\"}"}) {
        const HttpResponse resp = Branches(r, s, true, json_hdrs);
        BOOST_CHECK_MESSAGE(resp.status == 400, s);
        BOOST_CHECK_EQUAL(resp.ContentType(), std::string(CONTENT_TYPE_PROTOBUF));
    }
    const HttpResponse big =
        Branches(r, std::string(32 * 1024 + 1, ' '), true, json_hdrs);
    BOOST_CHECK_EQUAL(big.status, 413);
    BOOST_CHECK_EQUAL(DecodeProto<proto::LotusError>(big).code(),
                      "request_limit");
    BOOST_CHECK_EQUAL(OutputCall(r, "4294967296").status, 400);
    BOOST_CHECK_EQUAL(OutputCall(r, "0").status, 200);
}

BOOST_AUTO_TEST_CASE(error_codes_and_canonical_outpoints) {
    Fixture f;
    const Router r = f.MakeRouter();
    const std::vector<HttpHeader> json_hdrs{
        {"Content-Type", "application/json"}};
    auto code = [](const HttpResponse &resp) {
        return DecodeProto<proto::LotusError>(resp).code();
    };
    BOOST_CHECK_EQUAL(
        code(Branches(r, "{\"page_size\":0}", true, json_hdrs)),
        "invalid_limits");
    BOOST_CHECK_EQUAL(
        code(Branches(r, "{\"include_burn\":true}", false, json_hdrs)),
        "invalid_request");
    BOOST_CHECK_EQUAL(
        code(Branches(r, "{\"cursor\":\"00\"}", true, json_hdrs)),
        "invalid_cursor");
    // Unsupported Content-Type is rejected.
    BOOST_CHECK_EQUAL(
        Branches(r, "{}", true, {{"Content-Type", "text/plain"}}).status, 400);
    for (const char *idx : {"+0", "00", "-0", "1x"}) {
        BOOST_CHECK_EQUAL(OutputCall(r, idx).status, 400);
    }
    const HttpResponse missing = OutputCall(r, "7");
    BOOST_CHECK_EQUAL(missing.status, 404);
    const auto err = DecodeProto<proto::LotusError>(missing);
    BOOST_CHECK_EQUAL(err.code(), "not_in_covered_chain");
    BOOST_CHECK(err.has_snapshot());
    BOOST_CHECK(err.has_coverage());
    BOOST_REQUIRE(missing.Header("cache-control"));
    BOOST_CHECK_EQUAL(*missing.Header("cache-control"), "no-store");
}

BOOST_AUTO_TEST_CASE(no_legacy_v2_routes_and_method_checks) {
    Fixture f;
    const Router r = f.MakeRouter();
    // Legacy prefixes must not exist.
    BOOST_CHECK_EQUAL(Call(r, "GET", "/v2/status").status, 404);
    BOOST_CHECK_EQUAL(Call(r, "GET", "/v2/explorer/v1/status").status, 404);
    BOOST_CHECK_EQUAL(Call(r, "POST", "/v2/branches/utxos").status, 404);
    BOOST_CHECK_EQUAL(Call(r, "GET", "/v2/utxos/" + HexFill(4) + "/0").status,
                      404);
    // Unified bare-root routes work and enforce HTTP methods.
    BOOST_CHECK_EQUAL(Call(r, "GET", "/status").status, 200);
    BOOST_CHECK_EQUAL(OutputCall(r, "0").status, 200);
    BOOST_CHECK_EQUAL(Call(r, "POST", "/status").status, 405);
    BOOST_CHECK_EQUAL(Call(r, "GET", "/branches/utxos").status, 405);
    BOOST_CHECK_EQUAL(Call(r, "GET", "/branches/outputs").status, 405);
}

BOOST_AUTO_TEST_CASE(readiness_fences_unknown_recovery_behind_and_aba) {
    Fixture f;
    const Router r = f.MakeRouter();
    f.state->node_anchor = nullptr;
    BOOST_CHECK_EQUAL(Branches(r, MakeBranchReq(100, std::nullopt), true).status,
                      503);
    for (const std::optional<Anchor> &anchor :
         {std::optional<Anchor>(), std::optional<Anchor>(kChild)}) {
        f.state->node_anchor = FixedAnchor(Stamp(2, 2, anchor));
        BOOST_CHECK_EQUAL(
            Branches(r, MakeBranchReq(100, std::nullopt), false).status, 503);
        BOOST_CHECK_EQUAL(OutputCall(r, "0").status, 503);
    }
    for (const bool point_lookup : {false, true}) {
        for (const std::optional<Anchor> &changed :
             {std::optional<Anchor>(kParent), std::optional<Anchor>(kChild),
              std::optional<Anchor>()}) {
            auto calls = std::make_shared<int>(0);
            f.state->node_anchor = [calls, changed] {
                const bool is_changed = (*calls)++ >= 2;
                return Stamp(2, is_changed ? 5 : 3,
                             is_changed ? changed : kParent);
            };
            const HttpResponse result =
                point_lookup
                    ? OutputCall(r, "0")
                    : Branches(r, MakeBranchReq(100, std::nullopt), true);
            BOOST_CHECK_EQUAL(result.status, 503);
        }
    }
    f.state->node_anchor = FixedAnchor(Stamp(2, 6, kParent));
    BOOST_CHECK_EQUAL(Branches(r, MakeBranchReq(100, std::nullopt), true).status,
                      200);
}

// A request made while the database was held was answered 503, so two lookups
// at once failed one of them. It waits, and answers for the block that was
// indexed meanwhile.
BOOST_AUTO_TEST_CASE(a_request_waits_for_a_held_database) {
    Fixture f;
    const Router r = f.MakeRouter();
    std::atomic<bool> moved{false};
    f.state->node_anchor = [&] {
        return moved ? Stamp(4, 2, kChild) : Stamp(2, 1, kParent);
    };
    const std::vector<std::function<HttpResponse()>> requests{
        [&] { return Call(r, "GET", "/status"); },
        [&] { return OutputCall(r, "0"); },
        [&] { return Branches(r, MakeBranchReq(100, std::nullopt), false); },
        [&] { return Branches(r, MakeBranchReq(100, std::nullopt), true); },
    };
    std::vector<std::future<HttpResponse>> answers;
    {
        std::lock_guard<std::mutex> held(f.state->db->mutex);
        for (const auto &request : requests) {
            answers.push_back(std::async(std::launch::async, request));
        }
        for (auto &answer : answers) {
            BOOST_CHECK(answer.wait_for(std::chrono::milliseconds(100)) ==
                        std::future_status::timeout);
        }
        f.state->db->db.Connect(CommittedBlock{
            kChild,
            kParent,
            {ConfirmedTx{Loc(B32(6), 2, 7),
                         {},
                         {SpentInput{OutPoint{TxId{Fill(4)}, 0}, 0}},
                         Facts({OutPoint{TxId{Fill(4)}, 0}})}},
            FixtureHeader(kChild, kParent)});
        moved = true;
    }
    std::vector<HttpResponse> got;
    for (auto &answer : answers) {
        got.push_back(answer.get());
        BOOST_REQUIRE_EQUAL(got.back().status, 200);
    }
    BOOST_CHECK(DecodeProto<proto::LotusOutputResponse>(got[1])
                    .output()
                    .has_spend());
    const auto coins = DecodeProto<proto::BranchQueryResponse>(got[2]);
    BOOST_REQUIRE_EQUAL(coins.items_size(), 1);
    BOOST_CHECK_EQUAL(coins.items(0).record().out_idx(), 1u);
    BOOST_CHECK_EQUAL(
        DecodeProto<proto::BranchQueryResponse>(got[3]).items_size(), 2);
}

BOOST_AUTO_TEST_CASE(closed_service_is_unavailable) {
    Fixture f;
    const Router r = f.MakeRouter();
    *f.open = false;
    for (const HttpResponse &resp :
         {Call(r, "GET", "/status"), OutputCall(r, "0"),
          Branches(r, MakeBranchReq(1, std::nullopt), true)}) {
        BOOST_CHECK_EQUAL(resp.status, 503);
        BOOST_CHECK_EQUAL(DecodeProto<proto::LotusError>(resp).code(),
                          "index_unavailable");
    }
    // Request validation still precedes the service.
    BOOST_CHECK_EQUAL(OutputCall(r, "x").status, 400);
}

BOOST_AUTO_TEST_CASE(hash_text_order_reverses_urls_and_json_not_protobuf) {
    auto make_seq = [](uint8_t base) {
        Hash32 h;
        for (size_t i = 0; i < 32; ++i) {
            h.b[i] = uint8_t(base + i);
        }
        return h;
    };
    auto b64 = [](chronik::native::ByteView data) {
        static constexpr char kTab[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        for (size_t i = 0; i < data.size(); i += 3) {
            const uint32_t a = data[i];
            const uint32_t b = i + 1 < data.size() ? data[i + 1] : 0;
            const uint32_t c = i + 2 < data.size() ? data[i + 2] : 0;
            const uint32_t triple = (a << 16) | (b << 8) | c;
            out.push_back(kTab[(triple >> 18) & 63]);
            out.push_back(kTab[(triple >> 12) & 63]);
            out.push_back(i + 1 < data.size() ? kTab[(triple >> 6) & 63] : '=');
            out.push_back(i + 2 < data.size() ? kTab[triple & 63] : '=');
        }
        return out;
    };
    auto raw_str = [](const Hash32 &h) {
        return std::string(reinterpret_cast<const char *>(h.b.data()), 32);
    };

    const Hash32 chain_id = make_seq(0x10);
    const Hash32 genesis = make_seq(0x30);
    const Hash32 profile_id = make_seq(0x50);
    const Hash32 txid = make_seq(0x70);
    const Hash32 txhash = make_seq(0x90);
    const Hash32 token_id = make_seq(0xb0);
    const Hash32 state_root = make_seq(0xc0);
    const Hash32 branch_root = make_seq(0xd0);

    V2TempDir dir{"http-hash-order"};
    Binding binding{chain_id.b, genesis.b, profile_id.b};
    auto db = std::make_shared<SharedV2Db>(dir.path, binding, TestBounds());

    Output out;
    out.flags = 1 | 4; // HAS_TOKEN | HAS_STATE
    out.value = 1000;
    out.token_id = token_id;
    out.state_root = state_root;
    out.branches = {branch_root};
    out.paths = {{0}};

    const Anchor anchor{genesis.b, 0};
    ExplorerBlockFacts hdr = FixtureHeader(anchor, anchor);
    hdr.header_wire[70] = 0xaa;
    hdr.header_wire[133] = 0xbb;
    ExplorerTxFacts txf = FixtureFacts({}, {out});
    txf.wire = {0x01, 0x02, 0x03, 0x04};
    db->db.InitializeGenesis(CommittedBlock{
        anchor,
        anchor,
        {ConfirmedTx{TxLocation{genesis, 0, 0, TxId{txid}, TxHash{txhash}},
                     {out},
                     {},
                     txf}},
        hdr});

    RouterFixture rf;
    std::array<uint8_t, 16> epoch;
    for (size_t i = 0; i < 16; ++i) {
        epoch[i] = uint8_t(0xe0 + i);
    }
    *rf.state = MakeState(db, epoch);
    rf.state->node_anchor = FixedAnchor(Stamp(2, 1, anchor));
    const Router r = rf.MakeRouter();

    // URL paths require reversed hex and return 404 for digest-order hex.
    const std::string rev_genesis = chronik::native::HashToHex(genesis);
    const std::string raw_genesis = chronik::native::HexEncode(genesis);
    const std::string rev_txid = chronik::native::HashToHex(txid);
    const std::string raw_txid = chronik::native::HexEncode(txid);
    const std::string rev_txhash = chronik::native::HashToHex(txhash);
    const std::string raw_txhash = chronik::native::HexEncode(txhash);
    const std::string rev_token = chronik::native::HashToHex(token_id);
    const std::string raw_token = chronik::native::HexEncode(token_id);

    BOOST_CHECK_EQUAL(Call(r, "GET", "/outputs/" + rev_txid + "/0").status, 200);
    BOOST_CHECK_EQUAL(Call(r, "GET", "/outputs/" + raw_txid + "/0").status, 404);
    BOOST_CHECK_EQUAL(
        Call(r, "GET", "/explorer/blocks/" + rev_genesis).status, 200);
    BOOST_CHECK_EQUAL(
        Call(r, "GET", "/explorer/blocks/" + raw_genesis).status, 404);
    BOOST_CHECK_EQUAL(
        Call(r, "GET", "/explorer/transactions/by-id/" + rev_txid).status, 200);
    BOOST_CHECK_EQUAL(
        Call(r, "GET", "/explorer/transactions/by-id/" + raw_txid).status, 404);
    BOOST_CHECK_EQUAL(
        Call(r, "GET", "/explorer/transactions/by-hash/" + rev_txhash).status,
        200);
    BOOST_CHECK_EQUAL(
        Call(r, "GET", "/explorer/transactions/by-hash/" + raw_txhash).status,
        404);
    BOOST_CHECK_EQUAL(
        Call(r, "GET", "/explorer/assets/" + rev_token).status, 200);
    BOOST_CHECK_EQUAL(
        Call(r, "GET", "/explorer/assets/" + raw_token).status, 404);

    // Binary Protobuf preserves raw digest bytes.
    const auto st_pb = DecodeProto<proto::LotusStatusResponse>(
        Call(r, "GET", "/status"));
    BOOST_CHECK_EQUAL(st_pb.indexed_anchor().block_id(), raw_str(genesis));
    BOOST_CHECK_EQUAL(st_pb.binding().genesis(), raw_str(genesis));
    BOOST_CHECK_EQUAL(st_pb.binding().chain_id(), raw_str(chain_id));
    BOOST_CHECK_EQUAL(st_pb.binding().profile_id(), raw_str(profile_id));

    const auto out_pb = DecodeProto<proto::LotusOutputResponse>(
        Call(r, "GET", "/outputs/" + rev_txid + "/0"));
    BOOST_CHECK_EQUAL(out_pb.output().txid(), raw_str(txid));
    BOOST_CHECK_EQUAL(out_pb.output().token_id(), raw_str(token_id));
    BOOST_CHECK_EQUAL(out_pb.output().state_root(), raw_str(state_root));
    BOOST_REQUIRE_EQUAL(out_pb.output().branches_size(), 1);
    BOOST_CHECK_EQUAL(out_pb.output().branches(0), raw_str(branch_root));

    // Proto3 JSON reverses standalone hashes and keeps domain/wire bytes raw.
    const JsonNode st_json = Value(
        Call(r, "GET", "/status", {}, {{"Accept", "application/json"}}));
    BOOST_CHECK_EQUAL(Str(At(st_json, "indexed_anchor", "block_id")),
                      b64(genesis.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(st_json, "binding", "genesis")),
                      b64(genesis.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(st_json, "binding", "chain_id")),
                      b64(chain_id.b));
    BOOST_CHECK_EQUAL(Str(At(st_json, "binding", "profile_id")),
                      b64(profile_id.b));
    BOOST_CHECK_EQUAL(Str(At(st_json, "service_epoch")), b64(epoch));

    const JsonNode out_json = Value(Call(
        r, "GET", "/outputs/" + rev_txid + "/0", {},
        {{"Accept", "application/json"}}));
    BOOST_CHECK_EQUAL(Str(At(out_json, "snapshot", "genesis")),
                      b64(genesis.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(out_json, "snapshot", "tip")),
                      b64(genesis.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(out_json, "snapshot", "chain_id")),
                      b64(chain_id.b));
    BOOST_CHECK_EQUAL(Str(At(out_json, "output", "txid")),
                      b64(txid.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(out_json, "output", "token_id")),
                      b64(token_id.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(out_json, "output", "state_root")),
                      b64(state_root.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(out_json, "output", "branches", 0)),
                      b64(branch_root.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(out_json, "output", "creation", "block_id")),
                      b64(genesis.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(out_json, "output", "creation", "txid")),
                      b64(txid.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(out_json, "output", "creation", "txhash")),
                      b64(txhash.Reversed()));

    const JsonNode blk_json = Value(Call(
        r, "GET", "/explorer/blocks/" + rev_genesis, {},
        {{"Accept", "application/json"}}));
    BOOST_CHECK_EQUAL(Str(At(blk_json, "block", "summary", "block_id")),
                      b64(genesis.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(blk_json, "block", "header_wire")),
                      b64(hdr.header_wire));

    const JsonNode wire_json = Value(Call(
        r, "GET", "/explorer/transactions/by-id/" + rev_txid + "/wire", {},
        {{"Accept", "application/json"}}));
    BOOST_CHECK_EQUAL(Str(At(wire_json, "txid")), b64(txid.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(wire_json, "txhash")), b64(txhash.Reversed()));
    BOOST_CHECK_EQUAL(Str(At(wire_json, "wire_bytes")), b64(txf.wire));

    // POST /branches/outputs in JSON takes reversed branch roots and misses raw.
    const std::string rev_body =
        "{\"any_branch\":[\"" + b64(branch_root.Reversed()) + "\"]}";
    const std::string raw_body =
        "{\"any_branch\":[\"" + b64(branch_root.b) + "\"]}";
    const JsonNode match_json = Value(Branches(
        r, rev_body, true,
        {{"Content-Type", "application/json"}, {"Accept", "application/json"}}));
    BOOST_CHECK_EQUAL(Len(At(match_json, "items")), 1u);
    BOOST_CHECK_EQUAL(Str(At(match_json, "items", 0, "record", "txid")),
                      b64(txid.Reversed()));
    const JsonNode miss_json = Value(Branches(
        r, raw_body, true,
        {{"Content-Type", "application/json"}, {"Accept", "application/json"}}));
    BOOST_CHECK_EQUAL(Len(At(miss_json, "items")), 0u);
}

BOOST_AUTO_TEST_SUITE_END()
