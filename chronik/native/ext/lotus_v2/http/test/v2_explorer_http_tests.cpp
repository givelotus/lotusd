// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests for all 18 unified bare-root confirmed-index routes (Protobuf default
// and Proto3 JSON).

#include <ext/lotus_v2/http/test/v2_http_test_util.h>
#include <ext/lotus_v2/http/util.h>

#include <boost/test/unit_test.hpp>

#include <condition_variable>
#include <thread>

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

const Anchor kAnchor{B32(2), 0};

struct Fixture : RouterFixture {
    V2TempDir dir{"explorer-http"};
    Bytes wire;

    explicit Fixture(size_t count = 2, bool burn = false,
                     bool stateful = false) {
        auto db =
            std::make_shared<SharedV2Db>(dir.path, TestBinding(), TestBounds());
        ExplorerBlockFacts header;
        for (int i = 0; i < 8; ++i) {
            header.header_wire[54 + i] = uint8_t(uint64_t(134) >> (8 * i));
        }
        for (size_t i = 0; i < 40000; ++i) {
            wire.push_back(uint8_t(i % 251));
        }
        wire[1] = 0; // Native empty argument table CompactSize count.
        InputFact input;
        input.prev_txid = B32(9);
        input.sequence = UINT32_MAX;
        input.flags = 3;
        input.witnesses = {WitnessFact{WireRange{2, 1}, WireRange{0, 1}, 0,
                                       WireRange{1, 1}, 0}};
        Output token;
        token.flags = burn ? 3 : 1;
        token.value = UINT64_MAX;
        token.token_id = Fill(9);
        token.branches = {Fill(8), Fill(7)};
        if (!burn) {
            token.paths = {{0, 1}};
        }
        if (stateful) {
            token.flags |= 4;
            token.state_root = Fill(3);
        }
        db->db.InitializeGenesis(CommittedBlock{
            kAnchor,
            kAnchor,
            {ConfirmedTx{TxLocation{Fill(2), 0, 0, TxId{Fill(4)},
                                    TxHash{Fill(5)}},
                         std::vector<Output>(count, token),
                         {},
                         ExplorerTxFacts{wire, UINT64_MAX, {input}}}},
            header});
        std::array<uint8_t, 16> epoch;
        epoch.fill(6);
        *state = MakeState(db, epoch);
        state->node_anchor = FixedAnchor(Stamp(2, 1, kAnchor));
    }
};

HttpResponse Get(const Router &r, const std::string &path,
                 std::vector<HttpHeader> headers = {}) {
    return Call(r, "GET", path, {}, std::move(headers));
}

HttpResponse Post(const Router &r, const std::string &path,
                  const proto::BranchQueryRequest &req,
                  std::vector<HttpHeader> headers = {
                      {"Content-Type", std::string(CONTENT_TYPE_PROTOBUF)}}) {
    return Call(r, "POST", path, EncodeProto(req), std::move(headers));
}

std::vector<std::string> Routes() {
    const std::string id2 = HexFill(2), id4 = HexFill(4), id5 = HexFill(5),
                      id9 = HexFill(9);
    return {
        "/status",
        "/outputs/" + id4 + "/0",
        "/explorer/blocks",
        "/explorer/blocks/by-height/0",
        "/explorer/blocks/" + id2,
        "/explorer/blocks/" + id2 + "/transactions",
        "/explorer/transactions/by-id/" + id4,
        "/explorer/transactions/by-hash/" + id5,
        "/explorer/transactions/by-id/" + id4 + "/inputs",
        "/explorer/transactions/by-id/" + id4 + "/outputs",
        "/explorer/transactions/by-id/" + id4 + "/witnesses?input_index=0",
        "/explorer/transactions/by-id/" + id4 + "/wire",
        "/explorer/assets",
        "/explorer/assets/" + id9,
        "/explorer/assets/" + id9 + "/events",
        "/explorer/assets/" + id9 + "/outputs?view=history",
        "/explorer/assets/" + id9 + "/outputs?view=unspent",
    };
}

std::string Code(const HttpResponse &r) {
    return DecodeProto<proto::LotusError>(r).code();
}

} // namespace

BOOST_AUTO_TEST_SUITE(lotus_v2_explorer_http_tests)

BOOST_AUTO_TEST_CASE(every_route_serves_schema_and_exact_native_facts) {
    Fixture f;
    const Router app = f.MakeRouter();
    for (const std::string &path : Routes()) {
        const HttpResponse r = Get(app, path);
        BOOST_CHECK_MESSAGE(r.status == 200, path);
        BOOST_REQUIRE(r.Header("cache-control"));
        BOOST_CHECK_EQUAL(*r.Header("cache-control"), "no-store");
        BOOST_CHECK_EQUAL(r.ContentType(), std::string(CONTENT_TYPE_PROTOBUF));
        // Also verify Proto3 JSON response for every route.
        const HttpResponse jr =
            Get(app, path, {{"Accept", "application/json"}});
        BOOST_CHECK_MESSAGE(jr.status == 200, path + " (json)");
        BOOST_CHECK_EQUAL(jr.ContentType(), std::string(CONTENT_TYPE_JSON));
        const JsonNode jv = Value(jr);
        if (path != "/status") {
            BOOST_CHECK_EQUAL(Str(At(jv, "snapshot", "height")), "0");
            BOOST_CHECK(Bool(At(jv, "coverage", "complete")));
            BOOST_CHECK_EQUAL(Str(At(jv, "snapshot_token")).size(), 340u);
        }
    }

    for (const std::string kind : {"outputs", "utxos"}) {
        proto::BranchQueryRequest req;
        req.add_any_branch(BytesFill(8));
        req.set_page_size(1);
        const HttpResponse r = Post(app, "/branches/" + kind, req);
        BOOST_REQUIRE_EQUAL(r.status, 200);
        const auto v = DecodeProto<proto::BranchQueryResponse>(r);
        if (kind == "utxos") {
            // Symbolic height-0 genesis outputs are excluded from spendable UTXOs.
            BOOST_CHECK_EQUAL(v.items_size(), 0);
            continue;
        }
        BOOST_REQUIRE_EQUAL(v.items_size(), 1);
        BOOST_REQUIRE_EQUAL(v.items(0).matching_positions_size(), 1);
        BOOST_CHECK_EQUAL(v.items(0).matching_positions(0), 0u);
        BOOST_REQUIRE_EQUAL(v.items(0).record().paths_size(), 1);
        BOOST_CHECK_EQUAL(v.items(0).record().paths(0).indices(1), 1u);
    }

    const auto block = DecodeProto<proto::LotusBlockResponse>(
        Get(app, "/explorer/blocks/by-height/0"));
    BOOST_CHECK_EQUAL(block.block().header_wire().size(), 134u);
    BOOST_CHECK_EQUAL(block.block().summary().prev_id(), BytesFill(0));
    BOOST_CHECK_EQUAL(block.snapshot().genesis(), BytesFill(2));

    const auto tx = DecodeProto<proto::LotusTxResponse>(
        Get(app, "/explorer/transactions/by-id/" + HexFill(4)));
    BOOST_CHECK(tx.tx().summary().txid() != tx.tx().summary().txhash());
    BOOST_CHECK_EQUAL(tx.tx().lock(), UINT64_MAX);
    BOOST_CHECK_EQUAL(tx.tx().accounting_availability(), "unknown");

    const auto input = DecodeProto<proto::LotusTxInputsResponse>(
        Get(app, "/explorer/transactions/by-id/" + HexFill(4) + "/inputs"));
    BOOST_REQUIRE_EQUAL(input.items_size(), 1);
    BOOST_CHECK_EQUAL(input.items(0).kind(), "mint");
    BOOST_CHECK(!input.items(0).has_path_index());
    BOOST_CHECK_EQUAL(input.items(0).sequence(), UINT32_MAX);

    const auto asset = DecodeProto<proto::LotusAssetEventsResponse>(
        Get(app, "/explorer/assets/" + HexFill(9) + "/events"));
    BOOST_REQUIRE_EQUAL(asset.items_size(), 1);
    // u64::MAX * 2 as u128
    BOOST_CHECK_EQUAL(asset.items(0).output_units(), "36893488147419103230");
}

BOOST_AUTO_TEST_CASE(output_fields_expose_state_roots) {
    for (const bool state : {false, true}) {
        Fixture f(2, false, state);
        const Router app = f.MakeRouter();
        proto::BranchQueryRequest req;
        req.add_any_branch(BytesFill(8));
        req.set_page_size(1);
        const HttpResponse r = Post(app, "/branches/outputs", req);
        BOOST_REQUIRE_EQUAL(r.status, 200);
        const auto v = DecodeProto<proto::BranchQueryResponse>(r);
        BOOST_REQUIRE_EQUAL(v.items_size(), 1);
        BOOST_CHECK_EQUAL(v.items(0).record().has_state(), state);
        BOOST_CHECK_EQUAL(v.items(0).record().state_root(),
                          BytesFill(state ? 3 : 0));
        BOOST_CHECK_EQUAL(v.items(0).record().flags(), state ? 5u : 1u);
    }
}

BOOST_AUTO_TEST_CASE(wire_chunks_reconstruct_only_with_pinned_snapshot) {
    Fixture f;
    const Router app = f.MakeRouter();
    const std::string path =
        "/explorer/transactions/by-id/" + HexFill(4) + "/wire";
    const auto first = DecodeProto<proto::LotusTxWireResponse>(Get(app, path));
    const std::string token = first.snapshot_token();
    std::string raw = first.wire_bytes();
    BOOST_CHECK_EQUAL(raw.size(), 32768u);
    BOOST_CHECK_EQUAL(Get(app, path + "?offset=32768").status, 400);
    const auto next = DecodeProto<proto::LotusTxWireResponse>(
        Get(app, path + "?offset=32768&snapshot_token=" + token));
    raw += next.wire_bytes();
    const std::string expected(f.wire.begin(), f.wire.end());
    BOOST_CHECK_EQUAL(raw, expected);
    BOOST_CHECK(!next.has_next_offset());
    BOOST_REQUIRE(first.has_next_offset());
    BOOST_CHECK_EQUAL(first.next_offset(), 32768u);

    const auto end = DecodeProto<proto::LotusTxWireResponse>(
        Get(app, path + "?offset=40000&snapshot_token=" + token));
    BOOST_CHECK(end.wire_bytes().empty());
    BOOST_CHECK(!end.has_next_offset());

    const HttpResponse range =
        Get(app, path + "?offset=40001&snapshot_token=" + token);
    BOOST_CHECK_EQUAL(range.status, 416);
    BOOST_CHECK_EQUAL(Code(range), "invalid_range");
}

BOOST_AUTO_TEST_CASE(list_continuations_and_restart_fences) {
    Fixture f;
    const Router app = f.MakeRouter();
    const std::string path =
        "/explorer/transactions/by-id/" + HexFill(4) + "/outputs";
    const auto first = DecodeProto<proto::LotusTxOutputsResponse>(
        Get(app, path + "?page_size=1"));
    const std::string cursor = first.next_cursor();
    BOOST_CHECK(!first.exhausted());
    const auto second = DecodeProto<proto::LotusTxOutputsResponse>(
        Get(app, path + "?cursor=" + cursor));
    BOOST_REQUIRE_EQUAL(second.items_size(), 1);
    BOOST_CHECK_EQUAL(second.items(0).out_idx(), 1u);
    BOOST_CHECK(second.exhausted());
    BOOST_CHECK(second.next_cursor().empty());

    const HttpResponse changed =
        Get(app, path + "?cursor=" + cursor + "&page_size=2");
    BOOST_CHECK_EQUAL(changed.status, 409);
    BOOST_CHECK_EQUAL(Code(changed), "stale_cursor");

    const std::string token = first.snapshot_token();
    RouterFixture restarted;
    *restarted.state = *f.state;
    restarted.state->service_epoch[0] ^= 1;
    const Router app2 = restarted.MakeRouter();
    BOOST_CHECK_EQUAL(Get(app2, path + "?cursor=" + cursor).status, 409);
    const HttpResponse r = Get(app2, path + "?snapshot_token=" + token);
    BOOST_CHECK_EQUAL(r.status, 409);
    BOOST_CHECK_EQUAL(Code(r), "stale_snapshot");

    restarted.state->service_epoch = f.state->service_epoch;
    restarted.state->node_anchor = FixedAnchor(Stamp(2, 2, kAnchor));
    BOOST_CHECK_EQUAL(Code(Get(app2, path + "?snapshot_token=" + token)),
                      "stale_snapshot");
    BOOST_CHECK_EQUAL(Code(Get(app2, path + "?cursor=" + cursor)),
                      "stale_cursor");
}

BOOST_AUTO_TEST_CASE(
    held_owner_unknown_authority_and_aba_never_return_success_or_404) {
    Fixture f;
    const Router app = f.MakeRouter();
    {
        std::mutex m;
        std::condition_variable cv;
        bool locked = false, release = false;
        std::thread owner([&] {
            std::lock_guard<std::mutex> guard(f.state->db->mutex);
            std::unique_lock<std::mutex> lk(m);
            locked = true;
            cv.notify_all();
            cv.wait_for(lk, std::chrono::seconds(5), [&] { return release; });
        });
        {
            std::unique_lock<std::mutex> lk(m);
            cv.wait(lk, [&] { return locked; });
        }
        for (const std::string &path : Routes()) {
            BOOST_CHECK_MESSAGE(Get(app, path).status == 503, path);
        }
        for (const std::string kind : {"outputs", "utxos"}) {
            proto::BranchQueryRequest req;
            req.add_any_branch(BytesFill(8));
            BOOST_CHECK_EQUAL(Post(app, "/branches/" + kind, req).status, 503);
        }
        {
            std::lock_guard<std::mutex> lk(m);
            release = true;
        }
        cv.notify_all();
        owner.join();
    }
    f.state->node_anchor = nullptr;
    BOOST_CHECK_EQUAL(Get(app, "/explorer/blocks").status, 503);
    auto calls = std::make_shared<int>(0);
    f.state->node_anchor = [calls] {
        return Stamp(2, (*calls)++ >= 2 ? 2 : 1, kAnchor);
    };
    const HttpResponse r =
        Get(app, "/explorer/transactions/by-id/" + HexFill(99));
    BOOST_CHECK_EQUAL(r.status, 503);
    BOOST_CHECK(!DecodeProto<proto::LotusError>(r).has_snapshot());
}

BOOST_AUTO_TEST_CASE(malformed_parameters_rejected_before_a_busy_storage_read) {
    Fixture f;
    const Router app = f.MakeRouter();
    std::mutex m;
    std::condition_variable cv;
    bool locked = false, release = false;
    std::thread owner([&] {
        std::lock_guard<std::mutex> g(f.state->db->mutex);
        std::unique_lock<std::mutex> lk(m);
        locked = true;
        cv.notify_all();
        cv.wait_for(lk, std::chrono::seconds(5), [&] { return release; });
    });
    {
        std::unique_lock<std::mutex> lk(m);
        cv.wait(lk, [&] { return locked; });
    }
    for (const std::string &path : std::vector<std::string>{
             "/explorer/blocks?unknown=1",
             "/explorer/blocks?page_size=01",
             "/explorer/blocks?page_size=1&page_size=2",
             "/explorer/blocks/by-height/01",
             "/explorer/assets/" + std::string(64, 'A'),
             "/explorer/transactions/by-id/" + HexFill(4) + "/wire?length=0",
             "/explorer/transactions/by-id/" + HexFill(4) + "/witnesses",
             "/explorer/blocks?a=1&a=2",
             "/explorer/blocks?%61=1",
             "/explorer/blocks?a=%30",
             "/explorer/blocks?a=+1",
             "/explorer/blocks?a",
             "/explorer/blocks?=1",
             "/explorer/blocks?a=",
             "/explorer/blocks?",
             "/explorer/blocks?before_height=00",
             "/explorer/blocks?before_height=+1",
             "/explorer/blocks?before_height=-1",
             "/explorer/blocks?before_height=18446744073709551616",
             "/status?snapshot_token=" + std::string(322, '0'),
             "/explorer/blocks/" + HexFill(2) + "%2f",
         }) {
        BOOST_CHECK_MESSAGE(Get(app, path).status == 400, path);
    }
    {
        std::lock_guard<std::mutex> lk(m);
        release = true;
    }
    cv.notify_all();
    owner.join();
    BOOST_CHECK_EQUAL(
        Get(app, "/explorer/blocks?before_height=18446744073709551615").status,
        200);
    const HttpResponse raw = Get(app, "/explorer/blocks/%ff");
    BOOST_CHECK_EQUAL(raw.status, 400);
    BOOST_CHECK_EQUAL(Code(raw), "invalid_request");

    const HttpResponse big =
        Get(app, "/explorer/blocks?a=" + std::string(32768, '1'));
    BOOST_CHECK_EQUAL(big.status, 413);
    BOOST_CHECK_EQUAL(Code(big), "request_limit");
    const HttpResponse body = Call(app, "POST", "/branches/outputs",
                                   std::string(32768, ' '));
    BOOST_CHECK_EQUAL(body.status, 413);
}

BOOST_AUTO_TEST_CASE(
    empty_work_limited_branch_page_advances_without_claiming_exhaustion) {
    Fixture f(600);
    const Router app = f.MakeRouter();
    proto::BranchQueryRequest req;
    req.add_any_branch(BytesFill(8));
    auto *pos = req.add_positions();
    pos->set_position(0);
    pos->add_roots(BytesFill(7));

    const auto first = DecodeProto<proto::BranchQueryResponse>(
        Post(app, "/branches/outputs", req));
    BOOST_CHECK_EQUAL(first.items_size(), 0);
    BOOST_CHECK(!first.exhausted());
    BOOST_CHECK_EQUAL(first.work(), 1024u);
    BOOST_REQUIRE(!first.next_cursor().empty());

    req.set_cursor(first.next_cursor());
    const auto next = DecodeProto<proto::BranchQueryResponse>(
        Post(app, "/branches/outputs", req));
    BOOST_CHECK(next.exhausted());
    BOOST_CHECK(next.next_cursor().empty());
}

BOOST_AUTO_TEST_CASE(branch_output_history_returns_burns_only_when_requested) {
    Fixture f(1, true);
    const Router app = f.MakeRouter();
    proto::BranchQueryRequest req;
    req.add_any_branch(BytesFill(8));
    const auto hidden = DecodeProto<proto::BranchQueryResponse>(
        Post(app, "/branches/outputs", req));
    BOOST_CHECK_EQUAL(hidden.items_size(), 0);

    req.set_include_burn(true);
    const auto visible = DecodeProto<proto::BranchQueryResponse>(
        Post(app, "/branches/outputs", req));
    BOOST_REQUIRE_EQUAL(visible.items_size(), 1);
    BOOST_CHECK(visible.items(0).record().is_burn());
    BOOST_CHECK_EQUAL(visible.items(0).record().branches(0), BytesFill(8));
}

BOOST_AUTO_TEST_CASE(index_failure_and_absence_are_explicit) {
    Fixture f;
    const Router app = f.MakeRouter();
    const auto miss = DecodeProto<proto::LotusError>(
        Get(app, "/explorer/assets/" + HexFill(99)));
    BOOST_CHECK_EQUAL(miss.code(), "not_in_covered_chain");
    BOOST_CHECK(miss.has_snapshot());
    BOOST_CHECK(miss.coverage().complete());
    f.state->index_error->store(true);
    const auto status =
        DecodeProto<proto::LotusStatusResponse>(Get(app, "/status"));
    BOOST_CHECK(!status.ready());
    BOOST_CHECK_EQUAL(status.reason(), "index_error");
    BOOST_CHECK_EQUAL(Get(app, "/explorer/blocks").status, 503);
}

BOOST_AUTO_TEST_CASE(
    burned_only_asset_unspent_scan_is_bounded_and_continues_empty) {
    Fixture f(1100, true);
    const Router app = f.MakeRouter();
    const std::string path =
        "/explorer/assets/" + HexFill(9) + "/outputs?view=unspent";
    const auto first =
        DecodeProto<proto::LotusAssetOutputsResponse>(Get(app, path));
    BOOST_CHECK_EQUAL(first.items_size(), 0);
    BOOST_CHECK(!first.exhausted());
    const auto next = DecodeProto<proto::LotusAssetOutputsResponse>(
        Get(app, path + "&cursor=" + first.next_cursor()));
    BOOST_CHECK_EQUAL(next.items_size(), 0);
    BOOST_CHECK(next.exhausted());
    const auto asset = DecodeProto<proto::LotusAssetResponse>(
        Get(app, "/explorer/assets/" + HexFill(9)));
    BOOST_CHECK_EQUAL(asset.asset().output_count(), 1100u);
}

BOOST_AUTO_TEST_CASE(
    observation_only_idle_boundary_rejects_inflight_success_and_absence) {
    for (const uint8_t id : {4, 99}) {
        Fixture f;
        auto calls = std::make_shared<int>(0);
        f.state->node_anchor = [calls] {
            return Stamp((*calls)++ >= 2 ? 4 : 2, 1, kAnchor);
        };
        const HttpResponse result = Get(
            f.MakeRouter(), "/explorer/transactions/by-id/" + HexFill(id));
        BOOST_CHECK_EQUAL(result.status, 503);
        BOOST_CHECK(!DecodeProto<proto::LotusError>(result).has_snapshot());
    }
}

BOOST_AUTO_TEST_CASE(status_fields_and_snapshot_token_layout) {
    Fixture f;
    const Router app = f.MakeRouter();
    const auto st =
        DecodeProto<proto::LotusStatusResponse>(Get(app, "/status"));
    BOOST_CHECK(st.ready());
    BOOST_CHECK_EQUAL(st.reason(), "ready");
    BOOST_CHECK_EQUAL(st.indexed_anchor().block_id(), BytesFill(2));
    BOOST_CHECK_EQUAL(st.indexed_anchor().height(), 0u);
    BOOST_CHECK_EQUAL(st.authoritative_anchor().block_id(), BytesFill(2));
    BOOST_CHECK_EQUAL(st.service_epoch(), std::string(16, '\x06'));
    BOOST_REQUIRE(st.has_generation());
    BOOST_CHECK_EQUAL(st.generation(), 1u);
    BOOST_CHECK_EQUAL(st.binding().chain_id(), BytesFill(1));
    BOOST_CHECK_EQUAL(st.binding().genesis(), BytesFill(2));
    BOOST_CHECK_EQUAL(st.binding().profile_id(), BytesFill(3));
    BOOST_CHECK(st.capabilities().blocks());
    BOOST_CHECK(!st.capabilities().accepted_pool());
    BOOST_CHECK_EQUAL(st.limits().request_bytes(), 32768u);
    BOOST_CHECK_EQUAL(st.limits().response_bytes(), 262144u);

    // Without a finality source the capability is off.
    BOOST_CHECK(!st.capabilities().finality());

    // Version, epoch, generation BE, chain, genesis, profile, tip, height BE,
    // then whether a block is finalized and through which height BE.
    const std::string common = "06060606060606060606060606060606"
                               "0000000000000001" +
                               HexFill(1) + HexFill(2) + HexFill(3) +
                               HexFill(2) + "0000000000000000";
    const std::string token =
        DecodeProto<proto::LotusBlocksResponse>(Get(app, "/explorer/blocks"))
            .snapshot_token();
    BOOST_CHECK_EQUAL(token, "02" + common + "000000000000000000");
    // A token of the earlier layout is stale, not malformed.
    const HttpResponse earlier_pin =
        Get(app, "/explorer/blocks?snapshot_token=01" + common);
    BOOST_CHECK_EQUAL(earlier_pin.status, 409);
    BOOST_CHECK_EQUAL(Code(earlier_pin), "stale_snapshot");
    // No finalized block, yet a height: malformed.
    BOOST_CHECK_EQUAL(Get(app, "/explorer/blocks?snapshot_token=02" + common +
                                   "000000000000000001")
                          .status,
                      400);

    // Unknown authority and missing service.
    f.state->node_anchor = nullptr;
    const auto unknown =
        DecodeProto<proto::LotusStatusResponse>(Get(app, "/status"));
    BOOST_CHECK_EQUAL(unknown.reason(), "authority_unknown");
    BOOST_CHECK(!unknown.has_generation());
    *f.open = false;
    const HttpResponse closed = Get(app, "/status");
    BOOST_CHECK_EQUAL(closed.status, 503);
    const auto closed_err = DecodeProto<proto::LotusError>(closed);
    BOOST_CHECK_EQUAL(closed_err.code(), "index_unavailable");
    BOOST_CHECK(!closed_err.has_snapshot());
    BOOST_CHECK(!closed_err.has_coverage());
}

std::string BlockFinality(const HttpResponse &r) {
    return DecodeProto<proto::LotusBlockResponse>(r).block().finality();
}

std::string TxFinality(const HttpResponse &r) {
    return DecodeProto<proto::LotusTxResponse>(r).tx().finality();
}

BOOST_AUTO_TEST_CASE(confirmations_alone_do_not_finalize) {
    Fixture f;
    const CommittedBlock child =
        TestBlock(kAnchor, 10, 20, {TestOutput(8, false)}, {});
    f.state->db->db.Connect(child);
    f.state->node_anchor = FixedAnchor(Stamp(4, 2, child.anchor));
    const Router app = f.MakeRouter();

    const auto genesis = DecodeProto<proto::LotusBlockResponse>(
        Get(app, "/explorer/blocks/by-height/0"));
    BOOST_CHECK_EQUAL(genesis.block().summary().confirmations(), 2u);
    BOOST_CHECK_EQUAL(genesis.block().finality(), "unknown");
    const auto tx = DecodeProto<proto::LotusTxResponse>(
        Get(app, "/explorer/transactions/by-id/" + HexFill(4)));
    BOOST_CHECK_EQUAL(tx.tx().summary().confirmations(), 2u);
    BOOST_CHECK_EQUAL(tx.tx().finality(), "unknown");
}

BOOST_AUTO_TEST_CASE(finality_is_bounded_by_the_same_confirmed_chain) {
    Fixture f;
    const CommittedBlock child =
        TestBlock(kAnchor, 10, 20, {TestOutput(8, false)}, {});
    const CommittedBlock tip =
        TestBlock(child.anchor, 11, 22, {TestOutput(8, false)}, {});
    f.state->db->db.Connect(child);
    f.state->db->db.Connect(tip);
    f.state->node_anchor = FixedAnchor(Stamp(6, 3, tip.anchor));
    const Router app = f.MakeRouter();

    ChainFinality observation{tip.anchor, 1};
    f.state->node.chain_finality = [&] {
        return std::optional<ChainFinality>(observation);
    };
    BOOST_CHECK(DecodeProto<proto::LotusStatusResponse>(Get(app, "/status"))
                    .capabilities()
                    .finality());
    // Blocks 0 and 1 are finalized, the tip (height 2) is not.
    BOOST_CHECK_EQUAL(BlockFinality(Get(app, "/explorer/blocks/by-height/0")),
                      "finalized");
    BOOST_CHECK_EQUAL(BlockFinality(Get(app, "/explorer/blocks/" + HexFill(10))),
                      "finalized");
    BOOST_CHECK_EQUAL(BlockFinality(Get(app, "/explorer/blocks/" + HexFill(11))),
                      "unknown");
    const std::string tx_path = "/explorer/transactions/by-id/" + HexFill(20);
    BOOST_CHECK_EQUAL(TxFinality(Get(app, tx_path)), "finalized");
    BOOST_CHECK_EQUAL(
        TxFinality(Get(app, "/explorer/transactions/by-hash/" + HexFill(21))),
        "finalized");
    BOOST_CHECK_EQUAL(
        TxFinality(Get(app, "/explorer/transactions/by-id/" + HexFill(22))),
        "unknown");

    // The node's view is of another tip, claims a boundary above the tip, or
    // has finalized nothing: nothing is reported final.
    observation.tip.block_id = B32(99);
    BOOST_CHECK_EQUAL(TxFinality(Get(app, tx_path)), "unknown");
    observation = {tip.anchor, tip.anchor.height + 1};
    BOOST_CHECK_EQUAL(TxFinality(Get(app, tx_path)), "unknown");
    observation = {tip.anchor, std::nullopt};
    BOOST_CHECK_EQUAL(TxFinality(Get(app, tx_path)), "unknown");

    // The boundary moves while the response is built: the caller retries.
    int observations = 0;
    f.state->node.chain_finality = [&] {
        return std::optional<ChainFinality>(ChainFinality{
            tip.anchor,
            observations++ == 0 ? std::optional<uint64_t>(1) : std::nullopt});
    };
    BOOST_CHECK_EQUAL(Get(app, tx_path).status, 503);
}

BOOST_AUTO_TEST_CASE(a_finality_change_on_the_same_tip_invalidates_pins) {
    Fixture f;
    const CommittedBlock child =
        TestBlock(kAnchor, 10, 20, {TestOutput(8, false)}, {});
    f.state->db->db.Connect(child);
    f.state->node_anchor = FixedAnchor(Stamp(4, 2, child.anchor));
    ChainFinality observation{child.anchor, std::nullopt};
    f.state->node.chain_finality = [&] {
        return std::optional<ChainFinality>(observation);
    };
    const Router app = f.MakeRouter();
    const std::string detail_path = "/explorer/blocks/by-height/0";

    const auto before = DecodeProto<proto::LotusBlocksResponse>(
        Get(app, "/explorer/blocks?page_size=1"));
    const std::string old_token = before.snapshot_token();
    const std::string cursor = before.next_cursor();
    BOOST_REQUIRE(!cursor.empty());
    const HttpResponse pinned_before =
        Get(app, detail_path + "?snapshot_token=" + old_token);
    BOOST_REQUIRE_EQUAL(pinned_before.status, 200);
    BOOST_CHECK_EQUAL(BlockFinality(pinned_before), "unknown");

    observation.finalized_height = 0;
    const HttpResponse stale_detail =
        Get(app, detail_path + "?snapshot_token=" + old_token);
    BOOST_CHECK_EQUAL(stale_detail.status, 409);
    BOOST_CHECK_EQUAL(Code(stale_detail), "stale_snapshot");
    const HttpResponse stale_page =
        Get(app, "/explorer/blocks?cursor=" + cursor);
    BOOST_CHECK_EQUAL(stale_page.status, 409);
    BOOST_CHECK_EQUAL(Code(stale_page), "stale_cursor");

    const auto current =
        DecodeProto<proto::LotusBlockResponse>(Get(app, detail_path));
    const std::string new_token = current.snapshot_token();
    BOOST_CHECK_NE(new_token, old_token);
    BOOST_CHECK_EQUAL(current.block().finality(), "finalized");
    const HttpResponse current_pin =
        Get(app, detail_path + "?snapshot_token=" + new_token);
    BOOST_REQUIRE_EQUAL(current_pin.status, 200);
    BOOST_CHECK_EQUAL(BlockFinality(current_pin), "finalized");

    observation.finalized_height.reset();
    const HttpResponse cleared =
        Get(app, detail_path + "?snapshot_token=" + new_token);
    BOOST_CHECK_EQUAL(cleared.status, 409);
    BOOST_CHECK_EQUAL(Code(cleared), "stale_snapshot");
    BOOST_CHECK_EQUAL(BlockFinality(Get(app, detail_path)), "unknown");
}

BOOST_AUTO_TEST_CASE(cursor_tampering_and_list_pages) {
    Fixture f(3);
    const Router app = f.MakeRouter();
    const auto blocks =
        DecodeProto<proto::LotusBlocksResponse>(Get(app, "/explorer/blocks"));
    BOOST_CHECK(blocks.exhausted());
    BOOST_REQUIRE_EQUAL(blocks.items_size(), 1);
    BOOST_CHECK_EQUAL(blocks.items(0).confirmations(), 1u);

    const auto none = DecodeProto<proto::LotusBlocksResponse>(
        Get(app, "/explorer/blocks?before_height=0"));
    BOOST_CHECK_EQUAL(none.items_size(), 0);
    BOOST_CHECK(none.exhausted());

    const std::string path =
        "/explorer/assets/" + HexFill(9) + "/outputs?view=history&page_size=1";
    const auto first =
        DecodeProto<proto::LotusAssetOutputsResponse>(Get(app, path));
    const std::string cursor = first.next_cursor();
    const std::optional<Bytes> json = http::detail::HexDecode(cursor);
    BOOST_REQUIRE(json);
    const std::string text(json->begin(), json->end());
    BOOST_CHECK(text.starts_with("{\"version\":1,\"token\":\""));
    BOOST_CHECK(text.find(",\"route\":\"/explorer/assets/" + HexFill(9) +
                          "/outputs\",\"params\":{\"page_size\":\"1\","
                          "\"view\":\"history\"},\"filter_digest\":\"") !=
                std::string::npos);
    const std::string base =
        "/explorer/assets/" + HexFill(9) + "/outputs?cursor=";
    const auto second =
        DecodeProto<proto::LotusAssetOutputsResponse>(Get(app, base + cursor));
    BOOST_REQUIRE_EQUAL(second.items_size(), 1);
    BOOST_CHECK_EQUAL(second.items(0).out_idx(), 1u);

    std::string edited = text;
    edited.replace(edited.find("\"page_size\":\"1\""), 15,
                   "\"page_size\":\"2\"");
    BOOST_CHECK_EQUAL(Code(Get(app, base + http::detail::Hex(edited))),
                      "invalid_cursor");
    BOOST_CHECK_EQUAL(Code(Get(app, base + "zz")), "invalid_cursor");
    BOOST_CHECK_EQUAL(
        Code(Get(app, "/explorer/blocks/" + HexFill(2) + "?cursor=" + cursor)),
        "invalid_request");
}

BOOST_AUTO_TEST_SUITE_END()
