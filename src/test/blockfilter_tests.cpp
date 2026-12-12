// Copyright (c) 2018-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blockfilter.h>

#include <core_io.h>
#include <consensus/merkle.h>
#include <primitives/v2_outputs.h>
#include <serialize.h>
#include <streams.h>
#include <util/strencodings.h>

#include <test/data/blockfilters.json.h>
#include <test/util/setup_common.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <cstdlib>
#include <fstream>

// The fixture blocks' hashes, which key their filters, are regtest's.
struct BlockFilterTestingSetup : public BasicTestingSetup {
    BlockFilterTestingSetup() : BasicTestingSetup(ChainType::REGTEST) {}
};

BOOST_FIXTURE_TEST_SUITE(blockfilter_tests, BlockFilterTestingSetup)

BOOST_AUTO_TEST_CASE(gcsfilter_test) {
    GCSFilter::ElementSet included_elements, excluded_elements;
    for (int i = 0; i < 100; ++i) {
        GCSFilter::Element element1(32);
        element1[0] = i;
        included_elements.insert(std::move(element1));

        GCSFilter::Element element2(32);
        element2[1] = i;
        excluded_elements.insert(std::move(element2));
    }

    GCSFilter filter({0, 0, 10, 1 << 10}, included_elements);
    for (const auto &element : included_elements) {
        BOOST_CHECK(filter.Match(element));

        auto insertion = excluded_elements.insert(element);
        BOOST_CHECK(filter.MatchAny(excluded_elements));
        excluded_elements.erase(insertion.first);
    }
}

BOOST_AUTO_TEST_CASE(gcsfilter_default_constructor) {
    GCSFilter filter;
    BOOST_CHECK_EQUAL(filter.GetN(), 0U);
    BOOST_CHECK_EQUAL(filter.GetEncoded().size(), 1U);

    const GCSFilter::Params &params = filter.GetParams();
    BOOST_CHECK_EQUAL(params.m_siphash_k0, 0U);
    BOOST_CHECK_EQUAL(params.m_siphash_k1, 0U);
    BOOST_CHECK_EQUAL(params.m_P, 0);
    BOOST_CHECK_EQUAL(params.m_M, 1U);
}

BOOST_AUTO_TEST_CASE(blockfilter_basic_test) {
    CScript included_scripts[5], excluded_scripts[4];

    // First two are outputs on a single transaction.
    included_scripts[0] << std::vector<uint8_t>(0, 65) << OP_CHECKSIG;
    included_scripts[1] << OP_DUP << OP_HASH160 << std::vector<uint8_t>(1, 20)
                        << OP_EQUALVERIFY << OP_CHECKSIG;

    // Third is an output on in a second transaction.
    included_scripts[2] << OP_1 << std::vector<uint8_t>(2, 33) << OP_1
                        << OP_CHECKMULTISIG;

    // Last two are spent by a single transaction.
    included_scripts[3] << OP_0 << std::vector<uint8_t>(3, 32);
    included_scripts[4] << OP_4 << OP_ADD << OP_8 << OP_EQUAL;

    // OP_RETURN output is an output on the second transaction.
    excluded_scripts[0] << OP_RETURN << std::vector<uint8_t>(4, 40);

    // This script is not related to the block at all.
    excluded_scripts[1] << std::vector<uint8_t>(5, 33) << OP_CHECKSIG;

    // OP_RETURN is non-standard since it's not followed by a data push, but is
    // still excluded from filter.
    excluded_scripts[2] << OP_RETURN << OP_4 << OP_ADD << OP_8 << OP_EQUAL;

    CMutableTransaction tx_1;
    tx_1.nVersion = 2; // Legacy script-vector fixture.
    tx_1.vout.emplace_back(100 * SATOSHI, included_scripts[0]);
    tx_1.vout.emplace_back(200 * SATOSHI, included_scripts[1]);
    tx_1.vout.emplace_back(0 * SATOSHI, excluded_scripts[0]);

    CMutableTransaction tx_2;
    tx_2.nVersion = 2;
    tx_2.vout.emplace_back(300 * SATOSHI, included_scripts[2]);
    tx_2.vout.emplace_back(0 * SATOSHI, excluded_scripts[2]);
    // Script is empty
    tx_2.vout.emplace_back(400 * SATOSHI, excluded_scripts[3]);

    CBlock block;
    block.vtx.push_back(MakeTransactionRef(tx_1));
    block.vtx.push_back(MakeTransactionRef(tx_2));

    CBlockUndo block_undo;
    block_undo.vtxundo.emplace_back();
    block_undo.vtxundo.back().vprevout.emplace_back(
        CTxOut(500 * SATOSHI, included_scripts[3]), 1000, true);
    block_undo.vtxundo.back().vprevout.emplace_back(
        CTxOut(600 * SATOSHI, included_scripts[4]), 10000, false);
    block_undo.vtxundo.back().vprevout.emplace_back(
        CTxOut(700 * SATOSHI, excluded_scripts[3]), 100000, false);

    BlockFilter block_filter(BlockFilterType::BASIC, block, block_undo);
    const GCSFilter &filter = block_filter.GetFilter();

    for (const CScript &script : included_scripts) {
        BOOST_CHECK(
            filter.Match(GCSFilter::Element(script.begin(), script.end())));
    }
    for (const CScript &script : excluded_scripts) {
        BOOST_CHECK(
            !filter.Match(GCSFilter::Element(script.begin(), script.end())));
    }

    // Test serialization/unserialization.
    BlockFilter block_filter2;

    DataStream stream{};
    stream << block_filter;
    stream >> block_filter2;

    BOOST_CHECK(block_filter.GetFilterType() == block_filter2.GetFilterType());
    BOOST_CHECK(block_filter.GetBlockHash() == block_filter2.GetBlockHash());
    BOOST_CHECK(block_filter.GetEncodedFilter() ==
                block_filter2.GetEncodedFilter());

    BlockFilter default_ctor_block_filter_1;
    BlockFilter default_ctor_block_filter_2;
    BOOST_CHECK(default_ctor_block_filter_1.GetFilterType() ==
                default_ctor_block_filter_2.GetFilterType());
    BOOST_CHECK(default_ctor_block_filter_1.GetBlockHash() ==
                default_ctor_block_filter_2.GetBlockHash());
    BOOST_CHECK(default_ctor_block_filter_1.GetEncodedFilter() ==
                default_ctor_block_filter_2.GetEncodedFilter());
}

BOOST_AUTO_TEST_CASE(native_output_filter_is_stable_across_wire_roundtrip) {
    CMutableTransaction transaction;
    transaction.nVersion = 7;
    transaction.nV2Lock = 0;
    CTxIn input(COutPoint(TxId(uint256{1}), 7));
    input.nFlags = 2;
    input.fHasCoinbaseData = true;
    input.vCoinbaseData = {1, 2};
    transaction.vin.push_back(std::move(input));
    transaction.vout.push_back(V0LeafOutput(100 * SATOSHI, CScript() << OP_TRUE));
    CBlock block;
    block.nHeaderVersion = 2;
    block.nHeight = 7;
    block.nBits = 0x207fffff;
    block.hashPrevBlock = BlockHash{uint256{1}};
    block.vtx.push_back(MakeTransactionRef(std::move(transaction)));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    block.SetSize(::GetSerializeSize(block));
    const BlockFilter before(BlockFilterType::BASIC, block, {});
    DataStream wire;
    wire << block;
    const std::string serialized = wire.str();
    CBlock decoded;
    wire >> decoded;
    BOOST_REQUIRE(wire.empty());
    BOOST_REQUIRE(block.GetHash() == decoded.GetHash());
    BOOST_REQUIRE(block.vtx[0]->GetId() == decoded.vtx[0]->GetId());
    // Immutable V7 construction now stores the canonical output script, just
    // as wire decoding does. The representation must already match here.
    const CScript &canonical_script = block.vtx[0]->vout[0].scriptPubKey;
    BOOST_REQUIRE(!canonical_script.empty());
    BOOST_CHECK(canonical_script == decoded.vtx[0]->vout[0].scriptPubKey);
    DataStream reserialized;
    reserialized << decoded;
    BOOST_CHECK(reserialized.str() == serialized);
    const BlockFilter after(BlockFilterType::BASIC, decoded, {});
    const GCSFilter::Element element(canonical_script.begin(),
                                     canonical_script.end());
    BOOST_CHECK_EQUAL(before.GetFilter().GetN(), 1U);
    BOOST_CHECK(before.GetFilter().Match(element));
    BOOST_CHECK(after.GetFilter().Match(element));
    BOOST_CHECK(before.GetEncodedFilter() == after.GetEncodedFilter());
    BOOST_CHECK(before.GetHash() == after.GetHash());
}

BOOST_AUTO_TEST_CASE(blockfilters_json_test) {
    UniValue json;
    if (!json.read(json_tests::blockfilters) || !json.isArray()) {
        BOOST_ERROR("Parse error.");
        return;
    }

    const UniValue &tests = json.get_array();
    // LOTUS_BLOCKFILTER_VECTORS_OUT=<path> writes the vectors computed here
    // to that path instead of comparing them: for use after a change to
    // what a block id commits to.
    const char *out_path = std::getenv("LOTUS_BLOCKFILTER_VECTORS_OUT");
    UniValue regenerated(UniValue::VARR);
    for (size_t i = 0; i < tests.size(); i++) {
        const UniValue &test = tests[i];
        std::string strTest = test.write();

        if (test.size() == 1) {
            regenerated.push_back(test);
            continue;
        } else if (test.size() < 7) {
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }

        size_t pos = 0;
        /*int block_height =*/test[pos++].getInt<int>();
        BOOST_CHECK(BlockHash::FromHex(test[pos++].get_str()));

        CBlock block;
        BOOST_REQUIRE(DecodeHexBlk(block, test[pos++].get_str()));

        CBlockUndo block_undo;
        block_undo.vtxundo.emplace_back();
        CTxUndo &tx_undo = block_undo.vtxundo.back();
        const UniValue &prev_scripts = test[pos++].get_array();
        for (size_t ii = 0; ii < prev_scripts.size(); ii++) {
            std::vector<uint8_t> raw_script =
                ParseHex(prev_scripts[ii].get_str());
            CTxOut txout(0 * SATOSHI,
                         CScript(raw_script.begin(), raw_script.end()));
            tx_undo.vprevout.emplace_back(txout, 0, false);
        }

        uint256 prev_filter_header_basic{
            *Assert(uint256::FromHex(test[pos++].get_str()))};
        std::vector<uint8_t> filter_basic = ParseHex(test[pos++].get_str());
        uint256 filter_header_basic{
            *Assert(uint256::FromHex(test[pos++].get_str()))};

        BlockFilter computed_filter_basic(BlockFilterType::BASIC, block,
                                          block_undo);
        if (out_path) {
            UniValue row(UniValue::VARR);
            row.push_back(test[0]);
            row.push_back(block.GetHash().GetHex());
            row.push_back(test[2]);
            row.push_back(test[3]);
            row.push_back(test[4]);
            row.push_back(HexStr(computed_filter_basic.GetFilter().GetEncoded()));
            row.push_back(computed_filter_basic
                              .ComputeHeader(prev_filter_header_basic)
                              .GetHex());
            for (size_t k = 7; k < test.size(); ++k) {
                row.push_back(test[k]);
            }
            regenerated.push_back(row);
            continue;
        }
        BOOST_CHECK(computed_filter_basic.GetFilter().GetEncoded() ==
                    filter_basic);

        uint256 computed_header_basic =
            computed_filter_basic.ComputeHeader(prev_filter_header_basic);
        BOOST_CHECK(computed_header_basic == filter_header_basic);
    }
    if (out_path) {
        std::ofstream file(out_path);
        file << "[\n";
        for (size_t i = 0; i < regenerated.size(); ++i) {
            file << regenerated[i].write()
                 << (i + 1 < regenerated.size() ? ",\n" : "\n");
        }
        file << "]\n";
        BOOST_REQUIRE(file.good());
    }
}

BOOST_AUTO_TEST_CASE(blockfilter_type_names) {
    BOOST_CHECK_EQUAL(BlockFilterTypeName(BlockFilterType::BASIC), "basic");
    BOOST_CHECK_EQUAL(BlockFilterTypeName(static_cast<BlockFilterType>(255)),
                      "");

    BlockFilterType filter_type;
    BOOST_CHECK(BlockFilterTypeByName("basic", filter_type));
    BOOST_CHECK_EQUAL(filter_type, BlockFilterType::BASIC);

    BOOST_CHECK(!BlockFilterTypeByName("unknown", filter_type));
}

BOOST_AUTO_TEST_SUITE_END()
