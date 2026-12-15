// Copyright (c) 2020-2021 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dnsseeds.h>

#include <util/chaintype.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(dnsseeds_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(public_first_peers) {
    // Mainnet and the testnet each name their public node; regtest names
    // nobody.
    const auto mainnet = CreateChainParams(*m_node.args, ChainType::MAIN);
    BOOST_CHECK(GetRandomizedDNSSeeds(*mainnet) ==
                std::vector<std::string>{{"mainnet.lotus.net"}});
    const auto testnet = CreateChainParams(*m_node.args, ChainType::TESTNET);
    BOOST_CHECK(GetRandomizedDNSSeeds(*testnet) ==
                std::vector<std::string>{{"testnet.lotus.net"}});
    const auto regtest = CreateChainParams(*m_node.args, ChainType::REGTEST);
    BOOST_CHECK(GetRandomizedDNSSeeds(*regtest).empty());
}

BOOST_AUTO_TEST_CASE(override_dns_seed) {
    const auto params = CreateChainParams(*m_node.args, ChainType::MAIN);
    BOOST_CHECK(GetRandomizedDNSSeeds(*params) ==
                std::vector<std::string>{{"mainnet.lotus.net"}});

    // Overriding should only return that DNS seed
    gArgs.ForceSetArg("-overridednsseed", "localhost");
    BOOST_CHECK(GetRandomizedDNSSeeds(*params) ==
                std::vector<std::string>{{"localhost"}});
    gArgs.ClearForcedArg("-overridednsseed");
}

BOOST_AUTO_TEST_SUITE_END()
