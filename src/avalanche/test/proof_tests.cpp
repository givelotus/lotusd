// Copyright (c) 2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <avalanche/proof.h>

#include <avalanche/proofbuilder.h>
#include <avalanche/test/util.h>
#include <avalanche/validation.h>
#include <coins.h>
#include <lotus_v2/address.h>
#include <lotus_v2/output.h>
#include <script/standard.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>

#include <test/util/random.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>

using namespace avalanche;

BOOST_FIXTURE_TEST_SUITE(proof_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(proof_random) {
    Chainstate &active_chainstate = Assert(m_node.chainman)->ActiveChainstate();
    const uint32_t maxScore = Proof::amountToScore(MAX_MONEY);

    for (int i = 0; i < 1000; i++) {
        // The randrage upper bound is exclusive, so we add 1 to include the
        // maximum score.
        const uint32_t score = m_rng.randrange(maxScore + 1);
        auto p = buildRandomProof(active_chainstate, score);
        BOOST_CHECK_EQUAL(p->getScore(), score);

        ProofValidationResult expected_state =
            hasDustStake(p) ? ProofValidationResult::DUST_THRESHOLD
                            : ProofValidationResult::NONE;

        ProofValidationState state;
        const bool ret = p->verify(PROOF_DUST_THRESHOLD, state);
        BOOST_CHECK_EQUAL(ret,
                          state.GetResult() == ProofValidationResult::NONE);
        BOOST_CHECK(state.GetResult() == expected_state);
    }
}

BOOST_AUTO_TEST_CASE(proofbuilder) {
    // Master key.
    auto key = CKey::MakeCompressedKey();
    const CPubKey master = key.GetPubKey();

    const uint64_t sequence = m_rng.randbits(64);
    const int64_t expiration = m_rng.randbits(64);

    ProofBuilder pb(sequence, expiration, key, UNSPENDABLE_ECREG_PAYOUT_SCRIPT);

    for (int i = 0; i < 3; i++) {
        key.MakeNewKey(true);
        BOOST_CHECK(pb.addUTXO(COutPoint(TxId(GetRandHash()), m_rng.rand32()),
                               int64_t(m_rng.rand32()) * COIN / 100,
                               m_rng.rand32(), m_rng.randbool(), key));
    }

    ProofRef p = pb.build();

    ProofValidationState state;
    BOOST_CHECK(p->verify(PROOF_DUST_THRESHOLD, state));

    BOOST_CHECK_EQUAL(p->getSequence(), sequence);
    BOOST_CHECK_EQUAL(p->getExpirationTime(), expiration);
    BOOST_CHECK(p->getMaster() == master);

    BOOST_CHECK(state.GetResult() == ProofValidationResult::NONE);
}

struct TestVector {
    std::string name;
    std::string hex;
    ProofId proofid;
    uint32_t score;
    ProofValidationResult result;
};

BOOST_AUTO_TEST_CASE(deserialization) {
    // Proof master key:
    // privkey L4J6gEE4wL9ji2EQbzS5dPMTTsw8LRvcMst1Utij4e3X5ccUSdqW
    const std::vector<TestVector> testCases{
        // Using P2PK payout to
        // 023beefdde700a6bc02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3
        {"No utxo staked",
         "96527eae083f1f24625f049d9e54bb9a21023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde3002321023beefdde700a6bc02036335b4df141"
         "c8bc67bb05a971f5ac2745fd683797dde3ac0014a5ef26f76eb8566c785f15a8aa1bc"
         "0f1d247845308b1f73a5999c251c685e0b0f7da55d808379d44a7a2fd53afbf095862"
         "8521dd1ec84585e85d29f218242a",
         ProofId::fromHex("ac1842c3f11bfc9416346d7c305ea7ada23d6a69d48c777e5460"
                          "85e64ecbd00c"),
         0, ProofValidationResult::NO_STAKE},
        {"1 utxo staked",
         "a6d66db9fe9378fdd37a0ad2c01c2acd21023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30145a4d07798547464daa53acefb7c97c0c415"
         "ed8e81e549ff56a0ef6f847fcc9ca855b36200fe38dce5060000e707d7274104fb662"
         "6e21dbd1cc9feeecdefc9213fdce2b51ac4bb44e1f8dc6f14c2052f5dd7bfaeb2267a"
         "97ca2bec6e0dd4acf50a66204bde1ebb5d6c551684cff2f939920f7fbb2efd860d6d5"
         "926bf425eb47b78bf6979cdcd67eb705e2c9a4d45a0930ba25463178a3fb99cb28c8b"
         "77d8fcf68c54ebfadf08b9a446c251a0088301c50d532321023beefdde700a6bc0203"
         "6335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac00c317adf8aa97743121d4"
         "af62b097222a9425d8fe266b4c062ab494da0c2be5011bfdc056b168d4acc958128ac"
         "d6cd13c9cc80b120958ac713755bed0e8f35272",
         ProofId::fromHex("8d9ddee0fd076fe6383ecdcc616ec566b11a5c00e4b7622c2617"
                          "76a5fe4510f4"),
         3792, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"2 utxo staked",
         "872379ab64f55b4166ca0e79639999ec21023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde302fabf3ad5b875840e7813a66d5ea8a1288a49"
         "b6222b59fcbe6249f94e5927f9f4b884b0b040a534b3ba040000d045d5d021036830e"
         "697b0ee89866da798a8945bd85b352545ec1bcace7e04909ea54c134f16d5fe4e972b"
         "7acd29ebfc2b7b11c26974b84e5f21a45bbe8372472f59e5dfdea7e9e5857c6aebe5d"
         "bc5e646dfbf4e7cee380afaddb15d06153bf1755b9ef00a616d4c8c3c3a662b5eddc1"
         "926564a488e3e68e334291078001480f7fa5144ef3a606a41e85c0218dd377090000e"
         "41099912102ebfcea8e1864c1273c41e0d7c1e9097be5c491bbbf5fe31161d8e5589b"
         "9d6b5b12f3b963c7fc7614d56d83af907e5cb18ac2f4c3e70a8c4253995f6bc002ec5"
         "e350491c965cba4dbc11c210979217f1ac3ece7a748f5b2fcf5cced40a5d4c40e2321"
         "023beefdde700a6bc02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac0"
         "048f41163f313b534f6f55279b999596c156d27fd63d70f405143793643e77c0cfc43"
         "f1ad7b26ff87d81f5537b1ca056ef9fa583a510dcb7709c50cc27ee4a34d",
         ProofId::fromHex("fb422f2dc76e8a3da00bf7cd729ead04f696806dfdeb73f55f68"
                          "91548c847eee"),
         7805, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"3 utxo staked",
         "525e2aa04af0e2457c66ac9e7f66257f21023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde3039ce8d3b77938e49ce3bc9824e90b72c65542"
         "2fb502f137e03a4499e5223d10096fe541eb80316ce3c80800000285f59341044fd7e"
         "95de7c7bb30e7f60434a3e1a414a9e5d9c383c7b27396b1b84355a32e2996ecb98dc2"
         "0143089932fa1b905a60fc3cfefeea193c91d1405f7c03de494fa4de065c067d64606"
         "0e9270281c316d5c4c01d7e43d009151a72bf647794ce1727cbefaeb19719f916cd4d"
         "d176c376a4da72431b61736d4a3e01c25ba057eac0af8f2988b78d1b75e02281fac56"
         "2357a06353bf7f214c883e65add05b3a616300cb99cc963c0f4ded8c00e0000b03aab"
         "f82103172b4f1890594508ab1e0cc5e9728b8a249660da4df724762a8fd888e8ece1b"
         "d6fe923ed17ad0fd77a90d31e3877de1a8cdb4e95bcf2cdd6fb9768f86789f253b432"
         "f3b5058b2d1892e90882529055fdedf8ae5d3280b2404a65321cf7f7229202db300ff"
         "2897e33259a81dfc4bf296c3a156dc8dbfa074c602dd2250cc531b346fc28bb80ddf2"
         "9ddc020000a713a5bb21035615635d449988a4eea03fd317e44481bde2e34a2489f3f"
         "b24f0b0ea1cbfc4030bec095a8d3e9c2a233778535dc1fcc07755149b23ea8c17931a"
         "37e9377eaa2f45bafb8d0bb9ba1700aab88fd6a53ea3e83d95ad2d84e7abe828f5570"
         "91b185e2321023beefdde700a6bc02036335b4df141c8bc67bb05a971f5ac2745fd68"
         "3797dde3ac0020c3d382282dd0b3fbe92af1c7cbe910ae4f0589c1514b60358d172ee"
         "25ca370b5411b526fe99f22f945915f1b673c1e3aae17ce1ef1a9277b7001a6443bde"
         "13",
         ProofId::fromHex("9b9d465d365a130c489f90e02260466d5096355d6b98ae104ec2"
                          "eb2c13c1ec9d"),
         14513, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"4 utxo staked",
         "eef33172651f752ac255c85a4e13749921023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde304295de5ebf9fbbbb65fc1d9a71587c5284cff"
         "b2e834addefe090b8200435668c8f02c0b0100689a117e0e000007d801582102a682d"
         "9d12d53b0eb37a3af2838510f079041905a75f82b6a3fb5558728d781fbf868d1d968"
         "27b273f5a79f84ebe23add967a98f472fb80323439d0a65d546fc3745806f6d7f3381"
         "24a7a2573864e97a26246644a7d7b05d97943dfcdb4b694df631e6dc5f87e28c1fe3e"
         "5ba021f38c471638769041db81ffcf8c9887d078419f97fe2a2c408fee822c0600001"
         "689b9cd2102e38d0adddcd7c88e3c87b8babcae10647e2862fb719839fc8890e42aeb"
         "929b85e1a3f14e2cdc65e2b1396f2dae41b047958cdc7e4d2f6fa051065829e26797c"
         "5b882e45bb9fea32c0b0e0ad90f8ac1e5d8d0b16a9b74d77614b7fd99e56b6091aca3"
         "67f8f7a68d1b654e51dd00733bd191dc9bea2ba750e063b05d962aaf9c4d2088ce4f0"
         "03e73e253040000a5eebe222103a20dd85b66b44b22fdd17a93762194c9bedb442c7f"
         "fd7f08a9f82c42a8c1d9a0443f700cb8a40c8cf7f840b5137b6d019efed961771d095"
         "88b0eb3c5e1672bb95b06ca7e2068e564001aa75b8c37bb6601117c286b6b0c9728d1"
         "e928ab02e3b67e9422b484ef2624ce5de974b5bd616874ec39d03d32ed0bf114759b7"
         "0bf5dcef51534b100515301140f0000950121754104d66dba1569164a134111961133"
         "4bad5e2d398823f1454ceecb9c4266fd3ba4b969ac4d4f6c4b3975d19c2f7dcbbca09"
         "6af5395780a2d3c42505146c095bc861fab15238fb8aa1fb82c7ad28b0ee5d1335348"
         "76dc7887490c7c6e61103b2cd221f1991826a73fecf08e0b5a0a7d357a5431eee032d"
         "14a348c80ca1833d68b3d7b2321023beefdde700a6bc02036335b4df141c8bc67bb05"
         "a971f5ac2745fd683797dde3ac002754f93cf4a180a77927946618793da0f5871cda1"
         "829528066d1df0bd608e9e657eba8af9ee51fed65cf299a12e0d22150a95a8506af95"
         "b52d687ea8cc5ae173",
         ProofId::fromHex("13ce038f88211e8c5139bb6528f373842a2be65e657ce386e391"
                          "74cacd3f5574"),
         22029, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"Properly signed 1 UTXO proof",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce68099f1e258ab"
         "54f960102c8b480e1dd5795422791bb8a7a19e5542fe8b6a76df7fa09a3fd4be62db7"
         "50131f1fbea6f7bb978288f7fe941c39ef625aa80576e19fc43410469ab5a892ffa4b"
         "b104a3d5760dd893a5502512eea4ba32a6d6672767be4959c0f70489b803a47a3abf8"
         "3f30e8d9da978de4027c70ce7e0d3b0ad62eb08edd8f9ac003672ac2f0bcf4a028a32"
         "6434f7b568a0ac765cafd68a3272f5fccdcedfd1731e54042ecdafeb75b4b752dcc40"
         "0fcc418c8c9b7f5c83456d7a8d5a2b92f2d39c8",
         ProofId::fromHex("61c487b245d2043d421d330a5193b819522d4f0bebf1baacb9c2"
                          "736321f0a2c2"),
         222319, ProofValidationResult::NONE},
        {"Duplicated UTXO",
         "c964aa6fde575e4ce8404581c7be874e21023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde302d1e26c2287948bc6ab2b55945c591b8ba3ff"
         "a237f5d9164d30a4f10145a61f788e639b1480731e2aead30500bf8462872102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6806b8111af77"
         "e1076caba7cb76de29abae963b7f6a1879318e8e37ff488d5843b783215fe9561431a"
         "c55ecef78ce214869aac0c271d35bee7fdb0858a7ddffe3b0d1e26c2287948bc6ab2b"
         "55945c591b8ba3ffa237f5d9164d30a4f10145a61f788e639b1480731e2aead30500b"
         "f8462872102449fb5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8"
         "bce6802f5c4b2a2ab7fb315d3b9e0318e4e90faa997f28ea6fb31c3487332718079c1"
         "0131da1acd028a093be651330679bb02bd471053e18a590e373a08c2e60ca15f92321"
         "038439233261789dd340bdc1450172d9c671b72ee8c0b2736ed2a3a250760897fdac0"
         "097c6486290c7dd2df3249ff18402769cdd2a8f4075b1e5e7ecc4e97af9a0b695feca"
         "eceafee036df9385c73be13b0ab51d7358fcb4145f3587ac82b444cf0bf0",
         ProofId::fromHex("706361c6320d9bae8a2a15c7ade994e64414fda84d32f40d09a8"
                          "3094e2ec2582"),
         // The stake amounts sum to about 3.3 * 10^15 atoms, far below
         // MAX_MONEY, so the score isn't saturated.
         1640377,
         ProofValidationResult::DUPLICATE_STAKE},
        {"Properly signed 3 UTXO proof",
         "c964aa6fde575e4ce8404581c7be874e21023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde3030b1e5f35704cb63360aa3d5f444ee35eea4c"
         "154c1af6d4e7595b409ada4b42377764698aaa9da7a9070000000f28db322102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680bff436d745"
         "ad2517f048748d49425db654ad2db24a89cbf91221f3d2e8833cbc63395b0b6f25e54"
         "3bc4c081e57dd7c29e271d0245230077eddfa991e418a9cceac098c86414715db364a"
         "4e32216084c561acdd79e0860b1fdf7497b159cb132304512002dcdf1b4c090000009"
         "f2bc7392102449fb5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8"
         "bce680cbfabd2e54169fa88efc205505dca2bd65baf893eb38dfa2bc5a691569ed660"
         "6873d8abc9b68951f8a76db379fb1244d0a1e005d310774f3dbd7863c5f6b060ce4ed"
         "76e1f19b2c2a0fcc069b4ace4a078cb5cc31e9e19b266d0af41ea8bb0c30c8b47c959"
         "0627dac060000007dfdd89a2102449fb5237efe8f647d32e8b64f06c22d1d40368eac"
         "a2a71ffc6a13ecc8bce6800d930fdf810c20955b67deb1b7db92a1e4f835da7b48495"
         "4ab1c0b982b3821d627a99fc244c9f9556a3b2b2db0098b5c4ef4578de2df3df6b744"
         "249d456987881976a914f8172c51efbf34413a308a030fd4b164c5bfcd8f88ac00023"
         "6845a24f49f7a2607063a840f61cc51175411156a3d9a4b3a20fd7697973cfd55d38b"
         "9ad631a754236cb915641dedb2c8d15162550fec8ecc14491f966268",
         ProofId::fromHex("c26dd8341c37b7bd5b598c52b9b57056ff9c0fcd6fea67a9a5ad"
                          "5ff5539efab2"),
         50, ProofValidationResult::NONE},
        {"Changing sequence affect ProofId but not the stake signature",
         "d87587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce68099f1e258ab"
         "54f960102c8b480e1dd5795422791bb8a7a19e5542fe8b6a76df7fa09a3fd4be62db7"
         "50131f1fbea6f7bb978288f7fe941c39ef625aa80576e19fc43410469ab5a892ffa4b"
         "b104a3d5760dd893a5502512eea4ba32a6d6672767be4959c0f70489b803a47a3abf8"
         "3f30e8d9da978de4027c70ce7e0d3b0ad62eb08edd8f9ac00fe14d7bcb10546f3f9c6"
         "5c712829721597e6ca04a03a007464c03991734215f4462018d99ab3bb754e3ee663f"
         "f6fe48a684c4533d019d5748a04158aa3b42e86",
         ProofId::fromHex("1076d83b6fbe45fbed40c52775723886938089b921905eab3aa5"
                          "9c099bf30815"),
         222319, ProofValidationResult::NONE},
        {"Changing expiration affect ProofId",
         "d97587e6c882615797011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce68099f1e258ab"
         "54f960102c8b480e1dd5795422791bb8a7a19e5542fe8b6a76df7fa09a3fd4be62db7"
         "50131f1fbea6f7bb978288f7fe941c39ef625aa80576e19fc43410469ab5a892ffa4b"
         "b104a3d5760dd893a5502512eea4ba32a6d6672767be4959c0f70489b803a47a3abf8"
         "3f30e8d9da978de4027c70ce7e0d3b0ad62eb08edd8f9ac00ae9c6b1db5ee001c8458"
         "3ba1b74112a9a104c46bdba7d68376b5ae09762a96ec5b373aca48abd45d781c98809"
         "7f77aec592601abf1024ab23786248f4c52a809",
         ProofId::fromHex("50008176e9d3182f9035f6cf44837e31db0d7e1e600c7e67a7af"
                          "65acc7876cac"),
         222319, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"Changing the TxId affect the ProofId",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30179a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce68099f1e258ab"
         "54f960102c8b480e1dd5795422791bb8a7a19e5542fe8b6a76df7fa09a3fd4be62db7"
         "50131f1fbea6f7bb978288f7fe941c39ef625aa80576e19fc43410469ab5a892ffa4b"
         "b104a3d5760dd893a5502512eea4ba32a6d6672767be4959c0f70489b803a47a3abf8"
         "3f30e8d9da978de4027c70ce7e0d3b0ad62eb08edd8f9ac00b917ed4c84c83eccbc74"
         "0713c9c356fcdb3381b9c6becc29bcbbe1b8a868a9cc9d8df86ac364dc4e257cfc578"
         "6b8b80aea9a0db59040d0aa1e529a9de079092f",
         ProofId::fromHex("23f8e806023f8d67c2dca56239f36a819df072f145fce9ff12b1"
                          "4255af8b7262"),
         222319, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"Changing the outpoint index change the ProofId",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91df00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce68099f1e258ab"
         "54f960102c8b480e1dd5795422791bb8a7a19e5542fe8b6a76df7fa09a3fd4be62db7"
         "50131f1fbea6f7bb978288f7fe941c39ef625aa80576e19fc43410469ab5a892ffa4b"
         "b104a3d5760dd893a5502512eea4ba32a6d6672767be4959c0f70489b803a47a3abf8"
         "3f30e8d9da978de4027c70ce7e0d3b0ad62eb08edd8f9ac00a1ffb50db6f7aeaf6371"
         "32c4f6a0e51c15bfb8866b4b018f3ad77b65aa2d0c59a95859afa533cebaf4066b356"
         "246e4dc7444040c7cacbc692e4a19f52e3b0078",
         ProofId::fromHex("b2632c8087034e5cab980bf17b5d008f742049da70962fa10728"
                          "a7c51976f225"),
         222319, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"Changing the amount changes the ProofId",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21814712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce68099f1e258ab"
         "54f960102c8b480e1dd5795422791bb8a7a19e5542fe8b6a76df7fa09a3fd4be62db7"
         "50131f1fbea6f7bb978288f7fe941c39ef625aa80576e19fc43410469ab5a892ffa4b"
         "b104a3d5760dd893a5502512eea4ba32a6d6672767be4959c0f70489b803a47a3abf8"
         "3f30e8d9da978de4027c70ce7e0d3b0ad62eb08edd8f9ac00cfa4596e828997934f4c"
         "6d0a4d35a8640fc39f38af14c4200ca01f69fcbe5ccb8311d350337d4b0bbe77731df"
         "05d7ea5aa81ca33863c1740ec08804e5f68f2d9",
         ProofId::fromHex("70f3db74def9e71e57e88f172474ebbc3b320f8238573cdfa50c"
                          "20f259d8e613"),
         222319, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"Changing the height changes the ProofId",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010028e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce68099f1e258ab"
         "54f960102c8b480e1dd5795422791bb8a7a19e5542fe8b6a76df7fa09a3fd4be62db7"
         "50131f1fbea6f7bb978288f7fe941c39ef625aa80576e19fc43410469ab5a892ffa4b"
         "b104a3d5760dd893a5502512eea4ba32a6d6672767be4959c0f70489b803a47a3abf8"
         "3f30e8d9da978de4027c70ce7e0d3b0ad62eb08edd8f9ac006b671534d187be1715d6"
         "0f162e287c8e9d845b6807b6889968292f7ed5922c16f2c378a4e7ec516a94d965139"
         "80831f54dde99a320e460eceb31a966521c3b2a",
         ProofId::fromHex("0c3754c84dbae467699de1eac76f6282057efb02b12f7864a5d7"
                          "5e515b5241ba"),
         222319, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"Changing the pubkey changes the ProofId",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102459fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce68099f1e258ab"
         "54f960102c8b480e1dd5795422791bb8a7a19e5542fe8b6a76df7fa09a3fd4be62db7"
         "50131f1fbea6f7bb978288f7fe941c39ef625aa80576e19fc43410469ab5a892ffa4b"
         "b104a3d5760dd893a5502512eea4ba32a6d6672767be4959c0f70489b803a47a3abf8"
         "3f30e8d9da978de4027c70ce7e0d3b0ad62eb08edd8f9ac00999fe52bc851b2a222bb"
         "fcd870b85954df9178736ad40cc38b9aca78c69dd920fbd59dde36d83c46a6713f083"
         "736ef5a27ac081082dce48edc5368c01c3c9fb3",
         ProofId::fromHex("3ae09ea36adbb8de01a9c3bd54197090eb25bcb74c05b51ff7d3"
                          "98a4bbaca4cb"),
         222319, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"Changing the signature does NOT change the ProofId",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce68099f1e258ab"
         "54f960102c8b480e1dd5795422791bb8a7a19e5542fe8b6a76df7fa09a3fd4be62db7"
         "50131f1fbea6f7bb978288f7fe941c39ef625aa80576e19fd43410469ab5a892ffa4b"
         "b104a3d5760dd893a5502512eea4ba32a6d6672767be4959c0f70489b803a47a3abf8"
         "3f30e8d9da978de4027c70ce7e0d3b0ad62eb08edd8f9ac00d0324c6d6c77c1927882"
         "6fd7f5aa5fcab15c31000f369e97f4997c54eed324d70ffeab7f69dec8cddb764c11a"
         "979f725c51c83665240bef379d7cda1f4b6a21f",
         ProofId::fromHex("61c487b245d2043d421d330a5193b819522d4f0bebf1baacb9c2"
                          "736321f0a2c2"),
         222319, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"1 utxo staked but zero coins",
         "a6d6852ffa70b172d37a0ad2c01c2acd21023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30145a4d07798547464daa53acefb7c97c0c415"
         "ed8e81e549ff56a0ef6f847fcc9ca855b3620000000000000000e707d7272102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680061c669954"
         "f964a68b43b1b354b65b651f349a3ff310a1dcb862aa285f26fc7f6fd0b9cb766f1e1"
         "f90fc63ce03c956b3dac9a4ac2fff963f643ae1326b08d33c2321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac00161ccfb1cd269a1"
         "be6c73ba87c402949b5058f7c4201fab703f8aabe2c8ed6f5785cdeef38d23f1dcc49"
         "40aec59c6ea68dc57e4b9c54d7861f127fc1846a812c",
         ProofId::fromHex("04b54129c71534c1191bcc747fde010b760c520e97f46b79084e"
                          "203ca9f3c86e"),
         0, ProofValidationResult::DUST_THRESHOLD},
        {"Properly signed 1 UTXO proof, P2PK payout script",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6804534ca1f5e"
         "22670be3df5cbd5957d8dd83d05c8f17eae391f0e7ffdce4fb3defadb7c079473ebec"
         "cf88c1f8ce87c61e451447b89c445967335ffd1aadef429982321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac006bdbf01f6bd7e2b"
         "c5445158da70cdf3fde0f0f3f1332a04a8000bc7c913bc0952b337114fd3898502949"
         "2a767f3c0755b3508fba7b25b822ed64fbb911be6456",
         ProofId::fromHex("b68d823922f2bb063224b285fd656de65af23df67892c7a37848"
                          "08411c9d255a"),
         222319, ProofValidationResult::NONE},
        {"Properly signed 1 UTXO proof, P2PKH payout script",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6804848a02e2b"
         "1c8aa1d21c31b056ab6a63f08e07bb0b56258d1c58b87f3ff472b7b5b9a5907142a04"
         "041e95e6874ae0874d0f7bbe266f7c4606af315711d0f49341976a914f8172c51efbf"
         "34413a308a030fd4b164c5bfcd8f88ac00a8cc54dee6468a04ff1fa1ae6ef65ea937f"
         "8fa3102d16219c0987f4c7bdc70a786e2b47231d666ca03cec531424026d5c16b22c5"
         "c45b958b83af81084ae82e23",
         ProofId::fromHex("07019e38d99fb6e867f6dca5c9f07b076e78c546a083caa8943d"
                          "166a4a412c8f"),
         222319, ProofValidationResult::NONE},
        {"Properly signed 1 UTXO proof, P2SH payout script",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680575db01b67"
         "5b042bf1ab89aa6ad3842804bb57bf87ebf2bfbcb169debdbf9c51e5d2638eb981bfd"
         "0e7465a5f3edd152d52b2f6d0108fcd277168be362e849e1f17a914da1745e9b549bd"
         "0bfa1a569971c77eba30cd5a4b8700b6bf2bab12d07c154a538606e12f2c75d1e09db"
         "2e262cd4b8919c34cf191a272baf6f9fd9cdb160c6a7b9323b832be3001aed5d56688"
         "9ef3e1e81751efe2c90f",
         ProofId::fromHex("b261ae1547e9ac6008692edc28d6c0f6dc2d691d3d8c447e5ba0"
                          "e20a72ac9871"),
         222319, ProofValidationResult::NONE},
        {"Properly signed 1 UTXO proof, 1-of-1 multisig payout script",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680ea4c55850f"
         "587c7839fe254880547049a8be7c27cf511e440fa46237db32dced28e0c10edcf5ddb"
         "31e2f61e5c749e7324e7edf9aa09547810d64a12fb960a206255121023beefdde700a"
         "6bc02036335b4df141c8bc67bb05a971f5ac2745fd683797dde351ae00ce76d487303"
         "d150bf73e5eb95a6aa30a38fc0dc4c55852074571b3f805484f23f3245c2eb1594e89"
         "f4bb2e3de2cee54622a83dfa96ee64a15ae48ab2f5b655b6",
         ProofId::fromHex("e06863321fd4c6c04d18ace6464a27ca6903437869ef591d01e7"
                          "2928492cb4af"),
         222319, ProofValidationResult::NONE},
        {"Properly signed 1 UTXO proof, 2-of-3 multisig payout script",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680edf24d6c6e"
         "1ed44a0e0d651d5d2611f80e5c921778c3cbc2923fade878d7d9c69e5f4f7ff0c8dd9"
         "985ff427011c5cf0cac854c607e1d788d140f8b6d6010aad8695221023beefdde700a"
         "6bc02036335b4df141c8bc67bb05a971f5ac2745fd683797dde321023beefdde700a6"
         "bc02036335b4df141c8bc67bb05a971f5ac2745fd683797dde321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde353ae00de1cb9b85b691"
         "e58c654b5a2c9779d06aa39db375779079b18f636ad25cc438a7f837bfc9bcb20942c"
         "c1445443b5622e24f09ffbe057327fc8f4bfa855ea9e38",
         ProofId::fromHex("ba9f4617f494723cb34b61711d8ee5ac994216f5ab1749e3cce5"
                          "4cb8a19c9f85"),
         222319, ProofValidationResult::NONE},
        {"Properly signed 1 UTXO proof, OP_RETURN payout script",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680b746fe5c9d"
         "10002880169f03c69456f57d60589cd451c2fa078fc0241a022f2c6f1736b4bb49ea0"
         "d7b878e581de9625f301c68defeda9d506f9b128dbccb08481b6a19492077616e7420"
         "746f206275726e206d79207265776172647300bad50147ebd3a8773ae9b338d5c87f6"
         "2933af3037d722f56b00a13c356ff70f72e1605ac90575efe6df54893dfe9dfea4311"
         "c5b35e3c2054d1b802f6518e495e",
         ProofId::fromHex("aaac078bbf146eb95f8932bb9ee3c91094b919bb5b05942fd52f"
                          "6b28bc36bfe6"),
         222319, ProofValidationResult::NONE},
        {"Invalid payout script (OP_FALSE)",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce68082a5aec394"
         "b2a25fedc70a81f93bb08b46a51bd1259f3f10fa421a4989039d74d30cf449de3b8b4"
         "6551b8ec927a83d16caaf8fc32636110407cfc9effbaf8c210100000c11520ce27162"
         "b1e4c0533969f09c88ead200da88ae7bc0fd5007e7e3ce35163ec0c1c86253cc3dea3"
         "357df4230af0ccd908a6ad41c66e3f3de97e1d54cdc81",
         ProofId::fromHex("dd39558641138dfdf79ac0377b62f8fbe7538f7deb9c4bd9bac6"
                          "ca4cf5c63b98"),
         222319, ProofValidationResult::INVALID_PAYOUT_SCRIPT},
        {"Invalid payout script (1-of-5 multisig)",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6804d972714d8"
         "bcdeb680cd736ee6252c92453d7de362b97007c77abe1d76c80c41b502aa331a94d50"
         "fb2d709b66a679e2b4b2385dd2f4fad13c85015fc4c6ae7e4ad5121023beefdde700a"
         "6bc02036335b4df141c8bc67bb05a971f5ac2745fd683797dde321023beefdde700a6"
         "bc02036335b4df141c8bc67bb05a971f5ac2745fd683797dde321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde321023beefdde700a6bc"
         "02036335b4df141c8bc67bb05a971f5ac2745fd683797dde321023beefdde700a6bc0"
         "2036335b4df141c8bc67bb05a971f5ac2745fd683797dde355ae00f52c6ce7a4f2d16"
         "d5727535b1518ac5bf40902e332d8fb4021b83c62ca073376f1fc0944d5ff073ca107"
         "6cae638f5b31436ca8f1b0f168d0b3d62fa32e809683",
         ProofId::fromHex("215b775888403ee0685448ae903ddca6cb3e6e3bc6b1205fec83"
                          "e11f78f1c0e1"),
         222319, ProofValidationResult::INVALID_PAYOUT_SCRIPT},
        {"Changing the payout address changes the proof signature (P2PK) but "
         "not the stake signature",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6804534ca1f5e"
         "22670be3df5cbd5957d8dd83d05c8f17eae391f0e7ffdce4fb3defadb7c079473ebec"
         "cf88c1f8ce87c61e451447b89c445967335ffd1aadef429982321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde4ac007b0b7865200f630"
         "52ff980b93f965f398dda04917d411dd46e3c009a5fef35661fac28779b6a22760c00"
         "004f5ddf7d9865c7fead7e4a840b947939590261640f",
         ProofId::fromHex("144d0e9b5113ac98983ee865a1954c55e18ea95a7819a2259148"
                          "15d35ccefac1"),
         222319, ProofValidationResult::INVALID_PROOF_SIGNATURE},
        // The following tests are based on the valid 1 UTXO proof (P2PK script)
        {"Changing the sequence changes the proof signature",
         "da7587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6808ef3a5bb64"
         "dc73a757aba041f348e7bc93c9c96f53a3d48a9a9df6f505f37283834788bad9370e9"
         "e6e702f8ba5323d38cb3b720adfefee6af4187ee6d9bed2482321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac007b0b7865200f630"
         "52ff980b93f965f398dda04917d411dd46e3c009a5fef35661fac28779b6a22760c00"
         "004f5ddf7d9865c7fead7e4a840b947939590261640f",
         ProofId::fromHex("b3c7d06d541dcf181c6dd66094cfe5e0b304b8c56bec38d61681"
                          "c1c2eb13114d"),
         222319, ProofValidationResult::INVALID_PROOF_SIGNATURE},
        {"Changing the expiration time changes the proof signature",
         "d97587e6c882615797011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680e475b4323a"
         "a8775b6b0ab82985f515bd95fb1cc18389d40c7a59a49df1ffa788ae68cfcc21e60c0"
         "e39806e935ce19b71f1182f4ca83f51d654a95b2e9b021ea12321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac007b0b7865200f630"
         "52ff980b93f965f398dda04917d411dd46e3c009a5fef35661fac28779b6a22760c00"
         "004f5ddf7d9865c7fead7e4a840b947939590261640f",
         ProofId::fromHex("f561eb6574277e3465fd54549ca376b54b59f6201e74020873a0"
                          "28e773ac570f"),
         222319, ProofValidationResult::INVALID_PROOF_SIGNATURE},
        {"Changing the master pubkey does NOT change the proof signature (but "
         "signature verification obviously fails)",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde40169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680306b113bd2"
         "fc0e5c4f0cc46aed8a6c8efb0b5bcdc214ad78a29e00b1174c67d1c4576f4d815ba74"
         "ef6bdd0d8243402f6c4c8dcf71a4eb24d97f6d6b1d4a65b912321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac007b0b7865200f630"
         "52ff980b93f965f398dda04917d411dd46e3c009a5fef35661fac28779b6a22760c00"
         "004f5ddf7d9865c7fead7e4a840b947939590261640f",
         ProofId::fromHex("dd95fb29d25cdbe8da183a2e429d4308eb424e2c5e63af44bb6a"
                          "4ce7e0560698"),
         222319, ProofValidationResult::INVALID_PROOF_SIGNATURE},
        {"Changing the TxId changes the proof signature",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde3016aa79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680e0d7f1933e"
         "b1e4f9011b9cf363f198f764ff5d65f471f4e4568beeed834d15f6917378fc9f84a3a"
         "5c3e445329dbfed556d82ba43e74619e32baad4b3437e2f482321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac007b0b7865200f630"
         "52ff980b93f965f398dda04917d411dd46e3c009a5fef35661fac28779b6a22760c00"
         "004f5ddf7d9865c7fead7e4a840b947939590261640f",
         ProofId::fromHex("fbcc86b84865d28edcbeabd90879e46bc106171d0220ae4280bd"
                          "7970c02ce107"),
         222319, ProofValidationResult::INVALID_PROOF_SIGNATURE},
        {"Changing the outpoint index changes the proof signature",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91df00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6803671ac4cd4"
         "928d9db4be75e0213709e903855369c90f2bd8459ad24ad936a09c550b87d2ab7c7c0"
         "f1e7b18c484c65aa175e3fc10088b198334d9b2846d7c19272321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac007b0b7865200f630"
         "52ff980b93f965f398dda04917d411dd46e3c009a5fef35661fac28779b6a22760c00"
         "004f5ddf7d9865c7fead7e4a840b947939590261640f",
         ProofId::fromHex("72ea49bc58e99293da3b451583fd0ae2279146e68271b48a14dc"
                          "38ca4b127398"),
         222319, ProofValidationResult::INVALID_PROOF_SIGNATURE},
        {"Changing the amount changes the proof signature",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21814712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680c4a8d2cbb3"
         "ef086b41da91cbf99404c4970fee9cd8dff8c82d4169751e1049fb2506a194e14ef96"
         "4f308f1afdbb3853df59f58fa88cedcf71722f8130f89e6ef2321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac007b0b7865200f630"
         "52ff980b93f965f398dda04917d411dd46e3c009a5fef35661fac28779b6a22760c00"
         "004f5ddf7d9865c7fead7e4a840b947939590261640f",
         ProofId::fromHex("135c17d75d046c58a2d48a1af6dae7b9dfd4cdeb59b70243ddde"
                          "f392b9473609"),
         222319, ProofValidationResult::INVALID_PROOF_SIGNATURE},
        {"Changing the height changes the proof signature",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf2180471280659401003ae168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6804fb8adfb4e"
         "08ad2e6284042968f65dfe365b975492fdac597c75ae91edcb3b0d7ad9352d0cff1b2"
         "7577eb5fc4646f0106d57d214f71ce21272eb31af09482f2b2321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac007b0b7865200f630"
         "52ff980b93f965f398dda04917d411dd46e3c009a5fef35661fac28779b6a22760c00"
         "004f5ddf7d9865c7fead7e4a840b947939590261640f",
         ProofId::fromHex("f35d8ab4d315528cda9c4a3dd4e4e50b9f8de8af4d73ae96f0a8"
                          "111fc85e9b86"),
         222319, ProofValidationResult::INVALID_PROOF_SIGNATURE},
        {"Changing the coinbase flag changes the proof signature",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010039e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6807b0eeab05c"
         "31d69c288fab140311274530dea518a7b62846c33e6a087b489210fed85b8a18017d4"
         "30751e81e276aecdb565a3cd5c58b5a0f81cbf5af33196dfd2321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac007b0b7865200f630"
         "52ff980b93f965f398dda04917d411dd46e3c009a5fef35661fac28779b6a22760c00"
         "004f5ddf7d9865c7fead7e4a840b947939590261640f",
         ProofId::fromHex("73322b7fea9b65be3e2d438e0cc9262cb173b2e0abdcb8a7ae47"
                          "1ee35251c1ee"),
         222319, ProofValidationResult::INVALID_PROOF_SIGNATURE},
        {"Changing the stake pubkey changes the proof signature",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6814534ca1f5e"
         "22670be3df5cbd5957d8dd83d05c8f17eae391f0e7ffdce4fb3defadb7c079473ebec"
         "cf88c1f8ce87c61e451447b89c445967335ffd1aadef429982321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac007b0b7865200f630"
         "52ff980b93f965f398dda04917d411dd46e3c009a5fef35661fac28779b6a22760c00"
         "004f5ddf7d9865c7fead7e4a840b947939590261640f",
         ProofId::fromHex("829d0194535217b47f6c370a15c1e97fc062414884f3efe0da1e"
                          "d621582f7ba3"),
         222319, ProofValidationResult::INVALID_PROOF_SIGNATURE},
        {"Changing the stake signature does NOT change the proof signature",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde30169a79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91de00cf21804712806594010038e168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce6804534ca1f5e"
         "22670be3df5cbd5957d8dd83d05c8f17eae391f0e7ffdce4fb3defadb7c079473ebec"
         "cf88c1f8ce87c61e451447b89c445967335ffd1aadef429992321023beefdde700a6b"
         "c02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac00f2e2aad796e152e"
         "6dc6759913f1156a2dd5dbb6eccd2275d16b4e4106bdeef83fee821a6227150423122"
         "ef4986617ac3fffb037698c282c2faec1f03361d6056",
         ProofId::fromHex("b68d823922f2bb063224b285fd656de65af23df67892c7a37848"
                          "08411c9d255a"),
         222319, ProofValidationResult::INVALID_STAKE_SIGNATURE},
        {"Adding a stake changes the proof signature but does not involve "
         "changing the previous stake signature",
         "d97587e6c882615796011ec8f9a7b1c621023beefdde700a6bc02036335b4df141c8b"
         "c67bb05a971f5ac2745fd683797dde3026aa79ff23e1d58c64afad42ad81cffe53967"
         "e16beb692fc5776bb442c79c5d91df00cf2180471280659401003be168a32102449fb"
         "5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680f2adfb4bcb"
         "14bf1f6aa38a44994419bd34e9da07d972d3f092cd3ef037fe7bcd92e3d7073faa7e6"
         "e0697b9fab8670417959ab0b0958fdc576a11dffe599e851269a79ff23e1d58c64afa"
         "d42ad81cffe53967e16beb692fc5776bb442c79c5d91de00cf2180471280659401003"
         "8e168a32102449fb5237efe8f647d32e8b64f06c22d1d40368eaca2a71ffc6a13ecc8"
         "bce6804534ca1f5e22670be3df5cbd5957d8dd83d05c8f17eae391f0e7ffdce4fb3de"
         "fadb7c079473ebeccf88c1f8ce87c61e451447b89c445967335ffd1aadef429982321"
         "023beefdde700a6bc02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3ac0"
         "0ed1aab2eb000aa7eaa2f172eb2d1f1ff228dc983b26aad6cdd514d57ecdbbcbe7c74"
         "0aa3ca030375d2c4e67eb3494f54da819b5ddaf6d9b39beddaf820f5379f",
         ProofId::fromHex("d79c98914302947871f5a73e697af9eb9fd5c77530ff34ff5137"
                          "fdca9cc10a46"),
         2 * 222319, ProofValidationResult::NONE},
    };

    for (const auto &c : testCases) {
        Proof p;
        bilingual_str error;
        BOOST_CHECK(Proof::FromHex(p, c.hex, error));
        BOOST_CHECK_EQUAL(p.getId(), c.proofid);
        BOOST_CHECK_EQUAL(p.getScore(), c.score);

        ProofValidationState state;
        BOOST_CHECK_EQUAL(p.verify(PROOF_DUST_THRESHOLD, state),
                          c.result == ProofValidationResult::NONE);
        BOOST_CHECK(state.GetResult() == c.result);
        BOOST_TEST_MESSAGE(c.proofid);
    }
}

BOOST_AUTO_TEST_CASE(verify) {
    gArgs.ForceSetArg("-avaproofstakeutxoconfirmations", "1");

    auto key = CKey::MakeCompressedKey();
    const CPubKey pubkey = key.GetPubKey();

    const Amount value = 2 * PROOF_DUST_THRESHOLD;
    const uint32_t height = 10;

    ChainstateManager &chainman = *Assert(m_node.chainman);
    LOCK(cs_main);
    CCoinsViewCache &coins = chainman.ActiveChainstate().CoinsTip();

    COutPoint pkh_outpoint(TxId(m_rng.rand256()), m_rng.rand32());
    const CTxOut pkh_output = NativeStakeOutput(value, pubkey);
    coins.AddCoin(pkh_outpoint, Coin(pkh_output, height, false), false);

    COutPoint nonstd_outpoint(TxId(m_rng.rand256()), m_rng.rand32());
    CTxOut nonstd_output(value, CScript() << OP_TRUE);
    coins.AddCoin(nonstd_outpoint, Coin(nonstd_output, height, false), false);

    // A legacy output paying the stake key cannot be staked.
    COutPoint legacy_outpoint(TxId(m_rng.rand256()), m_rng.rand32());
    CTxOut legacy_output(value, GetScriptForDestination(PKHash(pubkey)));
    coins.AddCoin(legacy_outpoint, Coin(legacy_output, height, false), false);

    // Neither can a native output that carries a token or a second branch.
    COutPoint token_outpoint(TxId(m_rng.rand256()), m_rng.rand32());
    CTxOut token_output = pkh_output;
    token_output.nFlags = lotus::v2::OUTPUT_FLAG_HAS_TOKEN;
    token_output.tokenId = m_rng.rand256();
    coins.AddCoin(token_outpoint, Coin(token_output, height, false), false);

    COutPoint branches_outpoint(TxId(m_rng.rand256()), m_rng.rand32());
    CTxOut branches_output = pkh_output;
    branches_output.vBranches.push_back(branches_output.vBranches[0]);
    branches_output.vPaths = {{0}, {1}};
    coins.AddCoin(branches_outpoint, Coin(branches_output, height, false),
                  false);

    // Each other field of a plain keyhash lock, changed on its own.
    const auto addVariant = [&](auto change) {
        COutPoint outpoint(TxId(m_rng.rand256()), m_rng.rand32());
        CTxOut output = pkh_output;
        change(output);
        coins.AddCoin(outpoint, Coin(output, height, false), false);
        return outpoint;
    };
    const COutPoint token_id_outpoint =
        addVariant([&](CTxOut &out) { out.tokenId = m_rng.rand256(); });
    const COutPoint state_root_outpoint =
        addVariant([&](CTxOut &out) { out.stateRoot = m_rng.rand256(); });
    const COutPoint paths_outpoint =
        addVariant([](CTxOut &out) { out.vPaths = {{0}, {0}}; });

    // A coin locked to the keyhash of an uncompressed key's x-coordinate.
    const CKey uncompressed_key = CKey::MakeUncompressedKey();
    const COutPoint uncompressed_outpoint = addVariant([&](CTxOut &out) {
        const CPubKey pub = uncompressed_key.GetPubKey();
        out.vBranches = {lotus::v2::KeyHashRoot(lotus::v2::NativeKeyHash(
            std::span<const uint8_t, 32>(pub.data() + 1, 32)))};
    });

    COutPoint p2sh_outpoint(TxId(m_rng.rand256()), m_rng.rand32());
    CTxOut p2sh_output(value,
                       GetScriptForDestination(ScriptHash(m_rng.rand160())));
    coins.AddCoin(p2sh_outpoint, Coin(p2sh_output, height, false), false);

    const auto runCheck = [&](const ProofValidationResult result,
                              const COutPoint &o, const Amount v,
                              const uint32_t h, const bool is_coinbase,
                              const CKey &k, int64_t expirationTime = 0) {
        // Generate a proof that match the UTXO.
        ProofBuilder pb(0, expirationTime, key,
                        UNSPENDABLE_ECREG_PAYOUT_SCRIPT);
        BOOST_CHECK(pb.addUTXO(o, v, h, is_coinbase, k));
        ProofRef p = pb.build();

        ProofValidationState state;
        BOOST_CHECK(p->verify(PROOF_DUST_THRESHOLD, state));
        LOCK(cs_main);
        BOOST_CHECK(p->verify(PROOF_DUST_THRESHOLD, chainman, state) ==
                    (result == ProofValidationResult::NONE));
        BOOST_CHECK(state.GetResult() == result);
    };

    const int64_t currentTipMTP = chainman.ActiveTip()->GetMedianTimePast();

    // Valid proof
    runCheck(ProofValidationResult::NONE, pkh_outpoint, value, height, false,
             key);

    // Expiration checks

    // Negative or zero expiration times means no expiration
    runCheck(ProofValidationResult::NONE, pkh_outpoint, value, height, false,
             key, -1);
    runCheck(ProofValidationResult::NONE, pkh_outpoint, value, height, false,
             key, 0);
    runCheck(ProofValidationResult::NONE, pkh_outpoint, value, height, false,
             key, std::numeric_limits<int64_t>::min());

    // The future
    runCheck(ProofValidationResult::NONE, pkh_outpoint, value, height, false,
             key, std::numeric_limits<int64_t>::max());
    runCheck(ProofValidationResult::NONE, pkh_outpoint, value, height, false,
             key, currentTipMTP + 1);

    // Expired proofs
    runCheck(ProofValidationResult::EXPIRED, pkh_outpoint, value, height, false,
             key, 1);
    runCheck(ProofValidationResult::EXPIRED, pkh_outpoint, value, height, false,
             key, currentTipMTP - 1);
    runCheck(ProofValidationResult::EXPIRED, pkh_outpoint, value, height, false,
             key, currentTipMTP);

    // Coinbase mismatch
    runCheck(ProofValidationResult::COINBASE_MISMATCH, pkh_outpoint, value,
             height, true, key);

    // Height mismatch
    runCheck(ProofValidationResult::HEIGHT_MISMATCH, pkh_outpoint, value,
             height + 1, false, key);

    // Amount mismatch
    runCheck(ProofValidationResult::AMOUNT_MISMATCH, pkh_outpoint,
             value + 1 * SATOSHI, height, false, key);

    // Invalid outpoints
    runCheck(ProofValidationResult::MISSING_UTXO,
             COutPoint(pkh_outpoint.GetTxId(), pkh_outpoint.GetN() + 1), value,
             height, false, key);
    runCheck(ProofValidationResult::MISSING_UTXO,
             COutPoint(TxId(m_rng.rand256()), pkh_outpoint.GetN()), value,
             height, false, key);

    // Legacy outputs cannot be staked, whatever their script
    runCheck(ProofValidationResult::DESTINATION_NOT_SUPPORTED, nonstd_outpoint,
             value, height, false, key);
    runCheck(ProofValidationResult::DESTINATION_NOT_SUPPORTED, p2sh_outpoint,
             value, height, false, key);
    runCheck(ProofValidationResult::DESTINATION_NOT_SUPPORTED, legacy_outpoint,
             value, height, false, key);

    // Nor can native outputs other than a plain keyhash leaf
    runCheck(ProofValidationResult::DESTINATION_NOT_SUPPORTED, token_outpoint,
             value, height, false, key);
    runCheck(ProofValidationResult::DESTINATION_NOT_SUPPORTED,
             branches_outpoint, value, height, false, key);
    for (const COutPoint &o :
         {token_id_outpoint, state_root_outpoint, paths_outpoint}) {
        runCheck(ProofValidationResult::DESTINATION_NOT_SUPPORTED, o, value,
                 height, false, key);
    }
    // The keyhash lock names a compressed key only.
    runCheck(ProofValidationResult::DESTINATION_NOT_SUPPORTED,
             uncompressed_outpoint, value, height, false, uncompressed_key);

    // Mismatching key
    {
        runCheck(ProofValidationResult::DESTINATION_MISMATCH, pkh_outpoint,
                 value, height, false, CKey::MakeCompressedKey());
    }

    // No stake
    {
        ProofRef p =
            ProofBuilder(0, 0, key, UNSPENDABLE_ECREG_PAYOUT_SCRIPT).build();

        ProofValidationState state;
        BOOST_CHECK(!p->verify(PROOF_DUST_THRESHOLD, chainman, state));
        BOOST_CHECK(state.GetResult() == ProofValidationResult::NO_STAKE);
    }

    // Dust thresold
    {
        // tuple<utxo value, dust threshold, result>
        const std::vector<std::tuple<Amount, Amount, ProofValidationResult>>
            testCases = {
                // Defaults
                {Amount::zero(), PROOF_DUST_THRESHOLD,
                 ProofValidationResult::DUST_THRESHOLD},
                {PROOF_DUST_THRESHOLD - 1 * SATOSHI, PROOF_DUST_THRESHOLD,
                 ProofValidationResult::DUST_THRESHOLD},
                {value, PROOF_DUST_THRESHOLD, ProofValidationResult::NONE},
                // Modified threshold
                {Amount::zero(), value, ProofValidationResult::DUST_THRESHOLD},
                {value - 1 * SATOSHI, value,
                 ProofValidationResult::DUST_THRESHOLD},
                {value, value, ProofValidationResult::NONE},
            };

        for (const auto &[utxoValue, dustThreshold, expectedResult] :
             testCases) {
            ProofBuilder pb(0, 0, key, UNSPENDABLE_ECREG_PAYOUT_SCRIPT);
            BOOST_CHECK(
                pb.addUTXO(pkh_outpoint, utxoValue, height, false, key));
            ProofRef p = pb.build();

            ProofValidationState state;
            BOOST_CHECK(p->verify(dustThreshold, chainman, state) ==
                        (expectedResult == ProofValidationResult::NONE));
            BOOST_CHECK(state.GetResult() == expectedResult);
        }
    }

    // Duplicated input
    {
        ProofBuilder pb(0, 0, key, UNSPENDABLE_ECREG_PAYOUT_SCRIPT);
        BOOST_CHECK(pb.addUTXO(pkh_outpoint, value, height, false, key));
        ProofRef p = TestProofBuilder::buildDuplicatedStakes(pb);

        ProofValidationState state;
        BOOST_CHECK(!p->verify(PROOF_DUST_THRESHOLD, chainman, state));
        BOOST_CHECK(state.GetResult() ==
                    ProofValidationResult::DUPLICATE_STAKE);
    }

    // Wrong stake ordering
    {
        COutPoint other_pkh_outpoint(TxId(m_rng.rand256()), m_rng.rand32());
        const CTxOut other_pkh_output = NativeStakeOutput(value, pubkey);
        coins.AddCoin(other_pkh_outpoint, Coin(other_pkh_output, height, false),
                      false);

        ProofBuilder pb(0, 0, key, UNSPENDABLE_ECREG_PAYOUT_SCRIPT);
        BOOST_CHECK(pb.addUTXO(pkh_outpoint, value, height, false, key));
        BOOST_CHECK(pb.addUTXO(other_pkh_outpoint, value, height, false, key));
        ProofRef p = TestProofBuilder::buildWithReversedOrderStakes(pb);

        ProofValidationState state;
        BOOST_CHECK(!p->verify(PROOF_DUST_THRESHOLD, chainman, state));
        BOOST_CHECK(state.GetResult() ==
                    ProofValidationResult::WRONG_STAKE_ORDERING);
    }

    // Immature stake
    {
        uint32_t chaintipHeight = chainman.ActiveHeight();

        // A proof where the UTXO is both missing and immature gives
        // MISSING_UTXO
        {
            gArgs.ForceSetArg("-avaproofstakeutxoconfirmations", "11");
            for (auto h = chaintipHeight; h > chaintipHeight - 10; h--) {
                COutPoint outpoint(TxId(m_rng.rand256()), m_rng.rand32());
                const CTxOut output = NativeStakeOutput(value, pubkey);
                runCheck(ProofValidationResult::MISSING_UTXO, outpoint, value,
                         h, false, key);

                // Add the coin to the UTXO set to verify it's immature
                coins.AddCoin(outpoint, Coin(output, h, false), false);
                runCheck(ProofValidationResult::IMMATURE_UTXO, outpoint, value,
                         h, false, key);
            }
        }

        // tuple<stake utxo confs, avaproofstakeutxoconfirmations, result>
        const std::vector<
            std::tuple<uint32_t, std::string, ProofValidationResult>>
            testCases = {
                // Require less or equal the number of confirmations the stake
                // has
                {chaintipHeight, "1", ProofValidationResult::NONE},
                {50, "1", ProofValidationResult::NONE},
                {50, "50", ProofValidationResult::NONE},
                {50, "51", ProofValidationResult::NONE},
                // Require more than the number of confirmations the stake has
                {chaintipHeight, "2", ProofValidationResult::IMMATURE_UTXO},
                {50, "52", ProofValidationResult::IMMATURE_UTXO},
                {50, "100", ProofValidationResult::IMMATURE_UTXO},
            };

        for (const auto &[stakeConfs, configuredStakeConfs, expectedResult] :
             testCases) {
            COutPoint outpoint(TxId(m_rng.rand256()), m_rng.rand32());
            const CTxOut output = NativeStakeOutput(value, pubkey);
            coins.AddCoin(outpoint, Coin(output, stakeConfs, false), false);

            gArgs.ForceSetArg("-avaproofstakeutxoconfirmations",
                              configuredStakeConfs);
            runCheck(expectedResult, outpoint, value, stakeConfs, false, key);
        }
        gArgs.ClearForcedArg("-avaproofstakeutxoconfirmations");
    }
}

BOOST_AUTO_TEST_CASE(deterministic_proofid) {
    auto key = CKey::MakeCompressedKey();

    const Amount value = 12345 * COIN;
    const uint32_t height = 10;

    std::vector<COutPoint> outpoints(10);
    for (size_t i = 0; i < 10; i++) {
        outpoints[i] = COutPoint(TxId(m_rng.rand256()), m_rng.rand32());
    }

    auto computeProofId = [&]() {
        ProofBuilder pb(0, 0, key, UNSPENDABLE_ECREG_PAYOUT_SCRIPT);
        for (const COutPoint &outpoint : outpoints) {
            BOOST_CHECK(pb.addUTXO(outpoint, value, height, false, key));
        }
        ProofRef p = pb.build();

        return p->getId();
    };

    const ProofId proofid = computeProofId();
    Shuffle(outpoints.begin(), outpoints.end(), FastRandomContext());
    BOOST_CHECK_EQUAL(proofid, computeProofId());
}

BOOST_AUTO_TEST_CASE(treasury_payouts) {
    const CKey masterKey = CKey::MakeCompressedKey();
    const CKey stakeKey = CKey::MakeCompressedKey();
    const COutPoint outpoint(TxId(m_rng.rand256()), 0);

    const CScript p2pkh = GetScriptForDestination(PKHash(stakeKey.GetPubKey()));
    const CScript p2sh =
        GetScriptForDestination(ScriptHash(m_rng.rand160()));

    auto build = [&](std::vector<TreasuryPayout> payouts) {
        ProofBuilder pb(0, 0, masterKey, UNSPENDABLE_ECREG_PAYOUT_SCRIPT,
                        std::move(payouts));
        BOOST_CHECK(pb.addUTXO(outpoint, 2 * PROOF_DUST_THRESHOLD, 10, false,
                               stakeKey));
        return pb.build();
    };
    auto verifyResult = [](const Proof &proof) {
        ProofValidationState state;
        BOOST_CHECK_EQUAL(proof.verify(PROOF_DUST_THRESHOLD, state),
                          state.GetResult() == ProofValidationResult::NONE);
        return state.GetResult();
    };

    // An empty vote (for the built-in slate) and a weighted vote are valid.
    const ProofRef emptyVote = build({});
    BOOST_CHECK(emptyVote->getTreasuryPayouts().empty());
    BOOST_CHECK(verifyResult(*emptyVote) == ProofValidationResult::NONE);

    const std::vector<TreasuryPayout> payouts{{p2pkh, 3}, {p2sh, 1}};
    const ProofRef vote = build(payouts);
    BOOST_CHECK(vote->getTreasuryPayouts() == payouts);
    BOOST_CHECK(verifyResult(*vote) == ProofValidationResult::NONE);

    // The vote survives serialization and is part of both proof ids.
    Proof decoded;
    bilingual_str error;
    BOOST_CHECK(Proof::FromHex(decoded, vote->ToHex(), error));
    BOOST_CHECK(decoded.getTreasuryPayouts() == payouts);
    BOOST_CHECK_EQUAL(decoded.getId(), vote->getId());
    BOOST_CHECK(vote->getId() != emptyVote->getId());
    BOOST_CHECK(vote->getLimitedId() != emptyVote->getLimitedId());
    BOOST_CHECK(build({{p2pkh, 1}, {p2sh, 3}})->getId() != vote->getId());

    // The master signature covers the vote: changing it breaks the proof.
    const Proof altered(vote->getSequence(), vote->getExpirationTime(),
                        vote->getMaster(), vote->getStakes(),
                        vote->getPayoutScript(), vote->getSignature(),
                        {{p2sh, 1}});
    BOOST_CHECK(verifyResult(altered) ==
                ProofValidationResult::INVALID_PROOF_SIGNATURE);

    // Limits: at most AVALANCHE_MAX_PROOF_TREASURY_PAYOUTS entries, no zero
    // weight and standard scripts only.
    const std::vector<TreasuryPayout> maxPayouts(
        AVALANCHE_MAX_PROOF_TREASURY_PAYOUTS, TreasuryPayout{p2pkh, 1});
    BOOST_CHECK(verifyResult(*build(maxPayouts)) ==
                ProofValidationResult::NONE);
    std::vector<TreasuryPayout> tooMany = maxPayouts;
    tooMany.emplace_back(p2sh, 1);
    BOOST_CHECK(verifyResult(*build(tooMany)) ==
                ProofValidationResult::INVALID_TREASURY_PAYOUT);
    BOOST_CHECK(verifyResult(*build({{p2pkh, 0}})) ==
                ProofValidationResult::INVALID_TREASURY_PAYOUT);
    BOOST_CHECK(verifyResult(*build({{CScript() << OP_TRUE, 1}})) ==
                ProofValidationResult::INVALID_TREASURY_PAYOUT);
}

BOOST_AUTO_TEST_CASE(get_staked_amount) {
    auto key = CKey::MakeCompressedKey();
    ProofBuilder pb(10, 11, key, UNSPENDABLE_ECREG_PAYOUT_SCRIPT);

    {
        ProofRef p = pb.build();
        BOOST_CHECK_EQUAL(p->getStakedAmount(), Amount::zero());
    }

    for (int i = 1; i <= 10; i++) {
        BOOST_CHECK(pb.addUTXO(COutPoint(TxId(GetRandHash()), 0), i * COIN, 42,
                               false, key));
    }

    {
        ProofRef p = pb.build();
        BOOST_CHECK_EQUAL(p->getStakedAmount(), 55 * COIN);
    }
}

BOOST_AUTO_TEST_CASE(amount_to_score) {
    BOOST_CHECK_EQUAL(Proof::amountToScore(Amount::zero()), 0);
    BOOST_CHECK_EQUAL(Proof::amountToScore(-SATOSHI), 0);
    BOOST_CHECK_EQUAL(Proof::amountToScore(PROOF_DUST_THRESHOLD),
                      MIN_VALID_PROOF_SCORE);
    BOOST_CHECK_EQUAL(Proof::amountToScore(MAX_MONEY),
                      uint32_t(MAX_MONEY / PROOF_SCORE_UNIT));
    BOOST_CHECK_EQUAL(Proof::amountToScore(MAX_MONEY + SATOSHI),
                      Proof::amountToScore(MAX_MONEY));
}

BOOST_AUTO_TEST_CASE(stake_amount_overflow) {
    const CKey key = CKey::MakeCompressedKey();
    const CPubKey pubkey = key.GetPubKey();
    const SchnorrSig dummySig{};

    auto makeProof = [&](std::vector<SignedStake> stakes) {
        return Proof(0, 0, pubkey, std::move(stakes),
                     UNSPENDABLE_ECREG_PAYOUT_SCRIPT, dummySig);
    };

    // Two stakes large enough that their sum overflows int64.
    const Amount huge = (std::numeric_limits<int64_t>::max() / 2 + 1) * SATOSHI;
    {
        Proof proof = makeProof({
            SignedStake(
                Stake(COutPoint(TxId(uint256::ONE), 0), huge, 1, false, pubkey),
                dummySig),
            SignedStake(
                Stake(COutPoint(TxId(uint256(2)), 0), huge, 1, false, pubkey),
                dummySig),
        });
        BOOST_CHECK_EQUAL(proof.getStakedAmount(), MAX_MONEY);
        BOOST_CHECK_EQUAL(proof.getScore(), Proof::amountToScore(MAX_MONEY));
    }

    // Negative stake amounts are clamped to zero.
    {
        Proof proof = makeProof({
            SignedStake(Stake(COutPoint(TxId(uint256::ONE), 0), -COIN, 1, false,
                              pubkey),
                        dummySig),
            SignedStake(Stake(COutPoint(TxId(uint256(2)), 0), -SATOSHI, 1,
                              false, pubkey),
                        dummySig),
        });
        BOOST_CHECK_EQUAL(proof.getStakedAmount(), Amount::zero());
        BOOST_CHECK_EQUAL(proof.getScore(), 0);
    }
}

BOOST_AUTO_TEST_CASE(batch_verify_64_stakes_and_error_precedence) {
    auto masterKey = CKey::MakeCompressedKey();
    const CPubKey masterPub = masterKey.GetPubKey();
    const uint64_t sequence = 42;
    const int64_t expiration = 0;

    ProofBuilder pb(sequence, expiration, masterKey,
                    UNSPENDABLE_ECREG_PAYOUT_SCRIPT);
    for (int i = 0; i < 64; ++i) {
        auto stakeKey = CKey::MakeCompressedKey();
        BOOST_CHECK(pb.addUTXO(
            COutPoint(TxId(m_rng.rand256()), uint32_t(i)),
            (100 + i) * PROOF_DUST_THRESHOLD, 10 + uint32_t(i), false,
            stakeKey));
    }

    ProofRef validProof = pb.build();
    BOOST_CHECK_EQUAL(validProof->getStakes().size(), 64U);

    {
        ProofValidationState state;
        BOOST_CHECK(validProof->verify(PROOF_DUST_THRESHOLD, state));
        BOOST_CHECK(state.GetResult() == ProofValidationResult::NONE);
    }

    // Corrupting the master signature should fail with INVALID_PROOF_SIGNATURE.
    {
        SchnorrSig badMasterSig = validProof->getSignature();
        badMasterSig[0] ^= 0x01;
        Proof badMasterProof(sequence, expiration, masterPub,
                             validProof->getStakes(),
                             validProof->getPayoutScript(), badMasterSig);

        ProofValidationState state;
        BOOST_CHECK(!badMasterProof.verify(PROOF_DUST_THRESHOLD, state));
        BOOST_CHECK(state.GetResult() ==
                    ProofValidationResult::INVALID_PROOF_SIGNATURE);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "invalid-proof-signature");
    }

    // Corrupting any single stake signature across the 64 stakes should report
    // INVALID_STAKE_SIGNATURE with that exact stake's TxId.
    for (size_t badIdx : {size_t{0}, size_t{17}, size_t{31}, size_t{32},
                          size_t{63}}) {
        std::vector<SignedStake> stakes = validProof->getStakes();
        SchnorrSig badSig = stakes[badIdx].getSignature();
        badSig[badIdx % badSig.size()] ^= 0x80;
        stakes[badIdx] = SignedStake(stakes[badIdx].getStake(), badSig);

        Proof badStakeProof(sequence, expiration, masterPub, std::move(stakes),
                            validProof->getPayoutScript(),
                            validProof->getSignature());

        ProofValidationState state;
        BOOST_CHECK(!badStakeProof.verify(PROOF_DUST_THRESHOLD, state));
        BOOST_CHECK(state.GetResult() ==
                    ProofValidationResult::INVALID_STAKE_SIGNATURE);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "invalid-stake-signature");
        BOOST_CHECK_EQUAL(
            state.GetDebugMessage(),
            strprintf("TxId: %s", validProof->getStakes()[badIdx]
                                      .getStake()
                                      .getUTXO()
                                      .GetTxId()
                                      .ToString()));
    }

    // Corrupting two stake signatures (19 and 51) must deterministically report
    // the first failing stake (index 19).
    {
        std::vector<SignedStake> stakes = validProof->getStakes();
        for (size_t badIdx : {size_t{19}, size_t{51}}) {
            SchnorrSig badSig = stakes[badIdx].getSignature();
            badSig[0] ^= 0x40;
            stakes[badIdx] = SignedStake(stakes[badIdx].getStake(), badSig);
        }

        Proof multiBadStakeProof(sequence, expiration, masterPub,
                                 std::move(stakes),
                                 validProof->getPayoutScript(),
                                 validProof->getSignature());

        ProofValidationState state;
        BOOST_CHECK(!multiBadStakeProof.verify(PROOF_DUST_THRESHOLD, state));
        BOOST_CHECK(state.GetResult() ==
                    ProofValidationResult::INVALID_STAKE_SIGNATURE);
        BOOST_CHECK_EQUAL(
            state.GetDebugMessage(),
            strprintf("TxId: %s", validProof->getStakes()[19]
                                      .getStake()
                                      .getUTXO()
                                      .GetTxId()
                                      .ToString()));
    }
}

BOOST_AUTO_TEST_SUITE_END()
