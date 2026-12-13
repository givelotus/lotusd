// Copyright (c) 2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <common/system.h>
#include <util/chaintype.h>

static CCheckpointData mainNetCheckpointData = {
    .mapCheckpoints = {
        {11111, *BlockHash::FromHex("1d7c6eb2fd42f55925e92efad68b61edd22"
                                    "fba29fde8783df744e26900000000")},
        {33333, *BlockHash::FromHex("a6d0b5df7d0df069ceb1e736a216ad187a5"
                                    "0b07aaa4e78748a58d52d00000000")},
        {74000, *BlockHash::FromHex("201a66b853f9e7814a820e2af5f5dc79c07"
                                    "144e31ce4c9a39339570000000000")},
        {105000, *BlockHash::FromHex("97dc6b1d15fbeef373a744fee0b254b0d2"
                                     "c820a3ae7f0228ce91020000000000")},
        {134444, *BlockHash::FromHex("feb0d2420d4a18914c81ac30f494a5d4ff"
                                     "34cd15d34cfd2fb105000000000000")},
        {168000, *BlockHash::FromHex("63b703835cb735cb9a89d733cbe66f212f"
                                     "63795e0172ea619e09000000000000")},
        {193000, *BlockHash::FromHex("17138bca83bdc3e6f60f01177c3877a982"
                                     "66de40735f2a459f05000000000000")},
        {210000, *BlockHash::FromHex("2e3471a19b8e22b7f939c63663076603cf"
                                     "692f19837e34958b04000000000000")},
        {216116, *BlockHash::FromHex("4edf231bf170234e6a811460f95c94af94"
                                     "64e41ee833b4f4b401000000000000")},
        {225430, *BlockHash::FromHex("32595730b165f097e7b806a679cf7f3e43"
                                     "9040f750433808c101000000000000")},
        {250000, *BlockHash::FromHex("14d2f24d29bed75354f3f88a5fb50022fc"
                                     "064b02291fdf873800000000000000")},
        {279000, *BlockHash::FromHex("407ebde958e44190fa9e810ea1fc3a7ef6"
                                     "01c3b0a0728cae0100000000000000")},
        {295000, *BlockHash::FromHex("83a93246c67003105af33ae0b29dd66f68"
                                     "9d0f0ff54e9b4d0000000000000000")},
        // UAHF fork block.
        {478558, *BlockHash::FromHex("432d350741fbf28f2e1486eabe2c4e143b"
                                     "fe2241af6518010000000000000000")},
        // Nov, 13 DAA activation block.
        {504031, *BlockHash::FromHex("9cabb6ee1b1a4c3b659d70be75810be83d"
                                     "0a0db665bf1e010000000000000000")},
        // Monolith activation.
        {530359, *BlockHash::FromHex("0391c40195cf8ae3436f3955f1a8444f07"
                                     "468fd08bda1a010000000000000000")},
        // Magnetic anomaly activation.
        {556767, *BlockHash::FromHex("6cd5e644acccee5743ce2e93c541d34169"
                                     "933b6eff2646000000000000000000")},
        // Great wall activation.
        {582680, *BlockHash::FromHex("18cc7d8c39ca16dc749acb7278a471964f"
                                     "7dec6ae3b8b4010000000000000000")},
        // Graviton activation.
        {609136, *BlockHash::FromHex("b1c55b4f69aa2e3209c91ae413c355c65a"
                                     "acfa07b28bb4000000000000000000")},
        // Phonon activation.
        {635259, *BlockHash::FromHex("f73075b2c598f49b3a19558c070b52d5a5"
                                     "d6c21fefdf33000000000000000000")},
        // Axion activation.
        {661648,
         *BlockHash::FromHex("7d7510f907bdc9bd2907e56beceaef31f78f2c8b9d"
                             "4c28040000000000000000")},
        {664198,
         *BlockHash::FromHex("60824622a1d2b689fbb234ce2c5939ff92e8ed8c57"
                             "902f0c0000000000000000")},
        {680140, *BlockHash::FromHex("0b7c2ff6c3658cb3f846aa092145c44a1d45638b5"
                                     "6482c230000000000000000")},
        // Tachyon activation
        {686621, *BlockHash::FromHex("45b7e5be980bd6e98a22f895fcdc80546d9f0a57f"
                                     "7e68f3c0000000000000000")},
        // Selectron activation.
        {713661,
         *BlockHash::FromHex("8defaaea383ab73c75ceea3f08190f3ab5ccc70743"
                             "f876060000000000000000")},
        // Gluon activation.
        {739536,
         *BlockHash::FromHex("617bfc596bce59b129242fe67b5afe0509560946cd"
                             "04db060000000000000000")},
        // Jefferson activation.
        {766195,
         *BlockHash::FromHex("94e0246db72955957dedb431eb1096de9a5b715348"
                             "c92b100000000000000000")},
        // Wellington activation.
        {792118,
         *BlockHash::FromHex("f397d16273c1de38627c556dce2f665be46d45b876"
                             "01360b0000000000000000")},
        // Cowperthwaite activation.
        {818670,
         *BlockHash::FromHex("79aec65a6e82ece48c1552deff2bfd0959677a75fe"
                             "9ce7030000000000000000")},
        // Lee Kuan Yew activation.
        {844743,
         *BlockHash::FromHex("eba6dfb3bfe16786a749b973edc02a1a82e6770621"
                             "803b050000000000000000")},
        // Augusto activation.
        {871168,
         *BlockHash::FromHex("7472ff3942800ef1854c25bcda87e8a6d32d9a2cc9"
                             "2e2d230000000000000000")},
        // Schumpeter activation.
        {896974,
         *BlockHash::FromHex("f57c9ed2bb2b5d998ef2f8cd3fbedb54b801782d8b"
                             "041b050000000000000000")},
        // Shibusawa activation.
        {923348,
         *BlockHash::FromHex("7655c005dd8160563dce61ea02ed43f29f1b0710a4"
                             "a7b04e0000000000000000")},
        // Obolensky activation.
        {949200,
         *BlockHash::FromHex("a2cb86483cdf3738c2a7086cf0e2bba8db90518160"
                             "4569980000000000000000")},
        // Menger activation.
        {975611,
         *BlockHash::FromHex("48f0dc2d47ca8ae7dd3e2d0236b753f511d2077d98"
                             "b85b3b0000000000000000")},
    }};

static CCheckpointData testNetCheckpointData = {
    .mapCheckpoints = {
        {546, *BlockHash::FromHex("70cb6af7ebbcb1315d3414029c556c55f3e2f"
                                  "c353c4c9063a76c932a00000000")},
        // UAHF fork block.
        {1155875,
         *BlockHash::FromHex("38f1ae7f0ea8c1b589884c5fbd0b83721e3ab6759a"
                             "4b897206857cf100000000")},
        // Nov, 13. DAA activation block.
        {1188697,
         *BlockHash::FromHex("fb47e0ab0d2448f71192a09fe61bc9c46cd3b4e7bd"
                             "778091d00e170000000000")},
        // Great wall activation.
        {1303885,
         *BlockHash::FromHex("d323ee8d7ede5bef62f84db98f93cc8c47fae4f02e"
                             "8938914700000000000000")},
        // Graviton activation.
        {1341712,
         *BlockHash::FromHex("5ba3af2992073940ed9e5a9d9eef9194bbfba905d9"
                             "2b202eea44fcff00000000")},
        // Phonon activation.
        {1378461,
         *BlockHash::FromHex("d715e9fab7bbdf301081eeadbe6e931db282cf6b92b"
                             "1365f9b50f59900000000")},
        // Axion activation.
        {1421481,
         *BlockHash::FromHex("0bd41722e672effe7f2b0f7c28834ae7eb89fc993"
                             "c881d59327f2c0600000000")},
        // Tachyon activation.
        {1450540,
         *BlockHash::FromHex("4eedf6eba843de4bdab7f000c413d96d21f6cabaa"
                             "228739e4185100000000000")},
        // Selectron activation.
        {1477500,
         *BlockHash::FromHex("ae0947272575d738bcff40a9e87ac3740708e3533"
                             "2f8e6547505040000000000")},
        // Gluon activation.
        {1503557,
         *BlockHash::FromHex("ba116e39a13976f586dc81581faa6f60ab5affb56"
                             "7fb144876bd0d0000000000")},
        // Jefferson activation.
        {1530063,
         *BlockHash::FromHex("bf3241914b4a73012486ea6f0d6648a0c378d45f8"
                             "b687456d302310100000000")},
        // Wellington activation.
        {1556121,
         *BlockHash::FromHex("1f744e5c1bcc40843c7ab65ad4c71fa1c733d5a90"
                             "0a2c9dbd606b80e00000000")},
        // Cowperthwaite activation.
        {1584486,
         *BlockHash::FromHex("70330cb465abc0f6b8de4e60119f18d7ca9fe21b6"
                             "15e2994e69edc0b00000000")},
        // Lee Kuan Yew activation.
        {1608805,
         *BlockHash::FromHex("2d59d3e40913037dce6c333f48ec964130c68b45a"
                             "281266004d00a0000000000")},
        // Augusto activation.
        {1635241,
         *BlockHash::FromHex("2dbd22bf8b5a7cfb4daffa14fdb837c74edb621ff"
                             "bdf8537227e2c0800000000")},
        // Schumpeter activation.
        {1661274,
         *BlockHash::FromHex("19c205d07a9deb26da7461dd8580912ab8f5a9bfd"
                             "ebd7d9fa5c20e0000000000")},
        // Shibusawa activation.
        {1687664,
         *BlockHash::FromHex("2f98565c0ec90bcec8b1f73d2fb58cc5afb67fed6"
                             "b99164acd090a0000000000")},
        // Obolensky activation.
        {1713793,
         *BlockHash::FromHex("840fa8edd048b26b297a3f02153e9218edd71da58"
                             "8a09c57b5b5080000000000")},
        // Menger activation.
        {1740286,
         *BlockHash::FromHex("20328f5f6762c580a577aba69b56c0cabdd32db1c"
                             "82bb1452fca020000000000")}}};

static CCheckpointData regTestCheckpointData = {
    .mapCheckpoints = {
        {0, *BlockHash::FromHex("06226e46111a0b59caaf126043eb5bbf28c34f3"
                                "a5e332a1fc7b2b73cf188910f")},
    }};

const CCheckpointData &CheckpointData(const ChainType chain) {
    switch (chain) {
        case ChainType::MAIN:
            return mainNetCheckpointData;
        case ChainType::TESTNET:
            return testNetCheckpointData;
        case ChainType::REGTEST:
            return regTestCheckpointData;
    }
    throw std::invalid_argument(
        strprintf("%s: Invalid ChainType value", __func__));
}
