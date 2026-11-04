// Copyright (c) 2025 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

use std::fs;

use assert_cmd::Command;
use tempfile::NamedTempFile;

/// Helper function to create a test command
#[allow(dead_code)]
pub fn proof_manager_cmd() -> Command {
    Command::cargo_bin("proof-manager-cli").unwrap()
}

/// Helper function to create a temporary file with content
#[allow(dead_code)]
pub fn create_temp_file(content: &str) -> NamedTempFile {
    let temp_file = NamedTempFile::new().unwrap();
    fs::write(temp_file.path(), content).unwrap();
    temp_file
}

/// Helper function to load JSON test vectors from files
#[allow(dead_code)]
pub fn load_test_vector(filename: &str) -> String {
    let path = format!("tests/vectors/{}", filename);
    std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("Failed to read test vector {}: {}", path, e)
    })
}

/// Common test constants
#[allow(dead_code)]
pub const TEST_PRIVATE_KEY: &str =
    "0000000000000000000000000000000000000000000000000000000000000002";
#[allow(dead_code)]
pub const PROOF_MASTER_PRIVATE_KEY: &str =
    "12b004fff7f4b69ef8650e767f18f11ede158148b425660723b9f9a66e61f747";
#[allow(dead_code)]
pub const STAKES_PRIVATE_KEY: &str =
    "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";

// Test vectors from electrum-abc test_avalanche.py, in the V2 format: each
// has an empty treasury vote, so its master signature and proof IDs were
// recomputed with the node's functional test framework.

/// Test vector 1: Single stake proof from test_avalanche.py
#[allow(dead_code)]
pub const EXPECTED_PROOF1: &str =
    "2a00000000000000fff053650000000021030b4c866585dd868a9d62348a9cd008d6a31293\
    7048fff31670e7e920cfc7a74401b7fc19792583e9cb39843fc5e22a4e3648ab1cb18a70290\
    b341ee8d4f550ae24000000001027000000000000788814004104d0de0aaeaefad02b8bdc8a\
    01a1b8b11c696bd3d66a2c5f10780d95b7df42645cd85228a6fb29940e858e7e55842ae2bd1\
    15d1ed7cc0e82d934e929c97648cb0abd9740c85a05a7d543c3d301273d79ff7054758579e3\
    0cc05cdfe1aca3374adfe55104b409ffce4a2f19d8a5981d5f0c79b23edac73352ab2898aca\
    8927028250000d1f4322c6e486d04566a3c71989ffecadc1fc775ac741b9f4d857d09ec2c6b\
    619505330dd8d384cf301459ac16803a0c29fd0701dabc87f8fbdd36b77ed0e27e";
#[allow(dead_code)]
pub const EXPECTED_LIMITED_ID1: &str =
    "c068a1c43f8ed6549416e4c47326e8d6c8df127808c3c5b17cf8c1eecf5eb90e";
#[allow(dead_code)]
pub const EXPECTED_PROOF_ID1: &str =
    "e1d5797eb00ca1a3ae4328fa1735516d0666039f4ba1f11864ced2ae90f1a6da";

/// Test vector 2: Three stakes proof from test_avalanche.py
#[allow(dead_code)]
pub const EXPECTED_PROOF2: &str =
    "c964aa6fde575e4ce8404581c7be874e21023beefdde700a6bc02036335b4df141c8bc67bb\
    05a971f5ac2745fd683797dde3030b1e5f35704cb63360aa3d5f444ee35eea4c154c1af6d4e\
    7595b409ada4b42377764698a915c2ac4000000000f28db322102449fb5237efe8f647d32e8\
    b64f06c22d1d40368eaca2a71ffc6a13ecc8bce680da44b13031186044cd54f0084dcbe703b\
    db74058a1ddd3efffb347c04d45ced339a41eecedad05f8380a4115016404a2787f51e27165\
    171976d1925944df0231e4ed76e1f19b2c2a0fcc069b4ace4a078cb5cc31e9e19b266d0af41\
    ea8bb0c30c8b47c95a856d9aa000000007dfdd89a2102449fb5237efe8f647d32e8b64f06c2\
    2d1d40368eaca2a71ffc6a13ecc8bce68019201c99059772f6452efb50579edc11370a94ea0\
    b7fc61f22cbacc1339a22a04a41b20066c617138d715d95629a837e4f74633f823dddda0a0a\
    40d0f37b59a4ac098c86414715db364a4e32216084c561acdd79e0860b1fdf7497b159cb132\
    30451200296c902ee000000009f2bc7392102449fb5237efe8f647d32e8b64f06c22d1d4036\
    8eaca2a71ffc6a13ecc8bce6800eb604ecae881ce1eb68dcc1f94725f70aedec1e60077b59e\
    b4ce4b44d5475ba16b8b0b370cad583eaf342b4442bc0f09001f1cb1074526c58f2047892f7\
    9c252321038439233261789dd340bdc1450172d9c671b72ee8c0b2736ed2a3a250760897fda\
    c0095f7a1dac628dd856bf80755b80f84026ae96b43e2646f0dad9bb02b3659d7ad577ab0bb\
    3377f71d3ed0b1d955b3d0c6737eb7627cae1e2aadd3790798a8273f";
#[allow(dead_code)]
pub const EXPECTED_LIMITED_ID2: &str =
    "f1a89ab58f5d53ce28f4fede0d921ff063021d6a0d895d5ca5300c824d4f4b5b";
#[allow(dead_code)]
pub const EXPECTED_PROOF_ID2: &str =
    "7d83396ee20cc7443ea3024d35c1c8fba5030ebffa52b849da807aa6d28ecc8b";

// Test delegation from test_avalanche.py
#[allow(dead_code)]
pub const EXPECTED_DELEGATION_HEX: &str =
    "46116afa1abaab88b96c115c248b77c7d8e099565c5fb40731482c6655ca450d21023beefd\
    de700a6bc02036335b4df141c8bc67bb05a971f5ac2745fd683797dde3012103e49f9df52de\
    2dea81cf7838b82521b69f2ea360f1c4eed9e6c89b7d0f9e645ef7d512ddbea7c88dcf38412\
    b58374856a466e165797a69321c0928a89c64521f7e2e767c93de645ef5125ec901dcd51347\
    787ca29771e7786bbe402d2d5ead0dc";
#[allow(dead_code)]
pub const EXPECTED_DELEGATION_ID: &str =
    "ffcd49dc98ebdbc90e731a7b0c89939bfe082f15f3aa82aca657176b83669185";

// Delegations of EXPECTED_PROOF1 in the V2 format, after Electrum
// test_avalanche.py's TestAvalancheDelegationBuilder test case. Their level
// signatures were checked with the node's functional test framework.
#[allow(dead_code)]
pub const EXPECTED_1LEVEL_DELEGATION_HEX: &str =
    "0eb95ecfeec1f87cb1c5c3087812dfc8d6e82673c4e4169454d68e3fc4a168c021030b4c86\
    6585dd868a9d62348a9cd008d6a312937048fff31670e7e920cfc7a744012103e49f9df52de\
    2dea81cf7838b82521b69f2ea360f1c4eed9e6c89b7d0f9e645ef73afda5b422619dbee9642\
    43846aaadf3894ac0146afc2b026d5d93e198115dd26598ff8f845c1fb1e3658f9cdfdc8f4b\
    0b4c10cb3bed5b6082f276492350ce4";

#[allow(dead_code)]
pub const EXPECTED_2LEVEL_DELEGATION_HEX: &str =
    "0eb95ecfeec1f87cb1c5c3087812dfc8d6e82673c4e4169454d68e3fc4a168c021030b4c86\
    6585dd868a9d62348a9cd008d6a312937048fff31670e7e920cfc7a744022103e49f9df52de\
    2dea81cf7838b82521b69f2ea360f1c4eed9e6c89b7d0f9e645ef73afda5b422619dbee9642\
    43846aaadf3894ac0146afc2b026d5d93e198115dd26598ff8f845c1fb1e3658f9cdfdc8f4b\
    0b4c10cb3bed5b6082f276492350ce42103aac52f4cfca700e7e9824298e0184755112e32f3\
    59c832f5f6ad2ef62a2c024a9e1f89a2f6d66fe7debae92195924a76b6f266088f6fdd09f85\
    cc1096589f880eb97d1b785174f124d8bdff7a93250c5deb1a9eb96aa0069697cc03caa2314\
    37";

/// Test vector for stakes roundtrip
#[allow(dead_code)]
pub const EXPECTED_STAKES_HEX: &str =
    "b7fc19792583e9cb39843fc5e22a4e3648ab1cb18a70290b341ee8d4f550ae240000000010\
    27000000000000788814004104d0de0aaeaefad02b8bdc8a01a1b8b11c696bd3d66a2c5f107\
    80d95b7df42645cd85228a6fb29940e858e7e55842ae2bd115d1ed7cc0e82d934e929c97648\
    cb0abd9740c85a05a7d543c3d301273d79ff7054758579e30cc05cdfe1aca3374adfe55104b\
    409ffce4a2f19d8a5981d5f0c79b23edac73352ab2898aca892702825";
#[allow(dead_code)]
pub const EXPECTED_STAKE_ID: &str =
    "6a7c6d1790a370ba1324e3d49e23d7eaf5850988437111a0a1b51433ceb4183e";

/// A proof voting 7000:3000 for a P2PKH and a P2SH treasury payout, made with
/// the node's functional test framework
#[allow(dead_code)]
pub const TREASURY_VOTE_PROOF_HEX: &str =
    "2a00000000000000802b437a0000000021030b4c866585dd868a9d62348a9cd008d6a31293\
    7048fff31670e7e920cfc7a7440124ae50f5d4e81e340b29708ab11cab48364e2ae2c53f843\
    9cbe983257919fcb70000000000e40b5402000000788814004104d0de0aaeaefad02b8bdc8a\
    01a1b8b11c696bd3d66a2c5f10780d95b7df42645cd85228a6fb29940e858e7e55842ae2bd1\
    15d1ed7cc0e82d934e929c97648cb0a8fe1b5a666286fa88c7f3b4d149797d028437630fe25\
    173ec93f5838fd72198965bc200213c859894b6a2a9e68acdda09ba58e34561245de3551544\
    31637e4c31976a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac021976a9141111\
    11111111111111111111111111111111111188ac581b000017a914222222222222222222222\
    222222222222222222287b80b00004934a6f49955532f49d2e3bdf0450ccbe6a609565f686d\
    be5fde65bd17492e6f6624d7453b5d924ac47a65a88e0128593c707b82db768f2532293becc\
    0facb71";
#[allow(dead_code)]
pub const TREASURY_VOTE_PROOF_ID: &str =
    "33ab88a5058ff7ce088eb70824459847ebf7c86f526fb87afe0623b424cd28cb";
