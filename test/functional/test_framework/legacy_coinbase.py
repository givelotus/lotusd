#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The tests that still mine legacy coinbases on regtest.

A Lotus V2 block's coinbase is version 7 and names its parent and height.
Regtest also accepts a legacy coinbase (version 1 or 2) so that the tests
inherited from Bitcoin ABC and eCash keep working: they mine to wallet
addresses and spend those coinbases with the node wallet, which can't yet
spend native coins. Every test listed here opts out of version 7 coinbases
for that reason and shares a cached chain of legacy coinbases. Every other
test mines version 7 coinbases and shares a cached chain of those
(create_cache.py builds both). The list, and regtest's allowLegacyCoinbase,
go away once no test needs them.
"""

import os

REASON = (
    "mines to wallet addresses and spends the coinbases with the node wallet, "
    "which can't yet spend native coins"
)

LEGACY_COINBASE_TESTS = frozenset(
    {
        "abc-invalid-message.py",
        "abc_mining_avalanche_preconsensus.py",
        "abc_p2p_avalanche_contender_voting.py",
        "abc_p2p_avalanche_remote_proofs.py",
        "abc_p2p_avalanche_transaction_finalization.py",
        "abc_p2p_avalanche_transaction_voting.py",
        "abc_p2p_compactblocks.py",
        "abc_p2p_fullblocktest.py",
        "chronik_disable_token_index.py",
        "chronik_electrum_basic.py",
        "chronik_electrum_blockchain.py",
        "chronik_plugin_groups.py",
        "chronik_plugins.py",
        "chronik_plugins_setup.py",
        "chronik_script_batch_summary.py",
        "chronik_token_alp.py",
        "chronik_token_broadcast_txs.py",
        "chronik_token_burn.py",
        "chronik_token_id_group.py",
        "chronik_token_parse_failure.py",
        "chronik_token_script_group.py",
        "chronik_token_slp_fungible.py",
        "chronik_token_slp_mint_vault.py",
        "chronik_token_slp_nft1.py",
        "chronik_ws_avalanche.py",
        "combine_logs.py",
        "feature_bind_extra.py",
        "feature_bind_port_discover.py",
        "feature_bind_port_externalip.py",
        "feature_block.py",
        "feature_coinstatsindex.py",
        "feature_dbcrash.py",
        "feature_index_prune.py",
        "feature_maxuploadtarget.py",
        "feature_pruning.py",
        "feature_utxo_set_hash.py",
        "interface_http2.py",
        "interface_http2_limits.py",
        "interface_http2_websocket.py",
        "interface_usdt_net.py",
        "interface_usdt_utxocache.py",
        "interface_usdt_validation.py",
        "lotus_v2_loopback_tps_stress.py",
        "mempool_accept.py",
        "mempool_updatefromblock.py",
        "mining_pow_descriptor.py",
        "p2p_blocksonly.py",
        "p2p_dos_header_tree.py",
        "p2p_filter.py",
        "p2p_inv_download.py",
        "p2p_opportunistic_1p1c.py",
        "p2p_orphan_handling.py",
        "p2p_permissions.py",
        "p2p_websocket_http2.py",
        "p2p_webtransport_basic.py",
        "p2p_webtransport_browser_cert.py",
        "p2p_webtransport_bulk.py",
        "p2p_webtransport_fallback.py",
        "p2p_webtransport_limits.py",
        "p2p_webtransport_tls.py",
        "rpc_bind.py",
        "rpc_blockchain.py",
        "rpc_dumptxoutset.py",
        "rpc_fundrawtransaction.py",
        "rpc_packages.py",
        "rpc_rawtransaction.py",
        "rpc_scantxoutset.py",
        "rpc_signrawtransaction.py",
        "test_runner.py",
        "wallet_address_types.py",
        "wallet_backup.py",
        "wallet_create_tx.py",
        "wallet_descriptor.py",
        "wallet_pruning.py",
        "wallet_send.py",
        "wallet_timelock.py",
        "wallet_watchonly.py",
    }
)

ASSUMEUTXO = (
    "regtest's assumeutxo parameters commit to the UTXO set of the legacy "
    "cached chain"
)
LARGE_TRANSACTIONS = (
    "it pads transactions to tens of kilobytes or more with OP_RETURN outputs, "
    "and a native transaction's at most 256 outputs can't reach that size"
)

CHRONIK_LEGACY_TRANSACTIONS = (
    "it checks how Chronik reports legacy transactions that it builds by hand "
    "from legacy OP_TRUE coins; native transactions need checks of their own"
)

# Inherited tests that need legacy coins for a reason of their own.
LEGACY_SHAPE_TESTS = {
    "abc_wallet_standardness.py": (
        "it checks which legacy script types the wallet recognises and spends, "
        "and native coins can only pay native addresses"
    ),
    "chronik_avalanche.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_block_info.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_block_txs.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_lokad_id_group.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_mempool_conflicts.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_mempool_disconnectpool.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_pause.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_raw_tx.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_script_confirmed_txs.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_script_history.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_script_unconfirmed_txs.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_script_utxos.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_scripthash.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_spent_by.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_tx.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_tx_removal_order.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_unconfirmed_txs.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_ws_ordering.py": CHRONIK_LEGACY_TRANSACTIONS,
    "chronik_ws_script.py": CHRONIK_LEGACY_TRANSACTIONS,
    "feature_assumeutxo.py": ASSUMEUTXO,
    "feature_bip68_sequence.py": (
        "it tests BIP68 sequence locks, which only legacy transactions have; a "
        "native input's sequence selects its relative lock"
    ),
    "feature_fastprune.py": LARGE_TRANSACTIONS,
    "feature_reindex_readonly.py": (
        "it mines a coinbase output with 64 KB of OP_RETURN data to start a "
        "second block file, and a native output commits to its script by hash"
    ),
    "mining_prioritisetransaction.py": LARGE_TRANSACTIONS,
    "p2p_net_deadlock.py": LARGE_TRANSACTIONS,
    "rpc_createmultisig.py": (
        "it checks legacy P2SH multisig addresses, which native coins cannot "
        "pay; wallet_v2_native_spend checks native m-of-n policies"
    ),
    "rpc_psbt.py": (
        "it checks BIP 174 PSBTs of legacy transactions, including P2SH "
        "multisig; native transactions have their own PSBT format, which "
        "wallet_v2_native_spend checks"
    ),
    "wallet_assumeutxo.py": ASSUMEUTXO,
    "wallet_import_rescan.py": (
        "most of its variants import with importaddress or importmulti, which "
        "import legacy scripts, and native coins can only pay native addresses"
    ),
    "wallet_importdescriptors.py": (
        "it imports and activates legacy script descriptors such as sh(pkh()) "
        "and multi(), which have no native form, and native coins can only pay "
        "native addresses"
    ),
    "wallet_importmulti.py": (
        "importmulti imports legacy scripts, and native coins can only pay "
        "native addresses"
    ),
    "wallet_txn_clone.py": (
        "it checks the accounting of a clone malleated by signing again with "
        "another sighash type, and a native transaction's signatures are "
        "outside its TxID"
    ),
}

# Lotus V2 tests that still mine legacy coinbases, each with its reason.
V2_LEGACY_COINBASE_TESTS = {
    "feature_wallet_transaction_families.py": REASON,
    "mining_coinbase_version.py": (
        "it checks the legacy coinbase form against version 7, so it starts "
        "from the legacy default"
    ),
    "p2p_websocket_block_limits.py": (
        "it builds blocks with abc_p2p_fullblocktest's legacy coinbases"
    ),
    "wallet_v2_output_scripts.py": REASON,
}


def coinbase_version_for(script_path):
    """The -coinbaseversion a test's regtest nodes start with."""
    name = os.path.basename(script_path)
    if (
        name in LEGACY_COINBASE_TESTS
        or name in LEGACY_SHAPE_TESTS
        or name in V2_LEGACY_COINBASE_TESTS
    ):
        return 2
    return 7
