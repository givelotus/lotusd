# Copyright (c) 2023 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.blocktools import (
    GENESIS_BLOCK_HASH,
    GENESIS_CB_SCRIPT_PUBKEY,
    GENESIS_CB_SCRIPT_SIG,
    GENESIS_CB_TXID,
    TIME_GENESIS_BLOCK,
)

# The regtest genesis coinbase pays nothing: its one output is an empty burn,
# which Chronik reports as OP_RETURN followed by the output's encoding.
GENESIS_NATIVE_OUTPUT = GENESIS_CB_SCRIPT_PUBKEY


def genesis_cb_tx():
    # Framework setup adds the profile-specific generated protobuf module path.
    from test_framework.chronik.client import pb

    return pb.Tx(
        txid=bytes.fromhex(GENESIS_CB_TXID)[::-1],
        version=7,
        inputs=[
            pb.TxInput(
                prev_out=pb.OutPoint(txid=bytes(32), out_idx=0),
                input_script=bytes(GENESIS_CB_SCRIPT_SIG),
                sequence_no=0xFFFFFFFF,
            )
        ],
        outputs=[
            pb.TxOutput(
                sats=0,
                output_script=GENESIS_NATIVE_OUTPUT,
            )
        ],
        lock_time=0,
        block=pb.BlockMetadata(
            hash=bytes.fromhex(GENESIS_BLOCK_HASH)[::-1],
            height=0,
            timestamp=TIME_GENESIS_BLOCK,
        ),
        time_first_seen=0,
        # The size of the genesis coinbase's own bytes.
        size=115,
        is_coinbase=True,
        tx_status=pb.TX_STATUS_CONFIRMED,
    )
