# Copyright (c) 2021 The Bitcoin ABC developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Utilities for avalanche tests."""

import random
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from .address import base58_to_byte
from .authproxy import JSONRPCException
from .key import ECKey, ECPubKey
from .messages import (
    MSG_AVA_PROOF,
    MSG_BLOCK,
    NODE_AVALANCHE,
    NODE_NETWORK,
    AvalancheDelegation,
    AvalancheHello,
    AvalanchePrefilledProof,
    AvalancheProof,
    AvalancheResponse,
    AvalancheVote,
    AvalancheVoteError,
    CInv,
    COutPoint,
    CTransaction,
    CTxOut,
    FromHex,
    TCPAvalancheResponse,
    calculate_shortid,
    hash256,
    lotus_v2_branch_leaf,
    msg_avahello,
    msg_avapoll,
    msg_avaproof,
    msg_avaproofs,
    msg_notfound,
    msg_tcpavaresponse,
)
from .p2p import P2PInterface, p2p_lock

if TYPE_CHECKING:
    from .test_framework import BitcoinTestFramework

from .test_node import ADDRESS_ECREG_UNSPENDABLE, TestNode
from .util import assert_equal, uint256_hex, wait_until_helper_internal
from .v7tx import (
    bip340_sign,
    coin_of,
    keyhash_program,
    new_v7_tx,
    regtest_native_address,
    signing_message,
    v2_op_true_txout,
    v2_txout,
    v7_input,
)
from .wallet_util import bytes_to_wif


def avalanche_proof_from_hex(proof_hex: str) -> AvalancheProof:
    return FromHex(AvalancheProof(), proof_hex)


def native_stake_address(priv_key: str) -> str:
    """The regtest address of the only lock a stake signed by priv_key (WIF)
    can name: the keyhash leaf of its x-only public key."""
    payload, _ = base58_to_byte(priv_key)
    key = ECKey()
    key.set(payload[:32], True)
    xonly = key.get_pubkey().get_bytes()[1:]
    return regtest_native_address(lotus_v2_branch_leaf(keyhash_program(xonly)))


def generate_stake_blocks(
    test_framework: "BitcoinTestFramework", node: TestNode, count: int, **kwargs
) -> List[str]:
    """Mine count blocks whose version 7 coinbases pay the native stake address
    of the node's deterministic key, so create_coinbase_stakes can stake them
    with that key."""
    return test_framework.generatetoaddress(
        node,
        count,
        native_stake_address(node.get_deterministic_priv_key().key),
        coinbase_version=7,
        **kwargs,
    )


def create_coinbase_stakes(
    node: TestNode, blockhashes: List[str], priv_key: str, amount: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Returns a list of dictionaries representing stakes, in a format
    compatible with the buildavalancheproof RPC, using only coinbase
    transactions.

    :param node: Test node used to get the block and coinbase data.
    :param blockhashes: List of block hashes, whose coinbase tx will be used
        as a stake.
    :param priv_key: Private key controlling the coinbase UTXO
    :param amount: If specified, this overwrites the amount information
        in the coinbase dicts.
    """
    blocks = [node.getblock(h, 2) for h in blockhashes]
    coinbases = [
        {
            "height": b["height"],
            "txid": b["tx"][0]["txid"],
            "n": 0,
            "value": b["tx"][0]["vout"][0]["value"],
        }
        for b in blocks
    ]

    return [
        {
            "txid": coinbase["txid"],
            "vout": coinbase["n"],
            "amount": amount or coinbase["value"],
            "height": coinbase["height"],
            "iscoinbase": True,
            "privatekey": priv_key,
        }
        for coinbase in coinbases
    ]


def get_utxos_in_blocks(node: TestNode, blockhashes: List[str]) -> List[Dict]:
    """Return all UTXOs in the specified list of blocks."""
    utxos = filter(
        lambda u: node.gettransaction(u["txid"])["blockhash"] in blockhashes,
        node.listunspent(),
    )
    return list(utxos)


def create_stakes(
    test_framework: "BitcoinTestFramework",
    node: TestNode,
    count: int,
    sync_fun=None,
) -> List[Dict[str, Any]]:
    """
    Create count stakes for the node's deterministic key by splitting mature
    native coinbase coins into 10 coins each, locked to its native stake
    address.

    This gives more stakes than create_coinbase_stakes can from the same
    number of blocks.

    :param node: Test node used to generate blocks and send transactions
    :param count: Number of stakes to return.
    """
    from .blocktools import COINBASE_MATURITY
    from .currency import RpcCurrency
    from .wallet import NativeMiniWallet

    sync_fun = test_framework.no_op if sync_fun is None else sync_fun
    priv_key = node.get_deterministic_priv_key().key
    payload, _ = base58_to_byte(priv_key)
    key = ECKey()
    key.set(payload[:32], True)
    program = keyhash_program(key.get_pubkey().get_bytes()[1:])

    wallet = NativeMiniWallet(node)
    currency = RpcCurrency.from_node(node)
    funding = (count + 9) // 10
    wallet.generate(funding)
    # Make the coinbases spendable.
    test_framework.generate(node, COINBASE_MATURITY, sync_fun=sync_fun)
    wallet.rescan_utxos()

    splits = []
    for _ in range(funding):
        tx = wallet.create_self_transfer_multi(num_outputs=10, confirmed_only=True)[
            "tx"
        ]
        tx.vout = [CTxOut(out.nValue, program) for out in tx.vout]
        wallet.sign_tx(tx)
        txid = wallet.sendrawtransaction(from_node=node, tx_hex=tx.serialize().hex())
        splits.append((txid, tx))

    # confirm the transactions
    heights = {}
    while node.getmempoolinfo()["size"] > 0:
        blockhash = test_framework.generate(node, 1, sync_fun=sync_fun)[0]
        block = node.getblock(blockhash, 1)
        heights.update({txid: block["height"] for txid in block["tx"]})

    stakes = []
    for txid, tx in splits:
        for n, out in enumerate(tx.vout):
            stakes.append(
                {
                    "txid": txid,
                    "vout": n,
                    "amount": currency.from_atoms(out.nValue),
                    "iscoinbase": False,
                    "height": heights[txid],
                    "privatekey": priv_key,
                }
            )

    return stakes[:count]


def spend_stake_tx(stake: Dict[str, Any], fee: int = 10_000) -> CTransaction:
    """A version 7 transaction spending a stake's native keyhash coin, made
    by native_stake_address or create_stakes, to the V2 OP_TRUE branch."""
    payload, _ = base58_to_byte(stake["privatekey"])
    secret = payload[:32]
    key = ECKey()
    key.set(secret, True)
    xonly = key.get_pubkey().get_bytes()[1:]
    program = keyhash_program(xonly)
    value = int(stake["amount"])
    tx = new_v7_tx()
    prevout = COutPoint(int(stake["txid"], 16), stake["vout"])
    tx.vin = [v7_input(prevout, program, [b"", xonly])]
    tx.vout = [v2_op_true_txout(value - fee)]
    coin = coin_of(v2_txout(value, lotus_v2_branch_leaf(program)))
    digest = signing_message(tx, [coin], 0, 0)
    tx.vin[0].vWitnesses = [(program, [], [bip340_sign(secret, digest), xonly])]
    return tx


def get_proof_ids(node):
    return [int(peer["proofid"], 16) for peer in node.getavalanchepeerinfo()]


def wait_for_proof(node, proofid_hex, expect_status="boundToPeer", timeout=60):
    """
    Wait for the proof to be known by the node. The expect_status is checked
    once after the proof is found and can be one of the following: "immature",
    "boundToPeer", "conflicting" or "finalized".
    """
    ret = {}

    def proof_found():
        nonlocal ret
        try:
            ret = node.getrawavalancheproof(proofid_hex)
            return True
        except JSONRPCException:
            return False

    wait_until_helper_internal(proof_found, timeout=timeout)
    assert ret.get(expect_status, False) is True


class NoHandshakeAvaP2PInterface(P2PInterface):
    """P2PInterface with avalanche capabilities"""

    def __init__(self):
        self.round = 0
        self.avahello = None
        self.avaresponses = []
        self.avapolls = []
        self.nodeid: Optional[int] = None
        super().__init__()

    def peer_connect(self, *args, **kwargs):
        create_conn = super().peer_connect(*args, **kwargs)

        # Save the nonce and extra entropy so they can be reused later.
        self.local_nonce = self.on_connection_send_msg.nNonce
        self.local_extra_entropy = self.on_connection_send_msg.nExtraEntropy

        return create_conn

    def peer_accept_connection(self, *args, **kwargs):
        create_conn = super().peer_accept_connection(*args, **kwargs)

        # Save the nonce and extra entropy so they can be reused later.
        self.local_nonce = self.on_connection_send_msg.nNonce
        self.local_extra_entropy = self.on_connection_send_msg.nExtraEntropy

        return create_conn

    def on_version(self, message):
        super().on_version(message)

        # Save the nonce and extra entropy so they can be reused later.
        self.remote_nonce = message.nNonce
        self.remote_extra_entropy = message.nExtraEntropy

    def on_avaresponse(self, message):
        self.avaresponses.append(message.response)

    def on_avapoll(self, message):
        self.avapolls.append(message.poll)

    def on_avahello(self, message):
        assert self.avahello is None
        self.avahello = message

    def send_avaresponse(self, avaround, votes, privkey, cooldown=0):
        response = AvalancheResponse(avaround, cooldown, votes)
        sig = privkey.sign_schnorr(response.get_hash())
        msg = msg_tcpavaresponse()
        msg.response = TCPAvalancheResponse(response, sig)
        self.send_without_ping(msg)

    def wait_for_avaresponse(self, timeout=5):
        self.wait_until(lambda: len(self.avaresponses) > 0, timeout=timeout)

        with p2p_lock:
            return self.avaresponses.pop(0)

    def send_poll(self, hashes, inv_type=MSG_BLOCK):
        msg = msg_avapoll()
        msg.poll.round = self.round
        self.round += 1
        for h in hashes:
            msg.poll.invs.append(CInv(inv_type, h))
        self.send_without_ping(msg)

    def send_proof(self, proof):
        msg = msg_avaproof()
        msg.proof = proof
        self.send_without_ping(msg)

    def get_avapoll_if_available(self):
        with p2p_lock:
            return self.avapolls.pop(0) if len(self.avapolls) > 0 else None

    def wait_for_avahello(self, timeout=5):
        self.wait_until(lambda: self.avahello is not None, timeout=timeout)

        with p2p_lock:
            return self.avahello

    def build_avahello(
        self,
        delegation: AvalancheDelegation,
        delegated_privkey: ECKey,
        max_elements: int = AvalancheHello.MAX_ELEMENT_POLL,
    ) -> msg_avahello:
        local_sighash = hash256(
            delegation.getid()
            + self.local_nonce.to_bytes(8, "little")
            + self.remote_nonce.to_bytes(8, "little")
            + self.local_extra_entropy.to_bytes(8, "little")
            + self.remote_extra_entropy.to_bytes(8, "little")
        )

        msg = msg_avahello()
        msg.hello.delegation = delegation
        msg.hello.sig = delegated_privkey.sign_schnorr(local_sighash)
        msg.hello.max_elements = max_elements

        return msg

    def send_avahello(
        self,
        delegation_hex: str,
        delegated_privkey: ECKey,
        max_elements: int = AvalancheHello.MAX_ELEMENT_POLL,
    ):
        delegation = FromHex(AvalancheDelegation(), delegation_hex)
        msg = self.build_avahello(delegation, delegated_privkey, max_elements)
        self.send_without_ping(msg)

        return msg.hello.delegation.proofid

    def send_avaproof(self, proof: AvalancheProof):
        msg = msg_avaproof()
        msg.proof = proof
        self.send_without_ping(msg)


class AvaP2PInterface(NoHandshakeAvaP2PInterface):
    def __init__(
        self,
        test_framework=None,
        node=None,
        payoutAddress=ADDRESS_ECREG_UNSPENDABLE,
        max_elements: int = AvalancheHello.MAX_ELEMENT_POLL,
        coinbase_utxos=1,
        treasury_payouts=None,
    ):
        if (test_framework is not None and node is None) or (
            node is not None and test_framework is None
        ):
            raise AssertionError(
                "test_framework and node should both be either set or None"
            )

        super().__init__()

        self.max_elements = max_elements

        self.master_privkey = None
        self.proof = None

        self.delegated_privkey = ECKey()
        self.delegated_privkey.generate()
        self.delegation = None

        if test_framework is not None and node is not None:
            self.master_privkey, self.proof = gen_proof(
                test_framework,
                node,
                coinbase_utxos=coinbase_utxos,
                payoutAddress=payoutAddress,
                treasury_payouts=treasury_payouts,
            )
            delegation_hex = node.delegateavalancheproof(
                uint256_hex(self.proof.limited_proofid),
                bytes_to_wif(self.master_privkey.get_bytes()),
                self.delegated_privkey.get_pubkey().get_bytes().hex(),
            )
            assert node.verifyavalanchedelegation(delegation_hex)

            self.delegation = FromHex(AvalancheDelegation(), delegation_hex)

    def on_version(self, message):
        super().on_version(message)

        avahello = msg_avahello()
        if self.delegation is not None:
            avahello = self.build_avahello(
                self.delegation, self.delegated_privkey, self.max_elements
            )
        elif self.proof is not None:
            avahello = self.build_avahello(
                AvalancheDelegation(
                    self.proof.limited_proofid,
                    self.master_privkey.get_pubkey().get_bytes(),
                ),
                self.master_privkey,
                self.max_elements,
            )

        self.send_without_ping(avahello)

    def on_getdata(self, message):
        super().on_getdata(message)

        not_found = []
        for inv in message.inv:
            if (
                inv.type == MSG_AVA_PROOF
                and self.proof is not None
                and inv.hash == self.proof.proofid
            ):
                self.send_avaproof(self.proof)
            else:
                not_found.append(inv)

        if len(not_found) > 0:
            self.send_without_ping(msg_notfound(not_found))


def get_ava_p2p_interface_no_handshake(
    node: TestNode, services=NODE_NETWORK | NODE_AVALANCHE
) -> NoHandshakeAvaP2PInterface:
    """Build and return a NoHandshakeAvaP2PInterface connected to the specified
    TestNode.
    """
    n = NoHandshakeAvaP2PInterface()
    node.add_p2p_connection(n, services=services)
    n.wait_for_verack()
    n.nodeid = node.getpeerinfo()[-1]["id"]

    return n


def get_ava_p2p_interface(
    test_framework: "BitcoinTestFramework",
    node: TestNode,
    services=NODE_NETWORK | NODE_AVALANCHE,
    stake_utxo_confirmations=1,
    sync_fun=None,
    payoutAddress=ADDRESS_ECREG_UNSPENDABLE,
    max_elements: int = AvalancheHello.MAX_ELEMENT_POLL,
    timeout: int = 5,
    coinbase_utxos=1,
    treasury_payouts=None,
) -> AvaP2PInterface:
    """Build and return an AvaP2PInterface connected to the specified TestNode.

    The proof stakes coinbase_utxos fresh coinbases, and votes for
    treasury_payouts ("<address or hex script>[:weight]" strings, empty for the
    built-in treasury slate).
    """
    n = AvaP2PInterface(
        test_framework,
        node,
        payoutAddress=payoutAddress,
        max_elements=max_elements,
        coinbase_utxos=coinbase_utxos,
        treasury_payouts=treasury_payouts,
    )
    assert n.master_privkey is not None
    assert n.proof is not None

    # Make sure the proof utxos are mature
    if stake_utxo_confirmations > 1:
        test_framework.generate(
            node,
            stake_utxo_confirmations - 1,
            sync_fun=test_framework.no_op if sync_fun is None else sync_fun,
        )

    assert node.verifyavalancheproof(n.proof.serialize().hex())

    proofid_hex = uint256_hex(n.proof.proofid)
    node.add_p2p_connection(n, services=services)
    n.nodeid = node.getpeerinfo()[-1]["id"]

    def avapeer_connected():
        node_list = []
        try:
            node_list = node.getavalanchepeerinfo(proofid_hex)[0]["node_list"]
        except BaseException:
            pass

        return n.nodeid in node_list

    wait_until_helper_internal(avapeer_connected, timeout=timeout * node.timeout_factor)

    return n


# Regtest's default treasury slate (RegtestDefaultTreasuryOutputs), which a
# proof with an empty treasury vote votes for: OP_1 and OP_2.
DEFAULT_TREASURY_SLATE = [
    ("51", 7000),
    ("52", 3000),
]


def treasury_outputs(slate, reward: int) -> List[CTxOut]:
    """Split reward satoshis over a slate of (script hex, weight) pairs, the
    remainder to the first output (ComputeProportionalTreasuryOutputs)."""
    total_weight = sum(weight for _, weight in slate)
    values = [reward * weight // total_weight for _, weight in slate]
    values[0] += reward - sum(values)
    return [
        CTxOut(nValue=value, scriptPubKey=bytes.fromhex(script))
        for (script, _), value in zip(slate, values)
    ]


def gen_proof(
    test_framework,
    node,
    coinbase_utxos=1,
    expiry=0,
    sync_fun=None,
    payoutAddress=ADDRESS_ECREG_UNSPENDABLE,
    treasury_payouts=None,
):
    blockhashes = generate_stake_blocks(
        test_framework,
        node,
        coinbase_utxos,
        sync_fun=test_framework.no_op if sync_fun is None else sync_fun,
    )

    privkey = ECKey()
    privkey.generate()

    stakes = create_coinbase_stakes(
        node, blockhashes, node.get_deterministic_priv_key().key
    )
    proof_hex = node.buildavalancheproof(
        42,
        expiry,
        bytes_to_wif(privkey.get_bytes()),
        stakes,
        payoutAddress,
        treasurypayouts=treasury_payouts or [],
    )

    return privkey, avalanche_proof_from_hex(proof_hex)


def build_raw_msg_avaproofs(
    proofs: List[AvalancheProof],
    prefilled_proofs: Optional[List[AvalanchePrefilledProof]] = None,
    key_pair: Optional[List[int]] = None,
) -> msg_avaproofs:
    if key_pair is None:
        key_pair = [random.randint(0, 2**64 - 1)] * 2

    msg = msg_avaproofs()
    msg.key0 = key_pair[0]
    msg.key1 = key_pair[1]
    msg.prefilled_proofs = prefilled_proofs or []
    msg.shortids = [
        calculate_shortid(msg.key0, msg.key1, proof.proofid) for proof in proofs
    ]

    return msg


def build_msg_avaproofs(
    proofs: List[AvalancheProof],
    prefilled_proofs: Optional[List[AvalancheProof]] = None,
    key_pair: Optional[List[int]] = None,
) -> msg_avaproofs:
    proofids = sorted([p.proofid for p in proofs])
    indexed_prefilled_proofs = []
    if prefilled_proofs:
        for proof in sorted(prefilled_proofs, key=lambda p: p.proofid):
            indexed_prefilled_proofs.append(
                AvalanchePrefilledProof(proofids.index(proof.proofid), proof)
            )
    return build_raw_msg_avaproofs(proofs, indexed_prefilled_proofs, key_pair)


def can_find_inv_in_poll(
    quorum,
    inv_hashes,
    response=AvalancheVoteError.ACCEPTED,
    other_response=AvalancheVoteError.ACCEPTED,
    unexpected_hashes=None,
    response_map: Optional[dict] = None,
    cooldown=0,
):
    found_hash = False

    if not isinstance(inv_hashes, list):
        inv_hashes = [inv_hashes]

    for n in quorum:
        poll = n.get_avapoll_if_available()

        # That node has not received a poll
        if poll is None:
            continue

        # We got a poll, check for the hash and repond
        votes = []
        for inv in poll.invs:
            # Vote to everything but our searched inv
            r = other_response

            if response_map is not None and response_map.get(inv.type, None):
                r = response_map[inv.type]

            # Look for what we expect
            if inv.hash in inv_hashes:
                r = response
                found_hash = True

            assert inv.hash not in (unexpected_hashes or []), (
                f"Unexpected inv hash {inv.hash} found in list {unexpected_hashes}"
            )

            votes.append(AvalancheVote(r, inv.hash))

        n.send_avaresponse(poll.round, votes, n.delegated_privkey, cooldown)

    return found_hash


def assert_response(
    poll_node: AvaP2PInterface, avakey: ECPubKey, expected: List[AvalancheVote]
):
    response = poll_node.wait_for_avaresponse()
    r = response.response

    # Verify signature.
    assert avakey.verify_schnorr(response.sig, r.get_hash())

    # Verify correct votes list
    votes = r.votes
    assert_equal(len(votes), len(expected))
    for i in range(0, len(votes)):
        assert_equal(repr(votes[i]), repr(expected[i]))
