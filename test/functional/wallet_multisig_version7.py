#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A 2-of-3 multisig address held by three wallets, in version 7.

The node is configured as on a public network. Three wallets each contribute
one key. createmultisig and addmultisigaddress give all of them the same
native address, which commits to the script

    <key_1> <key_2> <key_3> 2 3 CHECKMULTISIG

Each wallet sees the coins paid to the address. A payment from it is prepared
as a native PSBT by any one wallet (walletcreatefundednativepsbt with the
address as `from`), signed by two wallets in turn or in parallel, finalized
into the witness `bitfield sig sig`, accepted by the mempool and mined, with
the change back at the address. The fee is fixed before anyone signs and is
exactly what the node asks of the signed transaction.

One signature, a signature under another key's slot, and a wallet outside the
set never yield a transaction. A wallet's dump, imported into a new wallet,
gives it the address again: it sees the coins and signs for them.
"""

import os
from base64 import b64decode, b64encode
from decimal import Decimal

from test_framework.fees import BYTE_COST, SIGNATURE_CHECK_COST
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ATOMS = 10**6  # atoms per XPI
REQUIRED = 2
# Static cost of the 2-of-3 script, as in checkmultisig_vectors.json: its 102
# bytes, two signature checks, and ten units for the pushes and constants.
SPEND_COST = 102 + REQUIRED * SIGNATURE_CHECK_COST + 10
INCOMPLETE = "native PSBT multisig has 1 of 2 required signatures"
# The native PSBT input fields are keyed by a ten-byte prefix, a one-byte
# field number, and here the witness and key index. A signing request is field
# 3 and a signature field 4.
FIELD_PREFIX_HEX = 20
REQUEST_FIELD = "03"
SIGNATURE_FIELD = "04"


class WalletMultisigVersion7Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                # The values a public network has; the framework's regtest
                # config selects the inherited ones.
                "-coinbaseversion=7",
                "-wallettxversion=7",
                "-acceptnonstdtxn=0",
            ]
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        funder = node.get_wallet_rpc(self.default_wallet_name)
        mining = funder.getnewaddress("mining", "native")
        node.rpc.generatetoaddress(110, mining)
        rate = node.getfeerateinfo()["indexed_feerate_per_kcu"]

        self.log.info("Three wallets, one key each")
        signers = []
        pubkeys = []
        own_addresses = []
        for name in ("alice", "bob", "carol"):
            node.createwallet(name)
            wallet = node.get_wallet_rpc(name)
            address = wallet.getnewaddress("multisig key", "native")
            signers.append(wallet)
            own_addresses.append(address)
            pubkeys.append(wallet.getaddressinfo(address)["pubkey"])
        alice, bob, carol = signers

        self.log.info("createmultisig gives the native address of the script")
        created = node.createmultisig(REQUIRED, pubkeys, "native")
        multisig = created["address"]
        assert multisig.startswith("rxpi1")
        # The x coordinate of each key in the order given, then 2, 3 and the
        # opcode. The counts are one-byte constants.
        script = "".join("20" + key[2:] for key in pubkeys) + "4f" + "50" + "c4"
        assert_equal(created["redeemScript"], script)
        assert "descriptor" not in created
        assert_equal(node.validateaddress(multisig)["isvalid"], True)
        # The order of the keys is part of the address.
        assert (
            node.createmultisig(REQUIRED, pubkeys[::-1], "native")["address"]
            != multisig
        )
        # Regtest still has the inherited form, and it is what regtest gives
        # when no type is named.
        inherited = node.createmultisig(REQUIRED, pubkeys)
        assert_equal(inherited, node.createmultisig(REQUIRED, pubkeys, "legacy"))
        assert not inherited["address"].startswith("rxpi1")
        assert "descriptor" in inherited

        self.log.info("Refusals of createmultisig")
        assert_raises_rpc_error(
            -8, "1 to 64 keys", node.createmultisig, 4, pubkeys, "native"
        )
        assert_raises_rpc_error(
            -8, "1 to 64 keys", node.createmultisig, 0, pubkeys, "native"
        )
        assert_raises_rpc_error(
            -8,
            "Duplicate multisig key",
            node.createmultisig,
            2,
            pubkeys + pubkeys[:1],
            "native",
        )
        assert_raises_rpc_error(
            -8, "Unknown address_type", node.createmultisig, 2, pubkeys, "bech32"
        )

        self.log.info("addmultisigaddress gives each wallet the same address")
        for index, wallet in enumerate(signers):
            # A wallet may name its own key by its address.
            keys = list(pubkeys)
            keys[index] = own_addresses[index]
            added = wallet.addmultisigaddress(REQUIRED, keys, "shared", "native")
            assert_equal(added, created)
            info = wallet.getaddressinfo(multisig)
            assert_equal(info["native"], True)
            assert_equal(info["iswatchonly"], True)
            assert_equal(info["ismine"], False)
            assert_equal(info["script"], "multisig")
            assert_equal(info["hex"], script)
            assert_equal(info["sigsrequired"], REQUIRED)
            assert_equal(info["pubkeys"], [key[2:] for key in pubkeys])
            assert_equal(info["labels"], ["shared"])
        # Adding it again changes nothing.
        assert_equal(
            alice.addmultisigaddress(REQUIRED, pubkeys, "shared", "native"), created
        )

        self.log.info("The wallets see the coins paid to the address")
        for amount in (1000, 400):
            funder.sendtoaddress(multisig, amount)
        node.rpc.generatetoaddress(1, mining)
        for wallet in signers:
            coins = wallet.listunspent()
            assert_equal(
                sorted(coin["amount"] for coin in coins),
                [Decimal("400"), Decimal("1000")],
            )
            for coin in coins:
                assert_equal(coin["address"], multisig)
                assert_equal(coin["label"], "shared")
                assert_equal(coin["spendable"], False)
            assert_equal(wallet.getreceivedbyaddress(multisig), Decimal("1400"))
            # Not money this wallet can spend alone.
            assert_equal(wallet.getbalance(), Decimal("0"))
            assert_equal(wallet.getbalances()["watchonly"]["trusted"], Decimal("1400"))

        def coins_of_multisig():
            return sorted(coin["amount"] for coin in alice.listunspent())

        def check_and_mine(prepared, final_hex, payee, amount):
            """The signed transaction is version 7, pays exactly the fee fixed
            before signing, which is what the node asks for its cost, is
            accepted and is mined."""
            tx = node.decoderawtransaction(final_hex)
            assert_equal(tx["version"], 7)
            accepted = node.testmempoolaccept([final_hex])[0]
            assert_equal(accepted["allowed"], True)
            fee = int(prepared["fee"] * ATOMS)
            assert_equal(int(accepted["fees"]["base"] * ATOMS), fee)
            # Its cost is its bytes and, for each coin spent, the script's
            # static cost with two signature checks: m and n are constants
            # directly before the opcode, so no third check is charged.
            cost = BYTE_COST * (len(final_hex) // 2) + SPEND_COST * len(tx["vin"])
            assert_equal(fee, -(-cost * rate // 1000))
            txid = node.sendrawtransaction(final_hex)
            assert_equal(node.getrawmempool(), [txid])
            block = node.rpc.generatetoaddress(1, mining)[0]
            assert txid in node.getblock(block)["tx"]
            assert_equal(funder.getreceivedbyaddress(payee), amount)
            return tx

        self.log.info("Alice prepares a payment; Alice then Bob sign it")
        payee = funder.getnewaddress("from the three", "native")
        prepared = alice.walletcreatefundednativepsbt(
            [{payee: Decimal("300")}], [], multisig
        )
        assert_equal(prepared["changepos"], 1)
        unsigned = prepared["psbt"]
        # Nothing is signed yet, and nobody can finalize it.
        result = node.finalizepsbt(unsigned)
        assert_equal(result["complete"], False)
        assert "hex" not in result
        assert "multisig has 0 of 2 required signatures" in result["error"]

        once = alice.walletprocesspsbt(unsigned)
        assert_equal(once["signed_slots"], 1)
        assert_equal(once["complete"], False)
        assert_equal(once["error"], INCOMPLETE)
        self.log.info("One signature of two is not a transaction")
        result = node.finalizepsbt(once["psbt"])
        assert_equal(result["complete"], False)
        assert_equal(result["error"], INCOMPLETE)
        assert "hex" not in result
        # Signing again with the same wallet adds nothing.
        again = alice.walletprocesspsbt(once["psbt"])
        assert_equal(again["signed_slots"], 0)
        assert_equal(again["complete"], False)
        assert_equal(again["psbt"], once["psbt"])

        twice = bob.walletprocesspsbt(once["psbt"])
        assert_equal(twice["signed_slots"], 1)
        assert_equal(twice["complete"], True)
        final = node.finalizepsbt(twice["psbt"])
        assert_equal(final["complete"], True)
        tx = check_and_mine(prepared, final["hex"], payee, Decimal("300"))
        # One coin spent; the change went back to the address.
        assert_equal(len(tx["vin"]), 1)
        change = Decimal("1000") - Decimal("300") - prepared["fee"]
        assert_equal(coins_of_multisig(), sorted([Decimal("400"), change]))
        for wallet in signers:
            assert_equal(
                wallet.getbalances()["watchonly"]["trusted"], Decimal("400") + change
            )

        self.log.info("Carol prepares; Bob and Carol sign copies; they are combined")
        payee = funder.getnewaddress("from two others", "native")
        # More than either coin: both are spent, each with its own witness.
        amount = Decimal("900")
        prepared = carol.walletcreatefundednativepsbt([{payee: amount}], [], multisig)
        by_bob = bob.walletprocesspsbt(prepared["psbt"])
        by_carol = carol.walletprocesspsbt(prepared["psbt"])
        for part in (by_bob, by_carol):
            assert_equal(part["signed_slots"], 2)
            assert_equal(part["complete"], False)
        combined = node.combinepsbt([by_carol["psbt"], by_bob["psbt"]])
        final = node.finalizepsbt(combined)
        assert_equal(final["complete"], True)
        tx = check_and_mine(prepared, final["hex"], payee, amount)
        assert_equal(len(tx["vin"]), 2)
        assert_equal(len(coins_of_multisig()), 1)

        self.log.info("The fee can be taken from the payment")
        payee = funder.getnewaddress("net", "native")
        prepared = bob.walletcreatefundednativepsbt(
            [{payee: Decimal("50")}], [0], multisig
        )
        signed = carol.walletprocesspsbt(
            alice.walletprocesspsbt(prepared["psbt"])["psbt"]
        )
        assert_equal(signed["complete"], True)
        check_and_mine(
            prepared,
            node.finalizepsbt(signed["psbt"])["hex"],
            payee,
            Decimal("50") - prepared["fee"],
        )

        self.log.info("All three may sign")
        payee = funder.getnewaddress("unanimous", "native")
        prepared = alice.walletcreatefundednativepsbt(
            [{payee: Decimal("10")}], [], multisig
        )
        psbt = prepared["psbt"]
        for wallet in (carol, bob, alice):
            psbt = wallet.walletprocesspsbt(psbt)["psbt"]
        check_and_mine(prepared, node.finalizepsbt(psbt)["hex"], payee, Decimal("10"))

        self.log.info("A wallet outside the set cannot fund or sign")
        payee = funder.getnewaddress("never paid", "native")
        assert_raises_rpc_error(
            -5,
            "is not a multisig address of this wallet",
            funder.walletcreatefundednativepsbt,
            [{payee: Decimal("10")}],
            [],
            multisig,
        )
        # Nor is a key-hash address a multisig address.
        assert_raises_rpc_error(
            -5,
            "is not a multisig address of this wallet",
            alice.walletcreatefundednativepsbt,
            [{payee: Decimal("10")}],
            [],
            own_addresses[0],
        )
        prepared = alice.walletcreatefundednativepsbt(
            [{payee: Decimal("10")}], [], multisig
        )
        once = alice.walletprocesspsbt(prepared["psbt"])
        outsider = funder.walletprocesspsbt(once["psbt"])
        assert_equal(outsider["signed_slots"], 0)
        assert_equal(outsider["complete"], False)
        assert_equal(outsider["error"], INCOMPLETE)
        assert_equal(outsider["psbt"], once["psbt"])

        self.log.info("A signature under another key's slot is refused")
        # Carol's signature, moved to the slot that asks Bob's key.
        by_carol = carol.walletprocesspsbt(prepared["psbt"])["psbt"]
        fields = node.decodepsbt(by_carol)["inputs"][0]
        (prefix,) = {key[:FIELD_PREFIX_HEX] for key in fields}
        REQUEST = prefix + REQUEST_FIELD
        SIGNATURE = prefix + SIGNATURE_FIELD
        (carol_signature,) = [key for key in fields if key.startswith(SIGNATURE)]
        requests = {
            fields[key][4:]: key[len(REQUEST) :]
            for key in fields
            if key.startswith(REQUEST)
        }
        # Each request names the key it asks; its slot is the key's index.
        assert_equal(sorted(requests), sorted(key[2:] for key in pubkeys))
        assert_equal(carol_signature[len(SIGNATURE) :], requests[pubkeys[2][2:]])
        bob_slot = requests[pubkeys[1][2:]]
        raw = b64decode(by_carol)
        moved = raw.replace(
            bytes.fromhex(carol_signature), bytes.fromhex(SIGNATURE + bob_slot)
        )
        assert moved != raw
        forged = node.combinepsbt([b64encode(moved).decode(), once["psbt"]])
        # Two slots hold signatures, but one is not by its key.
        slots = [
            key
            for key in node.decodepsbt(forged)["inputs"][0]
            if key.startswith(SIGNATURE)
        ]
        assert_equal(len(slots), 2)
        result = node.finalizepsbt(forged)
        assert_equal(result["complete"], False)
        assert_equal(result["error"], "invalid native PSBT partial signature")
        assert "hex" not in result
        for wallet in (alice, bob, carol):
            assert_raises_rpc_error(
                -4,
                "invalid native PSBT partial signature",
                wallet.walletprocesspsbt,
                forged,
            )

        self.log.info("None of the refused PSBTs paid anyone")
        assert_equal(node.getrawmempool(), [])
        assert_equal(funder.getreceivedbyaddress(payee, 0), Decimal("0"))

        self.log.info("The wallets still know the address after a restart")
        before = coins_of_multisig()
        self.restart_node(0, self.extra_args[0])
        for name in ("alice", "bob", "carol"):
            node.loadwallet(name)
        alice, bob, carol = (
            node.get_wallet_rpc(name) for name in ("alice", "bob", "carol")
        )
        funder = node.get_wallet_rpc(self.default_wallet_name)
        assert_equal(sorted(c["amount"] for c in alice.listunspent()), before)
        prepared = carol.walletcreatefundednativepsbt(
            [{payee: Decimal("10")}], [], multisig
        )
        signed = alice.walletprocesspsbt(
            carol.walletprocesspsbt(prepared["psbt"])["psbt"]
        )
        check_and_mine(
            prepared, node.finalizepsbt(signed["psbt"])["hex"], payee, Decimal("10")
        )

        self.log.info("A dump imported into a new wallet keeps the address")
        dump = os.path.join(self.options.tmpdir, "alice.dump")
        alice.dumpwallet(dump)
        node.createwallet("alice_restored")
        restored = node.get_wallet_rpc("alice_restored")
        restored.importwallet(dump)
        info = restored.getaddressinfo(multisig)
        assert_equal(info["iswatchonly"], True)
        assert_equal(info["script"], "multisig")
        assert_equal(info["hex"], script)
        assert_equal(sorted(c["amount"] for c in restored.listunspent()), coins_of_multisig())
        assert_equal(
            restored.getbalances()["watchonly"]["trusted"],
            alice.getbalances()["watchonly"]["trusted"],
        )
        self.log.info("The restored wallet prepares and signs a payment with Bob")
        payee = funder.getnewaddress("after the restore", "native")
        prepared = restored.walletcreatefundednativepsbt(
            [{payee: Decimal("10")}], [], multisig
        )
        once = restored.walletprocesspsbt(prepared["psbt"])
        assert_equal(once["signed_slots"], 1)
        signed = bob.walletprocesspsbt(once["psbt"])
        assert_equal(signed["complete"], True)
        check_and_mine(
            prepared, node.finalizepsbt(signed["psbt"])["hex"], payee, Decimal("10")
        )


if __name__ == "__main__":
    WalletMultisigVersion7Test().main()
