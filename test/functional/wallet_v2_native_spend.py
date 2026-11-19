#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The ordinary wallet spends native coins and native m-of-n (xpimulti/1) coins.

Covers matured native coinbase spends with sendtoaddress/sendmany/send, the
C14b fee floor and C14c dust limit, descriptor and encrypted wallets, and a
2-of-3 treasury: a watch-only descriptor wallet creates the PSBT and separate
signer wallets on another node sign it. Multisig roots are checked against
the independent Python reference in test_framework/xpimulti.py.
"""

from base64 import b64encode
from decimal import Decimal

from test_framework.key import ECKey
from test_framework.messages import (
    XEC,
    CTransaction,
    FromHex,
    ser_compact_size,
    ser_string,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)
from test_framework.wallet_util import bytes_to_wif
from test_framework.xpiaddr import encode
from test_framework.xpimulti import policy as reference_policy

ATOM = Decimal(1) / XEC
# The node's consensus profile (kDefaultMonetaryProfile): DUST_LIMIT and
# MIN_FEE_PER_KB, in atoms. The wallet reads the same profile.
DUST = 3 * ATOM
MIN_FEE_PER_KB = 1000


def prop(subtype, keydata=b""):
    return (b"\xfc\x08lotus-v2" + ser_compact_size(subtype) + keydata).hex()


def encode_psbt(document):
    maps = [document["global_map"], *document["inputs"], *document["outputs"]]
    wire = b"psbt\xff"
    for mapping in maps:
        wire += (
            b"".join(
                ser_string(bytes.fromhex(key)) + ser_string(bytes.fromhex(value))
                for key, value in sorted(mapping.items())
            )
            + b"\x00"
        )
    return b64encode(wire).decode()


def wire_size(hexstr):
    return len(bytes.fromhex(hexstr))


class NativeSpendTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-coinbaseversion=7", "-gbtwithoutpeers=1"],
            ["-coinbaseversion=7"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, count, address):
        self.sync_mempools()
        hashes = self.nodes[0].rpc.generatetoaddress(count, address)
        self.sync_all()
        return hashes

    def check_fee_floor(self, wallet, txid):
        tx = wallet.gettransaction(txid)
        size = wire_size(tx["hex"])
        # C14b: ceil(MIN_FEE_PER_KB * bytes / 1000) atoms.
        floor = (MIN_FEE_PER_KB * size + 999) // 1000
        assert -tx["fee"] >= floor * ATOM, (tx["fee"], size)
        return tx

    def run_test(self):
        node, other = self.nodes
        wallet = node.get_wallet_rpc(self.default_wallet_name)

        self.log.info("Matured native coinbase coins are spendable")
        miner = wallet.getnewaddress("miner", "native")
        info = wallet.getaddressinfo(miner)
        assert_equal(info["solvable"], True)
        assert_equal(info["spendable"], True)
        self.mine(101, miner)
        coins = wallet.listunspent(1, 9999999, [miner])
        assert coins
        for coin in coins:
            assert_equal(coin["spendable"], True)
            assert_equal(coin["solvable"], True)

        recipient_wallet = other.get_wallet_rpc(self.default_wallet_name)
        recipient = recipient_wallet.getnewaddress("pay", "native")
        txid = wallet.sendtoaddress(recipient, 10)
        tx = self.check_fee_floor(wallet, txid)
        decoded = node.decoderawtransaction(tx["hex"])
        assert_equal(decoded["version"], 7)
        # A native output is typed by its V2 kind (consensus C14c), not as a
        # script, and its opaque branch root has no address.
        for out in decoded["vout"]:
            assert_equal(out["scriptPubKey"]["type"], "native")
            assert "address" not in out["scriptPubKey"]
        verbose = node.getrawtransaction(txid, True)
        assert_equal(
            [out["scriptPubKey"]["type"] for out in verbose["vout"]],
            ["native"] * len(verbose["vout"]),
        )
        assert_equal(node.gettxout(txid, 0)["scriptPubKey"]["type"], "native")
        self.mine(1, miner)
        assert_equal(recipient_wallet.getreceivedbyaddress(recipient), 10)
        # The change went to a native address that the wallet made for change.
        [change] = [c for c in wallet.listunspent() if c["txid"] == txid]
        assert_equal(wallet.getaddressinfo(change["address"])["ischange"], True)
        assert_equal(wallet.getaddressinfo(miner)["ischange"], False)

        self.log.info("sendmany pays several native addresses with native change")
        second = recipient_wallet.getnewaddress("pay2", "native")
        txid = wallet.sendmany("", {recipient: 1, second: Decimal("2.5")})
        self.check_fee_floor(wallet, txid)
        self.mine(1, miner)
        assert_equal(recipient_wallet.getreceivedbyaddress(second), Decimal("2.5"))

        self.log.info("The recipient spends what it received (non-coinbase coin)")
        back = wallet.getnewaddress("back", "native")
        txid = recipient_wallet.sendtoaddress(back, 3)
        self.check_fee_floor(recipient_wallet, txid)
        self.mine(1, miner)
        assert_equal(wallet.getreceivedbyaddress(back), 3)

        self.log.info("send() signs and commits native transactions")
        result = wallet.send({recipient: 1})
        assert_equal(result["complete"], True)
        self.check_fee_floor(wallet, result["txid"])
        result = wallet.send({recipient: 1}, options={"add_to_wallet": False})
        assert_equal(result["complete"], True)
        assert "hex" in result and "psbt" in result
        assert node.testmempoolaccept([result["hex"]])[0]["allowed"]

        self.log.info("Dust, mixed recipients, and the fee floor are enforced")
        assert_raises_rpc_error(
            -6,
            "Transaction amount too small",
            wallet.sendtoaddress,
            recipient,
            DUST - ATOM,
        )
        legacy = wallet.getnewaddress("legacy", "legacy")
        assert_raises_rpc_error(
            -6, "can only pay native", wallet.sendmany, "", {recipient: 1, legacy: 1}
        )
        assert_raises_rpc_error(
            -8,
            "cannot mix native and legacy outputs",
            wallet.createrawtransaction,
            [],
            {recipient: 1, legacy: 1},
        )
        # A hand-built native spend that underpays C14b is signed but refused.
        coin = next(
            c for c in wallet.listunspent(1, 9999999, [back]) if c["amount"] == 3
        )
        raw = wallet.createrawtransaction(
            [{"txid": coin["txid"], "vout": coin["vout"]}],
            {recipient: coin["amount"] - 10 * ATOM},
        )
        signed = wallet.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        accept = node.testmempoolaccept([signed["hex"]])[0]
        assert_equal(accept["allowed"], False)
        # fundrawtransaction fills the same placeholder input properly.
        funded = wallet.fundrawtransaction(
            wallet.createrawtransaction(
                [{"txid": coin["txid"], "vout": coin["vout"]}], {recipient: 1}
            )
        )
        signed = wallet.signrawtransactionwithwallet(funded["hex"])
        assert_equal(signed["complete"], True)
        assert node.testmempoolaccept([signed["hex"]])[0]["allowed"]
        # Changing a signed spend leaves a stale signature, which signing
        # again replaces, as it does for a legacy spend.
        one = (10**6).to_bytes(8, "little").hex()
        assert_equal(signed["hex"].count(one), 1)
        changed = signed["hex"].replace(one, (10**6 - 1000).to_bytes(8, "little").hex())
        assert not node.testmempoolaccept([changed])[0]["allowed"]
        resigned = wallet.signrawtransactionwithwallet(changed)
        assert_equal(resigned["complete"], True)
        assert node.testmempoolaccept([resigned["hex"]])[0]["allowed"]

        self.log.info("Locked encrypted wallets refuse; unlocked ones spend")
        node.createwallet("locked", passphrase="pass")
        locked = node.get_wallet_rpc("locked")
        locked_address = locked.getnewaddress("", "native")
        wallet.sendtoaddress(locked_address, 5)
        self.mine(1, miner)
        assert_raises_rpc_error(-13, "passphrase", locked.sendtoaddress, recipient, 1)
        locked.walletpassphrase("pass", 60)
        txid = locked.sendtoaddress(recipient, 1)
        self.check_fee_floor(locked, txid)
        locked.walletlock()

        self.log.info("Descriptor wallets sign native keyhash spends")
        node.createwallet("desc", descriptors=True)
        desc = node.get_wallet_rpc("desc")
        desc_address = desc.getnewaddress("", "native")
        wallet.sendtoaddress(desc_address, 5)
        self.mine(1, miner)
        txid = desc.sendtoaddress(recipient, 2)
        self.check_fee_floor(desc, txid)
        self.mine(1, miner)

        self.test_multisig(node, other, wallet, miner, recipient)
        # test_multisig restarts the node, which renews its RPC credentials
        # and drops its peer.
        wallet = node.get_wallet_rpc(self.default_wallet_name)
        self.connect_nodes(0, 1)
        self.test_held_keys(node, wallet, miner, recipient)
        self.test_mixed_inputs(node, wallet, recipient)

    def test_multisig(self, node, other, wallet, miner, recipient):
        self.log.info("createmultisig native matches the independent reference")
        signers = []
        pubkeys = []
        for name in ("s1", "s2", "s3"):
            other.createwallet(name)
            signer = other.get_wallet_rpc(name)
            address = signer.getnewaddress("treasury key", "native")
            pubkeys.append(signer.getaddressinfo(address)["pubkey"])
            signers.append(signer)
        xonly = [bytes.fromhex(p)[1:] for p in pubkeys]
        multi = node.createmultisig(2, pubkeys, "native")
        reference = reference_policy(2, xonly)
        assert_equal(multi["root"], reference["root"].hex())
        assert_equal(multi["address"], encode("rxpi", reference["root"], 0))
        assert_equal(multi["xonly_keys"], sorted(k.hex() for k in xonly))
        assert_equal(multi["leaves"], 3)
        assert multi["descriptor"].startswith("xpimulti(2,")
        assert "redeemScript" not in multi
        # Key order does not change the policy.
        again = node.createmultisig(2, pubkeys[::-1], "native")
        assert_equal(again["address"], multi["address"])
        assert_raises_rpc_error(-8, None, node.createmultisig, 4, pubkeys, "native")
        assert_raises_rpc_error(
            -8, None, node.createmultisig, 2, [pubkeys[0], pubkeys[0]], "native"
        )
        legacy_multi = node.createmultisig(2, pubkeys)
        assert "redeemScript" in legacy_multi

        self.log.info("A watch-only descriptor wallet tracks the treasury")
        node.createwallet(
            "treasury", disable_private_keys=True, blank=True, descriptors=True
        )
        treasury = node.get_wallet_rpc("treasury")
        imported = treasury.importdescriptors(
            [{"desc": multi["descriptor"], "timestamp": "now"}]
        )
        assert_equal(imported[0]["success"], True)
        info = treasury.getaddressinfo(multi["address"])
        assert_equal(info["iswatchonly"], True)
        assert_equal(info["solvable"], True)
        assert_equal(info["spendable"], False)
        assert_equal(info["threshold"], 2)
        wallet.sendtoaddress(multi["address"], 20)
        wallet.sendtoaddress(multi["address"], 7)
        self.mine(1, miner)
        coins = treasury.listunspent(1, 9999999, [multi["address"]], True)
        assert_equal(len(coins), 2)
        for coin in coins:
            # As for legacy descriptor watch-only wallets: fundable here,
            # signed elsewhere.
            assert_equal(coin["solvable"], True)
            assert_equal(coin["spendable"], True)
        # It cannot sign alone: send() returns an incomplete native PSBT and
        # commits nothing.
        before = len(node.getrawmempool())
        result = treasury.send(
            {recipient: 1}, options={"change_address": multi["address"]}
        )
        assert_equal(result["complete"], False)
        assert "txid" not in result
        assert_equal(node.decodepsbt(result["psbt"])["psbt_version"], 0x4C560001)
        assert_equal(len(node.getrawmempool()), before)

        self.log.info("Signers 2 and 3 sign a 2-of-3 PSBT on another node")
        signer_keys = [xonly[1].hex(), xonly[2].hex()]
        created = treasury.walletcreatefundedpsbt(
            [],
            {recipient: 15},
            0,
            {
                "include_watching": True,
                "native_signers": signer_keys,
                "change_address": multi["address"],
            },
        )
        unsigned = created["psbt"]
        decoded = node.decodepsbt(unsigned)
        assert_equal(decoded["psbt_version"], 0x4C560001)

        outsider_wallet = other.get_wallet_rpc(self.default_wallet_name)
        result = outsider_wallet.walletprocesspsbt(unsigned)
        assert_equal(result["signed_slots"], 0)
        assert_equal(result["complete"], False)
        # Signer 1 is not in the chosen leaf: it signs nothing.
        result = signers[0].walletprocesspsbt(unsigned)
        assert_equal(result["signed_slots"], 0)

        first = signers[1].walletprocesspsbt(unsigned)
        assert_equal(first["signed_slots"], 1)
        assert_equal(first["complete"], False)
        assert_equal(node.finalizepsbt(first["psbt"])["complete"], False)
        second = signers[2].walletprocesspsbt(first["psbt"])
        assert_equal(second["signed_slots"], 1)
        assert_equal(second["complete"], True)
        final = node.finalizepsbt(second["psbt"])
        assert_equal(final["complete"], True)

        # Parallel signing and combinepsbt reach the same transaction.
        parallel = signers[2].walletprocesspsbt(unsigned, True, "DEFAULT", True, False)
        combined = node.combinepsbt([first["psbt"], parallel["psbt"]])
        merged = node.finalizepsbt(combined)
        assert_equal(merged["complete"], True)
        # Same TxID; the signatures differ (fresh BIP340 aux randomness).
        assert_equal(
            node.decoderawtransaction(merged["hex"])["txid"],
            node.decoderawtransaction(final["hex"])["txid"],
        )

        self.log.info("Malformed and tampered PSBTs are refused")
        assert_raises_rpc_error(
            -22, None, signers[1].walletprocesspsbt, "bm90IGEgcHNidA=="
        )
        # A coin record that differs from the signer's own trusted state.
        wrong = node.decodepsbt(unsigned)
        coin = bytearray.fromhex(wrong["inputs"][0][prop(1)])
        coin[-1] ^= 1
        wrong["inputs"][0][prop(1)] = coin.hex()
        assert_raises_rpc_error(
            -8,
            "conflicts with trusted state",
            signers[1].walletprocesspsbt,
            encode_psbt(wrong),
        )
        # A signature from the wrong key in signer 3's slot is refused.
        forged = node.decodepsbt(first["psbt"])
        sig_keys = [k for k in forged["inputs"][0] if k.startswith(prop(4))]
        assert_equal(len(sig_keys), 1)
        swapped = dict(forged)
        swapped["inputs"] = [dict(forged["inputs"][0])] + forged["inputs"][1:]
        value = swapped["inputs"][0].pop(sig_keys[0])
        other_slot = [
            k
            for k in swapped["inputs"][0]
            if k.startswith(prop(3))
            and k[len(prop(3)) :] != sig_keys[0][len(prop(4)) :]
        ]
        assert_equal(len(other_slot), 1)
        swapped["inputs"][0][prop(4) + other_slot[0][len(prop(3)) :]] = value
        assert_equal(node.finalizepsbt(encode_psbt(swapped))["complete"], False)

        txid = node.sendrawtransaction(final["hex"])
        self.mine(1, miner)
        assert txid in node.getblock(node.getbestblockhash())["tx"]
        assert_equal(
            other.get_wallet_rpc(self.default_wallet_name).gettransaction(txid)[
                "confirmations"
            ],
            1,
        )
        change = [
            c
            for c in treasury.listunspent(1, 9999999, [multi["address"]], True)
            if c["txid"] == txid
        ]
        assert_equal(len(change), 1)

        self.log.info("Default signers are the first two ascending keys")
        created = treasury.walletcreatefundedpsbt(
            [],
            {recipient: 1},
            0,
            {"include_watching": True, "change_address": multi["address"]},
        )
        lowest = sorted(range(3), key=lambda i: xonly[i])
        first = signers[lowest[0]].walletprocesspsbt(created["psbt"])
        assert_equal(first["signed_slots"], 1)
        third = signers[lowest[2]].walletprocesspsbt(first["psbt"])
        assert_equal(third["signed_slots"], 0)
        assert_equal(third["complete"], False)
        assert_raises_rpc_error(
            -8,
            "x-only",
            treasury.walletcreatefundedpsbt,
            [],
            {recipient: 1},
            0,
            {
                "include_watching": True,
                "change_address": multi["address"],
                "native_signers": ["00" * 31],
            },
        )
        assert_raises_rpc_error(
            -4,
            "requested signers",
            treasury.walletcreatefundedpsbt,
            [],
            {recipient: 1},
            0,
            {
                "include_watching": True,
                "change_address": multi["address"],
                "native_signers": [xonly[0].hex()],
            },
        )

        self.log.info("A preset input's own leaf must match the funded one")
        coin = next(
            c
            for c in treasury.listunspent(1, 9999999, [multi["address"]], True)
            if c["amount"] > 2
        )
        # Funding uses the first two ascending keys; preset a leaf of the
        # other two, whose program and proof have their own size.
        ordered = sorted(xonly)
        script, siblings = reference["spends"][tuple(ordered[1:])]
        raw = FromHex(
            CTransaction(),
            treasury.createrawtransaction(
                [{"txid": coin["txid"], "vout": coin["vout"]}], {recipient: 1}
            ),
        )
        raw.vin[0].scriptSig = script
        raw.vin[0].vWitnesses = [(script, siblings, [])]
        assert_raises_rpc_error(
            -4,
            "leaf differs",
            treasury.fundrawtransaction,
            raw.serialize().hex(),
            {"include_watching": True, "change_address": multi["address"]},
        )
        # Naming the preset leaf's signers funds it with that leaf's size.
        funded = treasury.fundrawtransaction(
            raw.serialize().hex(),
            {
                "include_watching": True,
                "change_address": multi["address"],
                "native_signers": [k.hex() for k in ordered[1:]],
            },
        )
        tx = FromHex(CTransaction(), funded["hex"])
        assert_equal(tx.vin[0].vWitnesses[0][:2], (script, siblings))

        self.log.info("The imported policy survives a restart")
        self.restart_node(0)
        if "treasury" not in node.listwallets():
            node.loadwallet("treasury")
        treasury = node.get_wallet_rpc("treasury")
        assert_equal(treasury.getaddressinfo(multi["address"])["solvable"], True)
        assert_greater_than(
            len(treasury.listunspent(1, 9999999, [multi["address"]], True)), 0
        )

    def test_held_keys(self, node, wallet, miner, recipient):
        keys = []
        for _ in range(3):
            key = ECKey()
            key.generate()
            keys.append(key)
        # Order the keys A < B < C by x-only key, as the policy sorts them.
        keys.sort(key=lambda k: k.get_pubkey().get_bytes()[1:])
        pubs = [k.get_pubkey().get_bytes().hex() for k in keys]
        wifs = [bytes_to_wif(k.get_bytes()) for k in keys]
        address = node.createmultisig(2, pubs, "native")["address"]

        def policy_wallet(name, held):
            node.createwallet(name, blank=True, descriptors=True)
            w = node.get_wallet_rpc(name)
            parts = [wifs[i] if i in held else pubs[i] for i in range(3)]
            desc = f"xpimulti(2,{','.join(parts)})"
            desc += "#" + node.getdescriptorinfo(desc)["checksum"]
            result = w.importdescriptors([{"desc": desc, "timestamp": "now"}])
            assert_equal(result[0]["success"], True)
            return w

        holder = policy_wallet("holds_b_c", {1, 2})
        partial = policy_wallet("holds_a", {0})
        wallet.sendtoaddress(address, 10)
        self.mine(1, miner)

        self.log.info("A wallet that holds B and C of {A,B,C} spends alone")
        assert_equal(holder.getbalances()["mine"]["trusted"], 10)
        # Its only addresses are the policy's own, so change returns there.
        result = holder.send({recipient: 1}, options={"change_address": address})
        assert_equal(result["complete"], True)
        self.check_fee_floor(holder, result["txid"])
        self.mine(1, miner)

        self.log.info("A wallet that holds one of two needed keys cannot spend")
        [coin] = partial.listunspent(1, 9999999, [address], True)
        assert_equal(coin["spendable"], False)
        balances = partial.getbalances()
        # Its balance matches what it can spend: none of the coins are its own.
        assert_equal(balances["mine"]["trusted"], 0)
        assert_equal(partial.getbalance(), 0)
        assert_raises_rpc_error(
            None,
            "Insufficient funds",
            partial.send,
            {recipient: 1},
            options={"change_address": address},
        )

    def test_mixed_inputs(self, node, wallet, recipient):
        self.log.info("A native transaction cannot spend a preset legacy coin")
        # Regtest still mines legacy coinbases on request.
        self.restart_node(1, extra_args=["-coinbaseversion=2"])
        self.connect_nodes(0, 1)
        legacy = wallet.getnewaddress("legacy coin", "legacy")
        other_miner = self.nodes[1].get_deterministic_priv_key().address
        self.generatetoaddress(self.nodes[1], 1, legacy)
        self.generatetoaddress(self.nodes[1], 100, other_miner)
        [coin] = wallet.listunspent(1, 9999999, [legacy])
        raw = wallet.createrawtransaction(
            [{"txid": coin["txid"], "vout": coin["vout"]}], {recipient: 1}
        )
        assert_equal(node.decoderawtransaction(raw)["version"], 7)
        assert_raises_rpc_error(
            -4,
            "cannot mix native and legacy coins",
            wallet.fundrawtransaction,
            raw,
        )


if __name__ == "__main__":
    NativeSpendTest().main()
