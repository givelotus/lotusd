#!/usr/bin/env python3
"""Lane-local: slow_join with -debug=net and every node's state dumped at an unresolved try."""
import json
import time

from feature_snowstorm_conflict_slow_join import SnowstormConflictSlowJoinTest, SETTLE
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class SlowJoinDebug(SnowstormConflictSlowJoinTest):
    def set_test_params(self):
        super().set_test_params()
        self.extra_args = [[a for a in args if a != "-debug=0"] + ["-debug=net", "-logthreadnames=1"]
                           for args in self.extra_args]

    def dump(self, attempt, txids):
        for i, n in enumerate(self.nodes):
            info = self.info(n)
            h, c = info["host"], info["core"]
            pool = set(n.getrawmempool())
            self.log.info(
                f"STATE try {attempt} node {i}: has {[t in pool for t in txids]} bodies {info['bodies']} "
                f"estimate {h['network_size_at_tip']} pollable {h['pollable_peers']} polled {h['polled_per_round']} "
                f"peers {h.get('peers')} may_open {h['rounds_may_open']} in_rounds {h.get('in_rounds')} on {info['snowstorm_on']} "
                f"run {info.get('root_run_length')} adoption_run {info.get('adoption_run_length')} "
                f"core {json.dumps({k: c[k] for k in c if k.startswith('round') or 'adopt' in k or k.startswith('epoch')}, default=str)} "
                f"items {json.dumps(info.get('items', [])[:6], default=str)[:600]}")

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200)
        self.sync_blocks()
        self.turn_snowstorm_on()
        mesh = self.num_nodes
        more = (mesh * 2) // 3
        unresolved = []
        for attempt in range(self.options.attempts):
            split = more if attempt % 2 == 0 else mesh - more
            self.part()
            utxo = self.wallet.get_utxo()
            first = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=self.rate(300000))
            second = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=self.rate(600000))
            for n in self.nodes[:split]:
                n.sendrawtransaction(first["hex"])
            for n in self.nodes[split:]:
                n.sendrawtransaction(second["hex"])
            self.join()
            txids = (first["txid"], second["txid"])
            start = time.time()
            won = None
            while won is None and time.time() - start < SETTLE:
                won = self.side(txids)
                time.sleep(0.05)
            self.log.info("Try %d, %d-%d: %s", attempt, split, mesh - split,
                          "unresolved" if won is None else f"side {won} won")
            if won is None:
                unresolved.append(attempt)
                self.dump(attempt, txids)
            self.turn_snowstorm_on()
        assert_equal(unresolved, [])


if __name__ == "__main__":
    SlowJoinDebug().main()
