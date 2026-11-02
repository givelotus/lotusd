#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Double spends at K=37, on one machine.

Both spends are offered on the formed mesh inside the cut delay, so every round on the
pair has K=37, where a join would run many at lower K. Each try goes on after a
failure. Then descendants and the next block. RSS sums to about 11 GiB:

    MallocSpaceEfficient=1 MallocNanoZone=0 \\
    python3 contrib/bench/snowstorm/conflict_k37.py --configfile=<build>/test/config.ini \\
        --meshsize=38 --light --splits=26-12,19-19 --tries=5 --timeout-factor=1.5
"""
import os, sys, time, __main__
FT=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', 'test', 'functional')
sys.path.insert(0, FT)
__main__.__file__ = FT + '/feature_snowstorm_conflict.py'
from feature_snowstorm_conflict import SnowstormConflictTest
from test_framework.wallet import MiniWallet
import subprocess, threading
class K37(SnowstormConflictTest):
    def add_options(self,parser):
        super().add_options(parser)
        parser.add_argument("--stop-on-miss",action="store_true",dest="stop_on_miss",
                            help="Stop at the first unresolved try, so its trace is short")
        parser.add_argument("--mincut-ms",type=int,default=1000,dest="mincut_ms",
                            help="-snowstormmincutms: the cut delay both spends arrive inside")
    def set_test_params(self):
        super().set_test_params()
        self.extra_args=[list(a)+[f'-snowstormmincutms={self.options.mincut_ms}'] for a in self.extra_args]
    def mem(self,label):
        pids=[str(n.process.pid) for n in self.nodes]
        o=subprocess.run(["ps","-o","rss=,%cpu=","-p",",".join(pids)],capture_output=True,text=True).stdout.split()
        self.log.info("K37MEM %s rss=%.1fGiB cpu=%.0f%%",label,sum(int(x) for x in o[0::2])/2**20,sum(float(x) for x in o[1::2]))
    def joined_try(self,split,label,depth=0):
        """Both sides offered on the full mesh, inside the cut delay, so K is already 37."""
        self.wait_until(lambda: all(self.info(n)["core"]["round_k"]==37 or not self.info(n)["core"]["round_open"] for n in self.nodes),timeout=60)
        u=self.wallet.get_utxo()
        a=self.wallet.create_self_transfer(utxo_to_spend=u,fee_rate=self.rate(300000)); b=self.wallet.create_self_transfer(utxo_to_spend=u,fee_rate=self.rate(600000))
        chains=[[a],[b]]
        for c in chains:
            for _ in range(depth):
                c.append(self.wallet.create_self_transfer(utxo_to_spend=c[-1]["new_utxo"],fee_rate=self.rate(300000)))
        fam=[[t["txid"] for t in c] for c in chains]
        refused=[]
        bar=threading.Barrier(self.num_nodes)
        def offer(i):
            bar.wait()
            try:
                for t in chains[0 if i<split else 1]: self.nodes[i].sendrawtransaction(t["hex"])
            except Exception as e: refused.append(i)
        ts=[threading.Thread(target=offer,args=(i,)) for i in range(self.num_nodes)]
        t0=time.time(); [t.start() for t in ts]; [t.join() for t in ts]; sent=time.time()-t0
        starts=[0,0]
        for n in self.nodes:
            p=set(n.getrawmempool()); starts[0]+=bool(p&set(fam[0])); starts[1]+=bool(p&set(fam[1]))
        def one():
            ps=[set(n.getrawmempool()) for n in self.nodes]
            return all(set(fam[0])<=p and not p&set(fam[1]) for p in ps) or all(set(fam[1])<=p and not p&set(fam[0]) for p in ps)
        t1=time.time(); ok=True
        try: self.wait_until(one,timeout=30)
        except AssertionError: ok=False; self.log_state(f"{label} timeout",fam)
        el=time.time()-t1
        ks=sorted({self.info(n)["core"]["round_k"] for n in self.nodes})
        w=None
        if ok:
            w=0 if fam[0][0] in self.nodes[0].getrawmempool() else 1
            try: self.wait_until(lambda: depth or len({self.info(n)["frozen"]["overlay_root"] for n in self.nodes})==1,timeout=30); roots=True
            except AssertionError: roots=False
        else: roots=None
        self.log.info("K37TRY %s ok=%s winner=%s sent_in=%.3fs refused=%d first_look=%s settled_after=%.2fs k=%s same_root=%s",label,ok,w,sent,len(refused),starts,el,ks,roots)
        return ok,fam,w
    def new_tip(self):
        tip=self.generate(self.nodes[0],1,sync_fun=self.no_op)[0]
        self.wait_until(lambda: all(n.getbestblockhash()==tip and self.info(n)["tip"]==tip for n in self.nodes),timeout=120)
    def run_test(self):
        self.wallet=MiniWallet(self.nodes[0])
        # One coin a try, one for the descendants, and each only after coinbase maturity.
        coins=self.options.tries*len(self.options.splits.split(","))+1
        self.generate(self.wallet,120+coins,sync_fun=self.no_op); self.sync_blocks(timeout=300); self.wait_for_peers()
        self.log.info("K37 K=%s",self.info(self.nodes[0])["core"]["round_k"]); self.mem("start")
        res={}
        for start in self.options.splits.split(","):
            first=int(start.split("-")[0])
            for t in range(self.options.tries):
                ok,_,_=self.joined_try(first,f"{start} #{t}")
                if not ok:
                    # What a repeat needs: each node's core, sets and frozen state.
                    for i,n in enumerate(self.nodes):
                        inf=self.info(n)
                        self.log.info("K37MISS %s #%d node%d %s",start,t,i,{k:inf[k] for k in ("core","bodies","frozen","epoch")})
                res.setdefault(start,[]).append(ok)
                if not ok and self.options.stop_on_miss:
                    self.log.info("K37SUMMARY %s",{k:f"{sum(v)}/{len(v)}" for k,v in res.items()})
                    return
                self.mem(f"{start}#{t}")
                self.log.info("K37K k=%s",sorted({self.info(n)["core"]["round_k"] for n in self.nodes}))
                self.new_tip()
        self.log.info("K37SUMMARY %s",{k:f"{sum(v)}/{len(v)}" for k,v in res.items()})
        first=int(self.options.splits.split(",")[0].split("-")[0])
        ok,families,winner=self.joined_try(first,"descendants",depth=3); assert ok
        for n in self.nodes:
            pool=set(n.getrawmempool()); assert set(families[winner])<=pool; assert not pool&set(families[1-winner])
        self.log.info("K37 descendants ok")
        block=self.generate(self.nodes[0],1,sync_fun=self.no_op)[0]
        assert families[winner][0] in self.nodes[0].getblock(block)["tx"]
        self.wait_until(lambda: all(n.getbestblockhash()==block and self.info(n)["tip"]==block for n in self.nodes),timeout=120)
        self.wait_until(lambda: all(self.info(n)["host"]["held_size"]==0 for n in self.nodes),timeout=120)
        self.log.info("K37 next block ok"); self.mem("end")
K37().main()
