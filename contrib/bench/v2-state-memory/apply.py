#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Add the getv2statememory diagnostic to a lotusd source tree (argv[1]).

It appends diag.inc to src/primitives/block.cpp and registers the RPC in
src/rpc/blockchain.cpp. Apply it to a scratch checkout, never to a commit.
"""
import sys, pathlib
src = pathlib.Path(sys.argv[1]) / "src"
inc = pathlib.Path(__file__).with_name("diag.inc").read_text()
b = src / "primitives/block.cpp"
s = b.read_text()
if "V2StateMemoryReportJson" not in s:
    b.write_text(s + "\n" + inc)
r = src / "rpc/blockchain.cpp"
s = r.read_text()
if "getv2statememory" not in s:
    rpc = '''
std::string V2StateMemoryReportJson(const BlockHash &tip);
static RPCHelpMan getv2statememory() {
    return RPCHelpMan{
        "getv2statememory",
        "Diagnostic: memory held by the V2 state.\\n",
        {},
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{""},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            ChainstateManager &chainman = EnsureAnyChainman(request.context);
            BlockHash tip;
            size_t coins_cache = 0;
            {
                LOCK(cs_main);
                tip = chainman.ActiveTip()->GetBlockHash();
                coins_cache = chainman.ActiveChainstate().CoinsTip().DynamicMemoryUsage();
            }
            UniValue v;
            v.read(V2StateMemoryReportJson(tip));
            v.pushKV("coins_cache", uint64_t(coins_cache));
            return v;
        },
    };
}

static RPCHelpMan getblockcount() {'''
    s = s.replace("\nstatic RPCHelpMan getblockcount() {", rpc, 1)
    s = s.replace('        { "blockchain",         getblockcount,                     },',
                  '        { "blockchain",         getblockcount,                     },\n'
                  '        { "blockchain",         getv2statememory,                  },', 1)
    assert "getv2statememory," in s
    r.write_text(s)
print("applied")
