// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/context.h>
#include <node/snowstorm.h>
#include <config.h>
#include <rpc/register.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>

#include <univalue.h>

static RPCHelpMan getsnowstorminfo() {
    return RPCHelpMan{
        "getsnowstorminfo",
        "Report the experimental Snowstorm host's state and counters, asking its "
        "owner thread for a current copy.\n",
        {},
        RPCResult{RPCResult::Type::OBJ_DYN,
                  "",
                  "enabled is true when the host is running; the other fields are "
                  "diagnostic and may change",
                  {{RPCResult::Type::ANY, "", ""}}},
        RPCExamples{HelpExampleCli("getsnowstorminfo", "") +
                    HelpExampleRpc("getsnowstorminfo", "")},
        [&](const RPCHelpMan &self, const Config &config,
            const JSONRPCRequest &request) -> UniValue {
            const node::NodeContext &node{EnsureAnyNodeContext(request.context)};
            UniValue info{UniValue::VOBJ};
            if (!node.snowstorm) {
                info.pushKV("enabled", false);
                info.pushKV("compiled", node::SnowstormCompiled());
                return info;
            }
            node.snowstorm->FillInfo(info);
            return info;
        },
    };
}

void RegisterSnowstormRPCCommands(CRPCTable &t) {
    static const CRPCCommand commands[]{
        {"network", getsnowstorminfo},
    };
    for (const auto &c : commands) {
        t.appendCommand(c.name, &c);
    }
}
