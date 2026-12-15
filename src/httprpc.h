// Copyright (c) 2015 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_HTTPRPC_H
#define BITCOIN_HTTPRPC_H

#include <httpserver.h>
#include <rpc/server.h>
#include <walletpwa/http.h>

#include <any>

class Config;
class CNetAddr;

/** Address bucket used for the public pool request budget. */
std::string PoolRateLimitKey(const CNetAddr &peer);

/** Parse an unsigned pool job identifier, timestamp or nonce. */
bool ParsePoolUint64(const UniValue &val, uint64_t &out);

class HTTPRPCRequestProcessor {
private:
    Config &config;
    RPCServer &rpcServer;

    bool ProcessHTTPRequest(HTTPRequest *request);
    boost::asio::awaitable<bool>
    ProcessHTTPRequestAsync(HTTPRequest *request,
                            boost::asio::any_io_executor executor);

public:
    const std::any &context;

    HTTPRPCRequestProcessor(Config &configIn, RPCServer &rpcServerIn,
                            const std::any &contextIn)
        : config(configIn), rpcServer(rpcServerIn), context(contextIn) {}

    static bool DelegateHTTPRequest(HTTPRPCRequestProcessor *requestProcessor,
                                    HTTPRequest *request) {
        return requestProcessor->ProcessHTTPRequest(request);
    }

    static boost::asio::awaitable<bool>
    DelegateHTTPRequestAsync(HTTPRPCRequestProcessor *requestProcessor,
                             HTTPRequest *request,
                             boost::asio::any_io_executor executor) {
        co_return co_await requestProcessor->ProcessHTTPRequestAsync(
            request, std::move(executor));
    }
};

/**
 * Check "user:password" against -rpcuser/-rpcpassword, the cookie and
 * -rpcauth, as Basic auth on RPC does. Sets authUser to the user part.
 */
bool CheckRPCCredentials(const std::string &user_colon_pass,
                         std::string &authUser);

/**
 * Start HTTP RPC subsystem.
 * Precondition; HTTP and RPC has been started.
 */
bool StartHTTPRPC(HTTPRPCRequestProcessor &httpRPCRequestProcessor);

/** Interrupt HTTP RPC subsystem */
void InterruptHTTPRPC();

/**
 * Stop HTTP RPC subsystem.
 * Precondition; HTTP and RPC has been stopped.
 */
void StopHTTPRPC();

/**
 * Start HTTP REST subsystem.
 * Precondition; HTTP and RPC has been started.
 */
void StartREST(const std::any &context);

/** Interrupt RPC REST subsystem */
void InterruptREST();

/**
 * Stop HTTP REST subsystem.
 * Precondition; HTTP and RPC has been stopped.
 */
void StopREST();

#endif // BITCOIN_HTTPRPC_H
