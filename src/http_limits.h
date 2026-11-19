// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_HTTP_LIMITS_H
#define BITCOIN_HTTP_LIMITS_H

#include <chrono>
#include <cstdint>

/**
 * Largest request body without RPC credentials, on HTTP/1 and HTTP/2
 * (HTTPBodyLimit).
 */
static constexpr uint64_t MIN_SUPPORTED_BODY_SIZE{0x02000000};

/**
 * Bytes a request body is read and reserved by at a time: the body grows
 * with what arrives, never by its declared length.
 */
static constexpr uint64_t HTTP_BODY_READ_CHUNK{16 * 1024};

/**
 * The delay before answering a request whose RPC credentials are wrong,
 * which deters brute-forcing. Any answer that depends on credentials (401,
 * or the 413 and 100 Continue the larger body limit decides) comes no
 * sooner, so that the status cannot tell a wrong password from a right one
 * faster than the RPC server itself.
 */
static constexpr std::chrono::milliseconds HTTP_AUTH_FAILURE_DELAY{250};

//! The challenge a 401 for wrong RPC credentials carries.
static constexpr const char *HTTP_RPC_AUTH_CHALLENGE{"Basic realm=\"jsonrpc\""};

#endif // BITCOIN_HTTP_LIMITS_H
