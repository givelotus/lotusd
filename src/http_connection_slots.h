// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_HTTP_CONNECTION_SLOTS_H
#define BITCOIN_HTTP_CONNECTION_SLOTS_H

#include <netaddress.h>
#include <sync.h>

#include <cstddef>
#include <map>
#include <memory>

/** An accepted connection holds a slot until it is closed or handed off. */
class HTTPConnectionSlots {
public:
    HTTPConnectionSlots(size_t total, size_t per_address)
        : m_total_limit(total), m_address_limit(per_address) {}

    std::shared_ptr<void> TryAcquire(const CNetAddr &address,
                                     bool limit_address = true) {
        const auto state{m_state};
        {
            LOCK(state->mutex);
            const auto entry{state->per_address.find(address)};
            if (state->used >= m_total_limit ||
                (limit_address && entry != state->per_address.end() &&
                 entry->second >= m_address_limit)) {
                return {};
            }
            ++state->per_address[address];
            ++state->used;
        }
        // An I/O context can destroy a suspended connection after its listener.
        return std::shared_ptr<void>{state.get(), [state, address](void *) {
            LOCK(state->mutex);
            --state->used;
            const auto entry{state->per_address.find(address)};
            if (--entry->second == 0) {
                state->per_address.erase(entry);
            }
        }};
    }

private:
    struct State {
        GlobalMutex mutex;
        size_t used GUARDED_BY(mutex){0};
        std::map<CNetAddr, size_t> per_address GUARDED_BY(mutex);
    };

    const std::shared_ptr<State> m_state{std::make_shared<State>()};
    const size_t m_total_limit;
    const size_t m_address_limit;
};

#endif // BITCOIN_HTTP_CONNECTION_SLOTS_H
