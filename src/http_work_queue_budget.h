// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_HTTP_WORK_QUEUE_BUDGET_H
#define BITCOIN_HTTP_WORK_QUEUE_BUDGET_H

#include <cassert>
#include <cstddef>

/** The caller serializes changes with the HTTP coroutine pool lock. */
class HTTPWorkQueueBudget {
public:
    bool TryEnqueue(size_t active_limit) {
        if (m_in_flight - m_suspended >= active_limit) {
            return false;
        }
        ++m_in_flight;
        return true;
    }

    bool TrySuspend(size_t waiting_limit) {
        if (m_suspended >= waiting_limit || m_suspended == m_in_flight) {
            return false;
        }
        ++m_suspended;
        return true;
    }

    void Resume() {
        assert(m_suspended > 0);
        --m_suspended;
    }

    size_t Finish() {
        assert(m_in_flight > m_suspended);
        return --m_in_flight;
    }

    size_t InFlight() const { return m_in_flight; }

private:
    size_t m_in_flight{0};
    size_t m_suspended{0};
};

#endif // BITCOIN_HTTP_WORK_QUEUE_BUDGET_H
