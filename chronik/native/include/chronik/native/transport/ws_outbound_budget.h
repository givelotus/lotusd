// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef CHRONIK_NATIVE_TRANSPORT_WS_OUTBOUND_BUDGET_H
#define CHRONIK_NATIVE_TRANSPORT_WS_OUTBOUND_BUDGET_H

#include <cstddef>
#include <memory>
#include <mutex>
#include <utility>

namespace chronik::native {

/** Encoded binary owners in the posted, queued and active-write stages. */
class WsOutboundBudget {
public:
    struct Limits {
        std::size_t max_message_bytes{4 << 20};
        std::size_t session_bytes{8 << 20};
        std::size_t session_messages{256};
        std::size_t aggregate_bytes{128 << 20};
        std::size_t aggregate_messages{4096};
    };

    /** Shared by every enabled WebSocket writer in the process. */
    class Ledger {
    public:
        explicit Ledger(Limits limits) : m_limits(limits) {}

    private:
        friend class WsOutboundBudget;
        const Limits m_limits;
        std::mutex m_mutex;
        std::size_t m_bytes{0};
        std::size_t m_messages{0};
    };

private:
    struct Session {
        explicit Session(std::shared_ptr<Ledger> ledger_)
            : ledger(std::move(ledger_)) {}
        const std::shared_ptr<Ledger> ledger;
        std::size_t bytes{0};
        std::size_t messages{0};
        bool closed{false};
    };

    static void Release(Session &session, std::size_t bytes) {
        auto &ledger = *session.ledger;
        std::lock_guard lock(ledger.m_mutex);
        session.bytes -= bytes;
        --session.messages;
        ledger.m_bytes -= bytes;
        --ledger.m_messages;
    }

public:
    class Charge {
    public:
        Charge() = default;
        Charge(Charge &&) noexcept = default;
        Charge &operator=(Charge &&) = delete;
        ~Charge() {
            if (m_session) {
                Release(*m_session, m_bytes);
            }
        }

    private:
        friend class WsOutboundBudget;
        Charge(std::shared_ptr<Session> session, std::size_t bytes)
            : m_session(std::move(session)), m_bytes(bytes) {}
        std::shared_ptr<Session> m_session;
        std::size_t m_bytes{0};
    };

    enum class Admission { Accepted, Rejected, Closed };
    struct Reservation {
        Admission admission;
        Charge charge;
    };

    explicit WsOutboundBudget(bool enabled)
        : WsOutboundBudget(enabled ? DefaultLedger() : nullptr) {}

    explicit WsOutboundBudget(std::shared_ptr<Ledger> ledger)
        : m_session(ledger ? std::make_shared<Session>(std::move(ledger))
                           : nullptr) {}

    bool Enabled() const { return bool(m_session); }

    Reservation Reserve(std::size_t size, std::size_t capacity) {
        if (!m_session) {
            return {Admission::Accepted, {}};
        }
        auto &session = *m_session;
        auto &ledger = *session.ledger;
        std::lock_guard lock(ledger.m_mutex);
        if (session.closed) {
            return {Admission::Closed, {}};
        }

        const auto &limits = ledger.m_limits;
        // Reserve capacity + 1, including a string terminator. Compare before
        // addition, including when no byte allowance remains.
        if (size > limits.max_message_bytes ||
            capacity >= limits.session_bytes - session.bytes ||
            capacity >= limits.aggregate_bytes - ledger.m_bytes ||
            session.messages >= limits.session_messages ||
            ledger.m_messages >= limits.aggregate_messages) {
            session.closed = true;
            return {Admission::Rejected, {}};
        }
        const std::size_t bytes = capacity + 1;
        session.bytes += bytes;
        ++session.messages;
        ledger.m_bytes += bytes;
        ++ledger.m_messages;
        return {Admission::Accepted, Charge(m_session, bytes)};
    }

    void Stop() {
        if (m_session) {
            std::lock_guard lock(m_session->ledger->m_mutex);
            m_session->closed = true;
        }
    }

private:
    static std::shared_ptr<Ledger> DefaultLedger() {
        static const auto ledger = std::make_shared<Ledger>(Limits{});
        return ledger;
    }

    const std::shared_ptr<Session> m_session;
};

} // namespace chronik::native

#endif // CHRONIK_NATIVE_TRANSPORT_WS_OUTBOUND_BUDGET_H
