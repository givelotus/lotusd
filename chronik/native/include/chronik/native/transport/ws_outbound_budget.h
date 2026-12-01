// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef CHRONIK_NATIVE_TRANSPORT_WS_OUTBOUND_BUDGET_H
#define CHRONIK_NATIVE_TRANSPORT_WS_OUTBOUND_BUDGET_H

#include <atomic>
#include <cstddef>
#include <memory>
#include <mutex>
#include <optional>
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
        // Charge counters use the ledger lock. Posting never takes the locks
        // in the opposite order, and completion only takes the ledger lock.
        std::size_t bytes{0};
        std::size_t messages{0};
        std::mutex post_mutex;
        bool closed{false}; // under post_mutex
        std::atomic<bool> activity_pending{false};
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

    /** Releases the coalescing slot even if the executor discards the task. */
    class Activity {
    public:
        Activity() = default;
        Activity(Activity &&) noexcept = default;
        Activity &operator=(Activity &&) = delete;
        ~Activity() {
            if (m_session) {
                m_session->activity_pending.store(false);
            }
        }

        template <typename Run> void RunIfOpen(Run &&run) {
            if (!m_session) {
                run();
                return;
            }
            std::lock_guard lock(m_session->post_mutex);
            if (!m_session->closed) {
                run();
            }
        }

    private:
        friend class WsOutboundBudget;
        explicit Activity(std::shared_ptr<Session> session)
            : m_session(std::move(session)) {}
        std::shared_ptr<Session> m_session;
    };

    static std::shared_ptr<Ledger> DefaultLedger() {
        static const auto ledger = std::make_shared<Ledger>(Limits{});
        return ledger;
    }

    explicit WsOutboundBudget(bool enabled)
        : WsOutboundBudget(enabled ? DefaultLedger() : nullptr) {}

    explicit WsOutboundBudget(std::shared_ptr<Ledger> ledger)
        : m_session(ledger ? std::make_shared<Session>(std::move(ledger))
                           : nullptr) {}

    bool Enabled() const { return bool(m_session); }

    // Callbacks only post work to the same strand without running it inline.
    // The lock orders the post itself with terminal posts, across callers.
    template <typename Accepted, typename Rejected>
    void PostBinary(std::size_t size, std::size_t capacity, Accepted &&accepted,
                    Rejected &&rejected) {
        if (!m_session) {
            accepted(Charge{});
            return;
        }
        std::lock_guard lock(m_session->post_mutex);
        if (m_session->closed) {
            return;
        }
        auto charge = Reserve(size, capacity);
        if (charge) {
            accepted(std::move(*charge));
        } else {
            m_session->closed = true;
            rejected();
        }
    }

    template <typename Post> void PostClose(Post &&post) {
        if (!m_session) {
            post();
            return;
        }
        std::lock_guard lock(m_session->post_mutex);
        if (!m_session->closed) {
            m_session->closed = true;
            post();
        }
    }

    template <typename Post> void PostActivity(Post &&post) {
        if (!m_session) {
            post(Activity{});
            return;
        }
        std::lock_guard lock(m_session->post_mutex);
        if (!m_session->closed && !m_session->activity_pending.exchange(true)) {
            post(Activity(m_session));
        }
    }

    void Stop() {
        if (m_session) {
            std::lock_guard lock(m_session->post_mutex);
            m_session->closed = true;
        }
    }

private:
    std::optional<Charge> Reserve(std::size_t size, std::size_t capacity) {
        auto &session = *m_session;
        auto &ledger = *session.ledger;
        std::lock_guard lock(ledger.m_mutex);
        const auto &limits = ledger.m_limits;
        // Reserve capacity + 1, including a string terminator. Compare before
        // addition, including when no byte allowance remains.
        if (size > limits.max_message_bytes ||
            capacity >= limits.session_bytes - session.bytes ||
            capacity >= limits.aggregate_bytes - ledger.m_bytes ||
            session.messages >= limits.session_messages ||
            ledger.m_messages >= limits.aggregate_messages) {
            return std::nullopt;
        }
        const std::size_t bytes = capacity + 1;
        session.bytes += bytes;
        ++session.messages;
        ledger.m_bytes += bytes;
        ++ledger.m_messages;
        return Charge(m_session, bytes);
    }

    const std::shared_ptr<Session> m_session;
};

} // namespace chronik::native

#endif // CHRONIK_NATIVE_TRANSPORT_WS_OUTBOUND_BUDGET_H
