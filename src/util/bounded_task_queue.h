// Copyright (c) 2026 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef BITCOIN_UTIL_BOUNDED_TASK_QUEUE_H
#define BITCOIN_UTIL_BOUNDED_TASK_QUEUE_H
#include <util/threadnames.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

/**
 * Counters a BoundedTaskQueue keeps when it is given them, to show where time
 * goes under load: waiting for the queue, or running its tasks. Every field
 * is a relaxed atomic that the queue updates where it already holds its lock
 * or already runs a task, so keeping them adds no lock; readers (such as a
 * metrics scrape) load them without the queue's lock. Times are in
 * nanoseconds of the steady clock.
 */
struct BoundedTaskQueueStats {
    //! Tasks accepted
    std::atomic<uint64_t> enqueued{0};
    //! Time producers waited for the queue's lock (only measured when the
    //! lock was taken, so an uncontended Enqueue reads no clock)
    std::atomic<uint64_t> lock_wait_ns{0};
    //! Tasks whose producer found the queue full and waited for space, counted
    //! when the wait begins; its time is added to full_wait_ns when it ends
    std::atomic<uint64_t> full_waits{0};
    //! Time producers waited for space
    std::atomic<uint64_t> full_wait_ns{0};
    //! Tasks in the queue, waiting or running
    std::atomic<uint64_t> depth{0};
    //! Largest depth reached
    std::atomic<uint64_t> depth_peak{0};
    //! Sum over accepted tasks of the depth just after each was accepted.
    //! Divided by `enqueued`, the average depth a task found.
    std::atomic<uint64_t> depth_sum{0};
    //! Tasks the worker finished, and the time it spent running them
    std::atomic<uint64_t> tasks_run{0};
    std::atomic<uint64_t> task_ns{0};
};

/** Lossless while healthy. The byte/count reservations include the executing
 * task, not only the FIFO.
 *
 * On overflow, Overflow::FAIL (the default) rejects the event and invokes a
 * fatal callback, rather than blocking a shared scheduler or silently losing
 * events. Overflow::BLOCK instead makes the producer wait until the worker
 * frees space; a single task larger than the byte limit is admitted only when
 * the queue is empty, so it can never wait forever.
 */
class BoundedTaskQueue {
public:
    enum class Overflow { FAIL, BLOCK };

private:
    struct Task {
        size_t bytes;
        std::function<void()> run;
    };
    const size_t m_byte_limit, m_count_limit;
    std::function<void()> m_fail;
    mutable std::mutex m_mutex;
    std::condition_variable m_ready, m_drained;
    std::deque<Task> m_tasks;
    size_t m_bytes{0}, m_count{0};
    uint64_t m_submitted{0}, m_completed{0};
    using Fence = std::pair<uint64_t, std::function<void()>>;
    std::list<Fence> m_fences;
    bool m_stopping{false}, m_failed{false};
    const Overflow m_overflow;
    const std::string m_thread_name;
    BoundedTaskQueueStats *const m_stats;
    std::thread m_worker;
    // Stable after construction: Sync/Enqueue may overlap Stop joining m_worker.
    const std::thread::id m_worker_id;
    using Clock = std::chrono::steady_clock;
    static uint64_t Nanos(Clock::duration d) {
        return uint64_t(std::max<int64_t>(
            0,
            std::chrono::duration_cast<std::chrono::nanoseconds>(d).count()));
    }
    static void Add(std::atomic<uint64_t> &counter, uint64_t n) {
        counter.fetch_add(n, std::memory_order_relaxed);
    }

    void Run() {
        if (!m_thread_name.empty()) {
            util::ThreadRename(std::string{m_thread_name});
        }
        for (;;) {
            Task task;
            {
                std::unique_lock<std::mutex> lock(m_mutex);
                m_ready.wait(lock,
                             [this] { return m_stopping || !m_tasks.empty(); });
                if (m_tasks.empty()) return;
                task = std::move(m_tasks.front());
                m_tasks.pop_front();
            }
            bool failed = false;
            const auto start = m_stats ? Clock::now() : Clock::time_point{};
            try {
                task.run();
            } catch (...) {
                failed = true;
            }
            if (m_stats) {
                Add(m_stats->task_ns, Nanos(Clock::now() - start));
                Add(m_stats->tasks_run, 1);
            }
            // Release captured payload before releasing its memory reservation.
            task.run = {};
            bool notify_failure = false;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_bytes -= task.bytes;
                --m_count;
                if (m_stats) {
                    m_stats->depth.store(m_count, std::memory_order_relaxed);
                }
                if (failed && !m_failed) {
                    m_failed = m_stopping = notify_failure = true;
                }
            }
            // A completed fence must also observe the fatal notification.
            if (notify_failure) m_fail();
            std::list<Fence> ready;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                ++m_completed;
                while (!m_fences.empty() &&
                       m_fences.front().first <= m_completed) {
                    ready.splice(ready.end(), m_fences, m_fences.begin());
                }
            }
            m_drained.notify_all();
            for (auto &fence : ready) fence.second();
        }
    }

public:
    BoundedTaskQueue(size_t byte_limit, size_t count_limit,
                     std::function<void()> fail,
                     Overflow overflow = Overflow::FAIL,
                     std::string thread_name = {},
                     BoundedTaskQueueStats *stats = nullptr)
        : m_byte_limit(byte_limit), m_count_limit(count_limit),
          m_fail(std::move(fail)), m_overflow(overflow),
          m_thread_name(std::move(thread_name)), m_stats(stats),
          m_worker([this] { Run(); }), m_worker_id(m_worker.get_id()) {}
    ~BoundedTaskQueue() { Stop(); }
    /** Returns false when the task was not accepted: the queue is stopping or
     * has failed, or (FAIL mode only) the task did not fit. In BLOCK mode the
     * caller waits for space, so it must not be the worker itself. */
    bool Enqueue(size_t bytes, std::function<void()> run) {
        bool notify_failure = false;
        {
            std::unique_lock<std::mutex> lock(m_mutex, std::try_to_lock);
            if (!lock.owns_lock()) {
                const auto start = m_stats ? Clock::now() : Clock::time_point{};
                lock.lock();
                if (m_stats) {
                    Add(m_stats->lock_wait_ns, Nanos(Clock::now() - start));
                }
            }
            if (m_stopping) return false;
            if (m_overflow == Overflow::BLOCK) {
                // Waiting for space on the worker would wait for itself.
                assert(std::this_thread::get_id() != m_worker_id);
                // m_drained is notified after every task and on Stop(). The
                // condition is written so that it cannot underflow, even when
                // an oversized task was admitted to an empty queue.
                const auto fits = [&] {
                    return m_stopping || m_count == 0 ||
                           (m_count < m_count_limit && bytes <= m_byte_limit &&
                            m_bytes <= m_byte_limit - bytes);
                };
                if (!fits()) {
                    const auto start =
                        m_stats ? Clock::now() : Clock::time_point{};
                    if (m_stats) Add(m_stats->full_waits, 1);
                    m_drained.wait(lock, fits);
                    if (m_stats) {
                        Add(m_stats->full_wait_ns, Nanos(Clock::now() - start));
                    }
                }
            }
            if (m_stopping) return false;
            if (m_overflow == Overflow::FAIL &&
                (bytes > m_byte_limit - m_bytes || m_count >= m_count_limit)) {
                m_failed = m_stopping = notify_failure = true;
            } else {
                try {
                    // Publish the reservation/sequence only after deque
                    // allocation succeeds. A failed append must not leave a
                    // phantom submission that Sync() can never complete.
                    m_tasks.push_back({bytes, std::move(run)});
                    m_bytes += bytes;
                    ++m_count;
                    ++m_submitted;
                    if (m_stats) {
                        // Written only under m_mutex: load and store suffice.
                        m_stats->depth.store(m_count,
                                             std::memory_order_relaxed);
                        if (m_count > m_stats->depth_peak.load(
                                          std::memory_order_relaxed)) {
                            m_stats->depth_peak.store(
                                m_count, std::memory_order_relaxed);
                        }
                        Add(m_stats->depth_sum, m_count);
                        Add(m_stats->enqueued, 1);
                    }
                } catch (...) {
                    m_failed = m_stopping = notify_failure = true;
                }
            }
        }
        m_ready.notify_one();
        if (notify_failure) m_fail();
        return !notify_failure;
    }
    /** Capture the current submitted cutoff without consuming a FIFO task
     * reservation or waiting for queue capacity. Completion is outside locks.
     */
    void CallAfter(std::function<void()> callback) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_completed < m_submitted) {
                m_fences.emplace_back(m_submitted, std::move(callback));
                return;
            }
        }
        callback();
    }
    void Sync() {
        if (std::this_thread::get_id() == m_worker_id) return;
        std::unique_lock<std::mutex> lock(m_mutex);
        const auto target = m_submitted;
        m_drained.wait(lock, [this, target] { return m_completed >= target; });
    }
    void Stop() {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_stopping = true;
        }
        m_ready.notify_all();
        // Wake producers blocked for space: they return false.
        m_drained.notify_all();
        if (m_worker.joinable()) m_worker.join();
    }
    size_t BytesRetained() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_bytes;
    }
};
#endif // BITCOIN_UTIL_BOUNDED_TASK_QUEUE_H
