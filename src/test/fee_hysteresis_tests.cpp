// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <boost/test/unit_test.hpp>
#include <chrono>
#include <future>
#include <vector>
#include <limits>
#include <lotus_v2/fee_hysteresis.h>
#include <test/util/setup_common.h>
#include <thread>
#include <util/time.h>

namespace {
bool WaitForBacklog(lotus::v2::FeeHysteresisController &controller,
                    uint64_t bytes) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(3);
    do {
        if (controller.GetFeeRateInfo(0).mempool_backlog_bytes == bytes)
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (std::chrono::steady_clock::now() < deadline);
    return false;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(fee_hysteresis_tests, BasicTestingSetup)
BOOST_AUTO_TEST_CASE(worker_backlog_trace_matches_synchronous_local_policy) {
    lotus::v2::FeeHysteresisController controller, reference;
    lotus::v2::FeePolicyWorker worker(controller);
    const int64_t now =
        TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    worker.Start();
    for (const uint64_t bytes :
         {40'000'000ULL, 70'000'000ULL, 1'000'000ULL, 0ULL}) {
        reference.RecordMempoolBacklog(bytes, now);
        worker.RecordBacklog(bytes, now);
        BOOST_REQUIRE(WaitForBacklog(controller, bytes));
        const auto info = controller.GetFeeRateInfo(now);
        const auto expected = reference.GetFeeRateInfo(now);
        BOOST_CHECK_EQUAL(info.adaptive_max_generated_block_size,
                          expected.adaptive_max_generated_block_size);
        BOOST_CHECK_EQUAL(info.adaptive_max_block_size,
                          expected.adaptive_max_block_size);
    }
    worker.Stop();
    BOOST_CHECK_EQUAL(worker.Failures(), 0);
}

BOOST_AUTO_TEST_CASE(queue_overflow_retains_latest_absolute_backlog_without_drift) {
    lotus::v2::FeeHysteresisController controller, reference;
    lotus::v2::FeePolicyWorker worker(controller);
    const int64_t now =
        TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    // No consumer yet: exercise deterministic overflow, including removals and
    // clear.
    for (unsigned i = 0; i < 4096; ++i)
        worker.RecordBacklog(80'000'000 - i, now);
    worker.RecordBacklog(0, now);
    BOOST_CHECK_GT(worker.DroppedSamples(), 0);
    worker.Start();
    // The constructor's zero view is insufficient: wait for the queued high
    // samples and final zero to be applied by stopping/joining the worker.
    worker.Stop();
    BOOST_CHECK_EQUAL(controller.GetMempoolBacklogBytes(), 0);
    BOOST_CHECK_EQUAL(worker.Failures(), 0);
}

BOOST_AUTO_TEST_CASE(old_generation_samples_do_not_repopulate_reorg_history) {
    lotus::v2::FeeHysteresisController controller, reference;
    lotus::v2::FeePolicyWorker worker(controller);
    const int64_t now = TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    // A sample taken before the reset must not survive it.
    worker.RecordBacklog(0, now);
    controller.Reset(now - 31'001);
    reference.Reset(now - 31'001);
    worker.RecordBacklog(100'000'000, now);
    reference.RecordMempoolBacklog(100'000'000, now);
    worker.Start();
    worker.Stop();
    BOOST_CHECK_EQUAL(controller.GetMempoolBacklogBytes(), 100'000'000);
    BOOST_CHECK_EQUAL(
        controller.GetFeeRateInfo(now).adaptive_max_generated_block_size,
        reference.GetFeeRateInfo(now).adaptive_max_generated_block_size);
}

BOOST_AUTO_TEST_CASE(reset_without_new_producer_does_not_restore_old_backlog) {
    lotus::v2::FeeHysteresisController controller;
    lotus::v2::FeePolicyWorker worker(controller);
    const int64_t now = TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    worker.RecordBacklog(100'000'000, now);
    controller.Reset(now);
    worker.Start();
    worker.Stop();
    BOOST_CHECK_EQUAL(controller.GetMempoolBacklogBytes(), 0);
}

BOOST_AUTO_TEST_CASE(concurrent_producers_and_repeated_worker_shutdown) {
    lotus::v2::FeeHysteresisController controller;
    lotus::v2::FeePolicyWorker worker(controller);
    const int64_t now =
        TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    worker.Start();
    std::vector<std::thread> producers;
    for (unsigned i = 0; i < 4; ++i)
        producers.emplace_back([&, i] {
            for (unsigned n = 0; n < 4096; ++n)
                worker.RecordBacklog(40'000'000 + i * 4096 + n, now);
        });
    for (auto &producer : producers)
        producer.join();
    worker.RecordBacklog(123, now);
    BOOST_REQUIRE(WaitForBacklog(controller, 123));
    worker.Stop();
    worker.Stop();
    worker.Start();
    worker.RecordBacklog(0, now);
    BOOST_REQUIRE(WaitForBacklog(controller, 0));
    worker.Stop();
    BOOST_CHECK_EQUAL(worker.Failures(), 0);
}

BOOST_AUTO_TEST_SUITE_END()
