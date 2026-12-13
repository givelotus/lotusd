#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Which functional test the runner starts next, given what each one takes.

The runner has a number of job slots (--jobs). A test takes one slot unless it
declares `job_slots` (test_framework.py): a test that starts dozens of nodes
loads the machine like several ordinary tests, and a few of those side by side
with a full set of ordinary tests exhaust it. A test starts only when as many
slots as it takes are free.

Tests start in the order they are given. A test that does not fit yet is
waited for; no later test overtakes it, so a heavy test is never kept waiting
by a stream of light ones. The runner puts the heaviest tests first, where
they fill the slots between them.
"""

import threading
import unittest
from collections import deque
from typing import Deque, Generic, Iterable, Optional, Tuple, TypeVar

T = TypeVar("T")


class SlotScheduler(Generic[T]):
    """Hands out jobs, in order, to worker threads sharing `slots` job slots."""

    def __init__(self, slots: int, jobs: Iterable[Tuple[T, int]] = ()):
        """`jobs` are (job, slots it takes). A job that takes more than there
        are takes them all: it runs alone."""
        assert slots >= 1
        self.slots = slots
        self.free = slots
        self._pending: Deque[Tuple[T, int]] = deque()
        self._closed = False
        self._changed = threading.Condition()
        for job, weight in jobs:
            self.put(job, weight)

    def put(self, job: T, weight: int = 1):
        assert weight >= 1
        with self._changed:
            self._pending.append((job, min(weight, self.slots)))
            self._changed.notify_all()

    def close(self):
        """No more jobs will be put: take() returns None once all are taken."""
        with self._changed:
            self._closed = True
            self._changed.notify_all()

    def take(self) -> Optional[Tuple[T, int]]:
        """Wait until the next job fits in the free slots, and take it with
        its slots. Returns (job, slots), or None when there are no more."""
        with self._changed:
            while True:
                if self._pending and self._pending[0][1] <= self.free:
                    job, weight = self._pending.popleft()
                    self.free -= weight
                    # The job after this one may fit as well.
                    self._changed.notify_all()
                    return job, weight
                if not self._pending and self._closed:
                    return None
                self._changed.wait()

    def release(self, weight: int):
        """Give back the slots of a job that finished."""
        with self._changed:
            self.free += weight
            assert self.free <= self.slots
            self._changed.notify_all()


def simulate(slots, jobs):
    """Run `jobs`, given as (name, slots it takes, duration), through a
    scheduler on a virtual clock. Returns [(start, end, name, slots)]."""
    scheduler = SlotScheduler(slots, [((name, time), weight) for name, weight, time in jobs])
    scheduler.close()
    now = 0
    running = []
    schedule = []
    while True:
        # Start everything that fits, as idle workers would.
        while scheduler._pending and scheduler._pending[0][1] <= scheduler.free:
            (name, duration), weight = scheduler.take()
            running.append((now + duration, name, weight))
            schedule.append((now, now + duration, name, weight))
        if not running:
            break
        running.sort()
        now, _, weight = running.pop(0)
        scheduler.release(weight)
    return schedule


def most_at_once(schedule, wanted):
    """The most jobs with `wanted(name, slots)` running at one time, and the
    most slots in use at one time."""
    most_jobs = most_slots = 0
    for start, _, _, _ in schedule:
        at_once = [
            (name, slots) for s, e, name, slots in schedule if s <= start < e
        ]
        most_jobs = max(most_jobs, len([j for j in at_once if wanted(*j)]))
        most_slots = max(most_slots, sum(slots for _, slots in at_once))
    return most_jobs, most_slots


class SlotSchedulerTest(unittest.TestCase):
    def test_heavy_jobs_share_the_slots(self):
        # Nine tests of 8 slots and a hundred ordinary ones on 16 slots.
        jobs = [(f"mesh{i}", 8, 60) for i in range(9)]
        jobs += [(f"light{i}", 1, 5 + i % 7) for i in range(100)]
        schedule = simulate(16, jobs)
        self.assertEqual(len(schedule), len(jobs))
        heavy, slots = most_at_once(schedule, lambda name, weight: weight == 8)
        self.assertEqual(heavy, 2)
        self.assertEqual(slots, 16)

    def test_no_job_overtakes_one_that_waits(self):
        # The second heavy job does not fit beside the first; the light jobs
        # behind it wait for it rather than keep it out.
        jobs = [("a", 3, 10), ("b", 3, 10), ("c", 1, 1), ("d", 1, 1)]
        schedule = {name: start for start, _, name, _ in simulate(4, jobs)}
        self.assertEqual(schedule, {"a": 0, "b": 10, "c": 10, "d": 11})

    def test_a_job_larger_than_the_pool_runs_alone(self):
        schedule = simulate(2, [("big", 8, 10), ("x", 1, 1), ("y", 1, 1)])
        self.assertEqual(
            [(start, name, slots) for start, _, name, slots in schedule],
            [(0, "big", 2), (10, "x", 1), (10, "y", 1)],
        )

    def test_threads_never_exceed_the_slots(self):
        scheduler = SlotScheduler(4)
        for i in range(40):
            scheduler.put(i, 3 if i % 5 == 0 else 1)
        scheduler.close()
        lock = threading.Lock()
        in_use = [0]
        worst = [0]
        done = []

        def worker():
            while True:
                taken = scheduler.take()
                if taken is None:
                    return
                job, weight = taken
                with lock:
                    in_use[0] += weight
                    worst[0] = max(worst[0], in_use[0])
                threading.Event().wait(0.001)
                with lock:
                    in_use[0] -= weight
                    done.append(job)
                scheduler.release(weight)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(sorted(done), list(range(40)))
        self.assertLessEqual(worst[0], 4)
        self.assertEqual(scheduler.free, 4)


if __name__ == "__main__":
    unittest.main()
