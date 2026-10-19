# Asynchronous logging guarantees

Each thread that logs owns a bounded ring of fixed-size 512-byte records.
The ring is allocated when the thread first logs, and released once the
thread has exited and the logger has written its records. Ordinary
publication does not acquire a logger mutex. The half-full notification uses
an atomic flag; the consumer also wakes periodically, so a notification
racing its wait cannot prevent progress. Startup buffering and long strings
passed through legacy formatting have different allocation costs from the
warmed structured producer path.

When a ring is full, debug/info records are discarded and counted. The logger
reports the count and `/metrics` exposes `fullnode_log_dropped_lines_total`.
Warnings/errors use backpressure rather than being discarded because of a
full ring. With an active worker, producers wait for the consumer rather than
rendering or acquiring its mutex. This is not a configurable blocking mode.

A callback runs on the consumer and cannot wait for its own ring to drain.
Each ring therefore reserves one extra 512-byte record for a severe reentrant
write. This path preserves the outer callback's rendered string and does not
invoke callbacks recursively. File/console output is written directly; when
neither primary output is active, stderr is the fallback. An auxiliary sink
may also receive that record. Emergency records can overtake queued records;
ordinary queued records retain their per-thread order. The emergency path is
rare and may perform rendering/I/O on a thread already acting as the consumer.

Source-site byte quotas remain separate from ring overflow. They can suppress
file output intentionally and do not increment the ring-drop counter. Error
logging requests a consumer pass that starts after the record was
published and waits for an atomic acknowledgment after its stdio flush. This
also covers other rings registered before the request, not just the error
record itself. Explicit Flush, or a deliberately paused/stopped worker, may
render on the calling thread. Tests changing options or callbacks must Flush
first: those changes apply when records are written, not when queued.

The capacity is set by `-logthreadbuffer`, in KiB per thread that logs: 1 MiB
(2,048 records) by default, rounded down to a power of two records, from
512 KiB (1,024 records) to 64 MiB (131,072 records). Each ring adds one
512-byte severe overflow record and its metadata. Record object lifetimes
begin only when slots are claimed, so unused slot pages are not initialized,
but resident memory grows to the full ring size as a thread logs and stays so
until the thread exits. The rings therefore hold at most the number of threads
that log times the configured size. A size change applies to threads that
start logging afterwards. Thread-local pointers, allocation bookkeeping and
the registry containers add their own overhead.

The original typed-slot array default-constructed source_location in every
record, touching every page even though its constructor did not clear the
whole payload. The raw byte storage avoids that eager residency; each claimed
slot is placement-constructed before publication and read after acquire.
Records must remain trivially destructible; reference payloads are still
released by the consumer before their slot is reused.

Wake notifications retain the original 512-record threshold, independently of
burst capacity. This is burst capacity, not a promise to buffer an
indefinitely stalled sink. Sustained artificial floods may still drop;
measurements must report accepted, dropped and actually written counts.

Functional tests fail on a dropped record. With the framework JSON sidecar,
compactblocks lost 44,787 lines with 16,384-record rings and 4,482 with
65,536-record rings, so a test with bursts like that sets -logthreadbuffer for
its nodes; the default stays 1 MiB.
