// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Lets a test prove a path never reaches the heap. A jemalloc build force-loads its own
// operator new, which cannot be replaced, but jemalloc counts what each thread allocates.
// Every other build, including the sanitizer build, replaces operator new with a counter.
#include "v2_math_support.h"
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <new>
#include <stdlib.h>

#ifdef SNOWSTORM_TEST_COUNT_HEAP
namespace {
std::atomic<std::uint64_t> heap_calls{0};
}
void *operator new(std::size_t size) {
    heap_calls.fetch_add(1, std::memory_order_relaxed);
    if (void *pointer = std::malloc(size != 0 ? size : 1)) return pointer;
    throw std::bad_alloc();
}
void *operator new(std::size_t size, std::align_val_t alignment) {
    heap_calls.fetch_add(1, std::memory_order_relaxed);
    void *pointer{};
    if (posix_memalign(&pointer, static_cast<std::size_t>(alignment), size != 0 ? size : 1) == 0) return pointer;
    throw std::bad_alloc();
}
void operator delete(void *pointer) noexcept { std::free(pointer); }
void operator delete(void *pointer, std::size_t) noexcept { std::free(pointer); }
void operator delete(void *pointer, std::align_val_t) noexcept { std::free(pointer); }
void operator delete(void *pointer, std::size_t, std::align_val_t) noexcept { std::free(pointer); }
std::uint64_t snowstorm_math_test::heap_probe() noexcept { return heap_calls.load(std::memory_order_relaxed); }
#elif defined(_WIN32)
std::uint64_t snowstorm_math_test::heap_probe() noexcept { return 0; }
#else
// Weak, so a build with neither facility links and then fails the tests that need it.
extern "C" int mallctl(const char *name, void *value, std::size_t *size, void *update, std::size_t update_size)
    __attribute__((weak));
std::uint64_t snowstorm_math_test::heap_probe() noexcept {
    if (mallctl == nullptr) return 0;
    std::uint64_t allocated = 0;
    std::size_t size = sizeof(allocated);
    if (mallctl("thread.allocated", &allocated, &size, nullptr, 0) != 0) return 0;
    return allocated;
}
#endif
bool snowstorm_math_test::heap_probe_sees_allocation() noexcept {
    const auto before = heap_probe();
    // A direct call: the compiler may elide a new/delete expression pair.
    try { ::operator delete(::operator new(64)); } catch (const std::bad_alloc &) { return false; }
    return heap_probe() != before;
}
