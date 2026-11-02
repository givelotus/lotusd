// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Lets a test bound what a path allocates. A jemalloc build force-loads its own operator new, which
// can't be replaced, but it counts what each thread allocates. Other builds replace operator new.
#include "v2_impl_heap.h"
#include <cstddef>
#include <cstdlib>
#include <new>
#include <stdlib.h>

#ifdef SNOWSTORM_TEST_COUNT_HEAP
namespace {
thread_local std::uint64_t allocated_bytes{0};
}
void *operator new(std::size_t size) {
    allocated_bytes += size;
    if (void *pointer = std::malloc(size != 0 ? size : 1)) return pointer;
    throw std::bad_alloc();
}
void *operator new(std::size_t size, std::align_val_t alignment) {
    allocated_bytes += size;
    void *pointer{};
    if (posix_memalign(&pointer, static_cast<std::size_t>(alignment), size != 0 ? size : 1) == 0) return pointer;
    throw std::bad_alloc();
}
void operator delete(void *pointer) noexcept { std::free(pointer); }
void operator delete(void *pointer, std::size_t) noexcept { std::free(pointer); }
void operator delete(void *pointer, std::align_val_t) noexcept { std::free(pointer); }
void operator delete(void *pointer, std::size_t, std::align_val_t) noexcept { std::free(pointer); }
std::uint64_t snowstorm::v2::heap_bytes() noexcept { return allocated_bytes; }
#else
// Weak, so a build with neither facility links and then fails the test that needs it.
extern "C" int mallctl(const char *name, void *value, std::size_t *size, void *update, std::size_t update_size)
    __attribute__((weak));
std::uint64_t snowstorm::v2::heap_bytes() noexcept {
    if (mallctl == nullptr) return 0;
    std::uint64_t allocated = 0;
    std::size_t size = sizeof(allocated);
    if (mallctl("thread.allocated", &allocated, &size, nullptr, 0) != 0) return 0;
    return allocated;
}
#endif
bool snowstorm::v2::heap_bytes_visible() noexcept {
    const auto before = heap_bytes();
    // A direct call: the compiler may elide a new/delete expression pair.
    try { ::operator delete(::operator new(64)); } catch (const std::bad_alloc &) { return false; }
    return heap_bytes() != before;
}
