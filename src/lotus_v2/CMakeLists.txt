if(__IS_NATIVE_BUILD)
    return()
endif()

add_library(lotus_v2_mdbx STATIC
    vendor/libmdbx/mdbx.c
    vendor/libmdbx/mdbx_batch.c
)
set_target_properties(lotus_v2_mdbx PROPERTIES C_STANDARD 11 POSITION_INDEPENDENT_CODE ON)
target_include_directories(lotus_v2_mdbx PUBLIC vendor/libmdbx)
target_compile_definitions(lotus_v2_mdbx PUBLIC MDBX_BUILD_SHARED_LIBRARY=0 PRIVATE NDEBUG MDBX_BUILD_FLAGS="-O3 -DNDEBUG" MDBX_WITHOUT_MSVC_CRT=0)
target_compile_options(lotus_v2_mdbx PRIVATE -O3 -Wno-unused-parameter -Wno-sign-compare -Wno-cast-align -Wno-gnu -Wno-shadow -Wno-documentation -Wno-implicit-fallthrough)
if(WIN32)
    target_link_libraries(lotus_v2_mdbx PUBLIC ntdll)
endif()

# Optimization (rolled into initial vendor commit): enable hardware SIMD
# dispatch for BLAKE3 (NEON on aarch64/arm64; SSE2/SSE4.1/AVX2/AVX-512 on
# x86_64) directly in lotus_v2_blake3.
add_library(lotus_v2_blake3 STATIC
    vendor/blake3/blake3.c
    vendor/blake3/blake3_dispatch.c
    vendor/blake3/blake3_portable.c
)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|ARM64|aarch64|AArch64)$")
    target_sources(lotus_v2_blake3 PRIVATE
        vendor/blake3/blake3_neon.c
    )
    target_compile_definitions(lotus_v2_blake3 PRIVATE
        BLAKE3_NO_SSE2 BLAKE3_NO_SSE41 BLAKE3_NO_AVX2 BLAKE3_NO_AVX512
        BLAKE3_USE_NEON=1
    )
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    target_sources(lotus_v2_blake3 PRIVATE
        vendor/blake3/blake3_sse2.c
        vendor/blake3/blake3_sse41.c
        vendor/blake3/blake3_avx2.c
        vendor/blake3/blake3_avx512.c
    )
    target_compile_definitions(lotus_v2_blake3 PRIVATE
        BLAKE3_USE_NEON=0
    )
    if(MSVC AND NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
        set_source_files_properties(vendor/blake3/blake3_sse2.c PROPERTIES COMPILE_OPTIONS "/arch:SSE2")
        set_source_files_properties(vendor/blake3/blake3_sse41.c PROPERTIES COMPILE_OPTIONS "/arch:AVX")
        set_source_files_properties(vendor/blake3/blake3_avx2.c PROPERTIES COMPILE_OPTIONS "/arch:AVX2")
        set_source_files_properties(vendor/blake3/blake3_avx512.c PROPERTIES COMPILE_OPTIONS "/arch:AVX512")
    else()
        set_source_files_properties(vendor/blake3/blake3_sse2.c PROPERTIES COMPILE_OPTIONS "-msse2")
        set_source_files_properties(vendor/blake3/blake3_sse41.c PROPERTIES COMPILE_OPTIONS "-msse4.1")
        set_source_files_properties(vendor/blake3/blake3_avx2.c PROPERTIES COMPILE_OPTIONS "-mavx2")
        set_source_files_properties(vendor/blake3/blake3_avx512.c PROPERTIES COMPILE_OPTIONS "-mavx512f;-mavx512vl")
    endif()
else()
    target_compile_definitions(lotus_v2_blake3 PRIVATE
        BLAKE3_NO_SSE2 BLAKE3_NO_SSE41 BLAKE3_NO_AVX2 BLAKE3_NO_AVX512
        BLAKE3_USE_NEON=0
    )
endif()
target_include_directories(lotus_v2_blake3 PUBLIC vendor/blake3)

# Compile the commitment primitives at their own introduction, before overlay
# callers are added. Later foundation sources extend this target.
add_library(lotus_v2_header STATIC tagged_hash.cpp)
target_include_directories(lotus_v2_header PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" ..)
target_link_libraries(lotus_v2_header PUBLIC crypto lotus_v2_blake3)

target_sources(lotus_v2_header PRIVATE set_reconciliation.cpp)

if(NOT TARGET Boost::headers)
    find_package(Boost 1.64 REQUIRED)
endif()
target_sources(lotus_v2_header PRIVATE
    output.cpp commitment.cpp sparse_state.cpp mempool_overlay.cpp
    tx_merklix.cpp minhash.cpp)
target_link_libraries(lotus_v2_header PUBLIC Boost::headers)

target_sources(lotus_v2_header PRIVATE blocksnap.cpp)

target_sources(lotus_v2_header PRIVATE fast_sync.cpp)

target_sources(lotus_v2_header PRIVATE signing.cpp)
target_link_libraries(lotus_v2_header PUBLIC secp256k1)

target_sources(lotus_v2_header PRIVATE utxo_fast_filter.cpp)
# The per-process fingerprint salt uses the core cryptographic RNG.
target_link_libraries(lotus_v2_header PUBLIC util)

target_sources(lotus_v2_header PRIVATE fee_hysteresis.cpp)
target_link_libraries(lotus_v2_header PRIVATE bitcoinconsensus)

target_sources(lotus_v2_header PRIVATE header.cpp)

target_sources(lotus_v2_header PRIVATE monetary.cpp)

target_sources(lotus_v2_header PRIVATE transaction.cpp)
