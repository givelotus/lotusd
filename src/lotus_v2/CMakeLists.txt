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

# Compile the commitment primitives at their own introduction, before overlay
# callers are added. Later foundation sources extend this target.
add_library(lotus_v2_header STATIC tagged_hash.cpp)
target_include_directories(lotus_v2_header PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" ..)
target_link_libraries(lotus_v2_header PUBLIC crypto)

target_sources(lotus_v2_header PRIVATE set_reconciliation.cpp)

if(NOT TARGET Boost::headers)
    find_package(Boost 1.64 REQUIRED)
endif()
target_sources(lotus_v2_header PRIVATE
    output.cpp commitment.cpp sparse_state.cpp mempool_overlay.cpp
    tx_merklix.cpp minhash.cpp)
target_sources(lotus_v2_header PRIVATE address.cpp multisig.cpp)
target_link_libraries(lotus_v2_header PUBLIC lotus_v2_blake3)
target_link_libraries(lotus_v2_header PUBLIC Boost::headers)


target_sources(lotus_v2_header PRIVATE fast_sync.cpp)
target_sources(lotus_v2_header PRIVATE utxo_tree_store.cpp utxo_tree_cache.cpp)
target_sources(lotus_v2_header PRIVATE fast_sync_serve.cpp)
target_link_libraries(lotus_v2_header PUBLIC lotus_v2_mdbx)

target_sources(lotus_v2_header PRIVATE signing.cpp)
target_link_libraries(lotus_v2_header PUBLIC secp256k1)

target_sources(lotus_v2_header PRIVATE utxo_fast_filter.cpp)
# The per-process fingerprint salt uses the core cryptographic RNG.
target_link_libraries(lotus_v2_header PUBLIC util)

target_link_libraries(lotus_v2_header PRIVATE bitcoinconsensus)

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

if(NOT TARGET Boost::headers)
    if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.30)
        cmake_policy(SET CMP0167 OLD)
    endif()
    find_package(Boost 1.64 REQUIRED)
endif()

target_sources(lotus_v2_header PRIVATE header.cpp header_history.cpp transaction.cpp monetary.cpp
    deferred_checks.cpp)
target_link_libraries(lotus_v2_header PUBLIC lotus_v2_blake3 Boost::headers)

add_executable(test_lotus_v2_header
    test_header.cpp
    ../arith_uint256.cpp
    ../uint256.cpp
    ../util/strencodings.cpp
    ../crypto/hex_base.cpp
)
target_include_directories(test_lotus_v2_header PRIVATE ..)
target_link_libraries(test_lotus_v2_header lotus_v2_header)
add_custom_target(check-lotus-v2-header
    COMMAND $<TARGET_FILE:test_lotus_v2_header>
    DEPENDS test_lotus_v2_header
)

add_executable(test_lotus_v2_header_boundary
    test_header_boundary.cpp
    ../primitives/block.cpp
    ../primitives/transaction.cpp
    ../uint256.cpp
    ../crypto/sha256.cpp
    ../crypto/hex_base.cpp
)
target_include_directories(test_lotus_v2_header_boundary PRIVATE ..)
# transaction.cpp's lazy legacy sighash cache is supplied by the regular
# consensus/script libraries. Keep their provider in this standalone target;
# the later native V7 no-op cache specialization remains unchanged.
target_link_libraries(test_lotus_v2_header_boundary lotus_v2_header bitcoinconsensus)
add_custom_target(check-lotus-v2-header-boundary
    COMMAND $<TARGET_FILE:test_lotus_v2_header_boundary>
    DEPENDS test_lotus_v2_header_boundary
)

add_library(lotus_v2_commitment STATIC commitment.cpp)
target_link_libraries(lotus_v2_commitment PUBLIC lotus_v2_header)
add_executable(test_lotus_v2_commitment test_commitment.cpp)
target_link_libraries(test_lotus_v2_commitment lotus_v2_commitment)
add_custom_target(check-lotus-v2-commitment
    COMMAND $<TARGET_FILE:test_lotus_v2_commitment>
    DEPENDS test_lotus_v2_commitment
)

add_library(lotus_v2_sparse_state STATIC sparse_state.cpp output.cpp)
target_link_libraries(lotus_v2_sparse_state PUBLIC lotus_v2_commitment)
add_executable(test_lotus_v2_sparse_state test_sparse_state.cpp)
target_link_libraries(test_lotus_v2_sparse_state lotus_v2_sparse_state)
add_custom_target(check-lotus-v2-sparse-state
    COMMAND $<TARGET_FILE:test_lotus_v2_sparse_state>
    DEPENDS test_lotus_v2_sparse_state
)

# Measures the in-memory UTXO commitment tree; see utxo_tree_bench.cpp.
add_executable(lotus_v2_utxo_tree_bench utxo_tree_bench.cpp)
target_link_libraries(lotus_v2_utxo_tree_bench lotus_v2_header)
# Times the whole-set UtxoSet work of pivot install, snapshot load and a peel step.
add_executable(utxo_set_bench utxo_set_bench.cpp)
target_link_libraries(utxo_set_bench lotus_v2_sparse_state)

add_library(lotus_v2_incremental_utxo STATIC incremental_utxo.cpp)
target_link_libraries(lotus_v2_incremental_utxo PUBLIC lotus_v2_sparse_state)
add_executable(test_lotus_v2_incremental_utxo test_incremental_utxo.cpp)
target_link_libraries(test_lotus_v2_incremental_utxo lotus_v2_incremental_utxo)
add_custom_target(check-lotus-v2-incremental-utxo
    COMMAND $<TARGET_FILE:test_lotus_v2_incremental_utxo>
    DEPENDS test_lotus_v2_incremental_utxo
)

# Complete development validation boundary, available to the daemon integration.
# Linking/building this target alone does not enable a chain or network profile.
find_package(OpenSSL REQUIRED COMPONENTS Crypto)


# ML-DSA (FIPS 204), the pinned pq-crystals reference code (vendor/mldsa,
# README.lotus there). Each parameter set is the same sources compiled with
# its DILITHIUM_MODE, which puts every symbol in that mode's namespace; the
# SHAKE code is shared. randombytes() is renamed to the node's hook in
# mldsa.cpp: verification never calls it.
set(_lotus_mldsa_ref "${CMAKE_CURRENT_SOURCE_DIR}/vendor/mldsa/ref")
set(_lotus_mldsa_mode_sources
    ${_lotus_mldsa_ref}/sign.c ${_lotus_mldsa_ref}/packing.c
    ${_lotus_mldsa_ref}/polyvec.c ${_lotus_mldsa_ref}/poly.c
    ${_lotus_mldsa_ref}/ntt.c ${_lotus_mldsa_ref}/reduce.c
    ${_lotus_mldsa_ref}/rounding.c ${_lotus_mldsa_ref}/symmetric-shake.c)
add_library(lotus_v2_mldsa STATIC mldsa.cpp ${_lotus_mldsa_ref}/fips202.c)
foreach(_lotus_mldsa_mode 2 3)
    add_library(lotus_v2_mldsa${_lotus_mldsa_mode} OBJECT ${_lotus_mldsa_mode_sources})
    target_compile_definitions(lotus_v2_mldsa${_lotus_mldsa_mode} PRIVATE
        DILITHIUM_MODE=${_lotus_mldsa_mode} randombytes=lotus_mldsa_randombytes)
    set_target_properties(lotus_v2_mldsa${_lotus_mldsa_mode} PROPERTIES
        POSITION_INDEPENDENT_CODE ON)
    target_sources(lotus_v2_mldsa PRIVATE
        $<TARGET_OBJECTS:lotus_v2_mldsa${_lotus_mldsa_mode}>)
endforeach()
target_compile_definitions(lotus_v2_mldsa PRIVATE randombytes=lotus_mldsa_randombytes)

add_executable(test_lotus_v2_mldsa test_mldsa.cpp)
target_link_libraries(test_lotus_v2_mldsa PRIVATE lotus_v2_mldsa univalue)
add_test(NAME lotus_v2_mldsa
    COMMAND test_lotus_v2_mldsa ${CMAKE_CURRENT_SOURCE_DIR}/mldsa_test)

add_library(lotus_v2_validation STATIC
    transaction.cpp signing.cpp vm.cpp vm_simulation.cpp field_size.cpp
    monetary.cpp block_wire.cpp block_cost.cpp
    asert_candidate.cpp
    chronik_explorer.cpp
    fast_sync.cpp)
target_include_directories(lotus_v2_validation PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}" .. ../leveldb)
target_link_libraries(lotus_v2_validation PUBLIC
    lotus_v2_sparse_state lotus_v2_incremental_utxo lotus_v2_mdbx Boost::headers secp256k1 leveldb OpenSSL::Crypto crypto lotus_v2_mldsa)

# Wallet interchange only: no transaction or block consensus changes.
add_library(lotus_v2_psbt STATIC psbt.cpp psbt_signing.cpp)
target_link_libraries(lotus_v2_psbt PUBLIC lotus_v2_validation)
add_executable(test_lotus_v2_psbt test_psbt.cpp)
target_link_libraries(test_lotus_v2_psbt PRIVATE lotus_v2_psbt)
add_test(NAME lotus_v2_psbt COMMAND test_lotus_v2_psbt)
add_executable(test_lotus_v2_psbt_signing test_psbt_signing.cpp)
target_link_libraries(test_lotus_v2_psbt_signing PRIVATE lotus_v2_psbt)
add_test(NAME lotus_v2_psbt_signing COMMAND test_lotus_v2_psbt_signing)
add_test(NAME lotus_v2_psbt_vectors
    COMMAND ${Python_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/psbt_test/check_vectors.py
        $<TARGET_FILE:test_lotus_v2_psbt>)

# Standalone lotus_v2 component and integration test executables wired into the
# main build and registered as CTest targets.
add_executable(test_lotus_v2_asert_candidate test_asert_candidate.cpp)
target_link_libraries(test_lotus_v2_asert_candidate PRIVATE lotus_v2_validation)

add_executable(test_lotus_v2_monetary test_monetary.cpp)
target_link_libraries(test_lotus_v2_monetary PRIVATE lotus_v2_validation)

# Runners for the Python/native differential scripts (not CTest cases):
#   scheduled_cost_test/check_reference.py and vm_test/differential_cost.py.
add_executable(lotus_v2_scheduled_cost_runner scheduled_cost_test/runner.cpp)
target_link_libraries(lotus_v2_scheduled_cost_runner PRIVATE lotus_v2_validation)
add_executable(lotus_v2_vm_cost_runner vm_test/runner.cpp)
target_link_libraries(lotus_v2_vm_cost_runner PRIVATE lotus_v2_validation)

add_executable(test_lotus_v2_output test_output.cpp)
target_link_libraries(test_lotus_v2_output PRIVATE lotus_v2_validation)

add_executable(test_lotus_v2_signing test_signing.cpp)
target_link_libraries(test_lotus_v2_signing PRIVATE lotus_v2_validation)

add_executable(test_lotus_v2_transaction test_transaction.cpp)
target_link_libraries(test_lotus_v2_transaction PRIVATE lotus_v2_validation)

add_executable(test_lotus_v2_vm test_vm.cpp vm.cpp)
target_compile_definitions(test_lotus_v2_vm PRIVATE LOTUS_V2_VM_TEST_INSTRUMENTATION)
target_link_libraries(test_lotus_v2_vm PRIVATE lotus_v2_validation)

add_executable(test_lotus_v2_vm_simulation test_vm_simulation.cpp)
target_link_libraries(test_lotus_v2_vm_simulation PRIVATE lotus_v2_validation)

# Work done per unit of cost charged; it exits nonzero while a script can do
# far more work than it pays for. Its static cost pass group, which times
# pricing alone, is in the default test run.
add_executable(test_vm_cost_work test_vm_cost_work.cpp)
target_link_libraries(test_vm_cost_work PRIVATE lotus_v2_validation)
add_test(NAME vm_cost_work_static_test COMMAND test_vm_cost_work static)
# Review tool: the VM's wide arithmetic against OpenSSL's big numbers.
add_executable(test_vm_numeric_oracle test_vm_numeric_oracle.cpp)
target_link_libraries(test_vm_numeric_oracle PRIVATE lotus_v2_validation)

add_executable(test_lotus_v2_deferred_checks test_deferred_checks.cpp)
target_link_libraries(test_lotus_v2_deferred_checks PRIVATE lotus_v2_header)

enable_testing()
foreach(_lotus_v2_test_target
    test_lotus_v2_header
    test_lotus_v2_header_boundary
    test_lotus_v2_commitment
    test_lotus_v2_sparse_state
    test_lotus_v2_incremental_utxo
    test_lotus_v2_asert_candidate
    test_lotus_v2_monetary
    test_lotus_v2_output
    test_lotus_v2_signing
    test_lotus_v2_transaction
    test_lotus_v2_vm
    test_lotus_v2_vm_simulation
    test_lotus_v2_deferred_checks
)
    string(REGEX REPLACE "^test_" "" _lotus_v2_base_name "${_lotus_v2_test_target}")
    add_test(NAME ${_lotus_v2_base_name}_test COMMAND ${_lotus_v2_test_target})
endforeach()

