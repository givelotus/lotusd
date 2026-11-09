# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license; see the accompanying COPYING.

# Core implementation stays independent of daemon services and test oracles.
add_library(snowstorm STATIC
    src/gf64.cpp
    src/types.cpp
    src/cell.cpp
    src/cell_decode.cpp
    src/schedule.cpp
    src/sketch.cpp
    src/peeler.cpp
    src/peeler_engine.cpp
    src/messages.cpp
    src/limits.cpp
    src/short_id.cpp
    src/setstore.cpp
    src/session_request.cpp
    src/session_responder.cpp
    src/session_model.cpp
    src/pending.cpp
    src/voting.cpp
    src/wave.cpp
    src/occupancy_estimate.cpp
    src/v2/wire.cpp
    src/v2/limits.cpp
    src/v2/evidence.cpp
    src/v2/run_table.cpp
    src/v2/sizing.cpp
    src/v2/sizing_calibration.cpp
    src/v2/node.cpp
    src/v2/node_sets.cpp
    src/v2/node_idle.cpp
    src/v2/node_repair.cpp
    src/v2/node_recovery.cpp
    src/v2/node_responder.cpp
    src/v2/node_poller.cpp
    src/v2/node_round.cpp
    src/v2/node_journal.cpp
    src/v2/node_yield.cpp
    src/v2/testing.cpp
)
target_compile_features(snowstorm PUBLIC cxx_std_20)
target_include_directories(snowstorm PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")

# snowstorm-frozen:test-registration:begin
if(NOT ENABLE_SNOWSTORM)
    message(FATAL_ERROR "Snowstorm must only be entered with ENABLE_SNOWSTORM=ON")
endif()
add_subdirectory(test)
# snowstorm-frozen:test-registration:end

# Supplemental pure voting preview proof, outside frozen acceptance registration.
add_subdirectory(verify)

# Mathematical optimization tests and benchmarks, outside frozen acceptance
# registration. They reach internal headers, which acceptance tests may not.
add_executable(snowstorm-math-tests
    test/v2_math_main.cpp
    test/v2_math_sketch_tests.cpp
    test/v2_math_field_tests.cpp
    test/v2_math_exact_tests.cpp
    test/v2_math_occupancy_tests.cpp
    test/v2_math_decoder_guard_tests.cpp
    test/v2_math_floor_tests.cpp
    test/v2_math_heap.cpp
)
target_compile_features(snowstorm-math-tests PRIVATE cxx_std_20)
target_link_libraries(snowstorm-math-tests PRIVATE snowstorm Boost::boost)
if(NOT USE_JEMALLOC)
    target_compile_definitions(snowstorm-math-tests PRIVATE SNOWSTORM_TEST_COUNT_HEAP)
endif()
add_test(NAME snowstorm_math COMMAND snowstorm-math-tests)
add_executable(snowstorm-math-bench EXCLUDE_FROM_ALL bench/math_bench.cpp)
target_compile_features(snowstorm-math-bench PRIVATE cxx_std_20)
target_link_libraries(snowstorm-math-bench PRIVATE snowstorm)

# Generates one row of the built-in run table (§8.3); not part of any build by default.
add_executable(snowstorm-gen-run-table EXCLUDE_FROM_ALL src/v2/gen_run_table.cpp)
target_compile_features(snowstorm-gen-run-table PRIVATE cxx_std_20)
target_link_libraries(snowstorm-gen-run-table PRIVATE snowstorm)

# Measures the built-in sizing calibration (§6.8) on the core's own peeler; not part of any
# build by default. Reproduce steps are at the top of the source.
add_executable(snowstorm-gen-sizing-table EXCLUDE_FROM_ALL src/v2/gen_sizing_table.cpp)
target_compile_features(snowstorm-gen-sizing-table PRIVATE cxx_std_20)
target_link_libraries(snowstorm-gen-sizing-table PRIVATE snowstorm)

# White-box tests of the contract v4.1 node, outside the acceptance registration.
add_executable(snowstorm-impl-tests
    test/v2_impl_main.cpp
    test/v2_impl_wire_tests.cpp
    test/v2_impl_node_tests.cpp
    test/v2_impl_sizing_tests.cpp
    test/v2_impl_heap.cpp
)
target_compile_features(snowstorm-impl-tests PRIVATE cxx_std_20)
target_link_libraries(snowstorm-impl-tests PRIVATE snowstorm Boost::boost)
if(NOT USE_JEMALLOC)
    target_compile_definitions(snowstorm-impl-tests PRIVATE SNOWSTORM_TEST_COUNT_HEAP)
endif()
add_test(NAME snowstorm_impl COMMAND snowstorm-impl-tests)
