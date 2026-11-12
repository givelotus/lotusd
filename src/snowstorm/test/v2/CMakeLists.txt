# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license; see the accompanying COPYING.
add_library(snowstorm-v2-oracle OBJECT EXCLUDE_FROM_ALL
    oracle/common.cpp
    oracle/wire_model.cpp
    oracle/run_table_model.cpp
    oracle/cut_model.cpp
    oracle/constraint_model.cpp
    oracle/capture_model.cpp
    oracle/exclusion_shapes.cpp
    oracle/vote_model.cpp
    oracle/set_class_model.cpp
    oracle/journal_model.cpp
    # The existing independent field, schedule and cell models, unchanged.
    ../oracle/field.cpp
    ../oracle/schedule.cpp
    ../oracle/model.cpp
)
target_compile_features(snowstorm-v2-oracle PUBLIC cxx_std_20)
target_link_libraries(snowstorm-v2-oracle PRIVATE Boost::boost)

add_executable(snowstorm-v2-oracle-self-tests EXCLUDE_FROM_ALL
    oracle/self_tests.cpp
    $<TARGET_OBJECTS:snowstorm-v2-oracle>
)
target_compile_features(snowstorm-v2-oracle-self-tests PRIVATE cxx_std_20)
target_link_libraries(snowstorm-v2-oracle-self-tests PRIVATE Boost::boost)

add_executable(snowstorm-v2-run-table EXCLUDE_FROM_ALL
    oracle/run_table_tool.cpp
    $<TARGET_OBJECTS:snowstorm-v2-oracle>
)
target_compile_features(snowstorm-v2-run-table PRIVATE cxx_std_20)
target_link_libraries(snowstorm-v2-run-table PRIVATE Boost::boost)
find_package(Threads REQUIRED)
target_link_libraries(snowstorm-v2-run-table PRIVATE Threads::Threads)

# The whole v2 harness and suite, compiled without linking anything. No node is needed for this.
set(SNOWSTORM_V2_ACCEPTANCE_SOURCES
    harness/body.cpp
    harness/transcript.cpp
    harness/host.cpp
    harness/scripted.cpp
    acceptance/main.cpp
    acceptance/fixture_v2.cpp
    acceptance/kept/fixture.cpp
    acceptance/kept/field_tests.cpp
    acceptance/kept/cell_tests.cpp
    acceptance/kept/gf64_vector_tests.cpp
    acceptance/kept/schedule_tests.cpp
    acceptance/kept/sketch_tests.cpp
    acceptance/kept/peeler_tests.cpp
    acceptance/kept/setstore_tests.cpp
    acceptance/adversarial_tests.cpp
    acceptance/hostile_input_tests.cpp
    acceptance/session_tests.cpp
    acceptance/recovery_tests.cpp
    acceptance/transition_tests.cpp
    acceptance/pooling_tests.cpp
    acceptance/arrival_tests.cpp
    acceptance/cut_tests.cpp
    acceptance/voting_tests.cpp
    acceptance/evidence_tests.cpp
    acceptance/constraint_tests.cpp
    acceptance/capture_tests.cpp
    acceptance/exclusion_codec_tests.cpp
    acceptance/frame_tests.cpp
    acceptance/frozen_tests.cpp
    acceptance/determinism_tests.cpp
    acceptance/timing_tests.cpp
    acceptance/sizing_tests.cpp
    acceptance/commitment_tests.cpp
    acceptance/budget_tests.cpp
    acceptance/vote_rule_tests.cpp
    acceptance/contested_tests.cpp
    acceptance/hold_tests.cpp
    acceptance/late_reply_tests.cpp
    acceptance/repair_tests.cpp
    acceptance/reference_tests.cpp
    acceptance/behind_tests.cpp
    acceptance/retry_rate_tests.cpp
    acceptance/stats_tests.cpp
    acceptance/claim_reservation_tests.cpp
    acceptance/refused_tests.cpp
    acceptance/onoff_tests.cpp
)
add_library(snowstorm-v2-acceptance-objects OBJECT EXCLUDE_FROM_ALL ${SNOWSTORM_V2_ACCEPTANCE_SOURCES})
target_compile_features(snowstorm-v2-acceptance-objects PRIVATE cxx_std_20)
target_include_directories(snowstorm-v2-acceptance-objects PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../include"
)
target_link_libraries(snowstorm-v2-acceptance-objects PRIVATE Boost::boost)
# T13's allocation counter replaces global operator new, which jemalloc's archive also defines.
if(NOT USE_JEMALLOC)
    target_compile_definitions(snowstorm-v2-acceptance-objects PRIVATE SNOWSTORM_TEST_COUNT_HEAP)
endif()
# Compiles every test object and builds the oracle self-tests. Links no node.
add_custom_target(snowstorm-v2-compile DEPENDS snowstorm-v2-acceptance-objects snowstorm-v2-oracle-self-tests)

# The acceptance runner, for when the node library exists. It is deliberately outside `check`
# and outside the frozen v1 registration until the freeze procedure generates a manifest.
if(TARGET snowstorm)
    add_executable(test-snowstorm-v2 EXCLUDE_FROM_ALL
        $<TARGET_OBJECTS:snowstorm-v2-acceptance-objects>
        $<TARGET_OBJECTS:snowstorm-v2-oracle>
    )
    target_compile_features(test-snowstorm-v2 PRIVATE cxx_std_20)
    target_link_libraries(test-snowstorm-v2 PRIVATE snowstorm Boost::boost Threads::Threads)
    # T15 across processes, which needs a linked runner and the parent checkout's specification path.
    add_custom_target(snowstorm-v2-determinism
        COMMAND "${CMAKE_COMMAND}" "-DSNOWSTORM_TEST_EXECUTABLE=$<TARGET_FILE:test-snowstorm-v2>"
            "-DSNOWSTORM_SPEC_ROOT=${SNOWSTORM_SPEC_ROOT}" -P "${CMAKE_CURRENT_SOURCE_DIR}/check_determinism.cmake"
        DEPENDS test-snowstorm-v2 VERBATIM)
    # The same check under CTest. The runner is outside `all`, so a fixture builds it, or the check could only ever
    # report a missing binary.
    add_test(NAME snowstorm_v2_determinism_build
        COMMAND "${CMAKE_COMMAND}" --build "${CMAKE_BINARY_DIR}" --target test-snowstorm-v2 --parallel 4)
    add_test(NAME snowstorm_v2_determinism_processes
        COMMAND "${CMAKE_COMMAND}" "-DSNOWSTORM_TEST_EXECUTABLE=$<TARGET_FILE:test-snowstorm-v2>"
            "-DSNOWSTORM_SPEC_ROOT=${SNOWSTORM_SPEC_ROOT}" -P "${CMAKE_CURRENT_SOURCE_DIR}/check_determinism.cmake")
    set_tests_properties(snowstorm_v2_determinism_build PROPERTIES
        LABELS "snowstorm;contract" FIXTURES_SETUP snowstorm_v2_runner TIMEOUT 3600 RUN_SERIAL TRUE)
    set_tests_properties(snowstorm_v2_determinism_processes PROPERTIES
        LABELS "snowstorm;contract" FIXTURES_REQUIRED snowstorm_v2_runner TIMEOUT 300 RUN_SERIAL TRUE)
endif()

# The GF(2^64) known-answer vectors: both independent generators must agree byte for byte, and the committed header
# must be generator A's rendering. Needs python3 and a C compiler, and no node.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME snowstorm_v2_gf64_vectors_agree
        COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/vectors/check_gf64_vectors.sh" "${CMAKE_CURRENT_BINARY_DIR}/gf64-vectors"
            "${CMAKE_C_COMPILER}")
    set_tests_properties(snowstorm_v2_gf64_vectors_agree PROPERTIES LABELS "snowstorm;contract" TIMEOUT 300)
endif()

# Guards that need no node. Run with `cmake -P`, or through the custom target.
add_custom_target(snowstorm-v2-guards
    COMMAND "${CMAKE_COMMAND}" -P "${CMAKE_CURRENT_SOURCE_DIR}/check_oracle_boundary.cmake"
    COMMAND "${CMAKE_COMMAND}" -P "${CMAKE_CURRENT_SOURCE_DIR}/check_map_coverage.cmake"
    VERBATIM)
