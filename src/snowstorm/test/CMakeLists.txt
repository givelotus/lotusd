# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license; see the accompanying COPYING.
# Frozen acceptance registration: specification §1–§10 and T1–T16.

include(TestSuite)
create_test_suite(snowstorm)
add_dependencies(check check-snowstorm)

set(SNOWSTORM_SPEC_ROOT "" CACHE PATH "Parent repository containing docs/lotus/snowstorm-core.md")
if(NOT SNOWSTORM_SPEC_ROOT)
    # The specification lives in the parent repository. A build from a source
    # archive, or on a machine without git, has neither and skips these tests.
    find_package(Git QUIET)
    if(Git_FOUND)
        foreach(_snowstorm_git_query --show-superproject-working-tree --show-toplevel)
            if(NOT SNOWSTORM_SPEC_ROOT)
                execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${CMAKE_SOURCE_DIR}" rev-parse ${_snowstorm_git_query}
                    OUTPUT_VARIABLE SNOWSTORM_SPEC_ROOT OUTPUT_STRIP_TRAILING_WHITESPACE
                    ERROR_QUIET)
            endif()
        endforeach()
    endif()
endif()
if(NOT SNOWSTORM_SPEC_ROOT)
    message(STATUS "Skipping Snowstorm contract tests: no parent repository found (set SNOWSTORM_SPEC_ROOT to enable)")
    return()
endif()
get_filename_component(SNOWSTORM_SPEC_ROOT "${SNOWSTORM_SPEC_ROOT}" REALPATH)
if(NOT EXISTS "${SNOWSTORM_SPEC_ROOT}/docs/lotus/snowstorm-core.md")
    message(STATUS "Skipping Snowstorm contract tests: docs/lotus/snowstorm-core.md not found (set SNOWSTORM_SPEC_ROOT to enable)")
    return()
endif()

add_library(snowstorm-oracle OBJECT
    oracle/field.cpp
    oracle/schedule.cpp
    oracle/model.cpp
)
target_compile_features(snowstorm-oracle PRIVATE cxx_std_20)
target_include_directories(snowstorm-oracle PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/oracle")

add_executable(snowstorm-oracle-self-tests EXCLUDE_FROM_ALL
    oracle/self_tests.cpp
    $<TARGET_OBJECTS:snowstorm-oracle>
)
target_compile_features(snowstorm-oracle-self-tests PRIVATE cxx_std_20)
target_include_directories(snowstorm-oracle-self-tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/oracle")

# This target proves compilation independently of the intentionally absent core.
add_library(snowstorm-acceptance-objects OBJECT
    acceptance/fixture.cpp
    acceptance/field_tests.cpp
    acceptance/cell_tests.cpp
    acceptance/schedule_tests.cpp
    acceptance/sketch_tests.cpp
    acceptance/peeler_tests.cpp
    acceptance/setstore_tests.cpp
    acceptance/session_tests.cpp
    acceptance/pooling_tests.cpp
    acceptance/adversarial_tests.cpp
    acceptance/voting_tests.cpp
    acceptance/determinism_tests.cpp
    acceptance/timing_tests.cpp
    harness/host.cpp
    harness/transcript.cpp
)
target_compile_features(snowstorm-acceptance-objects PRIVATE cxx_std_20)
target_include_directories(snowstorm-acceptance-objects PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../include"
    "${CMAKE_CURRENT_SOURCE_DIR}"
)
target_link_libraries(snowstorm-acceptance-objects PRIVATE Boost::boost)

add_executable(test-snowstorm EXCLUDE_FROM_ALL
    $<TARGET_OBJECTS:snowstorm-acceptance-objects>
    $<TARGET_OBJECTS:snowstorm-oracle>
)
# Evaluated at generation time so the later real core can be linked without
# editing this frozen file. With no core target the expected failure is undefined
# Snowstorm definitions, never a deliberately supplied stub implementation.
target_link_libraries(test-snowstorm PRIVATE "$<$<TARGET_EXISTS:snowstorm>:snowstorm>")
add_dependencies(check-snowstorm test-snowstorm snowstorm-oracle-self-tests)
add_test_runner(snowstorm acceptance test-snowstorm --run_test=snowstorm_acceptance --report_level=detailed)
add_test_runner(snowstorm oracles snowstorm-oracle-self-tests)

add_test(NAME snowstorm_oracle_self_tests COMMAND snowstorm-oracle-self-tests)
add_test(NAME snowstorm_acceptance
    COMMAND test-snowstorm --run_test=snowstorm_acceptance --report_level=detailed)
add_test(NAME snowstorm_acceptance_frozen
    COMMAND "${CMAKE_COMMAND}" "-DSNOWSTORM_SOURCE_ROOT=${CMAKE_SOURCE_DIR}"
        "-DSNOWSTORM_SPEC_ROOT=${SNOWSTORM_SPEC_ROOT}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_frozen.cmake")
add_test(NAME snowstorm_acceptance_no_oracle_access
    COMMAND "${CMAKE_COMMAND}" "-DSNOWSTORM_SOURCE_ROOT=${CMAKE_SOURCE_DIR}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_no_oracle.cmake")
add_test(NAME snowstorm_acceptance_determinism_processes
    COMMAND "${CMAKE_COMMAND}" "-DSNOWSTORM_TEST_EXECUTABLE=$<TARGET_FILE:test-snowstorm>"
        "-DSNOWSTORM_SPEC_ROOT=${SNOWSTORM_SPEC_ROOT}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_determinism.cmake")
set_tests_properties(snowstorm_oracle_self_tests snowstorm_acceptance
    snowstorm_acceptance_frozen snowstorm_acceptance_no_oracle_access
    snowstorm_acceptance_determinism_processes PROPERTIES LABELS "snowstorm;contract")
set_tests_properties(snowstorm_acceptance PROPERTIES TIMEOUT 7200)
set_tests_properties(snowstorm_acceptance_determinism_processes PROPERTIES
    TIMEOUT 300 RUN_SERIAL TRUE)

# Keep direct suite invocation equivalent to its CTest contract guards.
add_custom_target(check-snowstorm-guards
    COMMAND "${CMAKE_COMMAND}" "-DSNOWSTORM_SOURCE_ROOT=${CMAKE_SOURCE_DIR}"
        "-DSNOWSTORM_SPEC_ROOT=${SNOWSTORM_SPEC_ROOT}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_frozen.cmake"
    COMMAND "${CMAKE_COMMAND}" "-DSNOWSTORM_SOURCE_ROOT=${CMAKE_SOURCE_DIR}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_no_oracle.cmake"
    COMMAND "${CMAKE_COMMAND}" "-DSNOWSTORM_TEST_EXECUTABLE=$<TARGET_FILE:test-snowstorm>"
        "-DSNOWSTORM_SPEC_ROOT=${SNOWSTORM_SPEC_ROOT}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_determinism.cmake"
    DEPENDS test-snowstorm
    VERBATIM
)
add_dependencies(check-snowstorm check-snowstorm-guards)

# snowstorm-v2:test-registration:begin
# Contract v4.1 tests. The frozen v1 targets above stay as they are. Nothing below is built by
# default, and none of it joins `check`, because no v4.1 node exists to link yet.
#
# snowstorm-v2-oracle-self-tests links no node code and no Snowstorm library.
# snowstorm-v2-compile compiles every v2 test object without linking anything.
add_subdirectory(v2)
# T15 across processes on a V2 node is snowstorm_v2_determinism_processes, registered in v2/. The v1 test
# above stays registered and defined, but it needs test-snowstorm, which can't link: a V2 node has no
# v1 definitions. Disabling it here leaves the frozen v1 registration as written.
set_tests_properties(snowstorm_acceptance_determinism_processes PROPERTIES DISABLED TRUE)
# snowstorm-v2:test-registration:end
