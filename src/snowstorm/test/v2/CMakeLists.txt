# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license; see the accompanying COPYING.
add_library(snowstorm-v2-oracle OBJECT EXCLUDE_FROM_ALL
    oracle/common.cpp
    oracle/wire_model.cpp
    oracle/run_table_model.cpp
    oracle/cut_model.cpp
    oracle/constraint_model.cpp
    oracle/capture_model.cpp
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
