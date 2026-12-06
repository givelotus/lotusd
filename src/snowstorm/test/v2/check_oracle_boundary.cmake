# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license; see the accompanying COPYING.
# The v2 oracles include no production header and no harness header, apart from the scheduler the
# self-tests check, which has no node dependency.
cmake_minimum_required(VERSION 3.22)
file(GLOB _oracles "${CMAKE_CURRENT_LIST_DIR}/oracle/*")
foreach(_file IN LISTS _oracles)
    file(STRINGS "${_file}" _includes REGEX "^[ \t]*#[ \t]*include")
    foreach(_line IN LISTS _includes)
        if(_line MATCHES "snowstorm/" OR _line MATCHES "src/snowstorm")
            message(FATAL_ERROR "Oracle reaches production code: ${_file}: ${_line}")
        endif()
        if(_line MATCHES "harness/" AND NOT _line MATCHES "harness/scheduler.h")
            message(FATAL_ERROR "Oracle reaches the harness: ${_file}: ${_line}")
        endif()
    endforeach()
endforeach()
message(STATUS "v2 oracles include no production header")
