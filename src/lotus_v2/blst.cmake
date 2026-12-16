# BLS12-381 arithmetic for the BLS_G1_MSM and BLS_PAIRING_CHECK opcodes:
# supranational/blst v0.3.17 (commit 54e6e55674722fc2797ebb4bbb71b26d881eb4b8),
# vendored unmodified in src/blst (Apache-2.0, src/blst/LICENSE). Only the
# library sources, the generated assembly for ELF, Mach-O and COFF (MinGW)
# and the two public headers are kept; the language bindings, the MSVC
# assembly and upstream's CI files are not. Nothing is fetched or generated
# at build time: the assembly is the pregenerated output upstream ships.
#
# Code path: 64-bit x86-64 and AArch64 use blst's assembly (Linux, macOS,
# MinGW). On x86-64 it is built __BLST_PORTABLE__, so one binary picks the
# ADX (mulx) or the baseline (mulq) multiplication at run time from CPUID and
# runs on any x86-64 processor. Every other processor builds blst's portable
# C (__BLST_NO_ASM__, 32-bit limbs), as upstream's build.sh does; upstream
# offers no portable-C build for x86-64 or AArch64. All paths compute the
# same exact field arithmetic; only speed differs.
#
# Include with LOTUS_BLST_DIR set to the src/blst directory.
if(NOT DEFINED LOTUS_BLST_DIR)
    message(FATAL_ERROR "LOTUS_BLST_DIR must name the vendored src/blst")
endif()
if(NOT TARGET lotus_v2_blst)
    set(_lotus_blst_asm OFF)
    if(NOT MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND
       CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|arm64|ARM64|aarch64|AArch64)$")
        set(_lotus_blst_asm ON)
    endif()
    if(_lotus_blst_asm)
        enable_language(ASM)
        add_library(lotus_v2_blst STATIC
            "${LOTUS_BLST_DIR}/src/server.c"
            "${LOTUS_BLST_DIR}/build/assembly.S")
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
            target_compile_definitions(lotus_v2_blst PRIVATE __BLST_PORTABLE__)
        endif()
        set_source_files_properties("${LOTUS_BLST_DIR}/build/assembly.S"
            PROPERTIES INCLUDE_DIRECTORIES "${LOTUS_BLST_DIR}/build")
    else()
        add_library(lotus_v2_blst STATIC "${LOTUS_BLST_DIR}/src/server.c")
        target_compile_definitions(lotus_v2_blst PRIVATE __BLST_NO_ASM__)
    endif()
    # Upstream's own build flags (build.sh): no builtin substitution, and the
    # warnings of the vendored code are not ours to fix.
    if(NOT MSVC)
        target_compile_options(lotus_v2_blst PRIVATE -fno-builtin -w)
    endif()
    set_target_properties(lotus_v2_blst PROPERTIES
        POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)
    target_include_directories(lotus_v2_blst SYSTEM PUBLIC
        "${LOTUS_BLST_DIR}/bindings")
endif()
