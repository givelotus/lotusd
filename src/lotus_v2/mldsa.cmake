# ML-DSA (FIPS 204) from the pinned pq-crystals reference code in
# vendor/mldsa: lotus_add_mldsa(<name>) makes the static library <name> of
# mldsa.cpp, the shared fips202.c and the reference code compiled once per
# parameter set (DILITHIUM_MODE 2 is ML-DSA-44, 3 is ML-DSA-65, 5 is
# ML-DSA-87), whose
# symbols the mode keeps apart. Used by the node build and by the
# standalone vm_test build.
set(LOTUS_MLDSA_DIR "${CMAKE_CURRENT_LIST_DIR}")
function(lotus_add_mldsa name)
    set(ref "${LOTUS_MLDSA_DIR}/vendor/mldsa/ref")
    set(mode_sources
        ${ref}/sign.c ${ref}/packing.c ${ref}/polyvec.c ${ref}/poly.c
        ${ref}/ntt.c ${ref}/reduce.c ${ref}/rounding.c
        ${ref}/symmetric-shake.c)
    add_library(${name} STATIC "${LOTUS_MLDSA_DIR}/mldsa.cpp" ${ref}/fips202.c)
    foreach(mode 2 3 5)
        add_library(${name}_mode${mode} OBJECT ${mode_sources})
        # randombytes() is supplied by mldsa.cpp under this name.
        target_compile_definitions(${name}_mode${mode} PRIVATE
            DILITHIUM_MODE=${mode} randombytes=lotus_mldsa_randombytes)
        set_target_properties(${name}_mode${mode} PROPERTIES
            POSITION_INDEPENDENT_CODE ON)
        target_sources(${name} PRIVATE $<TARGET_OBJECTS:${name}_mode${mode}>)
    endforeach()
    target_compile_definitions(${name} PRIVATE
        randombytes=lotus_mldsa_randombytes)
endfunction()
