# The storage backends of the native Chronik. The node's top-level build file
# includes this before it reads src, whose tests depend on the backend built.
option(CHRONIK_NATIVE_MDBX "Build the MDBX storage backend (default backend)" ON)
option(CHRONIK_NATIVE_LEVELDB "Build the optional LevelDB storage backend" OFF)
if(NOT CHRONIK_NATIVE_MDBX AND NOT CHRONIK_NATIVE_LEVELDB)
    message(FATAL_ERROR "The native Chronik needs at least one storage backend")
endif()
