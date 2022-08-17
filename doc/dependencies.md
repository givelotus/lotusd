Dependencies
============

These are the dependencies currently used by Bitcoin ABC. You can find instructions for installing them in the [`build-*.md`](../INSTALL.md) file for your platform.

| Dependency | Version used | Minimum required | CVEs | Shared | [Bundled Qt library](https://doc.qt.io/qt-5/configure-options.html) |
| --- | --- | --- | --- | --- | --- |
| Berkeley DB | [5.3.28](http://www.oracle.com/technetwork/database/database-technologies/berkeleydb/downloads/index.html) | 5.3 | No |  |  |
| Boost | [1.81.0](https://www.boost.org/users/download/) | 1.64.0 | No |  |  |
| Clang |  | [10](https://releases.llvm.org/download.html) (C++20 support) |  |  |  |
| CMake |  | [3.25](https://cmake.org/download/) |  |  |  |
| FlatBuffers |  | [2.0.0](https://github.com/google/flatbuffers/releases) |  |  |  |
| fontconfig | [2.12.6](https://www.freedesktop.org/software/fontconfig/release/) |  | No | Yes |  |
| FreeType | [2.11.0](http://download.savannah.gnu.org/releases/freetype) |  | No |  |  |
| GCC |  | [12](https://gcc.gnu.org/) |  |  |  |
| glibc | | [2.31](https://www.gnu.org/software/libc/) |  |  |  |  |
| HarfBuzz-NG |  |  |  |  |  |
| jemalloc | [5.2.1](https://github.com/jemalloc/jemalloc/releases) | 3.6.0 |  |  |  |
| libpng |  |  |  |  | Yes |
| librsvg | |  |  |  |  |
| nghttp2 | [1.70.0](https://github.com/nghttp2/nghttp2/releases) | 1.68.1 | No |  |  |
| Ninja |  | [1.5.1](https://github.com/ninja-build/ninja/releases) |  |  |  |
| nng |  | [1.5.2](https://github.com/nanomsg/nng/releases) |  |  |  |
| OpenSSL | [3.5.9](https://openssl-library.org/source/) | 3.0 | No |  |  |
| PCRE |  |  |  |  | Yes |
| protobuf | [21.12](https://github.com/protocolbuffers/protobuf/releases/tag/v21.12) |  | No |  |  |
| Python (tests) |  | [3.10](https://www.python.org/downloads) |  |  |  |
| qrencode | [3.4.4](https://fukuchi.org/works/qrencode) |  | No |  |  |
| Qt | [5.15.16](https://download.qt.io/official_releases/qt/) | 5.9.5 | No |  |  |
| SQLite | [3.32.1](https://sqlite.org/download.html) | 3.7.17 |  |  |  |
| systemtap ([tracing](tracing.md))| | | | | |
| XCB |  |  |  |  | Yes (Linux only) |
| xkbcommon |  |  |  |  | Yes (Linux only) |
| ZeroMQ | [4.3.1](https://github.com/zeromq/libzmq/releases) | 4.1.5 | No |  |  |
| zlib | [1.2.11](http://zlib.net/) |  |  |  | No |

Controlling dependencies
------------------------
Some dependencies are not needed in all configurations. The following are some
factors that affect the dependency list.

#### Options passed to `cmake`
* Berkeley DB and SQLite are not needed with `-DBUILD_WALLET=OFF`.
* OpenSSL is always needed: the node terminates TLS itself (RPC, `-publicbind`
  and WebSocket P2P listeners, and `wss://` dialing).
* protobuf is not needed with `-DENABLE_BIP70=OFF`.
* Qt is not needed with `-DBUILD_QT=OFF`.
* qrencode is not needed with `-DENABLE_QRCODE=OFF`.
* systemtap is not needed with `-DENABLE_TRACING=OFF`.
* ZeroMQ is not needed with the `-DBUILD_ZMQ=OFF`.
* nghttp2 is only needed with `-DENABLE_HTTP2=ON` (default OFF).
* nng and FlatBuffers are not needed with the `-DBUILD_BITCOIN_NNG=OFF`.
