FROM ubuntu:24.04
ARG RELEASE_ARCHIVE
COPY "${RELEASE_ARCHIVE}" /tmp/release.tar.gz
# Ubuntu 24.04 packages for the release binaries' shared libraries: Protocol
# Buffers (Chronik), zstd, OpenSSL, Berkeley DB and SQLite (wallet), jemalloc,
# utf8proc and the C++ runtime. The build fails if any library is missing.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libprotobuf32t64 libzstd1 libssl3t64 libdb5.3++t64 libsqlite3-0 \
    libjemalloc2 libutf8proc3 libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && tar xzf /tmp/release.tar.gz -C /usr/local --strip-components=1 \
    && rm /tmp/release.tar.gz \
    && ! ldd /usr/local/bin/lotusd /usr/local/bin/lotus-cli | grep "not found"
RUN groupadd -r lotus && useradd -rmg lotus lotus \
    && mkdir /data && chown lotus:lotus /data \
    && ln -s /data /home/lotus/.lotus
VOLUME /data
EXPOSE 10604 10605
USER lotus
CMD ["lotusd", "-datadir=/data"]
