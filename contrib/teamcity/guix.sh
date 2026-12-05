#!/usr/bin/env bash

export LC_ALL=C

set -euxo pipefail

: "${TOPLEVEL:=$(git rev-parse --show-toplevel)}"
: "${BUILD_DIR:=${TOPLEVEL}/build-guix}"

cd "${TOPLEVEL}"

# Keep the bundle outside the source checkout: guix-clean removes untracked
# files. A caller can pass a verified artifact from the Node PWA package job;
# otherwise package the exact repository pin, never a floating branch.
pwa_work=$(mktemp -d)
trap 'rm -rf -- "$pwa_work"' EXIT
if [[ -n "${WALLET_PWA_BUNDLE:-}" ]]; then
    : "${WALLET_PWA_BUNDLE_SHA256:?Missing wallet PWA checksum}"
    cp -- "$WALLET_PWA_BUNDLE" "$pwa_work/wallet-pwa.tar.gz"
else
    pwa_revision=$(cat contrib/teamcity/node-pwa-revision)
    [[ "$pwa_revision" =~ ^[0-9a-f]{40}$ ]]
    git init -q "$pwa_work/lotus"
    git -C "$pwa_work/lotus" fetch --no-tags --depth=1 https://github.com/givelotus/lotus.git "$pwa_revision"
    git -C "$pwa_work/lotus" checkout --detach -q FETCH_HEAD
    test "$(git -C "$pwa_work/lotus" rev-parse HEAD)" = "$pwa_revision"
    (
        cd "$pwa_work/lotus/wallets/node-pwa"
        npm ci --no-audit --no-fund
        npm test
        npm run lint
        npm run pack -- --source-commit "$pwa_revision" --out "$pwa_work/pack-a"
        npm run pack -- --source-commit "$pwa_revision" --out "$pwa_work/pack-b"
    )
    cmp "$pwa_work"/pack-a/*.tar.gz "$pwa_work"/pack-b/*.tar.gz
    (cd "$pwa_work/pack-a" && sha256sum --check --strict ./*.sha256)
    cp "$pwa_work"/pack-a/*.tar.gz "$pwa_work/wallet-pwa.tar.gz"
    WALLET_PWA_BUNDLE_SHA256=$(sha256sum "$pwa_work/wallet-pwa.tar.gz" | cut -d' ' -f1)
fi
export WALLET_PWA_BUNDLE="$pwa_work/wallet-pwa.tar.gz"
export WALLET_PWA_BUNDLE_SHA256
printf '%s  %s\n' "$WALLET_PWA_BUNDLE_SHA256" "$WALLET_PWA_BUNDLE" | sha256sum --check --status

# Cleanup but exclude our own build dir
GUIX_CLEAN_EXTRA_EXCLUDES="--exclude=$(realpath --relative-to=${TOPLEVEL} ${BUILD_DIR})" ./contrib/guix/guix-clean

if [[ "${HOSTS[*]}" =~ .*darwin.* ]]; then
  OSX_SDK_DIR=~/.abc-build-cache/osx-sdk
  mkdir -p "${OSX_SDK_DIR}"

  OSX_SDK=$("${TOPLEVEL}/contrib/teamcity/download-apple-sdk.sh" "${OSX_SDK_DIR}")

  # guix-clean doesn't remove the SDK (as expected), so do it here to make sure
  # we don't keep the old versions forever. The cost of untarring the archive is
  # low enough that we can do it unconditionally.
  rm -rf depends/SDKs
  mkdir -p depends/SDKs
  tar -C depends/SDKs/ -xzf "${OSX_SDK_DIR}/${OSX_SDK}"
fi

OUTDIR_BASE="${BUILD_DIR}/guix-results" ./contrib/guix/guix-build
