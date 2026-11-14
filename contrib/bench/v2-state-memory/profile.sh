#!/bin/sh
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Usage: profile.sh <lotusd with the diagnostic> <blocks dir> <work dir> [lotusd args]
# Replays every block of <blocks dir> but the last into a fresh node in
# <work dir>/b, restarts it, and reports the state cache's memory idle and
# after the last block (memprof.py), as <work dir>/heap-idle.json and
# <work dir>/heap-block.json.
set -e
here=$(cd "$(dirname "$0")" && pwd)
B=$1 BLOCKS=$2 W=$3
shift 3
: "${LOTUS_FUNCTIONAL:?set to the lotusd test/functional directory}"
mkdir -p "$W/blocks"
last=$(ls "$BLOCKS" | sort | tail -1)
for f in $(ls "$BLOCKS" | sort); do
    [ "$f" = "$last" ] || ln -sf "$BLOCKS/$f" "$W/blocks/$f"
done
python3 "$here/node_profile.py" replay --binary "$B" --dir "$W" --node b \
    --label replay "--extra=$*"
python3 "$here/memprof.py" "$B" "$W/b" "$BLOCKS/$last" "$W/heap" "$@"
