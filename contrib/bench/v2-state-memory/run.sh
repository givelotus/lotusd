#!/bin/sh
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Usage: run.sh <lotusd> <dir> <coins>
# Builds the chain on node A (<coins> coins, then three blocks of 10,000 and
# two of 100,000 payments), dumps it to <dir>/blocks, and replays it into a
# fresh node B.
set -e
here=$(cd "$(dirname "$0")" && pwd)
B=$1 D=$2 N=$3
: "${LOTUS_FUNCTIONAL:?set to the lotusd test/functional directory}"
p() { python3 "$here/node_profile.py" "$@" --binary "$B" --dir "$D"; }
p grow --coins "$N"
p blocks --txs 10000 --count 3 --seed 1
p blocks --txs 100000 --count 2 --seed 2
p dump
p replay --node b --label default
