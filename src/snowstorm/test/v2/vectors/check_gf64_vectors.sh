#!/bin/sh
# check_gf64_vectors.sh <work-dir> [c-compiler]: regenerate the GF(2^64) vectors with both independent
# generators, require byte-identical lines, and require the committed header to be generator A's rendering.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$1
cc=${2:-cc}
mkdir -p "$work"
python3 -I "$here/gen_gf64_a.py" > "$work/gf64_a.txt"
"$cc" -O2 -std=c11 -o "$work/gen_gf64_b" "$here/gen_gf64_b.c"
"$work/gen_gf64_b" > "$work/gf64_b.txt"
cmp "$work/gf64_a.txt" "$work/gf64_b.txt"
python3 -I "$here/gen_gf64_a.py" --header > "$work/gf64_vectors.h"
cmp "$work/gf64_vectors.h" "$here/../acceptance/kept/gf64_vectors.h"
echo "gf64 vectors: $(wc -l < "$work/gf64_a.txt") lines agree across both generators and match the header"
