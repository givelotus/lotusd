# V2 state memory profile

Where a node's memory goes once it holds millions of V2 coins: the tip's state
tree, the older tree versions and change lists of the cached block states, and
the rest of the heap. macOS and jemalloc only (the diagnostic reads the task's
resident size and jemalloc's statistics and size classes).

## Files

- `node_profile.py`, `run.sh`: build a regtest chain on node A (OP_TRUE coins
  fanned out to the requested count, then three blocks of 10,000 and two of
  100,000 one-input one-output payments), dump its blocks, and replay them into
  a fresh node B through `submitblock`.
- `diag.inc`, `apply.py`: the `getv2statememory` RPC, added to a scratch
  checkout only. It walks every tree the state cache can reach, counting each
  node and coin once: first the tip's tree, then each cached state in LRU
  order, then the block candidates. It also reports the change lists
  (inserted coins, erased outpoints), the coins cache and jemalloc's
  allocated, active, resident, mapped and retained bytes. Sizes are
  jemalloc size classes (`nallocx`).
- `memprof.py`: restarts a node on its data and reports idle (after 120 s)
  and 10 s after one more block.
- `profile.sh`: replays a block dump but its last block into a fresh node,
  then runs `memprof.py` with that last block.

## Reproduce

1. Build lotusd (RelWithDebInfo, jemalloc), then build the chain. At 3M
   coins growing the set took 6 minutes on an M5 Max, and node A peaked at
   9.2 GB:

       LOTUS_FUNCTIONAL=<lotusd>/test/functional \
           contrib/bench/v2-state-memory/run.sh <build>/src/lotusd <dir> 3000000

   Then add one 10,000-payment block for the after-a-block report:

       python3 contrib/bench/v2-state-memory/node_profile.py blocks \
           --binary <build>/src/lotusd --dir <dir> --txs 10000 --count 1 --seed 3
       python3 contrib/bench/v2-state-memory/node_profile.py dump \
           --binary <build>/src/lotusd --dir <dir>

2. Build the binary to measure with the diagnostic, in a scratch checkout of
   the commit to measure:

       git worktree add <scratch> <commit>
       python3 contrib/bench/v2-state-memory/apply.py <scratch>
       cmake -S <scratch> -B <scratch-build> -GNinja -DCMAKE_BUILD_TYPE=RelWithDebInfo
       ninja -C <scratch-build> lotusd

3. Replay and report. Extra lotusd arguments go to both runs:

       LOTUS_FUNCTIONAL=<lotusd>/test/functional \
           contrib/bench/v2-state-memory/profile.sh <scratch-build>/src/lotusd \
           <dir>/blocks <work dir> [-v2statecachemb=<n>]

   `<work dir>/heap-idle.json` and `heap-block.json` hold the reports.
   `live` is the tip's tree. `older` is what the other cached states hold
   beyond it. `vectors` is the change lists; there, `inserted_unshared` counts
   referenced coins that no cached tree holds. `per_snapshot` gives each cached
   state's own nodes, newest first.

Compare two commits by replaying the same block dump with each. A block dump
made by one binary replays into another only if both validate it alike.
