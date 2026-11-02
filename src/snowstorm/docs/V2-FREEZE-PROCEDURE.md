# Snowstorm v2 freeze procedure

This procedure defines how contract v2 becomes frozen. It follows the two earlier
corrections, `bc1107c390` and `e09f8e8f08`:

- a defect was demonstrated;
- the owner explicitly authorized the change;
- the specification span changed with its hashes recorded;
- the harness change was in a separate source commit; and
- the manifest and trust anchor were recorded separately.

A frozen revision is never rewritten. v2 adds a new revision beside the v1 history.

## Current state

Stage A is complete: specification span, headers, retirement map and this
procedure. No v2 manifest exists, and it must not exist until step 4.

`check_frozen.cmake` and CTest `snowstorm_acceptance_frozen` fail at this point by
design. The specification span, `CONTRACT.md`, `node.h` and the new headers all
differ from the v1 manifest. **Do not regenerate the manifest to make the check
pass.**

## Verifying v1 in the meantime

v1 stays verifiable from its own commits. Export both to a scratch directory, not to
a real checkout, because the checker writes `.scratch/` under the specification root.

```sh
git -C daemon/lotusd archive 4cb465f6ec | tar -x -C "$SCRATCH/src"
mkdir -p "$SCRATCH/spec/docs/lotus-v2"
git show 4117c40259:docs/lotus-v2/snowstorm.md > "$SCRATCH/spec/docs/lotus-v2/snowstorm.md"
cmake -DSNOWSTORM_SOURCE_ROOT="$SCRATCH/src" -DSNOWSTORM_SPEC_ROOT="$SCRATCH/spec" \
  -P "$SCRATCH/src/src/snowstorm/test/check_frozen.cmake"
```

This passes with 46 entries when the Stage A commit is made. The same export fails
with a missing-marker error against `main:docs/lotus-v2/snowstorm.md`, and with a
hash mismatch against this revision's specification.

The archived v1 span must keep SHA256
`a8bf64af0022f6f840c56160d55755c7b6b974cb44445f3c097dd1001cc1a238`.

These earlier anchors remain immutable:

| Revision | Source commit | Span SHA256 |
|---|---|---|
| Original freeze | `becda82213` (manifest `f4c5b178…`) | `1adfb6b9…` |
| Suspension correction | `bc1107c390` | `71294dfc…` |
| Live-support correction | `e09f8e8f08` | `a8bf64af…` |

The manifest digest recorded in the existing history for the last correction is
`4aa896175e94e472f645c2d7ca25552a3efb079a789dd8aaca203b0e318906db`.

## Steps

1. **Test authoring (Stage B).** Agents other than the implementer change the frozen
   tests, oracles and harness to match the retirement map, in source commits
   separate from any manifest. Acceptance objects must compile. Linking
   `test-snowstorm` must still fail, because no implementation exists. Oracle
   self-tests must pass. This step also removes the v1 declarations once, in a
   single commit, along with `snowstorm::v2` becoming the sole namespace if the
   owner prefers.
2. **Independent review.** A reviewer who wrote neither the contract nor the tests:
   - recomputes the span hash and the v1 archive hash;
   - runs oracle self-tests, compiles acceptance objects and confirms the link failure;
   - tampers with each file class and with extra files, and confirms the check fails;
   - compares OFF-build outputs with a baseline;
   - traces every normative statement to a test or a stated limitation;
   - checks that every retirement cites an actual conflict.

   A defect goes back to step 1 or to a new span, with new hashes recorded.
3. **Owner authorization.** The owner explicitly authorizes the freeze of the reviewed
   commit and span hash. No agent message can substitute for this.
4. **Manifest.** In a separate commit, generate `ACCEPTANCE.sha256` from the reviewed
   tree with every row from the checker's required classes. The existing checker
   already admits `include/snowstorm/`, so `v2/` needs no new path class. Any new
   artifact directory would need a reviewed checker change first. Record the source
   commit, manifest digest and span hash outside the manifest, as the external trust
   anchor. Run the checker by its direct path, and confirm the CTest tests are still
   registered.
5. **Implementation.** A different agent implements against the frozen tree. A
   demonstrated contract defect stops dependent work and is reported with evidence.
   It is corrected only by repeating these steps as a new, separately authorized
   revision.

## Moving the parent base

The manifest covers only the marked span, so edits elsewhere in the document are
harmless. When the parent's base moves, or this work merges to `main`, the span must
arrive byte-identical. The `main` branch's document currently has no markers; on
merge it should adopt the span and move its old text to an archive. If markers are
absent or doubled, or the hash differs, the check fails and the base move is
reviewed. It is never an empty pass.
