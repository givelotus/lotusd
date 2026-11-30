# Snowstorm contract freeze procedure

This procedure defines how the contract, now at v5.40, becomes frozen. The file keeps its V2 name so
links stay stable. It follows the two earlier
corrections, `bc1107c390` and `e09f8e8f08`:

- a defect was demonstrated;
- the owner explicitly authorized the change;
- the specification span changed with its hashes recorded;
- the harness change was in a separate source commit; and
- the manifest and trust anchor were recorded separately.

A frozen revision is never rewritten. A freeze adds a new revision beside the v1 history.
Contracts v2, v3, v4, v4.1, v4.2, v4.3, v4.4, v4.5, v5, v5.1, v5.2, v5.3, v5.3.1, v5.4 and v5.5 were reviewed and never frozen, and are archived, so they have no manifest.

## Current state

Stage A is complete for v5.40 for the specification span, retirement map and this
procedure. The headers trail the span: `PollMode::cumulative` and REPAIR `scope=1` (`wire.h`), the
catch-up `Config` entries and the `repair_serve_interval` rename (`node.h`), `catchup_rounds` (`stats.h`)
and `frozen_conflict_with_network` (`types.h`) are removed by the node lane, and v5.37's `sample_size` (`node.h`), `latched_k` and the `refused` record state (`stats.h`) and the small-K threshold branch (`evidence.h`) change there too, per `CONTRACT.md`. The v5.40 span has SHA256
`05af6622920307471ad662919da1a43eb210029cb5ac8c3f14e56f9e671468db`. No manifest for it exists, and none must exist until step 5. Stage B
must not start before the owner has reviewed the provisional decisions (step 1).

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

This passes with 46 entries when the v2 Stage A commit was made, and is unaffected by
later contracts. The same export fails with a missing-marker error against
`main:docs/lotus-v2/snowstorm.md`, and with a hash mismatch against the current
specification.

The archived v1 span must keep SHA256
`a8bf64af0022f6f840c56160d55755c7b6b974cb44445f3c097dd1001cc1a238`, the archived v2
span `ba7c0de346a264dfcbd33a234c7d4f33143ec81a9317c599f60f848ed6f2a930`, the archived
v3 span `7173ef43815949b3bbb22a65c77b763be5fc61f24238ec3fbd2443c1a5274cd0`, the archived
v4 span `e1435f34b3dfde29a92bd8e53c9fb0cdeaee1528c33dc79c268165b9fad69b80`, the archived
v4.1 span `442fd5031635f07d049dd0cc982c2722e18d227c6dd94ab79dc1728c16a43706`, the archived
v4.2 span `fcf856bb476e3cfeb1014b86615d89ceca5b029b5c4be2933abfe11cb007713c`, the archived
v4.3 span `91ad2e58cd09bb13ededeabe3cbb877d91b1769d0ac02933fbe3295f6ac11c95`, the archived
v4.4 span `2d7f493503d38358adb4e3da94b163ba81b65803a54a1cc3359b5d487d31c5e5`, the archived
v4.5 span `b5547770ad9ad033c85c4de0de28d4674cf48179f090f3e8b7ccc0513ef50723`, the archived
v5 span `66ac5626e59ae0dfd1352bcfea8fa0c29f21e705b4b845f215eb31e5298bb651`, the archived
v5.1 span `40a7943fd13d52455fe418a4e710053a6ae2cd143d2e3643d48597a8ed5f3bb1`, the archived
v5.2 span `326e7de9e31a4f1ac60d281334d56270b2023c22e440f80076d9ef6134f44f46`, the archived
v5.3 span `a53ae4a8a1c2e9cd1583b51628b634e1316fecb2b01f1231cf548dbc564e977b`, the archived
v5.3.1 span `ff499b8808352ba717d53d6d873943098774c8bfc7799ca22df2bdc67be9fee5`, the archived
v5.4 span `126f3cdc081df8a6a2b21176e1cb1207c1bf80fb777aa2db0995b01a07bc0cce`, and the archived
v5.5 span `f3993fc9a74cbe0c43b9a5b3bc610c513b12541b475c1739185576fdd19be63b`.

These earlier anchors remain immutable:

| Revision | Source commit | Span SHA256 |
|---|---|---|
| Original freeze | `becda82213` (manifest `f4c5b178…`) | `1adfb6b9…` |
| Suspension correction | `bc1107c390` | `71294dfc…` |
| Live-support correction | `e09f8e8f08` | `a8bf64af…` |

The manifest digest recorded in the existing history for the last correction is
`4aa896175e94e472f645c2d7ca25552a3efb079a789dd8aaca203b0e318906db`.

## Steps

1. **Owner review of provisional decisions.** The owner resolves each provisional default
   in `DECISIONS.md`, including the open question on D6, and the simulation lane reports on every [SIM] rule, including the untested combinations in §13. The span is
   amended accordingly with new hashes, and the word "provisional" and the [SIM] markers
   are removed from what gets frozen. `DECISIONS.md`, the retirement map and this procedure
   are outside the checker's file classes, although the span cites decision tags, so the
   owner also decides whether they are added to the manifest or the tags are made
   self-contained.
2. **Test authoring (Stage B).** Agents other than the implementer **and other than the
   contract author** change the frozen tests, oracles and harness to match the retirement
   map, in source commits separate from any manifest. They write the oracles it names from
   the span alone. Two independently written generators produce the run table, and only
   identical bytes record its digest (§8.3). Acceptance objects must compile. Linking
   `test-snowstorm` must still fail, because no implementation exists. Oracle self-tests
   must pass. This step also removes the v1 declarations once, in a single commit, along
   with `snowstorm::v2` becoming the sole namespace if the owner prefers.
3. **Independent review.** A reviewer who wrote neither the contract nor the tests:
   - recomputes the span hash and the v1, v2, v3, v4, v4.1, v4.2, v4.3, v4.4, v4.5, v5, v5.1, v5.2, v5.3, v5.3.1, v5.4 and v5.5 archive hashes;
   - runs oracle self-tests, compiles acceptance objects and confirms the link failure;
   - tampers with each file class and with extra files, and confirms the check fails;
   - compares OFF-build outputs with a baseline;
   - traces every normative statement to a test or a stated limitation;
   - checks that every retirement cites an actual conflict, and every `Changed` entry
     states its changed assertion.

   A defect goes back to step 2 or to a new span, with new hashes recorded.
4. **Owner authorization.** The owner explicitly authorizes the freeze of the reviewed
   commit and span hash. No agent message can substitute for this.
5. **Manifest.** In a separate commit, generate `ACCEPTANCE.sha256` from the reviewed
   tree with every row from the checker's required classes. The existing checker
   already admits `include/snowstorm/`, so `v2/` needs no new path class. Any new
   artifact directory would need a reviewed checker change first. Record the source
   commit, manifest digest and span hash outside the manifest, as the external trust
   anchor. Run the checker by its direct path, and confirm the CTest tests are still
   registered.
6. **Implementation.** A different agent implements against the frozen tree. A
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
