# Voting override: design note

**Not normative.** Contract v3 has no voting override (§7.6). Nothing in the specification, headers or tests may depend on this note. It records one design for a later version, moved out of the v2 text after review H6, and no part of it has been implemented or measured.

## What it would do

If a strict majority decides a body that a host refused on policy alone, a host could choose to admit it under consensus rules. That could also resolve the minority stall in §13, because a node could replace its conflicting body. It never allows a body that fails consensus validation.

## Why v2's query was removed

v2 had `admission_authorization(fetch_id, hash)`, called immediately before a consensus-only commit. A worker thread holding mempool locks would have needed a synchronous answer from the owner thread, which is the lock order the sans-IO design forbids, and the answer could be stale by the time of the commit.

## Two-phase grant

1. **Grant.** While on its own thread, the core returns an action `grant{token, tx_hash, generation}`, when an item with a live record reaches the agreed trigger.
2. **Commit.** A host worker admits under its own locks, after revalidating consensus rules and comparing `generation` with its own tip generation. It never calls the core.
3. **Reconcile.** The admission reaches the core by the journal, as any admission does. If the item was no longer IN by then, the body enters `U` under the ordinary rules. A stale grant therefore cannot corrupt state: the worst case is one extra open body.
4. **Expiry.** A grant is void at tip reset. A dormant record waiting on policy would have an explicit time limit, so it cannot hold a reservation forever.

## What a later version would need to decide

- Which trigger counts as enough (FINAL-in alone, or FINAL-in plus a retained donor).
- Replacing a conflicting body, the part that fixes the §13 stall, needs its own eviction rule at the host.
- Whether a config flag gates it, and how T33 and T27 change.
- A simulation of the attacker's cost, since an override moves policy authority to whoever controls a majority of a node's sample.
