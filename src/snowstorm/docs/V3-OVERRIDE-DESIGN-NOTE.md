# Voting override: design note

**Not normative.** The contract has no voting override (§7.6), and whether to keep it that way is an open owner question. Nothing in the specification, headers or tests may depend on this note. It records one design for a later version, moved out of the v2 text after review H6, and no part of it has been implemented or measured.

## What it would do

If a strict majority decides a body that a host refused on policy alone, a host could choose to admit it under consensus rules. That could also help with the split in §13, because a node could replace its conflicting body. It would not help a split with no majority, since nothing reaches FINAL-in there. By calculation, assuming independent support at K=32, a FINAL-in trigger does not help a 65/35 split either: an item run faces the same binomial at a tighter budget, so it needs at least the roughly 3.3 million rounds of §13. It helps only above about 72% agreement. A lower split would need a trigger on majority preference, which is a weaker condition. A simulation is checking these numbers. It never allows a body that fails consensus validation.

## Why v2's query was removed

v2 had `admission_authorization(fetch_id, hash)`, called immediately before a consensus-only commit. A worker thread holding mempool locks would have needed a synchronous answer from the owner thread, which is the lock order the sans-IO design forbids, and the answer could be stale by the time of the commit.

## Two-phase grant

1. **Grant.** While on its own thread, the core returns an action `grant{token, tx_hash, generation}`, when an item with a live record reaches the agreed trigger.
2. **Commit.** A host worker admits under its own locks, after revalidating consensus rules and comparing `generation` with its own tip generation. It never calls the core.
3. **Reconcile.** The admission reaches the core by the journal, as any admission does. If the item was no longer IN by then, the body enters `U` under the ordinary rules. A stale grant therefore cannot corrupt state: the worst case is one extra open body.
4. **Expiry.** A grant is void at tip reset. A dormant record waiting on policy would have an explicit time limit, so it cannot hold a reservation forever.

## What a later version would need to decide

- Which trigger counts as enough (FINAL-in alone, or FINAL-in plus a retained donor).
- Replacing a conflicting body needs its own eviction rule at the host. In the core it stays behind one seam (§7.6): the host's removal and admission reach it through the journal.
- Whether a config flag gates it, and how T33 and T27 change.
- A simulation of the attacker's cost, since an override moves policy authority to whoever controls a majority of a node's sample.
