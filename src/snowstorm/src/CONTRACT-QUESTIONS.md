# Contract questions from the node implementation

Each item names the section, the reading used, and why it was the conservative one. None of
them changed a header or the contract.

## Q1. A frame of an unknown kind (§6.5 against `wire.h`)

§6.5 correlates any frame of at least 82 bytes, version 3 and "a kind other than POLL" whose
peer and `poll_id` match a slot, and a correlated frame that fails to parse is terminal as
`malformed`. `peek_correlation` in `wire.h` returns a value only for a known non-POLL kind.

Reading used: the header. An unknown kind is uncorrelated: counted in `stale_replies`, not
parsed, no penalty, and the slot stays open. It can only cost the peer its own vote by silence.

## Q2. A hostile exclusion list after `basis_check` passed (§§6.2, 6.6)

`basis_check` can pass while `decode_exclusions` fails, for example with a raw ID outside the
basis. §6.5 lists a "reconstruction or DIFF list mismatch" as terminal; §6.10 does not name this
case as attributable.

Reading used: terminal as `diff_mismatch`, no effects and no penalty.

## Q3. Is a Pending ID with a probation mark in `P`? (§5.1 against §7.2)

§5.1 defines `Ref = A ∪ (P \ probation)`, so `P` can hold such an ID. §7.2 says a record is in
`P` and `Ref` only when it targets the current epoch and is not in probation.

Reading used: §5.1. The record's item stays in the capture and collects votes, and the ID stays
out of `Ref`. This affects votes on that item only, never cells or roots.

## Q4. `min(D,8)` donors (§§7.2, 12)

Donors can be connected but not pollable, so `D` does not bound them. The limit is 8 whatever
`D` is, which is the §12 table's own upper bound.

## Q5. Semantics of the `AllocationObservation` fields (§12, `stats.h`)

The header gives names only. Node-based containers report `live == capacity` in allocated nodes,
with `record_bytes` the node size. Vectors report size and capacity. Payloads with no record
count, such as sketch rows and batch IDs, use `variable_bytes` with zero records.

## Q6. A probe at an index above `max_cells` (§§6.1, 12)

v4.2 counts probe 131071 in the cached-cell bound, which permits a node to cache it but does not
require it. This node serves such a probe and never caches it: its cache is exactly the dense
prefix. The built-in poller sends at most the first 12 indices.

## Q7. Which in-tip parents apply when variants share a TxId (§3.1, §§5.4, 8.5)

"The tracked bodies whose TxId appears" is read literally: a child requires every tracked body of
that TxId to be in `O ∪ W`. With two variants tracked, only one can be, so the child waits until
the other is removed. Choosing the other reading could admit a child of the losing variant.

## Q8. An idle node with an unselected conflict repeats its cut (§5.4 [D10] [SIM])

A node whose only candidate conflicts with an open body that peers hold, with
`min_cut_interval=0`, votes its candidate OUT, goes idle, cuts, and selects the same body again by
incarnation order, once per round. §5.4 states a body can repeat this until the next tip at most
once per `min_cut_interval`, but with the default of zero that bound is only one per round, and
such a node never freezes. The rule is implemented as written; simulation should cover this
case, since the default value decides whether it matters.
