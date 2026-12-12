# Native CoinStatsIndex accounting

The coin statistics index hashes each created coin with the fee share and
expiry height its transaction paid for. Outputs created and spent in the same
block do not enter the hash. Reindex and historical sync read block and undo
records rather than the current coin set.

A coin leaves the set only when a transaction spends it. Expiry removes
nothing: an expired coin stays in the set until its owner or anyone else
spends it, and that spend is an ordinary transaction input, counted in
`prevout_spent` like any other.

Writing I for transaction prevouts, S for subsidy, O for new spendable
non-coinbase outputs, C for spendable coinbase outputs and U for all
unspendables, the per-block ledger is `I + S = O + C + U`.

The index database has an explicit format version of 3. An unversioned
nonempty index, an unreadable version, or another version is rejected with a
message asking for `-reindex`, which rebuilds the index from block and undo
data.
