# Wallet hands out native addresses by default: gap and port notes

Branch `port/wallet-native-default`, worktree
`/Users/shammah/repos/lotusd-worktrees/wallet-native-default`, base
`integrate/wallet-multisig` `ad247df4ae`. Plan item B4 in
`/Users/shammah/repos/lotusd-worktrees/staging/TODO-testnet-reset.md`.
This file is working state for whoever continues; delete it before merging.

## Status

- Done: seven functional tests on the base commit `ad247df4ae`, all pass
  (wallet_multisig_version7, rpc_inherited_format_refused, abc_mining_rtt,
  mining_basic, rpc_help, wallet_send_version7, rpc_createmultisig), run from
  the existing build of that commit.
- Done: gap table below (code read plus probes on a testnet-parameter node and
  a regtest node of the base build).
- Done (2026-12-12): groups 1 to 4, in commit `ff17dc9088` (pushed as WIP
  before it compiled; kept as one commit, not split, to avoid rewriting pushed
  history) plus test fixes on top.
  - 1 change addresses: `getrawchangeaddress` follows the `getnewaddress`
    rule; `CWallet::GetNewNativeChangeDestination` serves the RPC and the
    version 7 funder.
  - 2 key backup and labels: `dumpprivkey`, `dumpwallet`, `importprivkey`,
    `importpubkey`, `importwallet`, `importdescriptors`, through
    `CWallet::GetKeyAddresses`.
  - 3 `getaddressinfo` (`spendable`, `solvable`, `ischange`, HD origin) and
    `listunspent`; `AvailableCoins` marks native coins spendable and
    `CreateTransactionInternal` drops native coins by form.
  - 4 `dumpcoins` and address reuse.
- Tests run on the tip: it builds; full `test_bitcoin` passes; 58 functional
  tests pass one at a time (list and logs in the build folder, `ft/`),
  including the two new ones, wallet_basic, wallet_send_version7,
  wallet_multisig_version7, rpc_inherited_format_refused,
  wallet_address_types, wallet_backup, wallet_dump, wallet_labels,
  wallet_keypool, wallet_keypool_topup, rpc_help; `uvx ruff check` passes on
  the Python touched.
- Assertions changed on purpose, each as the lost series changed it:
  `wallet_v2_native_receive.py` (native coins and addresses now spendable,
  five assertions), `wallet_tests.cpp` (same, one test), `tool_wallet.py`
  (address book 2, not 1: an imported key is labelled at both its regtest
  addresses).
- Design choice to confirm: a regtest wallet hands out native addresses by
  default unless `-wallettxversion=2` (one predicate,
  `WalletBuildsInheritedFormat`, moved to `wallet.cpp`). No new switch.
- Not done, group 5 remainder: none of the ~22 inherited wallet tests the lost
  series converted runs on native coins. The lost conversions relied on the
  generic funder spending native coins (`walletcreatefundedpsbt`, `send`,
  `fundrawtransaction`), which the release line refuses under version 7, so
  they are rewrites, not ports. Only `wallet_keypool.py` was examined.
- Not done, noted: `importaddress`/`importmulti` still take a legacy address
  on a real network; `createmultisig` (no wallet) still defaults to legacy on
  regtest; an uncompressed imported key gets no label on a real network;
  descriptor wallets cannot fund version 7 payments; decoded native outputs
  still print as nonstandard.

## Answer to "it was already in"

Partly. The release line has one commit, `3bd3965e83` (2026-12-11), that makes
`getnewaddress` native outside regtest and refuses the legacy type there, and
December's version 7 sends always pay native change. That is the part that was
in. The lost series (38 commits `bfeb56bbdb^..08329bf486`, 2026-11-16..18; the
sweep counts 28 of them as missing) did the rest: change addresses from
`getrawchangeaddress`, key backup of native addresses, `getaddressinfo`
fields, labels on import, coin listing, reuse tracking, and about 20 wallet
tests on native coins. None of that is in the release line.

The wallet code under the series was rewritten in the release line
(`src/wallet/native.cpp` and its `NativeDestinationForWalletKey` are gone;
funding lives in `src/wallet/rpc/native_psbt.cpp`), so most source patches do
not apply and are re-implemented.

## Gap table

"Real" = mainnet/testnet parameters (probed with `-testnet`). "Regtest" =
plain regtest; the test framework additionally writes `coinbaseversion=2` and
`wallettxversion=2` for every test that does not ask for 7.

| Behaviour | Release line, real networks | Release line, regtest | Lost series (regtest only then) | Verdict |
| --- | --- | --- | --- | --- |
| `getnewaddress` default | native; `legacy` refused ("this network has only native addresses") | legacy by default, `native` on request | native by default, `legacy` on request | same on real networks; regtest differs on purpose (inherited tests) |
| `getrawchangeaddress` | returns a legacy address `lotustest:q...` that nothing on the network can pay; no type argument | legacy `ecregtest:q...` | native by default, `legacy` on request (`GetNewNativeChangeDestination`) | release line lacks it |
| Change of `sendtoaddress`/`sendmany` | native (version 7 builder, key from the internal keypool) | native when `-wallettxversion=7` (default), legacy when 2 | native | same |
| Change of funded native PSBT | native key hash, or back to the multisig address when `from` is given | same | native | same |
| Mining/generate addresses | version 7 coinbase requires a native address | same; `coinbase_version` 1/2 with a legacy address when the node allows | same rule; test framework `generate()` paid native wallet addresses | same in the node; test framework differs (see tests row) |
| `dumpprivkey` of a native address | refused: "Address does not refer to a key" | same | reveals the key of a native key hash address; "is not known" when the wallet lacks it; multisig still refused | release line lacks it |
| `importprivkey` | key imported, rescan finds its native coins; the label goes to the legacy address `lotustest:q...`, the native address gets none | same | same code (label on legacy only) | neither does it; on a real network the label must go to the native address |
| `importpubkey` | watches the native coins; label goes to the legacy address only | same | labels the native address too | release line lacks it |
| `importaddress` of a native address | refused: "Native addresses do not encode legacy scripts" | same | same | same |
| `dumpwallet` | lists each key with `addr=<legacy address>` only; a native address never appears in a backup | same | adds `native=<address>` beside `addr=` for compressed keys | release line lacks it |
| `importwallet` | keys restored, rescan finds native coins (balance correct); labels restored on the legacy address only, the native address loses its label | same | same as release line | neither does it; label is lost on restore |
| `getaddressinfo` of a native key hash address | `ismine`, `pubkey`, `labels` right; `spendable` false, `solvable` false, `ischange` always false; no `timestamp`, `hdkeypath`, `hdseedid`, `hdmasterfingerprint` | same | `spendable`/`solvable` true for a held key, `ischange` true for change, HD origin fields present | release line lacks it (and reports wrong values) |
| `validateaddress` | `isvalid`, `native`, `type`, `isscript`, `scriptPubKey` | same | same | same |
| Labels: `setlabel`, `getaddressesbylabel`, `getnewaddress label` on native | work | work | work | same |
| `listunspent` | native coins listed with address and label; `spendable` false, `solvable` false although the wallet spends them | same | `spendable`/`solvable` true | release line does it differently: `AvailableCoins` marks only inherited coins spendable (the known wart) |
| `listreceivedbyaddress`, `listaddressgroupings`, `gettransaction` details | native addresses and labels shown | same | same | same |
| `listcoins`/`dumpcoins` (`ListCoins`) | native coins dropped: keyed by `ExtractDestination` of the output bytes | same | native coins listed under their address | release line lacks it |
| Address reuse (`avoid_reuse`: `SetSpentKeyState`, `IsSpentKey`, `MarkDestinationsDirty`) | native coins never marked used | same | reuse tracked through the key | release line lacks it |
| Coin grouping (`GroupOutputs`) for native coins | not used: the version 7 builder selects coins itself | same | grouped per native policy | lost series is obsolete here |
| Re-signing a changed native spend (`SignNativeTransaction` stale signatures) | code replaced by the native PSBT path | same | fixed in `src/wallet/native.cpp` | lost series is obsolete here (file gone); to re-check against `walletprocesspsbt` |
| Descriptor wallets | `getnewaddress` native; `getrawchangeaddress` legacy; native funding refuses ("requires a legacy key-store wallet") | same, default legacy | default native for both; `importdescriptors` labels the key's native address | release line lacks the change address and the import label; spending from a descriptor wallet is a separate, larger gap in both |
| Key backup and restore | only by dumping the legacy twin address's key, which the user cannot know from a native address; after import and rescan the native coins are found | same | `dumpprivkey <native address>` then `importprivkey`, test `wallet_v2_native_key_backup.py` | release line lacks it |
| Wallet tool (`lotus-wallet create/info`) | no address shown; nothing to change | same | test only (`tool_wallet.py` on native coins) | same in the tool |
| GUI | no GUI in this tree | | | not applicable |
| Functional tests on native coins | 0 of the ~22 inherited wallet tests the series converted run on native coins; each test opts in with `-coinbaseversion=7 -wallettxversion=7` | | series flipped the default (list of tests kept on legacy coins in `legacy_coinbase.py`) | release line does it differently (opt-in per test); tests to be converted one by one |
| New tests `wallet_v2_native_default.py`, `wallet_v2_native_key_backup.py` | absent | | present | release line lacks them |
| `decoded native outputs are typed native` (`dd9664871b`, `08329bf486`: `core_write`, REST, `getblock`) | decoded native outputs show `type: nonstandard` and a garbage `asm` | same | typed native | release line lacks it; not wallet, listed for the owner, not in this port unless asked |

## Port groups

1. Change addresses: `getrawchangeaddress` native by the same rule as
   `getnewaddress` (`IsNativeAddressType`, no new switch); one wallet function
   for a native change destination, used by the RPC and by the version 7
   funder.
2. Key backup: `dumpprivkey` of a native address, `dumpwallet` names the native
   address, `importprivkey`/`importpubkey`/`importwallet`/`importdescriptors`
   label the native address (the only one on a real network).
3. `getaddressinfo` (`ischange`, `spendable`, `solvable`, HD origin) and
   `listunspent` `spendable`/`solvable` for native coins.
4. Coin lists and reuse: `ListCoins`, `SetSpentKeyState`, `IsSpentKey`,
   `MarkDestinationsDirty`.
5. Tests: the two new tests (named like their neighbours), then the inherited
   wallet tests the series converted, converted to the current rules.
