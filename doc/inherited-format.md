# The inherited transaction format

Lotus transactions are version 7: native outputs, spent through witnesses.
The node also still carries the format it inherited, transaction versions 1
and 2 with scriptSig spending. No network other than regtest accepts an
inherited-format transaction or coinbase. Regtest accepts them so that the
integration tests written against that format keep running until they are
converted.

Every place that can only build or accept the inherited format carries one
comment tag, followed by a sentence that says what the code does and what a
version 7 equivalent needs:

    // INHERITED-FORMAT-ONLY: ...        (C++)
    # INHERITED-FORMAT-ONLY: ...         (Python)

To list them:

    git grep -n "INHERITED-FORMAT-ONLY:" -- src test

A site loses its tag when it builds version 7 or is deleted. When none is
left, `allowLegacyTransactions` can be set false on regtest and the format
removed from the node.

The calls that already work with version 7 are `sendtoaddress` and `sendmany`
(by default), `walletcreatefundednativepsbt`, `walletprocesspsbt`,
`decodepsbt`, `combinepsbt`, `finalizepsbt`, `utxoupdatepsbt` and
`converttopsbt` (each on a native PSBT or a version 7 template),
`decoderawtransaction`, `getrawtransaction` and `sendrawtransaction`.
`createmultisig` and `addmultisigaddress` make a native multisig address
(the only kind outside regtest), and `walletcreatefundednativepsbt` spends its
coins when given the address as `from`.

Where the chain does not accept the inherited format, a call that can only
build, fund, sign or combine a transaction in it refuses, through one function
(`EnsureInheritedFormat` in `src/rpc/util.cpp`), with one error that names the
version 7 call to use: `createrawtransaction`, `createpsbt`,
`signrawtransactionwithkey`, `signrawtransactionwithwallet`,
`combinerawtransaction`, `joinpsbts`, `analyzepsbt`, and `converttopsbt`,
`combinepsbt`, `finalizepsbt`, `utxoupdatepsbt` and `walletprocesspsbt` when
given an inherited-format transaction or PSBT. `fundrawtransaction`, `send`,
`walletcreatefundedpsbt` and `createwallettransaction` refuse the same way
wherever the wallet is not set to build the inherited format, which only a
regtest wallet can be. `decoderawtransaction`, `decodepsbt` and `decodescript`
decode either format on every network.

## Marked sites

| File | What it does | What version 7 needs |
| --- | --- | --- |
| `src/wallet/rpcwallet.cpp` | RPC send funds and signs a transaction template in the inherited format. | It needs a version 7 form that funds through FundNativePayment, or removal in favour of sendmany. |
| `src/wallet/rpcwallet.cpp` | RPC fundrawtransaction adds inputs and change to a raw transaction in the inherited format. | It needs to accept a version 7 template and fund it with native coins and native change, or removal in favour of walletcreatefundednativepsbt. |
| `src/wallet/rpcwallet.cpp` | RPC walletcreatefundedpsbt builds and funds a PSBT of an inherited-format transaction. | walletcreatefundednativepsbt is the version 7 call; this one needs to become it or be removed. |
| `src/wallet/rpcwallet.cpp` | RPC createwallettransaction builds an inherited-format payment without broadcasting it. | It needs to build through FundNativePayment and sign, without the commit. |
| `src/wallet/rpcwallet.cpp` | RPC signrawtransactionwithwallet signs inherited-format inputs with the inherited signer. | A version 7 transaction is signed through a native PSBT (walletprocesspsbt); this call needs to do that or refuse version 7 clearly. |
| `src/rpc/util.cpp` | IsNativeAddressType, behind the address_type argument of getnewaddress, getrawchangeaddress, createmultisig and addmultisigaddress: an address of the inherited form can be asked for on regtest, and is the default there for createmultisig and for a wallet set to -wallettxversion=2. | With the inherited format gone every address_type argument and inherited branch goes, and every address is native. |
| `src/wallet/wallet.cpp` | The switch that sends sendtoaddress and sendmany to the inherited builder, and makes an address of the inherited form the default, when -wallettxversion=2. | When the inherited tests are converted this switch, the setting and the inherited branches are deleted. |
| `src/rpc/rawtransaction.cpp` | RPC createrawtransaction builds an unsigned inherited-format (version 2) transaction. | It needs to build version 7 with native outputs, or leave building to the native PSBT calls. |
| `src/rpc/rawtransaction.cpp` | RPC combinerawtransaction merges inherited scriptSig signatures of partially signed inherited-format transactions. | Version 7 signatures are combined as native PSBTs (combinepsbt); this call needs to refuse version 7 clearly or be removed. |
| `src/rpc/rawtransaction.cpp` | RPC signrawtransactionwithkey signs inherited-format inputs with the inherited signer. | It needs a native signing path for version 7 inputs, or removal. |
| `src/rpc/rawtransaction.cpp` | RPC createpsbt builds a PSBT of an inherited-format (version 2) transaction. | It needs to create a native PSBT of a version 7 transaction. |
| `src/rpc/rawtransaction.cpp` | RPC joinpsbts joins inherited-format PSBTs and has no native PSBT branch. | It needs a native PSBT branch or removal. |
| `src/rpc/rawtransaction.cpp` | RPC analyzepsbt analyses inherited-format PSBTs and has no native PSBT branch. | It needs a native PSBT branch or removal. |
| `src/rpc/rawtransaction_util.cpp` | ConstructTransaction, behind createrawtransaction, createpsbt, send and walletcreatefundedpsbt, builds a transaction of the default version, 2, with inherited scripts. | It needs to build version 7 inputs and native outputs. |
| `src/rpc/mining.cpp` | The coinbase_version field of the generate RPCs accepts 1 and 2 on regtest. | With the inherited format gone the field is deleted and every coinbase is version 7. |
| `src/primitives/transaction.h` | The default version of a transaction built in code is 2, the inherited format. | It needs to be 7, after every builder that relies on the default sets its version or is converted. |
| `src/wallet/spend.cpp` | CreateTransactionInternal, the wallet builder behind every send RPC but the native ones, builds a version 2 transaction with inherited scripts and inherited signatures. | FundNativePayment is the version 7 builder; this one is deleted once nothing selects it. |
| `src/wallet/spend.cpp` | CreateTransactionInternal funds from inherited-form coins only, because it spends with a scriptSig. | The native builder spends native coins; this filter goes with the inherited builder. |
| `src/wallet/wallet.cpp` | GetKeyAddresses: a key has an address of the inherited form on regtest, and it comes first for a wallet that sends in that format. | With the inherited format gone a key has its native address only. |
| `src/wallet/spend.cpp` | CreateTransactionInternal measures dust, for the outputs it is given and for its change, by the inherited rule (-dustrelayfee, 546 atoms for a pay-to-key-hash output), which is far below a fee and is not the indexed dust limit of version 7 outputs. | FundNativePayment uses the indexed dust limit; this measure goes with the builder. |
| `src/init.cpp` | -coinbaseversion lets a regtest node mine version 1 or 2 coinbases. | It is deleted once no test mines an inherited coinbase. |
| `src/wallet/init.cpp` | -wallettxversion=2 lets a regtest wallet send in the inherited format. | It is deleted once no test sends in the inherited format. |
| `src/kernel/chainparams.cpp` | Regtest alone accepts version 1 and 2 transactions and coinbases. | Setting this false is the end of the inherited format; every site with this tag has to be converted or deleted first. |
| `src/consensus/params.h` | The consensus switch that admits version 1 and 2 transactions, set on regtest only. | It is deleted with the inherited format. |
| `src/consensus/tx_verify.cpp` | The consensus version rule admits versions 1 and 2 where allowLegacyTransactions is set. | The rule becomes "version 7" with no exception. |
| `src/node/miner.cpp` | The block assembler builds version 1 or 2 coinbases where allowLegacyTransactions is set. | It builds version 7 only. |
| `src/avalanche/treasury.cpp` | The treasury payout accepts an inherited-form address where allowLegacyTransactions is set. | It accepts native destinations only. |
| `src/avalanche/proof.cpp` | A stake proof payout accepts the inherited standard scripts where allowLegacyTransactions is set. | It accepts native payout scripts only. |
| `src/rpc/avalanche.cpp` | The avalanche proof RPC accepts an inherited-form payout address where allowLegacyTransactions is set. | It accepts native payout addresses only. |
| `src/bitcoin-tx.cpp` | The lotus-tx tool builds and edits transactions of the default version, 2, with inherited scripts and signatures. | It needs version 7 construction and native signing, or removal. |
| `test/functional/test_framework/util.py` | Every regtest test node mines inherited (version 2) coinbases unless the test says otherwise. | The line is deleted once the tests spend version 7 coinbases. |
| `test/functional/test_framework/util.py` | Every regtest test wallet sends in the inherited format unless the test says otherwise. | The line is deleted once the wallet tests pay native addresses. |
| `test/functional/test_framework/messages.py` | A CTransaction built by a test is version 1, the inherited format, unless the test sets it. | The default becomes 7 with the version 7 fields, after the hand-built tests are converted. |
| `test/functional/test_framework/wallet.py` | MiniWallet builds and spends inherited-format transactions with inherited scripts. | NativeMiniWallet and MiniWalletV7 are the version 7 wallets; tests move to them and this class is deleted. |
| `test/functional/test_framework/blocktools.py` | Create_coinbase builds an inherited-format coinbase. | It needs to build a version 7 coinbase with a native output. |
| `test/functional/test_framework/blocktools.py` | Create_tx_with_script builds an inherited-format transaction spending with a scriptSig. | It needs a version 7 form that spends through a witness. |
| `test/functional/test_framework/v7tx.py` | LegacyMiniWallet makes inherited-format coins for the tests of the bridge that spends them from version 7. | It goes with the bridge once no inherited coin can exist. |
