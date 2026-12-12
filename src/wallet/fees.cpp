// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/fees.h>

#include <config.h>
#include <primitives/transaction.h>
#include <util/moneystr.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/wallet.h>

/** The rate the user chose to pay, zero when none. */
static CFeeRate ChosenFeeRate(const CWallet &wallet,
                              const CCoinControl &coin_control) {
    return (coin_control.fOverrideFeeRate && coin_control.m_feerate)
               ? *coin_control.m_feerate
               : wallet.m_pay_tx_fee;
}

util::Result<Amount> GetWalletFee(const CWallet &wallet, const CTransaction &tx,
                                  const CCoinControl &coin_control) {
    const std::optional<Amount> required = wallet.chain().relayFeeToPay(tx);
    if (!required) {
        return util::Error{
            _("The node cannot price the transaction fee right now")};
    }
    const Amount chosen = ChosenFeeRate(wallet, coin_control)
                              .GetFee(static_cast<int32_t>(tx.GetTotalSize()));
    if (coin_control.m_feerate && chosen < *required) {
        // Never change a fee rate the user gave with the request: refuse.
        return util::Error{strprintf(
            _("Fee rate (%s) pays %s for this transaction, less than the "
              "%s the network requires"),
            coin_control.m_feerate->ToString(), FormatMoney(chosen),
            FormatMoney(*required))};
    }
    return std::max(chosen, *required);
}

CFeeRate GetCoinSelectionFeeRate(const CWallet &wallet,
                                 const CCoinControl &coin_control) {
    return std::max(ChosenFeeRate(wallet, coin_control),
                    wallet.chain().relayFeeRatePerKB());
}
