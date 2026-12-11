// Copyright (c) 2017 Amaury SÉCHET
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONFIG_H
#define BITCOIN_CONFIG_H

#include <chainparams.h>
#include <consensus/amount.h>
#include <feerate.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

class CChainParams;

class Config {
public:
    virtual bool SetMaxBlockSize(uint64_t maxBlockSize) = 0;
    /**
     * With UsesChainBlockSizeLimit(), the maximum size of the next block on
     * the active chain; otherwise the fixed bound the operator set. Code that
     * has the block's parent must ask GetBlockSizeLimit() in validation.h
     * instead, which answers for that parent.
     */
    virtual uint64_t GetMaxBlockSize() const = 0;
    /**
     * Whether the maximum block size is the consensus rule's function of the
     * chain (lotus::v2::GetNextBlockSizeLimit) rather than a fixed bound.
     */
    virtual bool UsesChainBlockSizeLimit() const { return false; }
    virtual void SetChainParams(const CChainParams chainParamsIn) = 0;
    virtual const CChainParams &GetChainParams() const = 0;
    virtual void SetCashAddrEncoding(bool) = 0;
    virtual bool UseCashAddrEncoding() const = 0;

    Config() = default;
    Config(const Config &) = delete;
    Config &operator=(const Config &) = delete;
};

class GlobalConfig final : public Config {
public:
    GlobalConfig();
    bool SetMaxBlockSize(uint64_t maxBlockSize) override;
    uint64_t GetMaxBlockSize() const override;
    bool UsesChainBlockSizeLimit() const override;
    void SetChainParams(const CChainParams chainParamsIn) override;
    const CChainParams &GetChainParams() const override;
    void SetCashAddrEncoding(bool) override;
    bool UseCashAddrEncoding() const override;

private:
    bool useCashAddr;

    /** The fixed bound, used only when the operator set one. */
    uint64_t nMaxBlockSize;

    std::optional<const CChainParams> chainParams;
};

// Temporary woraround.
const Config &GetConfig();

/**
 * A size no valid block can exceed, for sizing buffers and for checks made
 * before a block's parent is known: the consensus rule's ceiling, or the
 * fixed bound when the operator set one. This is not the limit a block is
 * held to; that is GetBlockSizeLimit() in validation.h.
 */
uint64_t GetBlockSizeUpperBound(const Config &config);

#endif // BITCOIN_CONFIG_H
