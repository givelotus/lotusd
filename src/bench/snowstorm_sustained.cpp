// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Tools for the sustained Snowstorm benchmark (contrib/bench/snowstorm-sustained):
// fixture transactions signed with the node's own V2 signing code.
// See contrib/bench/snowstorm-sustained/README.md.
//
//   snowstorm-sustained program SEED
//       The native BIP340 program the fixture key pays to, as hex.
//   snowstorm-sustained fanout SEED COINS_IN FANOUT FEE TXS_OUT COINS_OUT
//       One version 7 transaction per input coin, splitting it into FANOUT
//       equal outputs to the program. Writes the signed transactions as hex
//       lines and the new coins.
//   snowstorm-sustained split SEED COINS_IN ROUNDS FEE THREADS OUT COINS_OUT
//       ROUNDS rounds of one-input two-output transactions: each round spends
//       every coin into two outputs, split 45-55% at random, and both become
//       coins of the next round. The coin set doubles each round, and every
//       coin at the end is an output of a two-output transaction. Writes the
//       transactions in round order (parents first), length-prefixed and
//       serialized, and the final coins.
//
// Coin files hold one coin per line: txid (hex, display order), output index,
// value in atoms.

#include <chainparams.h>
#include <consensus/amount.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <key.h>
#include <lotus_v2/signing.h>
#include <lotus_v2/transaction.h>
#include <primitives/transaction.h>
#include <primitives/v2_outputs.h>
#include <streams.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

const std::function<std::string(const char *)> G_TRANSLATION_FUN = nullptr;

namespace {

using Clock = std::chrono::steady_clock;

/** The regtest dust floor, atoms (the V2 network profile's dust_limit). */
constexpr int64_t DUST_ATOMS{546};

struct Coin {
    COutPoint outpoint;
    int64_t value{0};
};

struct FixtureKey {
    CKey key;
    std::array<uint8_t, 32> secret{};
    std::vector<uint8_t> program;
    CScript script;
};

FixtureKey MakeKey(const std::string &seed) {
    FixtureKey k;
    uint8_t digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(reinterpret_cast<const uint8_t *>(seed.data()), seed.size()).Finalize(digest);
    k.key.Set(digest, digest + 32, true);
    if (!k.key.IsValid()) throw std::runtime_error("seed gives an invalid key");
    std::copy(k.key.begin(), k.key.end(), k.secret.begin());
    const CPubKey pub{k.key.GetPubKey()};
    // The native x-only BIP340 CHECKSIG program: push 32, x, OP_CHECKSIG (0xbb).
    k.program.push_back(0x20);
    k.program.insert(k.program.end(), pub.begin() + 1, pub.begin() + 33);
    k.program.push_back(0xbb);
    k.script = CScript(k.program.begin(), k.program.end());
    return k;
}

std::vector<Coin> ReadCoins(const std::string &path) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("can't read " + path);
    std::vector<Coin> coins;
    std::string txid;
    uint32_t n;
    int64_t value;
    while (in >> txid >> n >> value) {
        coins.push_back({COutPoint(TxId(uint256S(txid)), n), value});
    }
    return coins;
}

/** A version 7 spend of `coin` to outputs of the given values paying the fixture key, signed. */
CTransactionRef Spend(const FixtureKey &k, const Coin &coin, const std::vector<int64_t> &values) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    CTxIn in(coin.outpoint, CScript(), CTxIn::SEQUENCE_FINAL);
    in.nFlags = 1;
    lotus::v2::BranchWitness witness;
    witness.script = k.program;
    witness.arguments = {std::vector<uint8_t>(64, 0)};
    in.vWitnesses = {witness};
    mtx.vin.push_back(in);
    for (const int64_t value : values) {
        if (value < DUST_ATOMS) throw std::runtime_error("coin too small for its fee");
        mtx.vout.push_back(V0LeafOutput(value * SATOSHI, k.script));
    }
    const CTxOut spent{V0LeafOutput(coin.value * SATOSHI, k.script)};
    const lotus::v2::Transaction v2tx{CTransaction(mtx).ToV2Transaction()};
    lotus::v2::Hash message{};
    std::string error;
    if (!lotus::v2::SigningMessage(v2tx, lotus::v2::DefaultTxProfile, GetActiveV2ChainId(),
                                   {spent.ToV2Output()}, 0, 0, 0, std::nullopt, message, error)) {
        throw std::runtime_error("signing message: " + error);
    }
    const std::array<uint8_t, 32> aux{};
    std::vector<uint8_t> sig;
    if (!lotus::v2::SignBip340Message(k.secret, message, 0, aux, sig, error)) {
        throw std::runtime_error("sign: " + error);
    }
    mtx.vin[0].vWitnesses[0].arguments[0] = sig;
    return MakeTransactionRef(std::move(mtx));
}

/** A version 7 spend of `coin` to `outputs` equal outputs, after `fee`. */
CTransactionRef SpendEqual(const FixtureKey &k, const Coin &coin, uint32_t outputs, int64_t fee) {
    const int64_t each{(coin.value - fee) / int64_t(outputs)};
    return Spend(k, coin, std::vector<int64_t>(outputs, each));
}

/** A number in [lo, hi) per mille, fixed by the coin and the round. */
int64_t PerMille(const COutPoint &coin, uint64_t round, int64_t lo, int64_t hi) {
    uint8_t digest[CSHA256::OUTPUT_SIZE];
    CSHA256()
        .Write(coin.GetTxId().begin(), 32)
        .Write(reinterpret_cast<const uint8_t *>(&round), sizeof(round))
        .Finalize(digest);
    uint64_t r;
    std::memcpy(&r, digest, sizeof(r));
    return lo + int64_t(r % uint64_t(hi - lo));
}

/** Two outputs, `share` per mille of what is left after `fee`, and the rest. */
CTransactionRef SpendTwo(const FixtureKey &k, const Coin &coin, int64_t share, int64_t fee) {
    const int64_t left{coin.value - fee};
    const int64_t first{std::max<int64_t>(DUST_ATOMS, left * share / 1000)};
    return Spend(k, coin, {first, left - first});
}

/** Writes one length-prefixed serialized transaction. */
void WriteTx(std::ofstream &out, const std::vector<uint8_t> &tx) {
    const uint32_t size = tx.size();
    out.write(reinterpret_cast<const char *>(&size), 4);
    out.write(reinterpret_cast<const char *>(tx.data()), size);
}

std::vector<uint8_t> Serialize(const CTransactionRef &tx) {
    DataStream s{};
    s << *tx;
    return {UCharCast(s.data()), UCharCast(s.data()) + s.size()};
}

/** Runs body(i) for i in [0, n) on `threads` threads; false if any threw. */
template <typename F> bool Parallel(size_t n, unsigned threads, F body) {
    std::vector<std::thread> pool;
    std::atomic<bool> failed{false};
    for (unsigned t = 0; t < threads; ++t) {
        pool.emplace_back([&, t] {
            try {
                for (size_t i = t; i < n; i += threads) body(i);
            } catch (const std::exception &e) {
                std::cerr << e.what() << "\n";
                failed = true;
            }
        });
    }
    for (auto &th : pool) th.join();
    return !failed;
}

void WriteCoins(std::ofstream &out, const CTransactionRef &tx) {
    for (uint32_t n = 0; n < tx->vout.size(); ++n) {
        out << tx->GetId().GetHex() << " " << n << " " << tx->vout[n].nValue / SATOSHI << "\n";
    }
}

int Fanout(char **argv) {
    const FixtureKey k{MakeKey(argv[2])};
    const auto coins{ReadCoins(argv[3])};
    const uint32_t fanout = std::stoul(argv[4]);
    const int64_t fee = std::stoll(argv[5]);
    std::ofstream txs(argv[6]), out(argv[7]);
    for (const auto &coin : coins) {
        const auto tx{SpendEqual(k, coin, fanout, fee)};
        txs << EncodeHexTx(*tx) << "\n";
        WriteCoins(out, tx);
    }
    return 0;
}

int Split(char **argv) {
    const FixtureKey k{MakeKey(argv[2])};
    auto coins{ReadCoins(argv[3])};
    const uint32_t rounds = std::stoul(argv[4]);
    const int64_t fee = std::stoll(argv[5]);
    const unsigned threads = std::max(1, std::stoi(argv[6]));
    std::ofstream out(argv[7], std::ios::binary);
    const auto start{Clock::now()};
    for (uint32_t round = 0; round < rounds; ++round) {
        std::vector<std::vector<uint8_t>> txs(coins.size());
        std::vector<Coin> next(2 * coins.size());
        const bool ok = Parallel(coins.size(), threads, [&](size_t i) {
            const auto tx{SpendTwo(k, coins[i], PerMille(coins[i].outpoint, round, 450, 550), fee)};
            txs[i] = Serialize(tx);
            for (uint32_t n = 0; n < 2; ++n) {
                next[2 * i + n] = {COutPoint(tx->GetId(), n), tx->vout[n].nValue / SATOSHI};
            }
        });
        if (!ok) return 1;
        for (const auto &tx : txs) WriteTx(out, tx);
        coins = std::move(next);
        std::cerr << "round " << round + 1 << ": " << coins.size() << " coins in "
                  << std::chrono::duration<double>(Clock::now() - start).count() << " s\n";
    }
    std::ofstream coins_out(argv[8]);
    for (const auto &c : coins) {
        coins_out << c.outpoint.GetTxId().GetHex() << " " << c.outpoint.GetN() << " " << c.value << "\n";
    }
    return out.good() && coins_out.good() ? 0 : 1;
}

} // namespace

int main(int argc, char **argv) {
    try {
        SelectParams(ChainType::REGTEST);
        ECC_Start();
        const std::string cmd{argc > 1 ? argv[1] : ""};
        if (cmd == "program" && argc == 3) {
            std::cout << HexStr(MakeKey(argv[2]).program) << "\n";
            return 0;
        }
        if (cmd == "fanout" && argc == 8) return Fanout(argv);
        if (cmd == "split" && argc == 9) return Split(argv);
        std::cerr << "usage: see the comment at the top of src/bench/snowstorm_sustained.cpp\n";
        return 2;
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
