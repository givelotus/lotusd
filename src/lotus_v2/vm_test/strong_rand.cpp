// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.

// The standalone review targets do not link the node's random.cpp. Batch
// verification draws its weights here, from OpenSSL's CSPRNG: weights must be
// unpredictable for a batch to give the verdict of each check alone.
#include <random.h>

#include <openssl/rand.h>

#include <cstdlib>

void GetStrongRandBytes(Span<uint8_t> bytes) noexcept {
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
        std::abort();
}
