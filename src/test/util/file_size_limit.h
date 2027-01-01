// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_FILE_SIZE_LIMIT_H
#define BITCOIN_TEST_UTIL_FILE_SIZE_LIMIT_H

#ifndef WIN32
#include <csignal>
#include <sys/resource.h>

/**
 * While it lives, this process cannot write past `bytes` in any file, as on
 * a full disk: such a write fails with EFBIG instead of raising SIGXFSZ.
 *
 * The signal stays ignored afterwards. The system checks the limit first and
 * sends the signal next, so a write of another thread that the limit refused
 * could still end the process once the signal is no longer ignored.
 */
class FileSizeLimit {
public:
    explicit FileSizeLimit(rlim_t bytes) {
        std::signal(SIGXFSZ, SIG_IGN);
        getrlimit(RLIMIT_FSIZE, &m_saved);
        rlimit limited = m_saved;
        limited.rlim_cur = bytes;
        m_active = setrlimit(RLIMIT_FSIZE, &limited) == 0;
    }
    ~FileSizeLimit() { setrlimit(RLIMIT_FSIZE, &m_saved); }
    FileSizeLimit(const FileSizeLimit &) = delete;
    FileSizeLimit &operator=(const FileSizeLimit &) = delete;

    bool Active() const { return m_active; }

private:
    rlimit m_saved{};
    bool m_active{false};
};
#endif // WIN32

#endif // BITCOIN_TEST_UTIL_FILE_SIZE_LIMIT_H
