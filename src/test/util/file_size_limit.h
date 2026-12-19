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
 */
class FileSizeLimit {
public:
    explicit FileSizeLimit(rlim_t bytes) {
        m_handler = std::signal(SIGXFSZ, SIG_IGN);
        getrlimit(RLIMIT_FSIZE, &m_saved);
        rlimit limited = m_saved;
        limited.rlim_cur = bytes;
        m_active = setrlimit(RLIMIT_FSIZE, &limited) == 0;
    }
    ~FileSizeLimit() {
        setrlimit(RLIMIT_FSIZE, &m_saved);
        std::signal(SIGXFSZ, m_handler);
    }
    FileSizeLimit(const FileSizeLimit &) = delete;
    FileSizeLimit &operator=(const FileSizeLimit &) = delete;

    bool Active() const { return m_active; }

private:
    rlimit m_saved{};
    void (*m_handler)(int){SIG_DFL};
    bool m_active{false};
};
#endif // WIN32

#endif // BITCOIN_TEST_UTIL_FILE_SIZE_LIMIT_H
