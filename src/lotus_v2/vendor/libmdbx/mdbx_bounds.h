/* Copyright (c) 2026 The Lotus developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */
#ifndef LOTUS_MDBX_BOUNDS_H
#define LOTUS_MDBX_BOUNDS_H

#include <stddef.h>

static inline int mdbx_page_backed(size_t offset, size_t page_size, size_t current, size_t limit) {
  /* A reserved address is not necessarily backed by the file. */
  return current <= limit && page_size <= current && offset <= current - page_size;
}

#endif
