// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Wire version 3's replies. This file goes when version 3 does.
#ifndef SNOWSTORM_V2_WIRE_V3_H
#define SNOWSTORM_V2_WIRE_V3_H
#include "wire_codec.h"
namespace snowstorm::v2 {
void write_reply_v3(codec::Writer &w, const Reply &message) noexcept;
void write_reply_diff_v3(codec::Writer &w, const ReplyDiff &message) noexcept;
/** The reader carries any error. */
Reply read_reply_v3(codec::Reader &r, const Header &header);
ReplyDiff read_reply_diff_v3(codec::Reader &r, const Header &header);
} // namespace snowstorm::v2
#endif
