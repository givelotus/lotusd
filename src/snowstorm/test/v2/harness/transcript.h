// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#pragma once
#include <snowstorm/v2/events.h>
#include <string>

namespace snowstorm::v2::test {
/** Length-framed canonical little-endian events and actions, independent of addresses and of the
 * ABI. Everything that entered or left a node is here, in order. */
class Transcript {
public:
    void event(std::uint8_t kind, std::uint64_t node, Time time, ByteSpan payload = {});
    void input(std::uint64_t node, Time time, const Event &event);
    void action(std::uint64_t node, Time time, const Action &action);
    const Bytes &bytes() const noexcept { return bytes_; }
    void write(const std::string &path) const;
    void write_from_environment() const;
private:
    Bytes bytes_;
};
/** Canonical bytes of one input event. */
Bytes canonical_event(const Event &event);
} // namespace snowstorm::v2::test
