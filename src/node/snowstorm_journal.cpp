// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snowstorm_journal.h>

#include <algorithm>

namespace node {

SnowstormJournal::SnowstormJournal(size_t capacity, std::function<void()> wake)
    : m_capacity(std::max<size_t>(capacity, 1)), m_wake(std::move(wake)) {}

void SnowstormJournal::Append(Kind kind, const CTransactionRef &tx,
                              uint64_t entry_id, MemPoolRemovalReason why,
                              bool held, NodeId donor) {
    {
        LOCK(m_mutex);
        const uint64_t seq{++m_seq};
        if (!m_overflowed && m_records.size() >= m_capacity) {
            m_overflowed = true;
            ++m_overflows;
            m_records.clear();
            if (m_section_start) m_section_start = 0;
        }
        if (!m_overflowed) {
            m_records.push_back(Record{seq, kind, tx, entry_id, why, held, donor});
        }
    }
    if (m_wake) m_wake();
}

void SnowstormJournal::OnTxAdded(const CTransactionRef &tx, uint64_t entry_id) {
    if (m_hooks.after_mempool_add) m_hooks.after_mempool_add(tx);
    Append(Kind::ADD, tx, entry_id, MemPoolRemovalReason::MANUAL);
}

void SnowstormJournal::OnTxHeld(const CTransactionRef &tx, uint64_t entry_id,
                                NodeId donor) {
    Append(Kind::ADD, tx, entry_id, MemPoolRemovalReason::MANUAL, /*held=*/true, donor);
}

void SnowstormJournal::OnTxRemoved(const CTransactionRef &tx, uint64_t entry_id,
                                   MemPoolRemovalReason why) {
    if (m_hooks.before_mempool_erase) m_hooks.before_mempool_erase(tx, why);
    Append(Kind::REMOVE, tx, entry_id, why);
}

void SnowstormJournal::OnHeldRemoved(const CTransactionRef &tx, uint64_t entry_id,
                                     MemPoolRemovalReason why) {
    Append(Kind::REMOVE, tx, entry_id, why);
}

void SnowstormJournal::OnCleared() {
    if (m_hooks.after_mempool_clear) m_hooks.after_mempool_clear();
    Append(Kind::CLEAR, nullptr, 0, MemPoolRemovalReason::MANUAL);
}

void SnowstormJournal::BeginTipSection() {
    LOCK(m_mutex);
    m_section_start = m_records.size();
}

void SnowstormJournal::EndTipSection(bool changed, const BlockHash &tip,
                                     int height,
                                     std::shared_ptr<const CBlock> connected) {
    // These removals stay inside the section, so the mark covers them.
    if (changed && m_hooks.before_tip_mark) m_hooks.before_tip_mark();
    {
        LOCK(m_mutex);
        m_section_start.reset();
        if (changed) {
            // A mark the reader hasn't taken covers more than one block now.
            m_mark = TipMark{++m_seq, tip, height,
                             m_mark ? nullptr : std::move(connected)};
        }
    }
    if (m_wake) m_wake();
}

SnowstormJournal::Drained SnowstormJournal::Drain() {
    Drained out;
    LOCK(m_mutex);
    out.overflowed = m_overflowed;
    if (!m_overflowed) {
        out.mark = std::move(m_mark);
        m_mark.reset();
    }
    const size_t available{m_section_start.value_or(m_records.size())};
    out.records.reserve(available);
    for (size_t i{0}; i < available; ++i) {
        out.records.push_back(std::move(m_records.front()));
        m_records.pop_front();
    }
    if (m_section_start) m_section_start = 0;
    return out;
}

std::optional<SnowstormJournal::TipMark> SnowstormJournal::BeginCapture() {
    LOCK(m_mutex);
    m_records.clear();
    m_overflowed = false;
    std::optional<TipMark> mark{std::move(m_mark)};
    m_mark.reset();
    if (m_section_start) m_section_start = 0;
    return mark;
}

uint64_t SnowstormJournal::Sequence() const {
    LOCK(m_mutex);
    return m_seq;
}

uint64_t SnowstormJournal::OverflowCount() const {
    LOCK(m_mutex);
    return m_overflows;
}

size_t SnowstormJournal::Size() const {
    LOCK(m_mutex);
    return m_records.size();
}

} // namespace node
