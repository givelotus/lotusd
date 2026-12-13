// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef CHRONIK_NATIVE_HOSTS_ABC_ABC_SUBSCRIBER_H
#define CHRONIK_NATIVE_HOSTS_ABC_ABC_SUBSCRIBER_H

#include <chronik/native/types.h>

#include <memory>
#include <vector>

namespace node {
struct NodeContext;
} // namespace node
struct TemplateLayer;

namespace chronik::native {
class Service;
} // namespace chronik::native

namespace chronik::native::abc {

class AbcHost;

/** What a change of the frozen set means for each tx. */
struct FrozenChange {
    /** Frozen now and not before. */
    std::vector<TxId> frozen;
    /** Frozen before and not now. */
    std::vector<TxId> unfrozen;
};
/**
 * The change between two frozen sets, each the members of a complete layer
 * chain (ValidationSignals::FrozenSetChanged). A chain that extends `before`
 * costs a walk of its new layers; any other, one pass over both.
 */
FrozenChange DiffFrozen(const std::shared_ptr<const TemplateLayer> &before,
                        const std::shared_ptr<const TemplateLayer> &after);

/**
 * Register the validation-interface subscriber feeding `service`. Port of
 * chronik_validationinterface.cpp: events run on the dedicated worker thread
 * (BoundedTaskQueue, fail-closed on overflow).
 */
void StartSubscriber(const node::NodeContext &node, const AbcHost &host,
                     std::shared_ptr<Service> service);
/** Stop HTTP/WS request handlers (keeps indexing). */
void InterruptSubscriber();
/** Unregister, drain the worker, stop the service. */
void StopSubscriber();

} // namespace chronik::native::abc

#endif // CHRONIK_NATIVE_HOSTS_ABC_ABC_SUBSCRIBER_H
