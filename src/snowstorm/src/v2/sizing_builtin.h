// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/v2/sizing.h>
#include <memory>
namespace snowstorm::v2::detail {
/** §6.8: PROVISIONAL conservative defaults; selected when Config leaves these null. */
std::shared_ptr<const SizingModel> make_builtin_sizing_model();
std::shared_ptr<SizingPolicy> make_builtin_sizing_policy(std::shared_ptr<const SizingModel> model, const SizingConfig &config);
} // namespace snowstorm::v2::detail
