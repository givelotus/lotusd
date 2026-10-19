// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <ext/lotus_v2/http/v2_http.h>

namespace chronik::native::lotus_v2::http {

void RegisterV2Routes(Router &router, V2HttpStateProvider provider) {
    RegisterV2ExplorerRoutes(router, std::move(provider));
}

} // namespace chronik::native::lotus_v2::http
