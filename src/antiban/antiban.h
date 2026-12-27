#pragma once
#include <cstdint>

namespace Antiban {

// Applies the 14 verified safe scanner/anti-debug/dyld-enum patches
// to anogs.framework at runtime (leaving queue/handshake/pipe intact).
bool ApplySafeAnogsPatches();

} // namespace Antiban
