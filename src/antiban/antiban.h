#pragma once
#include <cstdint>

namespace Antiban {

// Call immediately from dylib constructor to hook anogs.__HOOK_DATA, C/dyld/sysctl
// symbols, ObjC device/OS spoofers, and register dynamic image add callback.
void InitOnLoad();

// Re-apply anogs hooks & symbol rebinding across currently loaded images.
bool ApplySafeAnogsPatches();

// Zero UE4 AntiCheat components safely with class validation.
void ZeroUE4AntiCheat(uintptr_t localPawn);

} // namespace Antiban
