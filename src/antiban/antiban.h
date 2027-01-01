#pragma once
#include <cstdint>

namespace Antiban {

// True when a marker file with this name sits next to the main executable inside
// the .app bundle (e.g. "antiban_off"). Used to disable layers at load time.
bool HasBundleMarker(const char* name);

// Call immediately from dylib constructor to hook anogs.__HOOK_DATA, C/dyld/sysctl
// symbols, ObjC device/OS spoofers, and register dynamic image add callback.
void InitOnLoad();

// Re-apply anogs hooks & symbol rebinding across currently loaded images.
bool ApplySafeAnogsPatches();

// True once the anogs __HOOK_DATA dispatcher slot for 0x291A4 (HookAnoSDKIoctl) is installed.
bool IsZoloHookDataIoctlActive();

// Zero UE4 AntiCheat components safely with class validation.
void ZeroUE4AntiCheat(uintptr_t localPawn);

// Tick UE4-side anti-cheat & ProcessEvent RPC hooks (called from main render loop).
void TickUE4AntiCheat(uintptr_t world, uintptr_t localPC, uintptr_t localPawn);

} // namespace Antiban
