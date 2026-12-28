#pragma once
#include <cstdint>

namespace Antiban {

// Applies the 14 verified safe scanner/anti-debug/dyld-enum patches,
// activates all 112 Zolo anogs.__HOOK_DATA slots, and installs
// Zolo's C/dyld/sysctl/access/proc_regionfilename/getuid hooks.
bool ApplySafeAnogsPatches();

// Zolo's UE4 AntiCheat component zeroing (MoveAntiCheat, BulletHitInfoUpload, WeaponAntiCheat).
void ZeroUE4AntiCheat(uintptr_t localPawn);

} // namespace Antiban
