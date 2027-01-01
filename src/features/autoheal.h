#pragma once
#include <cstdint>

namespace AutoHeal {

// Per-frame tick (called from main thread onFrame):
// When HP drops below config threshold, picks the best available med/boost item
// from the local backpack, waits a randomized delay, re-checks HP/availability,
// then invokes STExtraPlayerController.UseItem on the local player controller.
void Tick(uintptr_t world, uintptr_t pc, uintptr_t localPawn);

} // namespace AutoHeal
