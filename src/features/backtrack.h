#pragma once
#include <cstdint>
#include <vector>
#include "../core/ue4_math.h"

struct mach_header;

namespace Backtrack {

// Rebinds incoming BSD socket GOT entries (recvfrom / recv / recvmsg / select / poll)
// on the main game binary. Transparent zero-overhead pass-through when Backtrack is OFF.
void InitHooks();
void RebindInImage(const ::mach_header* mh, intptr_t slide);

// Per-frame update (called from main thread onFrame):
// - Manages engagement window (combat/firing/ADS or enemy-in-range).
// - Flushes delayed incoming packets older than delayMs (or immediately on disengage / death / lobby).
// - Maintains per-enemy trail/history snapshots for ESP backtrack ghost marker.
void Tick(uintptr_t world, uintptr_t localPawn, bool isFiring, bool isADS,
          const FVector& localPos, float closestEnemyDistM, bool isDead);

// Force-flush all queued incoming packets immediately.
void FlushNow();

bool IsHolding();
int  GetQueuedPacketCount();
int  GetActiveDelayMs();

} // namespace Backtrack
