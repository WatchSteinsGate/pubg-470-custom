#pragma once
#include <cstdint>
#include <vector>
#include "../core/ue4_math.h"

struct mach_header;

namespace Blink {

// Initializes BSD socket GOT hooks (sendto / send / sendmsg) for Blink packet queuing.
// Must be called once (hook is transparent zero-overhead pass-through when Blink is OFF).
void InitHooks();

// Rebinds socket hooks in a newly loaded Mach-O image (called from dyld add-image callback).
void RebindInImage(const ::mach_header* mh, intptr_t slide);

// Toggles Blink active state.
// - Turning ON: records anchor world position & begins queuing outgoing match UDP packets.
// - Turning OFF: flushes all queued packets in strict FIFO order without reordering new
//   packets ahead of queued ones, so UE4's sequence/timestamp validator accepts the replay.
void SetActive(bool active, const FVector& currentWorldPos, float currentHp = -1.0f);

// Cancels active blink: drops queued outgoing packets without flushing (snaps back on server).
void Cancel();

// Per-frame tick (called from main thread onFrame):
// - Enforces Pulse auto-micro-blink cycle, maxDurationSec / maxDistanceM caps, and cancelOnDamage.
// - Clears stale state if world/localPawn is lost (e.g. returned to lobby / died).
// - Records breadcrumb trail of world positions while blinking.
void Tick(uintptr_t world, uintptr_t localPawn, const FVector& currentWorldPos, float currentHp, bool isDead);

bool IsActive();
bool IsDraining();
bool IsInPulseGap();
float GetElapsedSeconds();
int GetQueuedPacketCount();
FVector GetAnchorPos();
const std::vector<FVector>& GetTrail();

} // namespace Blink
