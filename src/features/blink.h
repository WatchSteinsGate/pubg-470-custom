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
// - Turning OFF: flushes all queued packets in order (or cancels if cancelled) so server
//   teleports/replays our player to the new destination.
void SetActive(bool active, const FVector& currentWorldPos, float currentHp = -1.0f);

// Cancels active blink: drops queued outgoing packets without flushing (snaps back on server).
void Cancel();

// Per-frame tick (called from main thread onFrame):
// - Enforces maxDurationSec auto-flush safety so the game server never kicks/disconnects us.
// - Clears stale state if world/localPawn is lost (e.g. returned to lobby / died).
// - Records breadcrumb trail of world positions while blinking.
void Tick(uintptr_t world, uintptr_t localPawn, const FVector& currentWorldPos, float currentHp, bool isDead);

bool IsActive();
float GetElapsedSeconds();
int GetQueuedPacketCount();
FVector GetAnchorPos();
const std::vector<FVector>& GetTrail();

} // namespace Blink
