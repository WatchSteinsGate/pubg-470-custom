#pragma once
#include <cstdint>
#include <vector>
#include "../core/ue4_math.h"

struct mach_header;

namespace UE4 {
struct PlayerSnapshot;
}

namespace Backtrack {

// Historical bone pose of the currently rewound actor (the hitbox the aimbot should lock)
struct GhostPose {
    FVector head{};
    FVector neck{};
    FVector chest{};
    FVector pelvis{};
    float ageMs = 0.0f;
    bool wasVisible = false;
};

// Historical ghost sample for UI rendering (shows where enemy can be rewound / hit)
struct RewindVisual {
    uintptr_t actor = 0;
    FVector livePos{};
    FVector rewindPos{};
    float ageMs = 0.0f;
    bool wasVisible = false;
    bool activeRewind = false;
};

// Rebinds incoming BSD socket GOT entries (recvfrom / recv / recvmsg / select / poll)
// on the main game binary. Transparent zero-overhead pass-through unless Packet Delay mode is active.
void InitHooks();
void RebindInImage(const ::mach_header* mh, intptr_t slide);

// Per-frame update (called from main thread onFrame AFTER CollectWorld and BEFORE Aimbot):
// - Mode 0 (Client Rewind — 0ms Self-Lag): records per-enemy rolling history (live + last visible pos),
//   rewinds the targeted enemy's local collider/actor transform while firing/locking, and restores
//   cleanly once firing stops. Zero UDP delay, zero ping penalty!
// - Mode 1 (Smart Packet Delay): asymmetric incoming UDP delay with instant damage-flush and
//   peeker/retreat guard so you never lag behind an enemy peeking you.
void Tick(uintptr_t world, uintptr_t localPawn,
          const std::vector<UE4::PlayerSnapshot>& players,
          const FMinimalViewInfo& pov, float screenW, float screenH,
          bool isFiring, bool isADS,
          float localHp, bool isDead);

// Force-flush all queued incoming packets AND restore any rewound actors immediately.
void FlushNow();

bool IsHolding();
bool IsRewinding();
uintptr_t GetRewoundActor();
bool ShouldSuppressAimbotLead(uintptr_t targetActor);
// Returns the historical bone pose for the actor currently being rewound (style 0 only).
// Valid while actor == rewound actor and rewind is active; requires cfg.backtrack.enabled && ghostAim.
bool GetGhostPose(uintptr_t actor, GhostPose& out);
int  GetQueuedPacketCount();
int  GetActiveDelayMs();
const std::vector<RewindVisual>& GetRewindVisuals();

} // namespace Backtrack
