#pragma once
#include "../core/ue4_world.h"
#include <vector>

namespace Features {

struct AimTargetInfo {
    bool hasTarget = false;
    bool firing = false;
    float dx = 0.0f;
    float dy = 0.0f;
    float dYaw = 0.0f;
    float dPitch = 0.0f;
    FVector2D targetScreen{};
    FVector2D aimFovCenter{};
    float fovRadiusPx = 0.0f;
};

void ApplyMemoryFeatures(uintptr_t world, uintptr_t pc, uintptr_t localPawn);
void ApplySkinMod(uintptr_t world, uintptr_t pc, uintptr_t localPawn);
void RandomizeSkins();
void ResetGuestAccount();

// Zolo Aimbot tab (memory controller input path)
AimTargetInfo UpdateZoloAimbot(uintptr_t world, uintptr_t pc, uintptr_t localPawn,
    const FMinimalViewInfo& pov,
    const std::vector<UE4::PlayerSnapshot>& players, float screenW, float screenH);

// CUSTOM Tab (Touch-Simulated Aimbot)
AimTargetInfo UpdateTouchAimbot(uintptr_t localPawn,
    const FMinimalViewInfo& pov,
    const std::vector<UE4::PlayerSnapshot>& players,
    float screenW, float screenH, bool hasCameraTouch);

struct TriggerDecision {
    bool wantTap = false;
    bool armed = false;
    bool isShotgun = false;
    bool isFastTap = false;
    float intervalMs = 100.0f;
};

// Triggerbot (Shotguns + Fast-Tap extension for DMRs / manual-tap rifles)
TriggerDecision UpdateTriggerbot(uintptr_t localPawn,
    const FMinimalViewInfo& pov,
    const std::vector<UE4::PlayerSnapshot>& players,
    float screenW, float screenH, bool hasScreenTouch);

} // namespace Features
