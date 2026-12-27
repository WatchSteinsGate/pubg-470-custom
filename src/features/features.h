#pragma once
#include "../core/ue4_world.h"
#include <vector>

namespace Features {

struct AimDelta {
    float dx = 0.0f;
    float dy = 0.0f;
    bool active = false;
    FVector2D targetScreen{};
};

void ApplyMemoryFeatures(uintptr_t localPawn);
AimDelta UpdateInputAimbot(const std::vector<UE4::PlayerSnapshot>& players, float screenW, float screenH, bool touchFiring);

} // namespace Features
