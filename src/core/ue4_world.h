#pragma once
#include <cstdint>
#include <vector>
#include "../../offsets.h"
#include "safe_mem.h"
#include "ue4_math.h"

namespace UE4 {

struct TArrayRaw {
    uintptr_t data;
    int32_t count;
    int32_t max;
};

struct PlayerSnapshot {
    uintptr_t actor = 0;
    int32_t teamId = 0;
    bool isBot = false;
    bool isKnocked = false;
    float health = 0.0f;
    float healthMax = 100.0f;
    float distanceMeters = 0.0f;
    char name[48] = {};
    char weaponName[32] = {};
    FVector worldPos;
    FVector headPos;
    FVector neckPos;
    FVector pelvisPos;
    FVector velocity;
    FVector2D screenFeet;
    FVector2D screenHead;
    FVector2D screenNeck;
    FVector2D screenPelvis;
    bool onScreen = false;
    bool bonesValid = false;
};

uintptr_t GetGameBase();
uintptr_t GetGWorld();
uintptr_t GetLocalPlayerController(uintptr_t world);
uintptr_t GetLocalPawn(uintptr_t world);
bool GetCameraPOV(uintptr_t pc, FMinimalViewInfo& outPov);
bool DecryptActorArray(uintptr_t level, std::vector<uintptr_t>& outActors);
bool CollectPlayers(float screenW, float screenH, std::vector<PlayerSnapshot>& outPlayers, int& outEnemyCount);

} // namespace UE4
