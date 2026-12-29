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

// 16 skeleton joints (includes spine_02 chest)
enum BoneIdx {
    B_HEAD = 0, B_NECK, B_CHEST, B_PELVIS,
    B_R_UPPERARM, B_R_FOREARM, B_R_HAND,
    B_L_UPPERARM, B_L_FOREARM, B_L_HAND,
    B_R_THIGH, B_R_CALF, B_R_FOOT,
    B_L_THIGH, B_L_CALF, B_L_FOOT,
    B_COUNT = 16
};

struct PlayerSnapshot {
    uintptr_t actor = 0;
    int32_t teamId = 0;
    bool isTeammate = false;
    bool isBot = false;
    bool isKnocked = false;
    bool isVisible = false;
    float health = 0.0f;
    float healthMax = 100.0f;
    float distanceMeters = 0.0f;
    char name[48] = {};
    char weaponName[32] = {};
    FVector worldPos;
    FVector velocity;
    FVector bones[B_COUNT];
    FVector2D screenBones[B_COUNT];
    bool bonesScreenOk[B_COUNT] = {};
    bool boneVisible[B_COUNT] = {};
    FVector2D screenFeet;
    FVector2D screenHead;
    float arrowYaw = 0.0f;
    bool onScreen = false;
    bool bonesValid = false;
    FVector2D arrowPos;
    bool offscreenArrow = false;
};

enum WorldObjKind {
    OBJ_ITEM = 0,
    OBJ_VEHICLE = 1,
    OBJ_LOOTBOX = 2,
    OBJ_AIRDROP = 3,
    OBJ_TOMBBOX = 4,
    OBJ_GRENADE = 5
};

struct WorldObjectSnapshot {
    uintptr_t actor = 0;
    WorldObjKind kind = OBJ_ITEM;
    int32_t itemOrVehId = 0;
    float distanceMeters = 0.0f;
    uint32_t colorHex = 0xFFFFFFFF;
    char label[48] = {};
    FVector worldPos;
    FVector2D screenPos;
    bool onScreen = false;
};

uintptr_t GetGameBase();
uintptr_t GetGWorld();
uintptr_t GetLocalPlayerController(uintptr_t world);
uintptr_t GetLocalPawn(uintptr_t world);
bool GetCameraPOV(uintptr_t pc, FMinimalViewInfo& outPov);
bool DecryptActorArray(uintptr_t level, std::vector<uintptr_t>& outActors);
bool CollectWorld(
    float screenW, float screenH, uint32_t frameTick,
    std::vector<PlayerSnapshot>& outPlayers,
    std::vector<WorldObjectSnapshot>& outObjects,
    int& outPlayerCount, int& outBotCount,
    FMinimalViewInfo& outPov);

} // namespace UE4