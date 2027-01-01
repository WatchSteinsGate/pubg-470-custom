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
    // Loadout / combat state (refreshed ~2Hz per actor in CollectWorld)
    uint8_t armorLv = 0;
    uint8_t helmetLv = 0;
    uint8_t bagLv = 0;
    int16_t ammoClip = 0;
    int16_t ammoMax = 0;
    bool isReloading = false;
    bool isADS = false;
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
    char label[96] = {};
    FVector worldPos;
    FVector2D screenPos;
    bool onScreen = false;
    // Offscreen edge arrow (itemArrows): screen pos + yaw relative to view
    FVector2D arrowPos;
    float arrowYaw = 0.0f;
    bool offscreenArrow = false;
    // Vehicle telemetry (OBJ_VEHICLE only, refreshed throttled)
    uint8_t vehCategory = 2;   // 0..26 vehicle toggle category
    float speedKmh = 0.0f;     // from actor velocity
    uint8_t occupants = 0;     // occupied seats / driver fallback
    int8_t healthState = -1;   // ESTExtraVehicleHealthState 0..4, -1 unknown
    // Grenade ESP (fuse countdown, blast ring, trajectory preview)
    int32_t grenadeId = 0;
    float fuseRemain = -1.0f;      // seconds to detonation at sampleTimeSec (-1 = unknown)
    float fuseTotal = 0.0f;        // observed max fuse for expansion ratio
    float blastRadiusCm = 0.0f;    // blast radius at detonation
    double sampleTimeSec = 0.0;    // steady_clock seconds when fuseRemain was sampled
    FVector velocity;
    FVector landingPos;
    bool landingValid = false;
    int32_t trajCount = 0;
    FVector trajPts[24];
};

// Damage feedback emitted by CollectWorld when an enemy's Health drops
struct DamageEvent {
    uintptr_t actor = 0;
    FVector worldPos;
    float amount = 0.0f;
    float remain = 0.0f;       // target HP left after the hit (0 when downed/killed)
    bool killed = false;       // bDead set: real elimination
    bool knocked = false;      // HP reached 0 but bDead is not set: knockdown only
    char name[28] = {};        // target name at event time
};

// Events spawned during the most recent CollectWorld() call (cleared each call)
const std::vector<DamageEvent>& GetDamageEvents();
// Running kill confirm count for the current match (reset on level change)
int32_t GetKillCount();

struct ZoneInfo {
    bool valid = false;
    bool blueValid = false;
    bool whiteValid = false;
    int32_t circleIndex = -1;
    FVector blueCircle{};      // X, Y, Radius in cm (current blue zone)
    FVector whiteCircle{};     // X, Y, Radius in cm (next safe zone)
    float fromBlueEdgeM = 0.0f;   // + outside, - inside safe radius (meters)
    float fromWhiteEdgeM = 0.0f;
    float timeLeftSec = -1.0f;    // seconds to next circle phase (-1 unknown)
};

bool GetZoneInfo(uintptr_t world, const FVector& playerPos, ZoneInfo& out);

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