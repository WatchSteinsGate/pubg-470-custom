#pragma once
#include <cstdint>
#include <string>

namespace UE4Names {

// Resolves TNameEntryArray* via ShadowTrackerExtra's GetGNames()
uintptr_t GetGNamesArray();

// Reads FName string from TNameEntryArray (chunk = id / 0x4000, idx = id % 0x4000, string at entry + 0xC)
std::string GetNameById(int32_t id);

// Reads UObject::NamePrivate (+0x18) as std::string
std::string GetObjectName(uintptr_t obj);

// Reads full UE4 object path (e.g., "Function ShadowTrackerExtra.STExtraPlayerCharacter.GetBonePos")
std::string GetObjectFullName(uintptr_t obj);

// Finds UObject* in GUObjectArray by exact full name
uintptr_t FindObject(const char* fullName);

// Calls UObject::ProcessEvent (vtable[76] / +0x260)
void ProcessEvent(uintptr_t obj, uintptr_t func, void* params);

// True while a cached UFunction still carries the UFunction class vtable (not freed/reused).
bool IsLiveUObject(uintptr_t obj);
bool IsLiveUFunction(uintptr_t fn);

// Chunked vtable guard install (call from the frame loop): drops blocked report/evidence UFunctions.
void InstallProcessEventGuard();
// O(1) immediate vtable guard on a specific live UObject (PC, AntiCheatManager, Pawn) on match entry.
void EnsureObjectProcessEventGuarded(uintptr_t obj);

// Runtime telemetry for the tiered report/evidence blocklist (proof the guard actually fires).
struct ReportBlockStats {
    uint64_t total;      // every blocked ProcessEvent call since injection
    uint32_t topCount;   // drops attributed to topName
    const char* topName; // substring with the most drops, "" when total == 0
};
ReportBlockStats GetReportBlockStats();

// Cached UE4 helpers (fast / O(1) after single-pass warmup)
void WarmupNameAndObjectCaches();
bool IsActorA(uintptr_t obj, const char* classNameSubstr);
uintptr_t GetCachedFunction(const char* fullName);
bool GetBoneWorldPos(uintptr_t character, const char* boneName, float outVec3[3]);
bool GetActorWorldPos(uintptr_t actor, float outVec3[3]);
int32_t GetWeaponID(uintptr_t weapon);
float GetGrenadeRemainingTime(uintptr_t actor);
bool LineOfSightTo(uintptr_t pc, uintptr_t targetActor);
bool IsLocallyControlled(uintptr_t pawn);
uintptr_t GetPawnController(uintptr_t pawn);
bool IsSameTeamWithLocal(uintptr_t character, uintptr_t localPawn = 0);
int32_t GetCharacterTeamID(uintptr_t character);
int32_t GetCharacterCampID(uintptr_t character);
bool GetActorVelocity(uintptr_t actor, float outVel[3]);
uintptr_t GetCurrentVehicle(uintptr_t character);
float GetWeaponBulletFireSpeed(uintptr_t weapon);
float GetVehicleSpeedMps(uintptr_t vehicle);
uintptr_t GetVehicleDriver(uintptr_t vehicle);
int32_t GetVehicleHealthState(uintptr_t vehicle);
int32_t GetVehicleOccupantCount(uintptr_t vehicle);
bool IsPointVisible(uintptr_t worldCtx, uintptr_t localPawn, uintptr_t targetActor,
                    const float start[3], const float end[3]);

} // namespace UE4Names
