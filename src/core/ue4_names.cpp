#include "ue4_names.h"
#include "ue4_world.h"
#include "safe_mem.h"
#include "../../offsets.h"
#include <unordered_map>
#include <cstring>

namespace UE4Names {

static uintptr_t g_gnames = 0;
static bool g_warmedUp = false;
static std::unordered_map<std::string, uintptr_t> g_funcCache;
static std::unordered_map<uintptr_t, std::string> g_classChainCache;
static std::unordered_map<std::string, uint64_t> g_fnameCache;

uintptr_t GetGNamesArray() {
    if (Mem::IsValidPtr(g_gnames)) return g_gnames;
    uintptr_t base = UE4::GetGameBase();
    if (!base) return 0;

    using GetGNamesFn = uintptr_t(*)();
    auto fn = reinterpret_cast<GetGNamesFn>(base + Offsets::GetGNames);
    uintptr_t arr = fn();
    if (Mem::IsValidPtr(arr)) {
        g_gnames = arr;
    }
    return g_gnames;
}

std::string GetNameById(int32_t id) {
    if (id < 0) return "";
    uintptr_t gnames = GetGNamesArray();
    if (!Mem::IsValidPtr(gnames)) return "";

    int32_t chunkIdx = id >> 14;         // id / 0x4000
    int32_t withinChunk = id & 0x3FFF;   // id % 0x4000
    uintptr_t chunk = Mem::Read<uintptr_t>(gnames + static_cast<uintptr_t>(chunkIdx) * 8);
    if (!Mem::IsValidPtr(chunk)) return "";

    uintptr_t entry = Mem::Read<uintptr_t>(chunk + static_cast<uintptr_t>(withinChunk) * 8);
    if (!Mem::IsValidPtr(entry)) return "";

    char buf[128]{};
    if (!Mem::SafeRead(entry + 0xC, buf, sizeof(buf) - 1)) return "";
    buf[sizeof(buf) - 1] = '\0';
    return std::string(buf);
}

std::string GetObjectName(uintptr_t obj) {
    if (!Mem::IsValidPtr(obj)) return "";
    int32_t id = Mem::Read<int32_t>(obj + 0x18);
    std::string s = GetNameById(id);
    size_t slash = s.rfind('/');
    if (slash != std::string::npos) return s.substr(slash + 1);
    return s;
}

std::string GetObjectFullName(uintptr_t obj) {
    if (!Mem::IsValidPtr(obj)) return "";
    uintptr_t cls = Mem::Read<uintptr_t>(obj + 0x10);
    if (!Mem::IsValidPtr(cls)) return "";

    std::string temp;
    uintptr_t outer = Mem::Read<uintptr_t>(obj + 0x20);
    int depth = 0;
    while (Mem::IsValidPtr(outer) && depth++ < 8) {
        std::string n = GetObjectName(outer);
        if (!n.empty()) {
            temp = n + "." + temp;
        }
        outer = Mem::Read<uintptr_t>(outer + 0x20);
    }
    std::string clsName = GetObjectName(cls);
    std::string objName = GetObjectName(obj);
    return clsName + " " + temp + objName;
}

uintptr_t FindObject(const char* fullName) {
    if (!fullName) return 0;
    uintptr_t base = UE4::GetGameBase();
    if (!base) return 0;
    uintptr_t objArrayPtr = base + Offsets::GUObjectArray;
    if (!Mem::IsValidPtr(objArrayPtr)) return 0;

    uintptr_t objects = Mem::Read<uintptr_t>(objArrayPtr + 0x10);
    int32_t count = Mem::Read<int32_t>(objArrayPtr + 0x1C);
    if (!Mem::IsValidPtr(objects) || count <= 0 || count > 2000000) return 0;

    for (int32_t i = 0; i < count; ++i) {
        uintptr_t obj = Mem::Read<uintptr_t>(objects + static_cast<uintptr_t>(i) * 0x18);
        if (!Mem::IsValidPtr(obj)) continue;
        if (GetObjectFullName(obj) == fullName) {
            return obj;
        }
    }
    return 0;
}

void ProcessEvent(uintptr_t obj, uintptr_t func, void* params) {
    if (!Mem::IsValidPtr(obj) || !Mem::IsValidPtr(func)) return;
    uintptr_t vtable = Mem::Read<uintptr_t>(obj);
    if (!Mem::IsValidPtr(vtable)) return;
    uintptr_t fnPtr = Mem::Read<uintptr_t>(vtable + Offsets::UObject_ProcessEvent_VIdx * sizeof(uintptr_t));
    if (!Mem::IsValidPtr(fnPtr)) return;

    // Temporarily ensure FUNC_Native / bypass flags like Zolo (orr w8, w20, #0x400)
    uint32_t origFlags = Mem::Read<uint32_t>(func + Offsets::UFunction_FuncFlags);
    Mem::Write<uint32_t>(func + Offsets::UFunction_FuncFlags, origFlags | 0x400u);
    using ProcessEventFn = void(*)(uintptr_t, uintptr_t, void*);
    reinterpret_cast<ProcessEventFn>(fnPtr)(obj, func, params);
    Mem::Write<uint32_t>(func + Offsets::UFunction_FuncFlags, origFlags);
}

void WarmupNameAndObjectCaches() {
    if (g_warmedUp) return;
    uintptr_t gnames = GetGNamesArray();
    uintptr_t base = UE4::GetGameBase();
    if (!Mem::IsValidPtr(gnames) || !base) return;
    uintptr_t objArrayPtr = base + Offsets::GUObjectArray;
    uintptr_t objects = Mem::Read<uintptr_t>(objArrayPtr + 0x10);
    int32_t count = Mem::Read<int32_t>(objArrayPtr + 0x1C);
    if (!Mem::IsValidPtr(objects) || count <= 100 || count > 2000000) return;
    g_warmedUp = true;

    static const char* kBones[] = {
        "Head", "neck_01", "pelvis", "upperarm_r", "lowerarm_r", "hand_r",
        "upperarm_l", "lowerarm_l", "hand_l", "thigh_r", "calf_r", "foot_r",
        "thigh_l", "calf_l", "foot_l"
    };
    int32_t remBones = 15;
    for (int32_t c = 0; c < 64 && remBones > 0; ++c) {
        uintptr_t chunk = Mem::Read<uintptr_t>(gnames + static_cast<uintptr_t>(c) * 8);
        if (!Mem::IsValidPtr(chunk)) break;
        for (int32_t i = 0; i < 0x4000 && remBones > 0; ++i) {
            uintptr_t entry = Mem::Read<uintptr_t>(chunk + static_cast<uintptr_t>(i) * 8);
            if (!Mem::IsValidPtr(entry)) continue;
            char buf[48]{};
            if (!Mem::SafeRead(entry + 0xC, buf, sizeof(buf) - 1)) continue;
            buf[sizeof(buf) - 1] = '\0';
            for (const char* b : kBones) {
                if (g_fnameCache.find(b) == g_fnameCache.end() && strcmp(buf, b) == 0) {
                    g_fnameCache[b] = static_cast<uint64_t>(static_cast<uint32_t>((c << 14) | i));
                    --remBones;
                    break;
                }
            }
        }
    }
    for (const char* b : kBones) {
        if (g_fnameCache.find(b) == g_fnameCache.end()) g_fnameCache[b] = 0;
    }

    static const char* kWantedObjs[] = {
        "Function ShadowTrackerExtra.STExtraPlayerCharacter.GetBonePos",
        "Function ShadowTrackerExtra.STExtraShootWeapon.GetWeaponID",
        "Function Engine.Controller.LineOfSightTo",
        "Function Engine.Pawn.AddControllerYawInput",
        "Function Engine.Pawn.AddControllerPitchInput",
        "Function ShadowTrackerExtra.CharacterAvatarComponent2.OnRep_BodySlotStateChanged",
        "Function ShadowTrackerExtra.CharacterAvatarComponent2.PostBuildAvatarSyncData",
        "Function ShadowTrackerExtra.VehicleAvatarComponent.GetCurrentAvatarID",
        "Function ShadowTrackerExtra.VehicleAvatarComponent.ChangeItemAvatar",
        "Function ShadowTrackerExtra.STExtraWeapon.OnRep_CurrentWeaponReplicated",
        "Function ShadowTrackerExtra.STExtraWeapon.DelayHandleAvatarMeshChanged",
        "Function Gameplay.BackpackComponent.OnRep_ItemListNet",
        "Function Gameplay.BackpackComponent.NotifyItemUpdated",
        "Function Engine.Actor.K2_GetActorLocation"
    };
    static const char* kWantedLeafs[] = {
        "GetBonePos", "GetWeaponID", "LineOfSightTo",
        "AddControllerYawInput", "AddControllerPitchInput",
        "OnRep_BodySlotStateChanged", "PostBuildAvatarSyncData",
        "GetCurrentAvatarID", "ChangeItemAvatar",
        "OnRep_CurrentWeaponReplicated", "DelayHandleAvatarMeshChanged",
        "OnRep_ItemListNet", "NotifyItemUpdated",
        "K2_GetActorLocation"
    };
    uintptr_t objArrayPtr = base + Offsets::GUObjectArray;
    if (!Mem::IsValidPtr(objArrayPtr)) return;
    uintptr_t objects = Mem::Read<uintptr_t>(objArrayPtr + 0x10);
    int32_t count = Mem::Read<int32_t>(objArrayPtr + 0x1C);
    if (!Mem::IsValidPtr(objects) || count <= 0 || count > 2000000) return;

    int32_t remObjs = static_cast<int32_t>(sizeof(kWantedObjs) / sizeof(kWantedObjs[0]));
    for (int32_t i = 0; i < count && remObjs > 0; ++i) {
        uintptr_t obj = Mem::Read<uintptr_t>(objects + static_cast<uintptr_t>(i) * 0x18);
        if (!Mem::IsValidPtr(obj)) continue;
        std::string leaf = GetObjectName(obj);
        for (size_t k = 0; k < sizeof(kWantedLeafs) / sizeof(kWantedLeafs[0]); ++k) {
            if (leaf == kWantedLeafs[k]) {
                std::string full = GetObjectFullName(obj);
                if (full == kWantedObjs[k] && g_funcCache.find(kWantedObjs[k]) == g_funcCache.end()) {
                    g_funcCache[kWantedObjs[k]] = obj;
                    --remObjs;
                }
            }
        }
    }
}

uintptr_t GetCachedFunction(const char* fullName) {
    if (!fullName) return 0;
    WarmupNameAndObjectCaches();
    auto it = g_funcCache.find(fullName);
    if (it != g_funcCache.end()) return it->second;
    uintptr_t fn = FindObject(fullName);
    g_funcCache[fullName] = fn;
    return fn;
}

static const std::string& GetClassHierarchyNames(uintptr_t cls) {
    auto it = g_classChainCache.find(cls);
    if (it != g_classChainCache.end()) return it->second;
    std::string chain;
    uintptr_t cur = cls;
    int depth = 0;
    while (Mem::IsValidPtr(cur) && depth++ < 12) {
        chain += GetObjectName(cur);
        chain += '|';
        cur = Mem::Read<uintptr_t>(cur + Offsets::UStruct_SuperStruct);
    }
    if (g_classChainCache.size() > 4096) g_classChainCache.clear();
    return g_classChainCache.emplace(cls, std::move(chain)).first->second;
}

bool IsActorA(uintptr_t obj, const char* classNameSubstr) {
    if (!Mem::IsValidPtr(obj) || !classNameSubstr) return false;
    uintptr_t cls = Mem::Read<uintptr_t>(obj + Offsets::UObject_ClassPrivate);
    if (!Mem::IsValidPtr(cls)) return false;
    const std::string& chain = GetClassHierarchyNames(cls);
    return chain.find(classNameSubstr) != std::string::npos;
}

static uint64_t FindFNameByString(const char* str) {
    if (!str) return 0;
    WarmupNameAndObjectCaches();
    auto it = g_fnameCache.find(str);
    if (it != g_fnameCache.end()) return it->second;

    uintptr_t gnames = GetGNamesArray();
    if (!Mem::IsValidPtr(gnames)) return 0;

    // Scan GNames chunks up to 64 chunks (0..0x400000) cleanly once per bone string
    for (int32_t c = 0; c < 64; ++c) {
        uintptr_t chunk = Mem::Read<uintptr_t>(gnames + static_cast<uintptr_t>(c) * 8);
        if (!Mem::IsValidPtr(chunk)) break;
        for (int32_t i = 0; i < 0x4000; ++i) {
            uintptr_t entry = Mem::Read<uintptr_t>(chunk + static_cast<uintptr_t>(i) * 8);
            if (!Mem::IsValidPtr(entry)) continue;
            char buf[48]{};
            if (!Mem::SafeRead(entry + 0xC, buf, sizeof(buf) - 1)) continue;
            buf[sizeof(buf) - 1] = '\0';
            if (strcmp(buf, str) == 0) {
                uint64_t fname = static_cast<uint64_t>(static_cast<uint32_t>((c << 14) | i));
                g_fnameCache[str] = fname;
                return fname;
            }
        }
    }
    g_fnameCache[str] = 0;
    return 0;
}

bool GetBoneWorldPos(uintptr_t character, const char* boneName, float outVec3[3]) {
    if (!Mem::IsValidPtr(character) || !boneName || !outVec3) return false;
    static uintptr_t s_fn = 0;
    if (!s_fn) s_fn = GetCachedFunction("Function ShadowTrackerExtra.STExtraPlayerCharacter.GetBonePos");
    if (!s_fn) return false;
    uint64_t fname = FindFNameByString(boneName);
    if (!fname) return false;

    struct Params {
        uint64_t BoneName;
        float Offset[3];
        float ReturnVal[3];
    } params{};
    params.BoneName = fname;
    ProcessEvent(character, s_fn, &params);
    outVec3[0] = params.ReturnVal[0];
    outVec3[1] = params.ReturnVal[1];
    outVec3[2] = params.ReturnVal[2];
    return (outVec3[0] != 0.0f || outVec3[1] != 0.0f || outVec3[2] != 0.0f);
}

bool GetActorWorldPos(uintptr_t actor, float outVec3[3]) {
    if (!Mem::IsValidPtr(actor) || !outVec3) return false;
    static uintptr_t s_fn = 0;
    if (!s_fn) s_fn = GetCachedFunction("Function Engine.Actor.K2_GetActorLocation");
    if (s_fn) {
        struct { float x, y, z; } ret{};
        ProcessEvent(actor, s_fn, &ret);
        if (ret.x != 0.0f || ret.y != 0.0f || ret.z != 0.0f) {
            outVec3[0] = ret.x; outVec3[1] = ret.y; outVec3[2] = ret.z;
            return true;
        }
    }
    uintptr_t root = Mem::Read<uintptr_t>(actor + Offsets::Actor_RootComponent);
    if (!Mem::IsValidPtr(root)) return false;
    struct Vec3 { float x, y, z; } v = Mem::Read<Vec3>(root + 0x1C0);
    outVec3[0] = v.x; outVec3[1] = v.y; outVec3[2] = v.z;
    return (v.x != 0.0f || v.y != 0.0f || v.z != 0.0f);
}

int32_t GetWeaponID(uintptr_t weapon) {
    if (!Mem::IsValidPtr(weapon)) return 0;
    static uintptr_t s_fn = 0;
    if (!s_fn) s_fn = GetCachedFunction("Function ShadowTrackerExtra.STExtraShootWeapon.GetWeaponID");
    if (s_fn) {
        int32_t retId = 0;
        ProcessEvent(weapon, s_fn, &retId);
        if (retId > 100000) return retId;
    }
    int32_t fallback = Mem::Read<int32_t>(weapon + Offsets::Weapon_ItemID);
    return fallback;
}

bool LineOfSightTo(uintptr_t pc, uintptr_t targetActor) {
    if (!Mem::IsValidPtr(pc) || !Mem::IsValidPtr(targetActor)) return true;
    static uintptr_t s_fn = 0;
    if (!s_fn) s_fn = GetCachedFunction("Function Engine.Controller.LineOfSightTo");
    if (!s_fn) return true;
    struct Params {
        uintptr_t Other;
        float ViewPoint[3];
        bool bAlternateChecks;
        bool ReturnVal;
        uint8_t pad[6];
    } params{};
    params.Other = targetActor;
    params.bAlternateChecks = false;
    ProcessEvent(pc, s_fn, &params);
    return params.ReturnVal;
}

} // namespace UE4Names
