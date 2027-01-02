#include "ue4_world.h"
#include "ue4_names.h"
#include "config.h"
#include <cstring>
#include <cstdio>
#include <cmath>
#include <unordered_map>
#include <chrono>

namespace UE4 {

static uintptr_t g_gameBase = 0;
static int32_t g_worldProxyIdx = -1;

static const char* kBoneNames[B_COUNT] = {
    "Head", "neck_01", "spine_02", "pelvis",
    "upperarm_r", "lowerarm_r", "hand_r",
    "upperarm_l", "lowerarm_l", "hand_l",
    "thigh_r", "calf_r", "foot_r",
    "thigh_l", "calf_l", "foot_l"
};

uintptr_t GetGameBase() {
    if (!g_gameBase) g_gameBase = Mem::GetImageBase("ShadowTrackerExtra", true);
    return g_gameBase;
}

static uintptr_t ResolveWorldFromProxy(uintptr_t obj) {
    if (!UE4Names::IsLiveUObject(obj)) return 0;
    if (!UE4Names::IsActorA(obj, "Engine")) return 0;
    uintptr_t proxy = Mem::Read<uintptr_t>(obj + 0x810);
    if (!Mem::IsValidPtr(proxy)) return 0;
    uintptr_t world = Mem::Read<uintptr_t>(proxy + Offsets::UWorldProxy_World);
    return UE4Names::IsLiveUObject(world) ? world : 0;
}

uintptr_t GetGWorld() {
    uintptr_t base = GetGameBase();
    if (!base) return 0;
    uintptr_t objArrayPtr = base + Offsets::GUObjectArray;
    if (!Mem::IsValidPtr(objArrayPtr)) return 0;
    uintptr_t objects = Mem::Read<uintptr_t>(objArrayPtr + 0x10);
    int32_t count = Mem::Read<int32_t>(objArrayPtr + 0x1C);
    if (!Mem::IsValidPtr(objects) || count <= 100 || count > 2000000) return 0;

    if (g_worldProxyIdx >= 0 && g_worldProxyIdx < count) {
        uintptr_t cachedObj = Mem::Read<uintptr_t>(objects + static_cast<uintptr_t>(g_worldProxyIdx) * 0x18);
        uintptr_t w = ResolveWorldFromProxy(cachedObj);
        if (w && UE4Names::IsLiveUObject(Mem::Read<uintptr_t>(w + Offsets::UWorld_PersistentLevel))) return w;
        g_worldProxyIdx = -1;
    }

    for (int32_t i = 0; i < count; ++i) {
        uintptr_t obj = Mem::Read<uintptr_t>(objects + static_cast<uintptr_t>(i) * 0x18);
        uintptr_t w = ResolveWorldFromProxy(obj);
        if (w && UE4Names::IsLiveUObject(Mem::Read<uintptr_t>(w + Offsets::UWorld_PersistentLevel))) {
            g_worldProxyIdx = i;
            return w;
        }
    }
    return 0;
}

uintptr_t GetLocalPlayerController(uintptr_t world) {
    if (!UE4Names::IsLiveUObject(world)) return 0;
    // 1) Try standard UObject::GetFullName cache + Offset 0x30 (APlayerController::PlayerCameraManager? No, PlayerController::AcknowledgedPawn/Character)
    //Wait: check direct world -> NetDriver -> ServerConnection -> PlayerController
    uintptr_t netDriver = Mem::Read<uintptr_t>(world + Offsets::UWorld_NetDriver);
    if (!Mem::IsValidPtr(netDriver)) return 0;
    uintptr_t conn = Mem::Read<uintptr_t>(netDriver + Offsets::UNetDriver_ServerConnection);
    if (!Mem::IsValidPtr(conn)) return 0;
    uintptr_t pc = Mem::Read<uintptr_t>(conn + Offsets::UNetConnection_PlayerController);
    return UE4Names::IsLiveUObject(pc) ? pc : 0;
}

uintptr_t GetLocalPawn(uintptr_t world) {
    uintptr_t pc = GetLocalPlayerController(world);
    if (!pc) return 0;

    // 1) Engine.Controller.K2_GetPawn()
    static uintptr_t fnGetPawn = 0;
    if (!fnGetPawn || !UE4Names::IsLiveUFunction(fnGetPawn)) fnGetPawn = UE4Names::GetCachedFunction("Function Engine.Controller.K2_GetPawn");
    if (fnGetPawn) {
        uintptr_t pawnRet = 0;
        UE4Names::ProcessEvent(pc, fnGetPawn, &pawnRet);
        if (UE4Names::IsLiveUObject(pawnRet) &&
            Mem::IsValidPtr(Mem::Read<uintptr_t>(pawnRet + Offsets::Actor_RootComponent)) &&
            UE4Names::IsActorA(pawnRet, "STExtraBaseCharacter")) {
            return pawnRet;
        }
    }

    // 2) Candidate AcknowledgedPawn / Character pointer slots on PlayerController
    const uintptr_t pawnOffsets[] = { 0x4F8, 0x500, 0x508, 0x510, 0x518, 0x520, 0x4E8, 0x4F0, 0x2460 };
    for (uintptr_t off : pawnOffsets) {
        uintptr_t pawn = Mem::Read<uintptr_t>(pc + off);
        if (UE4Names::IsLiveUObject(pawn) &&
            Mem::IsValidPtr(Mem::Read<uintptr_t>(pawn + Offsets::Actor_RootComponent)) &&
            UE4Names::IsActorA(pawn, "STExtraBaseCharacter")) {
            return pawn;
        }
    }

    // 3) PlayerCameraManager -> ViewTarget.Target
    uintptr_t camMgr = Mem::Read<uintptr_t>(pc + Offsets::PC_PlayerCameraManager);
    uintptr_t camTarget = Mem::IsValidPtr(camMgr) ? Mem::Read<uintptr_t>(camMgr + 0x4D8) : 0;
    if (UE4Names::IsLiveUObject(camTarget) && UE4Names::IsActorA(camTarget, "STExtraBaseCharacter")) {
        return camTarget;
    }

    // 4) Scan actor array: match Controller == pc, or TeamID == PC_TeamOrID closest to POV, or closest < 5m to POV
    FMinimalViewInfo pov{};
    bool hasPov = GetCameraPOV(pc, pov);
    int32_t pcTeam = Mem::Read<int32_t>(pc + Offsets::PC_TeamOrID);
    uintptr_t level = Mem::Read<uintptr_t>(world + Offsets::UWorld_PersistentLevel);
    std::vector<uintptr_t> actors;
    if (!DecryptActorArray(level, actors)) return 0;

    uintptr_t bestTeamMatch = 0;
    float bestTeamDist = 1e9f;
    uintptr_t bestNear = 0;
    float bestNearDist = 5.5f;

    for (uintptr_t a : actors) {
        if (!UE4Names::IsLiveUObject(a) || !Mem::IsValidPtr(Mem::Read<uintptr_t>(a + Offsets::Actor_RootComponent))) continue;
        if (!UE4Names::IsActorA(a, "STExtraPlayerCharacter")) continue;
        if (Mem::Read<uintptr_t>(a + 0x4E8) == pc) return a;
        float wp[3]{};
        float distM = 9999.0f;
        if (hasPov && UE4Names::GetActorWorldPos(a, wp)) {
            FVector pos{ wp[0], wp[1], wp[2] };
            distM = pov.Location.DistToMeters(pos);
        }
        if (pcTeam > 0 && Mem::Read<int32_t>(a + Offsets::Char_TeamID) == pcTeam) {
            if (distM < bestTeamDist) { bestTeamDist = distM; bestTeamMatch = a; }
        }
        if (distM < bestNearDist) {
            bestNearDist = distM;
            bestNear = a;
        }
    }
    if (bestTeamMatch) return bestTeamMatch;
    return bestNear;
}

bool GetCameraPOV(uintptr_t pc, FMinimalViewInfo& outPov) {
    if (!Mem::IsValidPtr(pc)) return false;
    uintptr_t camMgr = Mem::Read<uintptr_t>(pc + Offsets::PC_PlayerCameraManager);
    if (!Mem::IsValidPtr(camMgr)) return false;
    outPov.Location = Mem::Read<FVector>(camMgr + Offsets::CamMgr_POV_Location);
    outPov.Rotation = Mem::Read<FRotator>(camMgr + Offsets::CamMgr_POV_Rotation);
    outPov.FOV = Mem::Read<float>(camMgr + Offsets::CamMgr_POV_FOV);
    return outPov.FOV > 1.0f && outPov.FOV < 179.0f;
}

static uintptr_t DecryptArrayPtr(uintptr_t level) {
    if (!Mem::IsValidPtr(level)) return 0;
    uintptr_t slotA = level + Offsets::ULevel_ActorArray_A;
    if (Mem::IsValidPtr(Mem::Read<uintptr_t>(slotA))) return slotA;
    uintptr_t slotB = level + Offsets::ULevel_ActorArray_B;
    if (Mem::IsValidPtr(Mem::Read<uintptr_t>(slotB))) return slotB;

    uintptr_t a = Mem::Read<uintptr_t>(slotB + 0x10);
    uintptr_t b = Mem::Read<uintptr_t>(slotB + 0x18);
    uintptr_t c = Mem::Read<uintptr_t>(slotB + 0x20);
    uintptr_t d = Mem::Read<uintptr_t>(slotB + 0x28);

    if (Mem::IsValidPtr(a)) {
        uint8_t idx[8]{};
        if (!Mem::SafeRead(a + 0x80, idx, sizeof(idx))) return 0;
        uint64_t ptr = 0;
        for (int k = 0; k < 8; ++k) {
            ptr |= static_cast<uint64_t>(Mem::Read<uint8_t>(a + idx[k])) << (k * 8);
        }
        return static_cast<uintptr_t>(ptr);
    }
    if (Mem::IsValidPtr(b)) {
        uint64_t raw = Mem::Read<uint64_t>(b);
        uint64_t dec = 0;
        for (int k = 0; k < 8; ++k) {
            uint8_t byteVal = static_cast<uint8_t>((raw >> (k * 8)) & 0xFF);
            dec |= static_cast<uint64_t>(static_cast<uint8_t>(byteVal - 4)) << (k * 8);
        }
        return static_cast<uintptr_t>(dec);
    }
    if (Mem::IsValidPtr(c)) {
        uint64_t raw = Mem::Read<uint64_t>(c);
        return static_cast<uintptr_t>((raw >> 0x38) | (raw << 8));
    }
    if (Mem::IsValidPtr(d)) {
        uint64_t raw = Mem::Read<uint64_t>(d);
        return static_cast<uintptr_t>(raw ^ 0xCD00CDULL);
    }
    return 0;
}

bool DecryptActorArray(uintptr_t level, std::vector<uintptr_t>& outActors) {
    outActors.clear();
    if (!Mem::IsValidPtr(level)) return false;

    uintptr_t arrPtr = DecryptArrayPtr(level);
    if (!Mem::IsValidPtr(arrPtr)) return false;

    TArrayRaw arr = Mem::Read<TArrayRaw>(arrPtr);
    if (!Mem::IsValidPtr(arr.data) || arr.count <= 0 || arr.count > 15000) return false;

    outActors.resize(static_cast<size_t>(arr.count));
    if (!Mem::SafeRead(arr.data, outActors.data(), static_cast<size_t>(arr.count) * sizeof(uintptr_t))) {
        outActors.clear();
        return false;
    }
    return true;
}

static void ReadFString(uintptr_t fstringAddr, char* out, size_t maxLen) {
    if (!Mem::IsValidPtr(fstringAddr) || !out || maxLen == 0) return;
    out[0] = '\0';
    uintptr_t data = Mem::Read<uintptr_t>(fstringAddr);
    int32_t count = Mem::Read<int32_t>(fstringAddr + 8);
    if (!Mem::IsValidPtr(data) || count <= 1 || count > 64) return;
    uint16_t wide[64]{};
    int32_t n = (count < 64) ? count : 63;
    if (!Mem::SafeRead(data, wide, static_cast<size_t>(n) * sizeof(uint16_t))) return;
    size_t j = 0;
    for (int32_t i = 0; i < n && j + 1 < maxLen; ++i) {
        uint16_t ch = wide[i];
        if (ch == 0) break;
        out[j++] = (ch < 128) ? static_cast<char>(ch) : '?';
    }
    out[j] = '\0';
}

static const char* LookupWeaponName(int32_t id) {
    switch (id) {
        case 101001: return "AKM"; case 101002: return "M16A4"; case 101003: return "SCAR-L";
        case 101004: return "M416"; case 101005: return "Groza"; case 101006: return "AUG";
        case 101007: return "QBZ"; case 101008: return "M762"; case 101009: return "Mk47";
        case 101010: return "G36C"; case 101012: return "HoneyBadger"; case 101100: return "FAMAS";
        case 101101: return "ASM Abakan"; case 101102: return "ACE32";
        case 102001: return "UZI"; case 102002: return "UMP"; case 102003: return "Vector";
        case 102004: return "Thompson"; case 102005: return "Bizon"; case 102007: return "MP5K";
        case 102105: return "P90";
        case 103001: return "Kar98k"; case 103002: return "M24"; case 103003: return "AWM";
        case 103004: return "Win94"; case 103005: return "SKS"; case 103006: return "VSS";
        case 103007: return "Mini14"; case 103008: return "MK14"; case 103009: return "SLR";
        case 103010: return "QBU"; case 103100: return "MK12"; case 103102: return "DSR";
        case 103103: return "M1 Garand";
        case 104001: return "S686"; case 104002: return "S1897";
        case 104003: return "S12K"; case 104004: return "DBS"; case 104101: return "M1014"; case 104102: return "NS2000";
        case 105001: return "M249"; case 105002: return "DP-28"; case 105010: return "MG3";
        case 106001: return "P92"; case 106002: return "P1911"; case 106003: return "R1895";
        case 106004: return "P18C"; case 106005: return "R45"; case 106006: return "Sawed-off";
        case 106007: return "Flare"; case 106008: return "Skorpion"; case 106010: return "Deagle";
        case 106011: return "Dual MP7";
        case 107001: return "Crossbow";
        case 108001: return "Machete"; case 108002: return "Crowbar";
        case 108003: return "Melee"; case 108004: return "Pan"; case 108005: return "Sickle";
        default: return nullptr;
    }
}

static bool FilterAndLabelItem(int32_t id, const Config::ItemEspConfig& ic, char* outLbl, size_t n, uint32_t& col) {
    const char* w = LookupWeaponName(id);
    if (w) {
        int cat = id / 1000;
        bool on = false;
        if (cat == 101) { on = ic.ar; col = 0xFF64B5F6; }
        else if (cat == 103) { on = ic.srDmr; col = 0xFFFF5252; }
        else if (cat == 102) { on = ic.smg; col = 0xFFFFB74D; }
        else if (cat == 104) { on = ic.shotgun; col = 0xFFFF8A65; }
        else if (cat == 105) { on = ic.lmg; col = 0xFFFFD54F; }
        else if (cat == 106) { on = ic.pistol; col = 0xFFBDBDBD; }
        else if (cat == 107) { on = ic.srDmr; col = 0xFFAED581; }
        else if (cat == 108) { on = ic.melee; col = 0xFFB0BEC5; }
        if (!on) return false;
        std::snprintf(outLbl, n, "%s", w);
        return true;
    }
    const char* nm = nullptr;
    bool on = false;
    col = 0xFFE0E0E0;
    switch (id) {
        case 301001: nm = "9mm"; on = ic.ammo9mm; col = 0xFFFFF59D; break;
        case 302001: nm = "7.62mm"; on = ic.ammo762; col = 0xFFFFCC80; break;
        case 303001: nm = "5.56mm"; on = ic.ammo556; col = 0xFFA5D6A7; break;
        case 304001: nm = "12G"; on = ic.ammo12g; col = 0xFFFFAB91; break;
        case 305001: nm = ".45 ACP"; on = ic.ammo45; col = 0xFFCE93D8; break;
        case 306001: nm = "300 Mag"; on = ic.ammo300; col = 0xFFFF5252; break;
        case 307001: nm = "Bolt"; on = ic.ammoBolt; col = 0xFFB0BEC5; break;
        case 203001: nm = "Red Dot"; on = ic.scopeRedDot; col = 0xFF80DEEA; break;
        case 203002: nm = "Holo"; on = ic.scopeHolo; col = 0xFF80DEEA; break;
        case 203003: nm = "2x"; on = ic.scope2x; col = 0xFF4DD0E1; break;
        case 203014: nm = "3x"; on = ic.scope3x; col = 0xFF4DD0E1; break;
        case 203004: nm = "4x"; on = ic.scope4x; col = 0xFF26C6DA; break;
        case 203015: nm = "6x"; on = ic.scope6x; col = 0xFF00BCD4; break;
        case 203005: nm = "8x"; on = ic.scope8x; col = 0xFFFF4081; break;
        case 601001: nm = "Drink"; on = ic.heal; col = 0xFF81C784; break;
        case 601002: nm = "Adren"; on = ic.heal; col = 0xFF66BB6A; break;
        case 601003: nm = "Pills"; on = ic.heal; col = 0xFF81C784; break;
        case 601004: nm = "Bandage"; on = ic.heal; col = 0xFFA5D6A7; break;
        case 601005: nm = "First Aid"; on = ic.heal; col = 0xFF4CAF50; break;
        case 601006: nm = "Med Kit"; on = ic.heal; col = 0xFF00E676; break;
        case 602004: nm = "Grenade"; on = ic.grenade; col = 0xFFFF5252; break;
        case 602002: nm = "Smoke"; on = ic.smoke; col = 0xFFCFD8DC; break;
        case 602001: nm = "Stun"; on = ic.stun; col = 0xFFFFF176; break;
        case 602003: nm = "Molotov"; on = ic.molotov; col = 0xFFFF7043; break;
        case 501006: case 501009: case 501012: case 501015:
            nm = "Bag Lv3"; on = ic.bagLv3; col = 0xFFFFB74D; break;
        case 502003: case 502006:
            nm = "Helmet Lv3"; on = ic.helmetLv3; col = 0xFFFFB74D; break;
        case 503003: case 503006:
            nm = "Vest Lv3"; on = ic.vestLv3; col = 0xFFFFB74D; break;
        default: return false;
    }
    std::snprintf(outLbl, n, "%s", nm);
    return on;
}

// ESTExtraVehicleShapeType (4.7.0 declaration order) -> display name + 27-way toggle category.
struct VehicleShapeInfo {
    const char* name;
    uint8_t category;
};

static const VehicleShapeInfo kVehicleShapeTable[] = {
    { "Vehicle", 2 },            // 0  VST_Unknown
    { "Motorbike", 0 },          // 1  VST_Motorbike
    { "Motorbike SideCart", 0 }, // 2  VST_Motorbike_SideCart
    { "Dacia", 1 },              // 3  VST_Dacia
    { "Mini Bus", 5 },           // 4  VST_MiniBus
    { "Pickup", 4 },             // 5  VST_PickUp
    { "Pickup", 4 },             // 6  VST_PickUp_1
    { "Buggy", 3 },              // 7  VST_Buggy_0
    { "UAZ", 2 },                // 8  VST_UAZ_0
    { "UAZ", 2 },                // 9  VST_UAZ_1
    { "UAZ", 2 },                // 10 VST_UAZ_2
    { "PG117", 7 },              // 11 VST_PG117
    { "Aquarail", 8 },           // 12 VST_Aquarail
    { "UAZ", 2 },                // 13 VST_UAZ_3
    { "Mirado", 6 },             // 14 VST_Mirado
    { "Mirado", 6 },             // 15 VST_Mirado_1
    { "Rony", 9 },               // 16 VST_Rony
    { "Scooter", 10 },           // 17 VST_Scooter
    { "Snow Mobile", 11 },       // 18 VST_SnowMobile
    { "Tuk Tuk", 12 },           // 19 VST_TukTukTuk
    { "Snow Bike", 13 },         // 20 VST_SnowBike
    { "Surf Board", 14 },        // 21 VST_Surfboard
    { "Snow Board", 15 },        // 22 VST_Snowboard
    { "UH60", 23 },              // 23 VST_UH60
    { "Amphibious", 16 },        // 24 VST_Amphibious
    { "Lada Niva", 17 },         // 25 VST_LadaNiva
    { "UAV", 18 },               // 26 VST_UAV
    { "Loot Truck", 4 },         // 27 VST_LootTruck
    { "ATG Motorcycle", 0 },     // 28 VST_ATGMotorCycle
    { "Model Y", 1 },            // 29 VST_ModelY
    { "ATV", 3 },                // 30 VST_ATV
    { "SciFi", 1 },              // 31 VST_SciFi
    { "Lion Dance", 12 },        // 32 VST_LionDance
    { "UAZ PS", 2 },             // 33 VST_UAZ_PS
    { "Mega Drop", 19 },         // 34 VST_MegaDrop
    { "Lamborghini", 20 },       // 35 VST_Lamborghini
    { "Lamborghini", 20 },       // 36 VST_Lamborghini_1
    { "Gold Mirado", 21 },       // 37 VST_GoldMirado
    { "Big Foot", 22 },          // 38 VST_BigFoot
    { "Heavy Dacia", 1 },        // 39 VST_HeavyDacia
    { "Heavy Pickup", 4 },       // 40 VST_HeavyPickup
    { "Heavy Buggy", 3 },        // 41 VST_HeavyBuggy
    { "Heavy UAZ", 2 },          // 42 VST_HeavyUAZ
    { "Heavy UH60", 23 },        // 43 VST_HeavyUH60
    { "Track Vehicle", 22 },     // 44 VST_TrackVehicle
    { "Motorglider", 26 },       // 45 VST_Motorglider
    { "CoupeRB", 24 },           // 46 VST_CoupeRB
    { "Catapult", 25 },          // 47 VST_CatapultMachine
    { "Medium Tank", 22 },       // 48 VST_MediumTank
    { "WingMan", 26 },           // 49 VST_WingMan
    { "Bike", 0 },               // 50 VST_Bike
    { "UTV", 25 },               // 51 VST_UTV
    { "Bike w/ Rack", 0 },       // 52 VST_Bike_WithRack
    { "Light Tank", 22 },        // 53 VST_LightTank
    { "Heavy Tank", 22 },        // 54 VST_HeavyTank
};

static bool FilterAndLabelVehicle(uint8_t vtype, const Config::ItemEspConfig& ic, char* outLbl, size_t n, uint8_t* outCat = nullptr) {
    const VehicleShapeInfo* info = (vtype < sizeof(kVehicleShapeTable) / sizeof(kVehicleShapeTable[0]))
        ? &kVehicleShapeTable[vtype] : nullptr;
    int idx = info ? info->category : 2;
    if (idx < 0 || idx >= 27 || !ic.veh[idx]) return false;
    std::snprintf(outLbl, n, "%s", info ? info->name : "Vehicle");
    if (outCat) *outCat = static_cast<uint8_t>(idx);
    return true;
}

// Vehicle telemetry getters (speed from actor velocity, throttled health/occupant queries)
struct VehicleTelemetryCache {
    uint32_t tick = 0;
    float speedKmh = 0.0f;
    uint8_t occupants = 0;
    int8_t healthState = -1;
};
static std::unordered_map<uintptr_t, VehicleTelemetryCache> g_vehTelemetry;

static float ReadVehicleSpeed(uintptr_t actor) {
    return UE4Names::GetVehicleSpeedMps(actor) * 3.6f;
}

static uint8_t ReadVehicleOccupants(uintptr_t actor) {
    int32_t n = UE4Names::GetVehicleOccupantCount(actor);
    if (n < 0) n = 0;
    if (n > 8) n = 8;
    return static_cast<uint8_t>(n);
}

static int8_t ReadVehicleHealthState(uintptr_t actor) {
    int32_t st = UE4Names::GetVehicleHealthState(actor);
    if (st < 0 || st > 4) return -1;
    return static_cast<int8_t>(st);
}

static void RefreshVehicleTelemetry(WorldObjectSnapshot& obj, uint32_t frameTick) {
    if (!Config::Get().item.vehTelemetry) return;
    if (!UE4Names::IsLiveUObject(obj.actor)) return;
    auto& c = g_vehTelemetry[obj.actor];
    uint32_t nowTick = frameTick ? frameTick : 1u;
    if (c.tick == 0 || (nowTick - c.tick) >= 10u) {
        c.tick = nowTick;
        c.speedKmh = ReadVehicleSpeed(obj.actor);
        c.occupants = ReadVehicleOccupants(obj.actor);
        c.healthState = ReadVehicleHealthState(obj.actor);
    }
    obj.speedKmh = c.speedKmh;
    obj.occupants = c.occupants;
    obj.healthState = c.healthState;
}

enum CachedActorType : uint8_t {
    CA_UNKNOWN = 0, CA_OTHER, CA_PLAYER, CA_VEHICLE, CA_PICKUP, CA_TOMBBOX, CA_AIRDROP, CA_GRENADE
};

static std::unordered_map<uintptr_t, CachedActorType> g_clsTypeCache;

static CachedActorType ClassifyActor(uintptr_t actor) {
    uintptr_t cls = Mem::Read<uintptr_t>(actor + Offsets::UObject_ClassPrivate);
    if (!Mem::IsValidPtr(cls)) return CA_OTHER;
    auto it = g_clsTypeCache.find(cls);
    if (it != g_clsTypeCache.end()) return it->second;

    CachedActorType t = CA_OTHER;
    if (UE4Names::IsActorA(actor, "STExtraPlayerCharacter") || UE4Names::IsActorA(actor, "STExtraBaseCharacter")) {
        t = CA_PLAYER;
    } else if (UE4Names::IsActorA(actor, "STExtraVehicleBase")) {
        t = CA_VEHICLE;
    } else if (UE4Names::IsActorA(actor, "PickUpWrapperActor") || UE4Names::IsActorA(actor, "PickUpListWrapperActor")) {
        t = CA_PICKUP;
    } else if (UE4Names::IsActorA(actor, "PlayerTombBox")) {
        t = CA_TOMBBOX;
    } else if (UE4Names::IsActorA(actor, "AirDrop")) {
        t = CA_AIRDROP;
    } else if (UE4Names::IsActorA(actor, "STExtraGrenadeBase") ||
               UE4Names::IsActorA(actor, "EliteProjectile") ||
               UE4Names::IsActorA(actor, "VNToxicGrenade") ||
               UE4Names::IsActorA(actor, "BounceExplosionProjectileBullet")) {
        t = CA_GRENADE;
    }
    if (g_clsTypeCache.size() > 4096) g_clsTypeCache.clear();
    g_clsTypeCache[cls] = t;
    return t;
}

static std::vector<WorldObjectSnapshot> g_cachedWorldObjs;
static std::unordered_map<uintptr_t, float> g_grenadeFuseMax;
static uintptr_t g_lastLevel = 0;

static double GrenadeNowSec() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

static float GrenadeBlastRadiusCm(int32_t gid) {
    switch (gid) {
        case 602004: return 500.0f; // Frag
        case 602001: return 800.0f; // Stun
        case 602002: return 600.0f; // Smoke
        case 602003: return 300.0f; // Molotov
        default: return 400.0f;
    }
}

static void BuildGrenadeTrajectory(WorldObjectSnapshot& obj, uintptr_t localPawn, float remainingSec) {
    obj.blastRadiusCm = GrenadeBlastRadiusCm(obj.grenadeId);
    float vel[3]{};
    if (!UE4Names::GetActorVelocity(obj.actor, vel)) return;
    obj.velocity = { vel[0], vel[1], vel[2] };
    float vmag = std::sqrt(vel[0] * vel[0] + vel[1] * vel[1] + vel[2] * vel[2]);
    if (vmag < 120.0f) return;
    float groundZ = obj.worldPos.Z;
    float lp[3]{};
    if (localPawn && UE4Names::GetActorWorldPos(localPawn, lp) && lp[2] < groundZ) groundZ = lp[2];
    float tMax = (remainingSec > 0.05f && remainingSec < 30.0f) ? remainingSec : 5.0f;
    float dt = tMax / 22.0f;
    if (dt < 0.03f) dt = 0.03f;
    if (dt > 0.2f) dt = 0.2f;
    FVector p = obj.worldPos;
    FVector v = obj.velocity;
    obj.trajPts[0] = p;
    obj.trajCount = 1;
    obj.landingPos = p;
    obj.landingValid = true;
    for (float t = 0.0f; t < tMax && obj.trajCount < 24; t += dt) {
        v.Z -= Offsets::Grenade_GravityZ * dt;
        p = p + v * dt;
        if (p.Z <= groundZ) {
            p.Z = groundZ;
            obj.trajPts[obj.trajCount++] = p;
            obj.landingPos = p;
            return;
        }
        obj.trajPts[obj.trajCount++] = p;
        obj.landingPos = p;
    }
}

struct ActorTeamCache {
    uint32_t tick = 0;
    int32_t teamId = -1;
    int32_t campId = -1;
    bool sameLocal = false;
};
static std::unordered_map<uintptr_t, ActorTeamCache> g_teamCache;
struct ActorVisCache {
    uint32_t tick = 0;
    bool isVisible = false;
    bool boneVisible[B_COUNT] = {};
};
static std::unordered_map<uintptr_t, ActorVisCache> g_visCache;

struct ActorVelTrack {
    std::chrono::steady_clock::time_point lastTime{};
    FVector lastPos{};
    FVector emaVel{};
    bool hasPrev = false;
};
static std::unordered_map<uintptr_t, ActorVelTrack> g_velTrack;

// Per-target health tracking for hit markers / damage numbers.
struct ActorHitTrack {
    float lastHealth = -1.0f;
    FVector lastPos{};
    uint32_t tick = 0;
    bool deadCounted = false;
};
static std::unordered_map<uintptr_t, ActorHitTrack> g_hitTrack;
static std::vector<DamageEvent> g_damageEvents;
static int32_t g_killCount = 0;
static constexpr uint32_t kHitTrackStaleFrames = 90u;

struct ActorLoadoutCache {
    uint32_t tick = 0;
    uint8_t armorLv = 0;
    uint8_t helmetLv = 0;
    uint8_t bagLv = 0;
    int16_t ammoClip = 0;
    int16_t ammoMax = 0;
    bool isReloading = false;
    bool isADS = false;
};
static std::unordered_map<uintptr_t, ActorLoadoutCache> g_loadoutCache;

// 501xxx = backpack, 502xxx = helmet, 503xxx = vest (same ID families used by FilterAndLabelItem),
// plus the 15xxxxxxxx skinned variants (1501.. bag, 1502.. helmet, 1503.. vest).
static int GearKindFromId(int32_t id) {
    if (id >= 501001 && id <= 501999) return 1;
    if (id >= 502001 && id <= 502999) return 2;
    if (id >= 503001 && id <= 503999) return 3;
    if (id >= 1501001001 && id <= 1501999999) return 1;
    if (id >= 1502001001 && id <= 1502999999) return 2;
    if (id >= 1503001001 && id <= 1503999999) return 3;
    return 0;
}

// Every gear family repeats Lv1..Lv3, so the last two ID digits give the tier (xx3 / xx6 => Lv3).
static uint8_t GearLevelFromId(int32_t id) {
    int32_t tail = id % 100;
    if (tail <= 0) return 0;
    int32_t lv = tail % 3;
    return static_cast<uint8_t>(lv == 0 ? 3 : lv);
}

static void RefreshActorsLoadout(uintptr_t actor, ActorLoadoutCache& lc) {
    lc.armorLv = 0;
    lc.helmetLv = 0;
    lc.bagLv = 0;
    lc.ammoClip = 0;
    lc.ammoMax = 0;
    lc.isReloading = false;
    lc.isADS = false;

    uintptr_t avatar = Mem::Read<uintptr_t>(actor + Offsets::Char_AvatarComp2);
    if (Mem::IsValidPtr(avatar)) {
        uintptr_t slots = Mem::Read<uintptr_t>(avatar + Offsets::AvatarComp2_SlotsData);
        int32_t cnt = Mem::Read<int32_t>(avatar + Offsets::AvatarComp2_SlotsCnt);
        if (Mem::IsValidPtr(slots) && cnt > 0 && cnt <= 64) {
            for (int32_t i = 0; i < cnt; ++i) {
                uintptr_t slot = slots + static_cast<uintptr_t>(i) * Offsets::AvatarComp2_SlotStride;
                int32_t itemId = Mem::Read<int32_t>(slot + 0x0);
                int kind = GearKindFromId(itemId);
                if (kind == 0) continue;
                uint8_t lv = GearLevelFromId(itemId);
                if (lv == 0) continue;
                if (kind == 1) { if (lv > lc.bagLv) lc.bagLv = lv; }
                else if (kind == 2) { if (lv > lc.helmetLv) lc.helmetLv = lv; }
                else if (lv > lc.armorLv) lc.armorLv = lv;
            }
        }
    }

    uintptr_t wMgr = Mem::Read<uintptr_t>(actor + Offsets::Char_WeaponMgr);
    uintptr_t wpn = Mem::IsValidPtr(wMgr) ? Mem::Read<uintptr_t>(wMgr + Offsets::WeaponMgr_CurrWeapon) : 0;
    if (Mem::IsValidPtr(wpn)) {
        int32_t clip = Mem::Read<int32_t>(wpn + 0x1038);
        int32_t maxClip = Mem::Read<int32_t>(wpn + 0x1050);
        if (clip < 0 || clip > 999) clip = 0;
        if (maxClip <= 0 || maxClip > 999) maxClip = 0;
        lc.ammoClip = static_cast<int16_t>(clip);
        lc.ammoMax = static_cast<int16_t>(maxClip);
        uintptr_t shootEnt = Mem::Read<uintptr_t>(wpn + Offsets::Weapon_ShootEntity);
        if (!Mem::IsValidPtr(shootEnt)) shootEnt = Mem::Read<uintptr_t>(wpn + Offsets::Weapon_ShootEntityAlt);
        if (Mem::IsValidPtr(shootEnt)) {
            lc.isReloading = (Mem::Read<uint8_t>(shootEnt + 0xD51) & 1) != 0;
        }
    }
    lc.isADS = ((Mem::Read<uint8_t>(actor + 0x5D4) & 1) != 0) || (Mem::Read<uint8_t>(actor + 0x114C) != 0);
}

static void ComputeOffscreenArrow(const FVector& worldPos, const FMinimalViewInfo& pov,
    float screenW, float screenH, float radiusCfg, FVector2D& outPos, float& outYawDeg)
{
    constexpr float DEG2RAD = 3.14159265358979323846f / 180.0f;
    float dy = worldPos.Y - pov.Location.Y;
    float dx = worldPos.X - pov.Location.X;
    float yaw = std::atan2f(dy, dx) / DEG2RAD - pov.Rotation.Yaw;
    while (yaw > 180.0f) yaw -= 360.0f;
    while (yaw < -180.0f) yaw += 360.0f;
    outYawDeg = yaw;
    float minHalf = (screenW < screenH ? screenW : screenH) * 0.5f - 26.0f;
    float r = radiusCfg;
    if (r > minHalf) r = minHalf;
    if (r < 50.0f) r = 50.0f;
    float rad = (yaw - 90.0f) * DEG2RAD;
    outPos.X = screenW * 0.5f + std::cosf(rad) * r;
    outPos.Y = screenH * 0.5f + std::sinf(rad) * r;
}

static uintptr_t ResolveCircleMgr(uintptr_t world) {
    if (!Mem::IsValidPtr(world)) return 0;
    uintptr_t gsList[2] = {
        Mem::Read<uintptr_t>(world + Offsets::UWorld_GameState),
        Mem::Read<uintptr_t>(world + 0x420)
    };
    for (uintptr_t gs : gsList) {
        if (!Mem::IsValidPtr(gs)) continue;
        uintptr_t mgr = Mem::Read<uintptr_t>(gs + Offsets::GameState_CircleMgrComp);
        if (Mem::IsValidPtr(mgr) && UE4Names::IsActorA(mgr, "CircleMgr")) return mgr;
    }
    return 0;
}

bool GetZoneInfo(uintptr_t world, const FVector& playerPos, ZoneInfo& out) {
    out = ZoneInfo{};
    uintptr_t mgr = ResolveCircleMgr(world);
    if (!mgr) return false;

    out.blueCircle = Mem::Read<FVector>(mgr + Offsets::CircleMgr_BlueCircle);
    out.whiteCircle = Mem::Read<FVector>(mgr + Offsets::CircleMgr_WhiteCircle);
    out.circleIndex = Mem::Read<int32_t>(mgr + Offsets::CircleMgr_CircleIndex);

    auto saneCircle = [](const FVector& c) {
        return std::isfinite(c.X) && std::isfinite(c.Y) && std::isfinite(c.Z)
            && std::fabsf(c.X) < 2.0e6f && std::fabsf(c.Y) < 2.0e6f
            && c.Z >= 1.0f && c.Z < 2.0e6f;
    };
    out.blueValid = saneCircle(out.blueCircle);
    out.whiteValid = saneCircle(out.whiteCircle);
    if (!out.blueValid && !out.whiteValid) return false;

    auto edgeDistM = [&](const FVector& c) {
        float dx = playerPos.X - c.X;
        float dy = playerPos.Y - c.Y;
        return (std::sqrtf(dx * dx + dy * dy) - c.Z) / 100.0f; // + outside, - inside
    };
    if (out.blueValid) out.fromBlueEdgeM = edgeDistM(out.blueCircle);
    if (out.whiteValid) out.fromWhiteEdgeM = edgeDistM(out.whiteCircle);

    // Countdown to next circle phase (CircleMgrComponent::BlueToWhiteLeftTime(false) math).
    if (out.circleIndex >= 0) {
        if ((Mem::Read<uint8_t>(mgr + Offsets::CircleMgr_PhaseStateFlag) & 1u) != 0) {
            int32_t count = Mem::Read<int32_t>(mgr + Offsets::CircleMgr_PhaseCountdown);
            float ratio = Mem::Read<float>(mgr + Offsets::CircleMgr_PhaseRatio);
            float t = (1.0f - ratio) * (float)count;
            if (std::isfinite(t) && t >= 0.0f && t < 7200.0f) out.timeLeftSec = t;
        } else {
            int32_t cfgCount = Mem::Read<int32_t>(mgr + Offsets::CircleMgr_ConfigCount);
            uintptr_t cfgData = Mem::Read<uintptr_t>(mgr + Offsets::CircleMgr_Configs);
            if (cfgCount > 0 && cfgCount < 64 && out.circleIndex < cfgCount && Mem::IsValidPtr(cfgData)) {
                float phaseLeft = Mem::Read<float>(mgr + Offsets::CircleMgr_PhaseLeft);
                float phaseBase = Mem::Read<float>(mgr + Offsets::CircleMgr_PhaseBaseTime);
                float worldTime = Mem::Read<float>(world + Offsets::UWorld_TimeSeconds);
                float extra = Mem::Read<float>(cfgData + (uintptr_t)out.circleIndex * Offsets::CircleMgr_PhaseStride +
                                               Offsets::CircleMgr_PhaseExtraTime);
                float t = phaseLeft - (worldTime - phaseBase) + extra;
                if (std::isfinite(t) && t < 7200.0f) out.timeLeftSec = t > 0.0f ? t : 0.0f;
            }
        }
    }
    out.valid = true;
    return true;
}

bool CollectWorld(
    float screenW, float screenH, uint32_t frameTick,
    std::vector<PlayerSnapshot>& outPlayers,
    std::vector<WorldObjectSnapshot>& outObjects,
    int& outPlayerCount, int& outBotCount,
    FMinimalViewInfo& outPov)
{
    outPlayers.clear();
    outObjects.clear();
    outPlayerCount = 0;
    outBotCount = 0;
    g_damageEvents.clear();

    uintptr_t world = GetGWorld();
    if (!UE4Names::IsLiveUObject(world)) {
        g_cachedWorldObjs.clear();
        return false;
    }
    uintptr_t pc = GetLocalPlayerController(world);
    if (!UE4Names::IsLiveUObject(pc)) {
        g_cachedWorldObjs.clear();
        return false;
    }
    FMinimalViewInfo pov{};
    if (!GetCameraPOV(pc, pov)) return false;
    outPov = pov;

    const auto& cfg = Config::Get();
    uintptr_t localPawn = GetLocalPawn(world);
    if (localPawn && !UE4Names::IsLiveUObject(localPawn)) localPawn = 0;
    int32_t localTeam = localPawn ? Mem::Read<int32_t>(localPawn + Offsets::Char_TeamID) : Mem::Read<int32_t>(pc + Offsets::PC_TeamOrID);
    int32_t localCamp = localPawn ? Mem::Read<int32_t>(localPawn + Offsets::Char_TeamID2) : -1;
    if (localPawn && localTeam <= 0) {
        localTeam = UE4Names::GetCharacterTeamID(localPawn);
        if (localTeam <= 0) localTeam = Mem::Read<int32_t>(pc + Offsets::PC_TeamOrID);
    }
    if (localPawn && localCamp <= 0) {
        localCamp = UE4Names::GetCharacterCampID(localPawn);
    }
    uintptr_t level = Mem::Read<uintptr_t>(world + Offsets::UWorld_PersistentLevel);
    if (level != g_lastLevel) {
        g_clsTypeCache.clear();
        g_cachedWorldObjs.clear();
        g_grenadeFuseMax.clear();
        g_teamCache.clear();
        g_visCache.clear();
        g_velTrack.clear();
        g_vehTelemetry.clear();
        g_loadoutCache.clear();
        g_hitTrack.clear();
        g_damageEvents.clear();
        g_killCount = 0;
        g_lastLevel = level;
    }
    if (g_grenadeFuseMax.size() > 64) g_grenadeFuseMax.clear();
    if (g_teamCache.size() > 256) g_teamCache.clear();
    if (g_visCache.size() > 256) g_visCache.clear();
    if (g_velTrack.size() > 256) g_velTrack.clear();
    if (g_vehTelemetry.size() > 256) g_vehTelemetry.clear();
    if (g_loadoutCache.size() > 256) g_loadoutCache.clear();
    if (g_hitTrack.size() > 512) g_hitTrack.clear();

    bool rescanSlowObjs = ((frameTick & 7u) == 0u);
    bool wantSlowScan = rescanSlowObjs && (cfg.item.drawItem || cfg.item.drawVehicles || cfg.item.drawTombBox || cfg.item.drawAirdrop || cfg.player.grenadeWarning || cfg.player.grenadeTimer);
    if (rescanSlowObjs) g_cachedWorldObjs.clear();

    std::vector<uintptr_t> actors;
    if (!DecryptActorArray(level, actors)) return false;

    const bool btOn = cfg.backtrack.enabled;
    const bool needBones = cfg.player.bone || cfg.aim.enabled || cfg.custom.enabled || cfg.trigger.enabled || btOn;
    const bool needVis = cfg.player.enabled || cfg.trigger.enabled ||
                         (cfg.aim.enabled && cfg.aim.checkVisible) ||
                         (cfg.custom.enabled && cfg.custom.checkVisible) ||
                         (btOn && cfg.backtrack.style == 0);
    float keepDist = cfg.player.espDistance;
    if (btOn && cfg.backtrack.maxRangeM > keepDist) keepDist = cfg.backtrack.maxRangeM;

    for (uintptr_t actor : actors) {
        if (!Mem::IsValidPtr(actor) || actor == localPawn) continue;
        if (Mem::Read<uint16_t>(actor + Offsets::Actor_bHiddenFlags) & 1) continue;
        if (!UE4Names::IsLiveUObject(actor)) continue;

        CachedActorType ctype = ClassifyActor(actor);
        if (ctype == CA_PLAYER) {
            if (Mem::Read<uint8_t>(actor + Offsets::Char_bDead) & 1) {
                auto it = g_hitTrack.find(actor);
                if (it != g_hitTrack.end()) {
                    ActorHitTrack& ht = it->second;
                    // bDead is the only authoritative elimination flag: HP reaching 0 without it
                    // is a knockdown, so the kill is only emitted here.
                    if (!ht.deadCounted && ht.tick != 0 && (frameTick - ht.tick) <= 8u) {
                        DamageEvent ev;
                        ev.actor = actor;
                        ev.worldPos = ht.lastPos;
                        ev.amount = ht.lastHealth > 0.0f ? ht.lastHealth : 0.0f;
                        ev.killed = true;
                        ReadFString(actor + Offsets::Char_PlayerName, ev.name, sizeof(ev.name));
                        if (ev.name[0] == '\0') std::snprintf(ev.name, sizeof(ev.name), "Enemy");
                        g_damageEvents.push_back(ev);
                        g_killCount++;
                    }
                    ht.deadCounted = true;
                    ht.tick = 0;
                }
                continue;
            }
            // Smart self-exclude: authoritative UE4 Pawn ownership checks (never hides nearby enemies)
            if (Mem::Read<uintptr_t>(actor + 0x4E8) == pc) continue;
            if (UE4Names::IsLocallyControlled(actor)) continue;
            if (UE4Names::GetPawnController(actor) == pc) continue;
            float wp[3]{};
            if (!UE4Names::GetActorWorldPos(actor, wp)) continue;
            FVector actorPos = { wp[0], wp[1], wp[2] };
            float distM = pov.Location.DistToMeters(actorPos);

            float hp = Mem::Read<float>(actor + Offsets::Char_Health);
            float hpMax = Mem::Read<float>(actor + Offsets::Char_HealthMax);
            if (hpMax <= 1.0f) hpMax = 100.0f;

            // Check both TeamID (0x990) AND CampID (0x9A8) like PxExtObjc + authoritative IsSameTeamWithLocal for WOW modes
            int32_t team = Mem::Read<int32_t>(actor + Offsets::Char_TeamID);
            int32_t camp = Mem::Read<int32_t>(actor + Offsets::Char_TeamID2);
            auto& tc = g_teamCache[actor];
            if (tc.tick == 0 || (frameTick - tc.tick) >= 32u) {
                tc.tick = frameTick ? frameTick : 1;
                tc.teamId = (team > 0) ? team : UE4Names::GetCharacterTeamID(actor);
                tc.campId = (camp > 0) ? camp : UE4Names::GetCharacterCampID(actor);
                tc.sameLocal = UE4Names::IsSameTeamWithLocal(actor, localPawn);
            }
            if (team <= 0) team = tc.teamId;
            if (camp <= 0) camp = tc.campId;
            bool isTeammate = tc.sameLocal ||
                              (localTeam > 0 && team > 0 && team == localTeam) ||
                              (localCamp > 0 && camp > 0 && camp == localCamp);
            if (isTeammate && !cfg.player.showTeammates) continue;

            PlayerSnapshot snap;
            snap.actor = actor;
            snap.teamId = team;
            snap.isTeammate = isTeammate;
            snap.health = hp;
            snap.healthMax = hpMax;
            snap.isKnocked = (hp <= 0.0f);
            snap.isBot = (Mem::Read<uint8_t>(actor + Offsets::Char_bIsBot_0) != 0) ||
                         (Mem::Read<uint8_t>(actor + Offsets::Char_bIsBot_1) != 0) ||
                         (Mem::Read<uint8_t>(actor + Offsets::Char_bIsBot_2) != 0);

            // Hit feedback: track per-target health and emit a DamageEvent on a drop
            if (!isTeammate) {
                auto& ht = g_hitTrack[actor];
                FVector hitPos = { actorPos.X, actorPos.Y, actorPos.Z + 62.0f };
                if (ht.tick != 0 && ht.lastHealth >= 0.0f) {
                    float dmg = ht.lastHealth - hp;
                    if ((frameTick - ht.tick) <= 8u && dmg > 0.5f) {
                        DamageEvent ev;
                        ev.actor = actor;
                        ev.worldPos = hitPos;
                        ev.amount = dmg;
                        ev.remain = hp > 0.0f ? hp : 0.0f;
                        // HP hitting 0 with bDead still clear is a knockdown, not a kill.
                        ev.knocked = (hp <= 0.0f);
                        ReadFString(actor + Offsets::Char_PlayerName, ev.name, sizeof(ev.name));
                        if (ev.name[0] == '\0') std::snprintf(ev.name, sizeof(ev.name), "Enemy");
                        g_damageEvents.push_back(ev);
                    }
                } else {
                    ht.deadCounted = false;
                }
                if (hp > 0.0f) ht.deadCounted = false;
                ht.lastHealth = hp;
                ht.lastPos = hitPos;
                ht.tick = frameTick ? frameTick : 1;
            }
            if (cfg.player.skipBot && snap.isBot && !btOn) continue;

            snap.worldPos = actorPos;
            snap.distanceMeters = distM;
            if (snap.distanceMeters > keepDist) continue;

            if (snap.isBot) { if (!isTeammate) outBotCount++; std::snprintf(snap.name, sizeof(snap.name), "Bot"); }
            else {
                if (!isTeammate) outPlayerCount++;
                ReadFString(actor + Offsets::Char_PlayerName, snap.name, sizeof(snap.name));
                if (snap.name[0] == '\0') std::snprintf(snap.name, sizeof(snap.name), isTeammate ? "Teammate" : "Player");
            }

            if (cfg.player.weapon) {
                uintptr_t wMgr = Mem::Read<uintptr_t>(actor + Offsets::Char_WeaponMgr);
                uintptr_t cw = Mem::IsValidPtr(wMgr) ? Mem::Read<uintptr_t>(wMgr + Offsets::WeaponMgr_CurrWeapon) : 0;
                int32_t wid = cw ? UE4Names::GetWeaponID(cw) : 0;
                if (const char* wn = LookupWeaponName(wid)) std::snprintf(snap.weaponName, sizeof(snap.weaponName), "%s", wn);
            }

            if (cfg.player.armorLv || cfg.player.ammo || cfg.player.reload || cfg.player.ads) {
                auto& lc = g_loadoutCache[actor];
                uint32_t stagger = static_cast<uint32_t>((actor >> 7) & 15u);
                if (lc.tick == 0 || (frameTick - lc.tick) >= (30u + stagger)) {
                    lc.tick = frameTick ? frameTick : 1;
                    RefreshActorsLoadout(actor, lc);
                }
                snap.armorLv = lc.armorLv;
                snap.helmetLv = lc.helmetLv;
                snap.bagLv = lc.bagLv;
                snap.ammoClip = lc.ammoClip;
                snap.ammoMax = lc.ammoMax;
                snap.isReloading = lc.isReloading;
                snap.isADS = lc.isADS;
            }

            FVector rawVel{};
            uintptr_t movComp = Mem::Read<uintptr_t>(actor + Offsets::Char_MovementComp);
            if (Mem::IsValidPtr(movComp)) rawVel = Mem::Read<FVector>(movComp + Offsets::CharMove_Velocity);
            float vMagSq = rawVel.X * rawVel.X + rawVel.Y * rawVel.Y + rawVel.Z * rawVel.Z;
            if (vMagSq < 1.0f) {
                float gv[3]{};
                if (UE4Names::GetActorVelocity(actor, gv)) {
                    rawVel = { gv[0], gv[1], gv[2] };
                    vMagSq = rawVel.X * rawVel.X + rawVel.Y * rawVel.Y + rawVel.Z * rawVel.Z;
                }
            }
            if (vMagSq < 1.0f) {
                uintptr_t veh = UE4Names::GetCurrentVehicle(actor);
                if (veh) {
                    float vv[3]{};
                    if (UE4Names::GetActorVelocity(veh, vv)) {
                        rawVel = { vv[0], vv[1], vv[2] };
                        vMagSq = rawVel.X * rawVel.X + rawVel.Y * rawVel.Y + rawVel.Z * rawVel.Z;
                    }
                }
            }
            // Real wall-clock dt position-derivative velocity fallback (accurate at 30/60/90/120 FPS)
            auto& vt = g_velTrack[actor];
            auto nowTp = std::chrono::steady_clock::now();
            if (vt.hasPrev) {
                float dt = std::chrono::duration<float>(nowTp - vt.lastTime).count();
                if (dt >= 0.005f && dt <= 0.35f) {
                    FVector inst{
                        (actorPos.X - vt.lastPos.X) / dt,
                        (actorPos.Y - vt.lastPos.Y) / dt,
                        (actorPos.Z - vt.lastPos.Z) / dt
                    };
                    float instMag = std::sqrtf(inst.X * inst.X + inst.Y * inst.Y + inst.Z * inst.Z);
                    if (instMag < 6000.0f) { // reject teleports (> 60 m/s)
                        vt.emaVel.X = vt.emaVel.X * 0.60f + inst.X * 0.40f;
                        vt.emaVel.Y = vt.emaVel.Y * 0.60f + inst.Y * 0.40f;
                        vt.emaVel.Z = vt.emaVel.Z * 0.60f + inst.Z * 0.40f;
                    }
                } else if (dt > 0.35f) {
                    vt.emaVel = {};
                }
            }
            vt.lastPos = actorPos;
            vt.lastTime = nowTp;
            vt.hasPrev = true;

            if (vMagSq >= 1.0f && vMagSq < 36000000.0f) {
                // Trust live UE4 engine velocity (avoids stale EMA lag during strafes/direction changes)
                snap.velocity = rawVel;
            } else {
                snap.velocity = vt.emaVel;
            }

            bool actorOk = WorldToScreen(snap.worldPos, pov, screenW, screenH, snap.screenFeet);
            bool hasMesh = Mem::IsValidPtr(Mem::Read<uintptr_t>(actor + Offsets::Character_Mesh));
            FVector headWorld = { snap.worldPos.X, snap.worldPos.Y, snap.worldPos.Z + 80.0f };
            float headVec[3]{};
            if (hasMesh && UE4Names::GetBoneWorldPos(actor, "Head", headVec)) {
                FVector cand = { headVec[0], headVec[1], headVec[2] };
                // Reject stale/uninitialized LOD-culled far bones (> 3.5m from actor root)
                if (cand.DistToMeters(snap.worldPos) < 3.5f) {
                    headWorld = cand;
                }
            }
            bool headOk = WorldToScreen(headWorld, pov, screenW, screenH, snap.screenHead);
            bool inBounds = headOk && actorOk &&
                snap.screenHead.X >= -40.0f && snap.screenHead.X <= screenW + 40.0f &&
                snap.screenHead.Y >= -40.0f && snap.screenHead.Y <= screenH + 40.0f;
            snap.onScreen = inBounds;

            if (needBones && hasMesh && snap.onScreen && snap.distanceMeters <= cfg.player.espDistance) {
                int validCnt = 0;
                // Reuse already-fetched Head bone instead of calling GetBonePos("Head") twice
                if (headOk) {
                    snap.bones[B_HEAD] = headWorld;
                    snap.screenBones[B_HEAD] = snap.screenHead;
                    snap.bonesScreenOk[B_HEAD] = true;
                    validCnt = 1;
                }
                for (int b = 1; b < B_COUNT; ++b) {
                    if (!cfg.player.bone && b > B_PELVIS) break;
                    float vec[3]{};
                    if (UE4Names::GetBoneWorldPos(actor, kBoneNames[b], vec)) {
                        FVector bpos = { vec[0], vec[1], vec[2] };
                        if (bpos.DistToMeters(snap.worldPos) < 3.5f) {
                            snap.bones[b] = bpos;
                            snap.bonesScreenOk[b] = WorldToScreen(snap.bones[b], pov, screenW, screenH, snap.screenBones[b]);
                            validCnt++;
                        }
                    }
                }
                snap.bonesValid = (validCnt >= 3);
            }
            if (!snap.bonesValid) {
                snap.bones[B_HEAD] = headWorld;
                snap.bones[B_NECK] = { snap.worldPos.X, snap.worldPos.Y, snap.worldPos.Z + 56.0f };
                snap.bones[B_CHEST] = { snap.worldPos.X, snap.worldPos.Y, snap.worldPos.Z + 38.0f };
                snap.bones[B_PELVIS] = { snap.worldPos.X, snap.worldPos.Y, snap.worldPos.Z + 20.0f };
                snap.bonesScreenOk[B_HEAD] = WorldToScreen(snap.bones[B_HEAD], pov, screenW, screenH, snap.screenBones[B_HEAD]);
                snap.bonesScreenOk[B_NECK] = WorldToScreen(snap.bones[B_NECK], pov, screenW, screenH, snap.screenBones[B_NECK]);
                snap.bonesScreenOk[B_CHEST] = WorldToScreen(snap.bones[B_CHEST], pov, screenW, screenH, snap.screenBones[B_CHEST]);
                snap.bonesScreenOk[B_PELVIS] = WorldToScreen(snap.bones[B_PELVIS], pov, screenW, screenH, snap.screenBones[B_PELVIS]);
            }

            if (needVis && snap.onScreen && snap.distanceMeters <= keepDist) {
                // Keep exact per-bone LineTraceSingle visibility, refreshed staggered per actor.
                auto& vc = g_visCache[actor];
                uint32_t stagger = static_cast<uint32_t>((actor >> 6) & 3u);
                bool refreshVis = (vc.tick == 0) || (((frameTick + stagger) & 3u) == 0u);
                if (refreshVis) {
                    vc.tick = frameTick ? frameTick : 1;
                    float start[3] = { pov.Location.X, pov.Location.Y, pov.Location.Z };
                    bool anyBoneVis = false;
                    bool usedTrace = false;
                    int boneLimit = snap.bonesValid ? B_COUNT : 4;
                    for (int b = 0; b < boneLimit; ++b) {
                        if (!snap.bonesScreenOk[b]) { vc.boneVisible[b] = false; continue; }
                        float end[3] = { snap.bones[b].X, snap.bones[b].Y, snap.bones[b].Z };
                        bool bv = UE4Names::IsPointVisible(world, localPawn, actor, start, end);
                        vc.boneVisible[b] = bv;
                        if (bv) anyBoneVis = true;
                        usedTrace = true;
                    }
                    if (usedTrace) {
                        vc.isVisible = anyBoneVis;
                        // At long range (>160m), physics collision meshes for distant cover can be culled;
                        // gate with controller LineOfSightTo so enemies behind distant terrain/buildings stay occluded.
                        if (vc.isVisible && snap.distanceMeters > 160.0f && !UE4Names::LineOfSightTo(pc, actor)) {
                            vc.isVisible = false;
                            for (int b = 0; b < B_COUNT; ++b) vc.boneVisible[b] = false;
                        }
                    } else {
                        vc.isVisible = UE4Names::LineOfSightTo(pc, actor);
                        for (int b = 0; b < B_COUNT; ++b) vc.boneVisible[b] = vc.isVisible;
                    }
                }
                snap.isVisible = vc.isVisible;
                for (int b = 0; b < B_COUNT; ++b) snap.boneVisible[b] = vc.boneVisible[b];
            } else {
                snap.isVisible = false;
                for (int b = 0; b < B_COUNT; ++b) snap.boneVisible[b] = false;
            }

            if (cfg.player.arrow360 && !snap.onScreen && !snap.isTeammate) {
                ComputeOffscreenArrow(snap.worldPos, pov, screenW, screenH, cfg.player.arrowRadius, snap.arrowPos, snap.arrowYaw);
                if (std::fabsf(snap.arrowYaw) > 40.0f) {
                    snap.offscreenArrow = true;
                }
            }
            outPlayers.push_back(snap);
        } else if (wantSlowScan && ctype != CA_OTHER) {
            WorldObjectSnapshot obj;
            obj.actor = actor;
            float wp[3]{};
            if (!UE4Names::GetActorWorldPos(actor, wp)) continue;
            obj.worldPos = { wp[0], wp[1], wp[2] };
            obj.distanceMeters = pov.Location.DistToMeters(obj.worldPos);

            if (ctype == CA_VEHICLE && cfg.item.drawVehicles && obj.distanceMeters <= cfg.item.vehicleDistance) {
                if (!Mem::IsValidPtr(Mem::Read<uintptr_t>(actor + Offsets::Vehicle_SubComp))) continue;
                uint8_t vt = Mem::Read<uint8_t>(actor + Offsets::Vehicle_Type);
                if (!FilterAndLabelVehicle(vt, cfg.item, obj.label, sizeof(obj.label), &obj.vehCategory)) continue;
                obj.kind = OBJ_VEHICLE; obj.colorHex = 0xFF4FC3F7;
                RefreshVehicleTelemetry(obj, frameTick);
                g_cachedWorldObjs.push_back(obj);
            } else if (ctype == CA_PICKUP && cfg.item.drawItem && obj.distanceMeters <= cfg.item.itemDistance) {
                int32_t id = Mem::Read<int32_t>(actor + Offsets::PickUp_ItemID);
                if (id <= 0) id = Mem::Read<int32_t>(actor + Offsets::PickUp_ItemIDAlt);
                if (!FilterAndLabelItem(id, cfg.item, obj.label, sizeof(obj.label), obj.colorHex)) continue;
                obj.kind = OBJ_ITEM; obj.itemOrVehId = id;
                g_cachedWorldObjs.push_back(obj);
            } else if (ctype == CA_TOMBBOX) {
                uint8_t bt = Mem::Read<uint8_t>(actor + Offsets::TombBox_Type);
                bool isDrop = (bt == 1);
                if (isDrop && cfg.item.drawAirdrop && obj.distanceMeters <= 300.0f) {
                    std::snprintf(obj.label, sizeof(obj.label), "Airdrop");
                    obj.kind = OBJ_AIRDROP; obj.colorHex = 0xFFFF7043;
                    g_cachedWorldObjs.push_back(obj);
                } else if (!isDrop && cfg.item.drawTombBox && obj.distanceMeters <= cfg.item.itemDistance) {
                    const char* boxKind = bt == 7 ? "LootBox" : (bt == 2 ? "Treasure" : "TombBox");
                    std::snprintf(obj.label, sizeof(obj.label), "%s", boxKind);
                    obj.kind = OBJ_TOMBBOX; obj.colorHex = 0xFFFFD54F;
                    g_cachedWorldObjs.push_back(obj);
                }
            } else if (ctype == CA_AIRDROP && cfg.item.drawAirdrop && obj.distanceMeters <= 300.0f) {
                if (cfg.zone.airdropState && UE4Names::IsActorA(actor, "AirDropBoxActor")) {
                    bool isSuper = (Mem::Read<uint8_t>(actor + Offsets::AirDrop_bIsSuperAirdrop) & 1u) != 0;
                    bool smoke = (Mem::Read<uint8_t>(actor + Offsets::AirDrop_bIsShowingSmoke) & 1u) != 0;
                    bool landed = (Mem::Read<uint8_t>(actor + Offsets::AirDrop_bIsHitTheGround) & 1u) != 0;
                    std::snprintf(obj.label, sizeof(obj.label), "%s %s",
                        isSuper ? "SuperDrop" : "Airdrop",
                        landed ? (smoke ? "Smoke" : "Landed") : "Falling");
                } else {
                    std::snprintf(obj.label, sizeof(obj.label), "Airdrop");
                }
                obj.kind = OBJ_AIRDROP; obj.colorHex = 0xFFFF7043;
                g_cachedWorldObjs.push_back(obj);
            } else if (ctype == CA_GRENADE && (cfg.player.grenadeWarning || cfg.player.grenadeTimer) && obj.distanceMeters <= 50.0f) {
                int32_t gid = Mem::Read<int32_t>(actor + Offsets::Grenade_ItemID);
                std::snprintf(obj.label, sizeof(obj.label), "%s", gid == 602002 ? "Smoke" : (gid == 602001 ? "Stun" : (gid == 602003 ? "Molotov" : "Boom!")));
                obj.kind = OBJ_GRENADE; obj.colorHex = 0xFFFF3B30;
                obj.grenadeId = gid;
                if (cfg.player.grenadeTimer) {
                    obj.sampleTimeSec = GrenadeNowSec();
                    float remain = UE4Names::GetGrenadeRemainingTime(actor);
                    if (remain > 0.0f) {
                        float& mx = g_grenadeFuseMax[actor];
                        if (remain > mx) mx = remain;
                        obj.fuseRemain = remain;
                        obj.fuseTotal = mx;
                    }
                    BuildGrenadeTrajectory(obj, localPawn, remain);
                }
                g_cachedWorldObjs.push_back(obj);
            }
        }
    }

    for (auto it = g_hitTrack.begin(); it != g_hitTrack.end(); ) {
        if ((frameTick - it->second.tick) > kHitTrackStaleFrames) it = g_hitTrack.erase(it);
        else ++it;
    }

    for (auto obj : g_cachedWorldObjs) {
        obj.distanceMeters = pov.Location.DistToMeters(obj.worldPos);
        if (obj.kind == OBJ_VEHICLE) RefreshVehicleTelemetry(obj, frameTick);
        obj.onScreen = WorldToScreen(obj.worldPos, pov, screenW, screenH, obj.screenPos);
        if (obj.onScreen) {
            outObjects.push_back(obj);
            continue;
        }
        if (cfg.item.itemArrows &&
            (obj.kind == OBJ_AIRDROP || obj.kind == OBJ_TOMBBOX || obj.kind == OBJ_VEHICLE)) {
            ComputeOffscreenArrow(obj.worldPos, pov, screenW, screenH, cfg.player.arrowRadius, obj.arrowPos, obj.arrowYaw);
            if (std::fabsf(obj.arrowYaw) > 40.0f) {
                obj.offscreenArrow = true;
                outObjects.push_back(obj);
            }
        }
    }
    return true;
}

const std::vector<DamageEvent>& GetDamageEvents() { return g_damageEvents; }
int32_t GetKillCount() { return g_killCount; }

} // namespace UE4