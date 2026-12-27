#include "ue4_world.h"
#include "ue4_names.h"
#include "config.h"
#include <cstring>

namespace UE4 {

static uintptr_t g_gameBase = 0;
static int32_t g_worldProxyIdx = -1;

uintptr_t GetGameBase() {
    if (!g_gameBase) {
        g_gameBase = Mem::GetImageBase("ShadowTrackerExtra");
    }
    return g_gameBase;
}

static uintptr_t ResolveWorldFromProxy(uintptr_t obj) {
    if (!Mem::IsValidPtr(obj)) return 0;
    uintptr_t proxy = Mem::Read<uintptr_t>(obj + 0x810);
    if (!Mem::IsValidPtr(proxy)) return 0;
    uintptr_t world = Mem::Read<uintptr_t>(proxy + Offsets::UWorldProxy_World);
    return Mem::IsValidPtr(world) ? world : 0;
}

uintptr_t GetGWorld() {
    uintptr_t base = GetGameBase();
    if (!base) return 0;

    uintptr_t objArrayPtr = Mem::Read<uintptr_t>(base + Offsets::GUObjectArray);
    if (!Mem::IsValidPtr(objArrayPtr)) return 0;

    uintptr_t objects = Mem::Read<uintptr_t>(objArrayPtr + 0x10);
    int32_t count = Mem::Read<int32_t>(objArrayPtr + 0x1C);
    if (!Mem::IsValidPtr(objects) || count <= 0 || count > 2000000) return 0;

    if (g_worldProxyIdx >= 0 && g_worldProxyIdx < count) {
        uintptr_t cachedObj = Mem::Read<uintptr_t>(objects + static_cast<uintptr_t>(g_worldProxyIdx) * 0x18);
        uintptr_t w = ResolveWorldFromProxy(cachedObj);
        if (w && Mem::IsValidPtr(Mem::Read<uintptr_t>(w + Offsets::UWorld_PersistentLevel))) {
            return w;
        }
        g_worldProxyIdx = -1;
    }

    for (int32_t i = 0; i < count; ++i) {
        uintptr_t obj = Mem::Read<uintptr_t>(objects + static_cast<uintptr_t>(i) * 0x18);
        uintptr_t w = ResolveWorldFromProxy(obj);
        if (w && Mem::IsValidPtr(Mem::Read<uintptr_t>(w + Offsets::UWorld_PersistentLevel))) {
            g_worldProxyIdx = i;
            return w;
        }
    }
    return 0;
}

uintptr_t GetLocalPlayerController(uintptr_t world) {
    if (!Mem::IsValidPtr(world)) return 0;
    uintptr_t netDriver = Mem::Read<uintptr_t>(world + Offsets::UWorld_NetDriver);
    if (!Mem::IsValidPtr(netDriver)) return 0;
    uintptr_t conn = Mem::Read<uintptr_t>(netDriver + Offsets::UNetDriver_ServerConnection);
    if (!Mem::IsValidPtr(conn)) return 0;
    uintptr_t pc = Mem::Read<uintptr_t>(conn + Offsets::UNetConnection_PlayerController);
    return Mem::IsValidPtr(pc) ? pc : 0;
}

uintptr_t GetLocalPawn(uintptr_t world) {
    uintptr_t pc = GetLocalPlayerController(world);
    if (!pc) return 0;
    // AController::AcknowledgedPawn / Pawn (fallback via PC + 0x518 or Actor array team/root match)
    uintptr_t pawn = Mem::Read<uintptr_t>(pc + 0x518);
    if (Mem::IsValidPtr(pawn) && Mem::IsValidPtr(Mem::Read<uintptr_t>(pawn + Offsets::Actor_RootComponent))) {
        return pawn;
    }
    return 0;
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

static uintptr_t DecryptArrayPtr(uintptr_t encObj) {
    if (!Mem::IsValidPtr(encObj)) return 0;
    uintptr_t a = Mem::Read<uintptr_t>(encObj + 0x10);
    uintptr_t b = Mem::Read<uintptr_t>(encObj + 0x18);

    if (Mem::IsValidPtr(a)) {
        uint8_t idx[8]{};
        if (!Mem::SafeRead(a + 0x80, idx, sizeof(idx))) return 0;
        uint64_t ptr = 0;
        for (int k = 0; k < 8; ++k) {
            uint8_t byteVal = Mem::Read<uint8_t>(a + idx[k]);
            ptr |= static_cast<uint64_t>(byteVal) << (k * 8);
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
    return 0;
}

bool DecryptActorArray(uintptr_t level, std::vector<uintptr_t>& outActors) {
    outActors.clear();
    if (!Mem::IsValidPtr(level)) return false;

    uintptr_t arrPtr = DecryptArrayPtr(level + Offsets::ULevel_ActorArray_A);
    if (!Mem::IsValidPtr(arrPtr)) {
        arrPtr = DecryptArrayPtr(level + Offsets::ULevel_ActorArray_B);
    }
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

bool CollectPlayers(float screenW, float screenH, std::vector<PlayerSnapshot>& outPlayers, int& outEnemyCount) {
    outPlayers.clear();
    outEnemyCount = 0;

    uintptr_t world = GetGWorld();
    if (!world) return false;
    uintptr_t pc = GetLocalPlayerController(world);
    if (!pc) return false;
    FMinimalViewInfo pov{};
    if (!GetCameraPOV(pc, pov)) return false;

    uintptr_t localPawn = GetLocalPawn(world);
    int32_t localTeam = localPawn ? Mem::Read<int32_t>(localPawn + Offsets::Char_TeamID) : -1;

    uintptr_t level = Mem::Read<uintptr_t>(world + Offsets::UWorld_PersistentLevel);
    std::vector<uintptr_t> actors;
    if (!DecryptActorArray(level, actors)) return false;

    for (uintptr_t actor : actors) {
        if (!Mem::IsValidPtr(actor) || actor == localPawn) continue;
        if (Mem::Read<uint16_t>(actor + Offsets::Actor_bHiddenFlags) & 1) continue;
        if (Mem::Read<uint8_t>(actor + Offsets::Char_bDead) & 1) continue;

        uintptr_t root = Mem::Read<uintptr_t>(actor + Offsets::Actor_RootComponent);
        uintptr_t mesh = Mem::Read<uintptr_t>(actor + Offsets::Character_Mesh);
        if (!Mem::IsValidPtr(root) || !Mem::IsValidPtr(mesh)) continue;

        float hp = Mem::Read<float>(actor + Offsets::Char_Health);
        float hpMax = Mem::Read<float>(actor + Offsets::Char_HealthMax);
        if (hpMax <= 1.0f || hpMax > 500.0f) continue;

        int32_t team = Mem::Read<int32_t>(actor + Offsets::Char_TeamID);
        if (localTeam > 0 && team == localTeam) continue;

        PlayerSnapshot snap;
        snap.actor = actor;
        snap.teamId = team;
        snap.health = hp;
        snap.healthMax = hpMax;
        snap.isKnocked = (hp <= 0.0f);
        snap.isBot = (Mem::Read<uint8_t>(actor + Offsets::Char_bIsBot_0) != 0) ||
                     (Mem::Read<uint8_t>(actor + Offsets::Char_bIsBot_1) != 0) ||
                     (Mem::Read<uint8_t>(actor + Offsets::Char_bIsBot_2) != 0);

        if (snap.isBot) {
            std::snprintf(snap.name, sizeof(snap.name), "Bot");
        } else {
            ReadFString(actor + Offsets::Char_PlayerName, snap.name, sizeof(snap.name));
            if (snap.name[0] == '\0') std::snprintf(snap.name, sizeof(snap.name), "Player");
        }

        uintptr_t movComp = Mem::Read<uintptr_t>(actor + Offsets::Char_MovementComp);
        if (Mem::IsValidPtr(movComp)) {
            snap.velocity = Mem::Read<FVector>(movComp + Offsets::CharMove_Velocity);
        }

        snap.worldPos = Mem::Read<FVector>(root + 0x1C0);
        snap.headPos = snap.worldPos;
        snap.headPos.Z += 72.0f;
        snap.neckPos = snap.worldPos;
        snap.neckPos.Z += 56.0f;
        snap.pelvisPos = snap.worldPos;
        snap.pelvisPos.Z += 36.0f;
        snap.distanceMeters = pov.Location.DistToMeters(snap.worldPos);

        bool s1 = WorldToScreen(snap.worldPos, pov, screenW, screenH, snap.screenFeet);
        bool s2 = WorldToScreen(snap.headPos, pov, screenW, screenH, snap.screenHead);
        WorldToScreen(snap.neckPos, pov, screenW, screenH, snap.screenNeck);
        WorldToScreen(snap.pelvisPos, pov, screenW, screenH, snap.screenPelvis);
        snap.onScreen = s1 && s2;
        snap.bonesValid = snap.onScreen;

        outEnemyCount++;
        outPlayers.push_back(snap);
    }
    return true;
}

} // namespace UE4
