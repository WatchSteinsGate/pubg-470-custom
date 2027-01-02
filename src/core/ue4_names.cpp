#include "ue4_names.h"
#include "ue4_world.h"
#include "safe_mem.h"
#include "config.h"
#include "../antiban/hook_log.h"
#include "../../offsets.h"
#include <unordered_map>
#include <unordered_set>
#include <atomic>
#include <cstring>
#include <cmath>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach/vm_region.h>

namespace UE4Names {

static uintptr_t g_gnames = 0;
static bool g_warmedUp = false;
static std::unordered_map<std::string, uintptr_t> g_funcCache;
static std::unordered_map<uintptr_t, std::string> g_classChainCache;
static std::unordered_map<std::string, uint64_t> g_fnameCache;
static uintptr_t g_uFunctionVtable = 0;

// Verifies via GUObjectArray that obj is still the active object at InternalIndex and not PendingKill/Unreachable.
bool IsLiveUObject(uintptr_t obj) {
    if (!Mem::IsValidPtr(obj)) return false;
    int32_t idx = Mem::Read<int32_t>(obj + 0xC);
    if (idx < 0) return false;
    uintptr_t base = UE4::GetGameBase();
    if (!base) return false;
    uintptr_t objArrayPtr = base + Offsets::GUObjectArray;
    uintptr_t objects = Mem::Read<uintptr_t>(objArrayPtr + 0x10);
    int32_t count = Mem::Read<int32_t>(objArrayPtr + 0x1C);
    if (!Mem::IsValidPtr(objects) || count <= 0 || count > 2000000 || idx >= count) return false;
    uintptr_t item = objects + static_cast<uintptr_t>(idx) * 0x18;
    if (Mem::Read<uintptr_t>(item) != obj) return false;
    uint32_t itemFlags = Mem::Read<uint32_t>(item + 0x8);
    if ((itemFlags & 0x38000000u) != 0) return false;
    return Mem::IsValidPtr(Mem::Read<uintptr_t>(obj + Offsets::UObject_ClassPrivate)) &&
           Mem::IsValidPtr(Mem::Read<uintptr_t>(obj));
}

// All UFunction instances share the UFunction class vtable. If a cached UFunction was
// freed/reused (map change, package unload) its first word no longer matches, so skip it.
bool IsLiveUFunction(uintptr_t fn) {
    if (!IsLiveUObject(fn)) return false;
    uintptr_t vt = Mem::Read<uintptr_t>(fn);
    if (g_uFunctionVtable == 0) {
        // Only lock the UFunction class vtable from an object that really is a UFunction
        // (a stale pointer to freed memory must not poison it for the rest of the session).
        uintptr_t cls = Mem::Read<uintptr_t>(fn + Offsets::UObject_ClassPrivate);
        if (!Mem::IsValidPtr(cls) || GetObjectName(cls) != "Function") return false;
        g_uFunctionVtable = vt;
        return true;
    }
    return vt == g_uFunctionVtable;
}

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

// Tier 1 - anti-cheat alarms / verification helpers that the game only calls once it has
// already flagged an anomaly (or server-triggered evidence requests). Blocking these never
// touches normal gameplay or the per-match telemetry the server expects.
static const char* const kBlockedSafeSubstrings[] = {
    "ShootVertifyFailAlarm",
    "ReportPeerVisualFieldActorList",
    "ReportAntiCheatInfo",
    "ServerReportExceptionData",
    "ServerReportOpPanelExceptionData",
    "ServerReportAudioDebugData",
    "ServerReportNetCullDeviceGrade",
    "ServerReportVehicleDrag",
    "ReportTeammateClientLocationError",
    "ReportJumpFailureReason",
    "ReportActorAndPlayerStateLocError",
    "ReportNetContinuousSaturate",
    "ReportPVSException",
    "ReportWatchGamePlayerInfoButtonClick",
    "ServerReportWatchGamePlayerInfoButtonClick",
    "ReportAvatarException",
    "ReportAvatarInfo",
    "ReportAntiCheatDetailData",
    "ReportAudioDebugData",
    "ReportOpPanelExceptionData",
    "ReportExceptionOnVehicle",
    "ServerVerifyViewTarget",
    "ServerCheckClientFlyingHeightLastDuration",
    "ClientUploadFuzzyObjectVerifyFail",
    "ClientCheckCameraModeException",
    "ClientCheckShootDirException1",
    "ClientCheckShootDirException2",
    "VerifyClientLaserTraceData",
};

// Tier 2 - per-match flow records (match start/end, position/attack/aim/hurt/... flows).
// The server expects these every match, so a client that never sends them is itself a
// signal; gated OFF by default (enable only for targeted testing).
static const char* const kBlockedFlowRecordSubstrings[] = {
    "ReportPlayerKillFlow",
    "ReportVerifyInfoFlow",
    "ReportSecAttackFlow",
    "ReportPlayerPositionFlow",
    "ReportJumpFlow",
    "ReportHurtFlow",
    "ReportMrpcsFlow",
    "ReportAttackFlow",
    "ReportCircleFlow",
    "ReportGameEndFlow",
    "ReportGameStartFlow",
    "ReportVehicleMoveFlow",
    "ReportRevivalFlow",
    "ReportAimFlow",
    "ReportDSCircleFlow",
    "ReportDSPlayerDieCircleFlow",
    "ReportIDCardDestroyFlow",
    "ReportIDCardPickUpFlow",
    "ReportIDCardProduceFlow",
    "ServerSendGameEndFlow",
    "ServerSendGameStartFlow",
    "ClientCircleFlow",
    "ClientGameEndFlow",
    "ClientGameStartFlow",
    "ClientJumpFlow",
    "ClientSecMrpcsFlow",
    "ClientSecPlayerKillFlow",
    "ClientReportTeammateDisappearInfo",
    "SendEndFlowRecord",
    "SendStartFlowRecord",
    "TssAntiFlow",
    "SecAttackFlow",
    "SecMrpcsFlow",
    "SecPlayerKillFlow",
};

// Tier 3 - UFunctions the normal game needs (hit registration, character/net state,
// settings, landing, timestamps/skills, generic forwarders). Blocking these breaks
// gameplay or desyncs the match; gated OFF by default, only for targeted testing.
static const char* const kBlockedRiskySubstrings[] = {
    "ServerHandleBulletHitData",
    "ReportCharacterStateData",
    "ReportSimulateCharacterLocation",
    "ReportClientNetInfo",
    "SyncClientNetInfo",
    "ReportSettingData",
    "SendLog",
    "ReportGameBaseInfo",
    "ReportClientParachuteData",
    "ServerReportProtection",
    "ReportLandArea",
    "ReportLandLocType",
    "ReportSecretAreaID",
    "ReportFatalDamage",
    "ReportSelfE",
    "ReportToSVR",
    "ReportToServer",
    "ReportVoiceTimeToServer",
    "ReportAutonomousMoveSpeedParam",
    "VerifyClientTimeStamp",
    "VerifyServerSkillData",
};

static constexpr size_t kBlockedSafeCount =
    sizeof(kBlockedSafeSubstrings) / sizeof(kBlockedSafeSubstrings[0]);
static constexpr size_t kBlockedFlowRecordCount =
    sizeof(kBlockedFlowRecordSubstrings) / sizeof(kBlockedFlowRecordSubstrings[0]);
static constexpr size_t kBlockedRiskyCount =
    sizeof(kBlockedRiskySubstrings) / sizeof(kBlockedRiskySubstrings[0]);
static constexpr size_t kBlockedReportSubstrCount =
    kBlockedSafeCount + kBlockedFlowRecordCount + kBlockedRiskyCount;

// Runtime telemetry: how many report/evidence ProcessEvent calls the blocklist dropped,
// per matched substring plus a running total, so on-device builds can prove the guard fires.
static std::atomic<uint64_t> g_reportBlockTotal{0};
static std::atomic<uint32_t> g_reportBlockByName[kBlockedReportSubstrCount] = {};

static const char* BlockedReportSubstrName(size_t slot) {
    if (slot < kBlockedSafeCount) return kBlockedSafeSubstrings[slot];
    slot -= kBlockedSafeCount;
    if (slot < kBlockedFlowRecordCount) return kBlockedFlowRecordSubstrings[slot];
    slot -= kBlockedFlowRecordCount;
    if (slot < kBlockedRiskyCount) return kBlockedRiskySubstrings[slot];
    return "";
}

static void RecordReportBlock(size_t slot) {
    g_reportBlockTotal.fetch_add(1, std::memory_order_relaxed);
    if (slot < kBlockedReportSubstrCount) {
        g_reportBlockByName[slot].fetch_add(1, std::memory_order_relaxed);
    }
}

ReportBlockStats GetReportBlockStats() {
    ReportBlockStats st{};
    st.total = g_reportBlockTotal.load(std::memory_order_relaxed);
    st.topName = "";
    for (size_t i = 0; i < kBlockedReportSubstrCount; ++i) {
        uint32_t c = g_reportBlockByName[i].load(std::memory_order_relaxed);
        if (c > st.topCount) {
            st.topCount = c;
            st.topName = BlockedReportSubstrName(i);
        }
    }
    return st;
}

struct BlockedFuncCacheEntry {
    std::string fullName;
    int32_t nameId;
    uintptr_t outer;
};

// Called from the render thread (our ProcessEvent helper) and from the UE4 game thread
// (ProcessEventGuardThunk), so the cache is per-thread and the reference never escapes
// the call that produced it.
template <size_t N>
static int MatchAnyName(const std::string& full, const char* const (&list)[N]) {
    for (size_t i = 0; i < N; ++i) {
        if (full.find(list[i]) != std::string::npos) return static_cast<int>(i);
    }
    return -1;
}

static bool IsBlockedReportFunction(uintptr_t func) {
    if (!Mem::IsValidPtr(func)) return false;
    int32_t nameId = Mem::Read<int32_t>(func + 0x18);
    uintptr_t outer = Mem::Read<uintptr_t>(func + 0x20);
    thread_local std::unordered_map<uintptr_t, BlockedFuncCacheEntry> tlCache;
    auto it = tlCache.find(func);
    if (it == tlCache.end() || it->second.nameId != nameId || it->second.outer != outer) {
        if (tlCache.size() > 8192) tlCache.clear();
        BlockedFuncCacheEntry entry{ GetObjectFullName(func), nameId, outer };
        it = tlCache.insert_or_assign(func, std::move(entry)).first;
    }
    const std::string& full = it->second.fullName;
    const Config::AntiBanConfig& ab = Config::Get().antiban;
    if (ab.blockSafeReports) {
        int idx = MatchAnyName(full, kBlockedSafeSubstrings);
        if (idx >= 0) { RecordReportBlock(static_cast<size_t>(idx)); return true; }
    }
    if (ab.blockFlowRecords) {
        int idx = MatchAnyName(full, kBlockedFlowRecordSubstrings);
        if (idx >= 0) {
            RecordReportBlock(kBlockedSafeCount + static_cast<size_t>(idx));
            return true;
        }
    }
    if (ab.blockRiskyReports) {
        int idx = MatchAnyName(full, kBlockedRiskySubstrings);
        if (idx >= 0) {
            RecordReportBlock(kBlockedSafeCount + kBlockedFlowRecordCount + static_cast<size_t>(idx));
            return true;
        }
    }
    return false;
}

// --- ProcessEvent vtable guard: drop blocked report/evidence UFunctions -------------------
// The game calls its own report RPCs through ProcessEvent (vtable[76] / +0x260) — the
// helper above only covers calls we make. Patch that slot on the vtables of the classes
// that own the evidence flows so every ProcessEvent call is filtered by name.
using ProcessEventGuardFn = void(*)(uintptr_t, uintptr_t, void*);

struct ProcessEventGuardEntry {
    uintptr_t vtable;
    uintptr_t orig;
};
static constexpr size_t kMaxPeGuards = 1024;
static ProcessEventGuardEntry g_peGuards[kMaxPeGuards];
static std::atomic<size_t> g_peGuardCount{0};
static uintptr_t g_peDefaultOrig = 0;

static const std::string& GetClassHierarchyNames(uintptr_t cls);

static void ProcessEventGuardThunk(uintptr_t obj, uintptr_t func, void* params) {
    if (IsBlockedReportFunction(func)) {
        std::string fnName = GetObjectName(func);
        HookLog::RecordFmt(HookLog::HookId::Ue4Guard, true, "PE_blocked", "%s",
                           fnName.empty() ? "unknown" : fnName.c_str());
        return;
    }
    HookLog::Record(HookLog::HookId::Ue4Guard, false, "PE_pass", "allowed");
    if (!Mem::IsValidPtr(obj)) return;
    uintptr_t vtable = Mem::Read<uintptr_t>(obj);
    size_t count = g_peGuardCount.load(std::memory_order_acquire);
    for (size_t i = 0; i < count; ++i) {
        if (g_peGuards[i].vtable == vtable) {
            reinterpret_cast<ProcessEventGuardFn>(g_peGuards[i].orig)(obj, func, params);
            return;
        }
    }
    // UObject::ProcessEvent is shared by every class unless overridden, so falling back to
    // the first captured original is safer than silently swallowing the game's call.
    if (g_peDefaultOrig) {
        reinterpret_cast<ProcessEventGuardFn>(g_peDefaultOrig)(obj, func, params);
    }
}

static vm_prot_t QueryPageProtection(uintptr_t addr) {
    vm_address_t region = static_cast<vm_address_t>(addr);
    vm_size_t regionSize = 0;
    vm_region_basic_info_data_64_t info{};
    mach_msg_type_number_t infoCount = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t objectName = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &region, &regionSize, VM_REGION_BASIC_INFO_64,
                                    reinterpret_cast<vm_region_info_t>(&info), &infoCount, &objectName);
    if (objectName != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), objectName);
    if (kr != KERN_SUCCESS) return VM_PROT_READ | VM_PROT_WRITE;
    return info.protection ? info.protection : static_cast<vm_prot_t>(VM_PROT_READ);
}

static bool GuardVtableSlot(uintptr_t vtable, uintptr_t cls) {
    if (!Mem::IsValidPtr(vtable)) return false;
    uintptr_t slotAddr = vtable + Offsets::UObject_ProcessEvent_VIdx * sizeof(uintptr_t);
    uintptr_t curFn = Mem::Read<uintptr_t>(slotAddr);
    if (!Mem::IsValidPtr(curFn)) return false;
    if (curFn == reinterpret_cast<uintptr_t>(&ProcessEventGuardThunk)) return true;

    size_t guardCount = g_peGuardCount.load(std::memory_order_relaxed);
    for (size_t k = 0; k < guardCount; ++k) {
        if (g_peGuards[k].vtable == vtable) return true;
    }
    if (guardCount >= kMaxPeGuards) return false;

    vm_address_t pageStart = slotAddr & ~(static_cast<vm_address_t>(vm_page_size) - 1);
    vm_address_t pageLast = (slotAddr + sizeof(uintptr_t) - 1) & ~(static_cast<vm_address_t>(vm_page_size) - 1);
    vm_size_t protLen = static_cast<vm_size_t>(pageLast - pageStart) + vm_page_size;
    vm_prot_t origProt = QueryPageProtection(slotAddr);
    if (vm_protect(mach_task_self(), pageStart, protLen, FALSE,
                   VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) {
        return false;
    }
    g_peGuards[guardCount].vtable = vtable;
    g_peGuards[guardCount].orig = curFn;
    if (!g_peDefaultOrig) g_peDefaultOrig = curFn;
    g_peGuardCount.store(guardCount + 1, std::memory_order_release);
    __atomic_store_n(reinterpret_cast<uintptr_t*>(slotAddr),
                     reinterpret_cast<uintptr_t>(&ProcessEventGuardThunk), __ATOMIC_RELEASE);
    vm_protect(mach_task_self(), pageStart, protLen, FALSE, origProt);
    HookLog::RecordFmt(HookLog::HookId::Ue4Guard, true, "PE_armed", "%zu vtables (%s)",
                       guardCount + 1, cls ? GetObjectName(cls).c_str() : "direct");
    return true;
}

void EnsureObjectProcessEventGuarded(uintptr_t obj) {
    if (!IsLiveUObject(obj)) return;
    uintptr_t vtable = Mem::Read<uintptr_t>(obj);
    if (!Mem::IsValidPtr(vtable)) return;
    uintptr_t curFn = Mem::Read<uintptr_t>(vtable + Offsets::UObject_ProcessEvent_VIdx * sizeof(uintptr_t));
    if (curFn == reinterpret_cast<uintptr_t>(&ProcessEventGuardThunk)) return;
    uintptr_t cls = Mem::Read<uintptr_t>(obj + Offsets::UObject_ClassPrivate);
    GuardVtableSlot(vtable, Mem::IsValidPtr(cls) ? cls : 0);
}

void InstallProcessEventGuard() {
    uintptr_t base = UE4::GetGameBase();
    if (!base) return;
    uintptr_t objArrayPtr = base + Offsets::GUObjectArray;
    uintptr_t objects = Mem::Read<uintptr_t>(objArrayPtr + 0x10);
    int32_t count = Mem::Read<int32_t>(objArrayPtr + 0x1C);
    if (!Mem::IsValidPtr(objects) || count <= 0 || count > 2000000) return;

    // Two full sweeps cover the class set loaded at injection time; re-sweep on UObject count
    // bursts (match load/unload) or every ~12s instead of sleeping 60s between matches.
    static int32_t s_cursor = 0;
    static int32_t s_pass = 0;
    static int32_t s_idle = 0;
    static int32_t s_lastCount = 0;
    int32_t countDelta = (count > s_lastCount) ? (count - s_lastCount) : (s_lastCount - count);
    if (s_lastCount > 0 && countDelta > 256) {
        s_pass = 0; s_cursor = 0; s_idle = 0;
    }
    s_lastCount = count;
    if (s_pass >= 2) {
        if (++s_idle < 180) return;
        s_idle = 0; s_pass = 0; s_cursor = 0;
    }
    if (s_cursor >= count) { s_cursor = 0; if (++s_pass >= 2) return; }
    int32_t end = s_cursor + 2048;
    if (end > count) end = count;

    static std::unordered_set<uintptr_t> s_skipClasses;
    if (s_skipClasses.size() > 8192) s_skipClasses.clear();

    for (int32_t i = s_cursor; i < end; ++i) {
        uintptr_t obj = Mem::Read<uintptr_t>(objects + static_cast<uintptr_t>(i) * 0x18);
        if (!IsLiveUObject(obj)) continue;
        uintptr_t cls = Mem::Read<uintptr_t>(obj + Offsets::UObject_ClassPrivate);
        if (!Mem::IsValidPtr(cls)) continue;
        if (s_skipClasses.find(cls) != s_skipClasses.end()) continue;
        // Match the whole superclass chain: report RPCs live on subclasses such as
        // STExtraPlayerCharacter and AntiCheat/LagComp/BulletUpload components.
        const std::string& chain = GetClassHierarchyNames(cls);
        if (chain.find("BaseCharacter") == std::string::npos &&
            chain.find("SecuryInfoComponent") == std::string::npos &&
            chain.find("PlayerSecurityInfoCollector") == std::string::npos &&
            chain.find("TssManager") == std::string::npos &&
            chain.find("PlayerController") == std::string::npos &&
            chain.find("PlayerState") == std::string::npos &&
            chain.find("AntiCheat") == std::string::npos &&
            chain.find("BulletHitInfoUpload") == std::string::npos &&
            chain.find("LagCompensation") == std::string::npos &&
            chain.find("Vehicle") == std::string::npos &&
            chain.find("ShootWeapon") == std::string::npos &&
            chain.find("BugReporter") == std::string::npos) {
            s_skipClasses.insert(cls);
            continue;
        }
        uintptr_t vtable = Mem::Read<uintptr_t>(obj);
        GuardVtableSlot(vtable, cls);
    }
    s_cursor = end;
}

void ProcessEvent(uintptr_t obj, uintptr_t func, void* params) {
    if (!IsLiveUObject(obj) || !IsLiveUFunction(func)) return;
    if (IsBlockedReportFunction(func)) return;
    uintptr_t vtable = Mem::Read<uintptr_t>(obj);
    if (!Mem::IsValidPtr(vtable)) return;
    uintptr_t fnPtr = Mem::Read<uintptr_t>(vtable + Offsets::UObject_ProcessEvent_VIdx * sizeof(uintptr_t));
    if (!Mem::IsValidPtr(fnPtr)) return;

    // Never mutate UFunction::FunctionFlags (+0x70); all called UE4 functions are native.
    using ProcessEventFn = void(*)(uintptr_t, uintptr_t, void*);
    reinterpret_cast<ProcessEventFn>(fnPtr)(obj, func, params);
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
        "Head", "neck_01", "spine_02", "pelvis", "upperarm_r", "lowerarm_r", "hand_r",
        "upperarm_l", "lowerarm_l", "hand_l", "thigh_r", "calf_r", "foot_r",
        "thigh_l", "calf_l", "foot_l"
    };
    int32_t remBones = 16;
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
        "Function Engine.Actor.K2_GetActorLocation",
        "Function Engine.Controller.K2_GetPawn",
        "Function Engine.Pawn.IsLocallyControlled",
        "Function Engine.Pawn.GetController",
        "Function ShadowTrackerExtra.STExtraBaseCharacter.IsSameTeamWithLocal",
        "Function Gameplay.UAECharacter.GetTeamID",
        "Function Gameplay.UAECharacter.GetCampID",
        "Function Engine.Actor.GetVelocity",
        "Function ShadowTrackerExtra.STExtraBaseCharacter.GetCurrentVehicle",
        "Function ShadowTrackerExtra.STExtraShootWeapon.GetBulletFireSpeedFromEntity",
        "Function Engine.KismetSystemLibrary.LineTraceSingle",
        "KismetSystemLibrary /Script/Engine.Default__KismetSystemLibrary"
    };
    static const char* kWantedLeafs[] = {
        "GetBonePos", "GetWeaponID", "LineOfSightTo",
        "AddControllerYawInput", "AddControllerPitchInput",
        "OnRep_BodySlotStateChanged", "PostBuildAvatarSyncData",
        "GetCurrentAvatarID", "ChangeItemAvatar",
        "OnRep_CurrentWeaponReplicated", "DelayHandleAvatarMeshChanged",
        "OnRep_ItemListNet", "NotifyItemUpdated",
        "K2_GetActorLocation", "K2_GetPawn",
        "IsLocallyControlled", "GetController",
        "IsSameTeamWithLocal", "GetTeamID", "GetCampID",
        "GetVelocity", "GetCurrentVehicle", "GetBulletFireSpeedFromEntity",
        "LineTraceSingle", "Default__KismetSystemLibrary"
    };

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

    // If UE4 was still booting during early splash (count too small or core functions/bones not yet loaded),
    // allow warmup to retry on a later frame once the game finishes initializing.
    if (g_fnameCache["Head"] == 0 ||
        g_funcCache.find("Function ShadowTrackerExtra.STExtraPlayerCharacter.GetBonePos") == g_funcCache.end() ||
        g_funcCache.find("Function Engine.Actor.K2_GetActorLocation") == g_funcCache.end()) {
        g_warmedUp = false;
        g_fnameCache.clear();
    }
}

uintptr_t GetCachedFunction(const char* fullName) {
    if (!fullName) return 0;
    WarmupNameAndObjectCaches();
    auto it = g_funcCache.find(fullName);
    if (it != g_funcCache.end() && it->second != 0) {
        if (IsLiveUFunction(it->second)) return it->second;
        g_funcCache.erase(it);
    }
    uintptr_t fn = FindObject(fullName);
    if (fn != 0) {
        IsLiveUFunction(fn);
        g_funcCache[fullName] = fn;
    }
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
    return 0;
}

bool GetBoneWorldPos(uintptr_t character, const char* boneName, float outVec3[3]) {
    if (!Mem::IsValidPtr(character) || !boneName || !outVec3) return false;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function ShadowTrackerExtra.STExtraPlayerCharacter.GetBonePos");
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
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function Engine.Actor.K2_GetActorLocation");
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
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function ShadowTrackerExtra.STExtraShootWeapon.GetWeaponID");
    if (s_fn) {
        int32_t retId = 0;
        ProcessEvent(weapon, s_fn, &retId);
        if (retId > 100000) return retId;
    }
    int32_t fallback = Mem::Read<int32_t>(weapon + Offsets::Weapon_ItemID);
    return fallback;
}

float GetGrenadeRemainingTime(uintptr_t actor) {
    if (!Mem::IsValidPtr(actor)) return -1.0f;
    static uintptr_t s_fnBase = 0;
    static uintptr_t s_fnElite = 0;
    uintptr_t fn = 0;
    if (IsActorA(actor, "STExtraGrenadeBase")) {
        if (!s_fnBase || !IsLiveUFunction(s_fnBase)) {
            s_fnBase = GetCachedFunction("Function ShadowTrackerExtra.STExtraGrenadeBase.GetGrenadeRemainingTime");
        }
        fn = s_fnBase;
    } else if (IsActorA(actor, "EliteProjectile")) {
        if (!s_fnElite || !IsLiveUFunction(s_fnElite)) {
            s_fnElite = GetCachedFunction("Function ShadowTrackerExtra.EliteProjectile.GetRemainingTimeBeforeExplosion");
        }
        fn = s_fnElite;
    }
    if (!fn) return -1.0f;
    float ret[8]{};
    ProcessEvent(actor, fn, ret);
    for (int i = 0; i < 8; ++i) {
        if (ret[i] > 0.01f && ret[i] < 30.0f) return ret[i];
    }
    return -1.0f;
}

bool LineOfSightTo(uintptr_t pc, uintptr_t targetActor) {
    if (!Mem::IsValidPtr(pc) || !Mem::IsValidPtr(targetActor)) return true;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function Engine.Controller.LineOfSightTo");
    if (!s_fn) return true;
    struct Params {
        uintptr_t Other;
        float ViewPoint[3];
        bool bAlternateChecks;
        bool ReturnVal;
        uint8_t pad[6];
    } params{};
    params.Other = targetActor;
    params.bAlternateChecks = true; // multi-point capsule/head/shoulder visibility
    ProcessEvent(pc, s_fn, &params);
    return params.ReturnVal;
}

bool IsLocallyControlled(uintptr_t pawn) {
    if (!Mem::IsValidPtr(pawn)) return false;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function Engine.Pawn.IsLocallyControlled");
    if (!s_fn) return false;
    uint8_t ret = 0;
    ProcessEvent(pawn, s_fn, &ret);
    return (ret & 1) != 0;
}

uintptr_t GetPawnController(uintptr_t pawn) {
    if (!Mem::IsValidPtr(pawn)) return 0;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function Engine.Pawn.GetController");
    if (!s_fn) return 0;
    uintptr_t ret = 0;
    ProcessEvent(pawn, s_fn, &ret);
    return ret;
}

bool IsSameTeamWithLocal(uintptr_t character, uintptr_t localPawn) {
    if (!IsLiveUObject(character)) return false;
    if (!Mem::IsValidPtr(localPawn)) {
        uintptr_t world = UE4::GetGWorld();
        localPawn = world ? UE4::GetLocalPawn(world) : 0;
    }
    if (!IsLiveUObject(localPawn)) return false;
    if (character == localPawn) return true;
    // Matches ShadowTrackerExtra STExtraBaseCharacter::IsSameTeamWithLocal (0x1030f0ab4)
    // via Mem::SafeRead so concurrent GameThread actor/pawn teardown cannot SIGSEGV Thread 0.
    uintptr_t localInfo = Mem::Read<uintptr_t>(localPawn + 0x2558);
    uintptr_t charInfo = Mem::Read<uintptr_t>(character + 0x2558);
    if (!Mem::IsValidPtr(localInfo) || !Mem::IsValidPtr(charInfo)) return false;
    int32_t charId = Mem::Read<int32_t>(charInfo + 0x700);
    if (charId < 0) return false;
    int32_t localId = Mem::Read<int32_t>(localInfo + 0x700);
    return charId == localId;
}

int32_t GetCharacterTeamID(uintptr_t character) {
    if (!Mem::IsValidPtr(character)) return -1;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function Gameplay.UAECharacter.GetTeamID");
    if (s_fn) {
        int32_t ret[4]{};
        ProcessEvent(character, s_fn, ret);
        if (ret[0] > 0) return ret[0];
    }
    return Mem::Read<int32_t>(character + Offsets::Char_TeamID);
}

int32_t GetCharacterCampID(uintptr_t character) {
    if (!Mem::IsValidPtr(character)) return -1;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function Gameplay.UAECharacter.GetCampID");
    if (s_fn) {
        int32_t ret[4]{};
        ProcessEvent(character, s_fn, ret);
        if (ret[0] > 0) return ret[0];
    }
    return Mem::Read<int32_t>(character + Offsets::Char_TeamID2);
}

bool GetActorVelocity(uintptr_t actor, float outVel[3]) {
    if (!Mem::IsValidPtr(actor) || !outVel) return false;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function Engine.Actor.GetVelocity");
    if (!s_fn) return false;
    struct { float x, y, z; } ret{};
    ProcessEvent(actor, s_fn, &ret);
    outVel[0] = ret.x; outVel[1] = ret.y; outVel[2] = ret.z;
    return true;
}

uintptr_t GetCurrentVehicle(uintptr_t character) {
    if (!Mem::IsValidPtr(character)) return 0;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function ShadowTrackerExtra.STExtraBaseCharacter.GetCurrentVehicle");
    if (!s_fn) return 0;
    uintptr_t ret = 0;
    ProcessEvent(character, s_fn, &ret);
    return Mem::IsValidPtr(ret) ? ret : 0;
}

float GetWeaponBulletFireSpeed(uintptr_t weapon) {
    if (!Mem::IsValidPtr(weapon)) return 0.0f;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function ShadowTrackerExtra.STExtraShootWeapon.GetBulletFireSpeedFromEntity");
    if (!s_fn) return 0.0f;
    float ret[4]{};
    ProcessEvent(weapon, s_fn, ret);
    return ret[0];
}

float GetVehicleSpeedMps(uintptr_t vehicle) {
    if (!Mem::IsValidPtr(vehicle)) return 0.0f;
    float v[3]{};
    if (!GetActorVelocity(vehicle, v)) return 0.0f;
    float mag = std::sqrtf(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
    if (!(mag > 0.0f) || mag > 100000.0f) return 0.0f;
    return mag / 100.0f; // UE4 cm/s -> m/s
}

uintptr_t GetVehicleDriver(uintptr_t vehicle) {
    if (!Mem::IsValidPtr(vehicle)) return 0;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function ShadowTrackerExtra.STExtraVehicleBase.GetDriver");
    if (!s_fn) return 0;
    uintptr_t ret = 0;
    ProcessEvent(vehicle, s_fn, &ret);
    return Mem::IsValidPtr(ret) ? ret : 0;
}

int32_t GetVehicleHealthState(uintptr_t vehicle) {
    if (!Mem::IsValidPtr(vehicle)) return -1;
    static uintptr_t s_fn = 0;
    if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function ShadowTrackerExtra.STExtraVehicleBase.GetVehicleHealthState");
    if (!s_fn) return -1;
    uint8_t ret[8]{};
    ret[0] = 0xFF;
    ProcessEvent(vehicle, s_fn, ret);
    return (ret[0] <= 4) ? static_cast<int32_t>(ret[0]) : -1;
}

int32_t GetVehicleOccupantCount(uintptr_t vehicle) {
    if (!Mem::IsValidPtr(vehicle)) return 0;
    uintptr_t seatComp = Mem::Read<uintptr_t>(vehicle + Offsets::Vehicle_SubComp);
    if (Mem::IsValidPtr(seatComp) && IsActorA(seatComp, "VehicleSeatComponent")) {
        static uintptr_t s_fn = 0;
        if (!s_fn || !IsLiveUFunction(s_fn)) s_fn = GetCachedFunction("Function ShadowTrackerExtra.VehicleSeatComponent.GetInUseSeatNum");
        if (s_fn) {
            int32_t ret = -1;
            ProcessEvent(seatComp, s_fn, &ret);
            if (ret >= 0 && ret <= 8) return ret;
        }
    }
    return GetVehicleDriver(vehicle) ? 1 : 0;
}

namespace {
struct LineTraceLayout {
    bool initialized = false;
    bool valid = false;
    uintptr_t fn = 0;
    uintptr_t cdo = 0;
    int32_t offWorldCtx = 0;
    int32_t offStart = 8;
    int32_t offEnd = 20;
    int32_t offTraceChannel = -1;
    int32_t offTraceComplex = -1;
    int32_t offActorsToIgnore = -1;
    int32_t offDrawDebugType = -1;
    int32_t offOutHit = -1;
    int32_t offIgnoreSelf = -1;
    int32_t offReturnVal = -1;
};

static LineTraceLayout g_ltLayout;

static void InitLineTraceLayout() {
    if (g_ltLayout.initialized) return;
    g_ltLayout.initialized = true;

    uintptr_t fn = GetCachedFunction("Function Engine.KismetSystemLibrary.LineTraceSingle");
    if (!Mem::IsValidPtr(fn)) return;

    uintptr_t cdo = GetCachedFunction("KismetSystemLibrary /Script/Engine.Default__KismetSystemLibrary");
    if (!Mem::IsValidPtr(cdo)) {
        // Fallback: scan GUObjectArray once for leaf "Default__KismetSystemLibrary"
        uintptr_t base = UE4::GetGameBase();
        uintptr_t arr = base ? (base + Offsets::GUObjectArray) : 0;
        uintptr_t objects = Mem::IsValidPtr(arr) ? Mem::Read<uintptr_t>(arr + 0x10) : 0;
        int32_t count = Mem::IsValidPtr(arr) ? Mem::Read<int32_t>(arr + 0x1C) : 0;
        if (Mem::IsValidPtr(objects) && count > 100 && count <= 2000000) {
            for (int32_t i = 0; i < count; ++i) {
                uintptr_t obj = Mem::Read<uintptr_t>(objects + static_cast<uintptr_t>(i) * 0x18);
                if (Mem::IsValidPtr(obj) && GetObjectName(obj) == "Default__KismetSystemLibrary") {
                    cdo = obj;
                    break;
                }
            }
        }
    }
    if (!Mem::IsValidPtr(cdo)) return;

    // Walk UStruct::Children (+0x38) and calibrate UProperty::Offset_Internal using Start==8 && End==20
    uintptr_t children = Mem::Read<uintptr_t>(fn + 0x38);
    if (!Mem::IsValidPtr(children)) return;

    uintptr_t propStart = 0, propEnd = 0;
    for (uintptr_t p = children; Mem::IsValidPtr(p); p = Mem::Read<uintptr_t>(p + 0x28)) {
        std::string nm = GetObjectName(p);
        if (nm == "Start") propStart = p;
        else if (nm == "End") propEnd = p;
    }
    if (!propStart || !propEnd) return;

    int32_t offsetField = -1;
    for (int32_t cand : { 0x44, 0x48, 0x40, 0x4C, 0x50 }) {
        if (Mem::Read<int32_t>(propStart + cand) == 8 && Mem::Read<int32_t>(propEnd + cand) == 20) {
            offsetField = cand;
            break;
        }
    }
    if (offsetField < 0) return;

    g_ltLayout.fn = fn;
    g_ltLayout.cdo = cdo;
    for (uintptr_t p = children; Mem::IsValidPtr(p); p = Mem::Read<uintptr_t>(p + 0x28)) {
        std::string nm = GetObjectName(p);
        int32_t off = Mem::Read<int32_t>(p + offsetField);
        if (off < 0 || off >= 400) continue;
        if (nm == "WorldContextObject") g_ltLayout.offWorldCtx = off;
        else if (nm == "Start") g_ltLayout.offStart = off;
        else if (nm == "End") g_ltLayout.offEnd = off;
        else if (nm == "TraceChannel") g_ltLayout.offTraceChannel = off;
        else if (nm == "bTraceComplex") g_ltLayout.offTraceComplex = off;
        else if (nm == "ActorsToIgnore") g_ltLayout.offActorsToIgnore = off;
        else if (nm == "DrawDebugType") g_ltLayout.offDrawDebugType = off;
        else if (nm == "OutHit") g_ltLayout.offOutHit = off;
        else if (nm == "bIgnoreSelf") g_ltLayout.offIgnoreSelf = off;
        else if (nm == "ReturnValue") g_ltLayout.offReturnVal = off;
    }
    g_ltLayout.valid = (g_ltLayout.offOutHit > 0 && g_ltLayout.offReturnVal > 0 && g_ltLayout.offActorsToIgnore > 0);
}
} // namespace

bool IsPointVisible(uintptr_t worldCtx, uintptr_t localPawn, uintptr_t targetActor,
                    const float start[3], const float end[3])
{
    if (!Mem::IsValidPtr(worldCtx) || !start || !end) return false;
    InitLineTraceLayout();
    if (!g_ltLayout.valid) return false;

    uint8_t buf[512]{};
    std::memcpy(buf + g_ltLayout.offWorldCtx, &worldCtx, sizeof(uintptr_t));
    std::memcpy(buf + g_ltLayout.offStart, start, 12);
    std::memcpy(buf + g_ltLayout.offEnd, end, 12);
    if (g_ltLayout.offTraceChannel >= 0) buf[g_ltLayout.offTraceChannel] = 0; // TraceTypeQuery1 (Visibility)
    if (g_ltLayout.offTraceComplex >= 0) buf[g_ltLayout.offTraceComplex] = 0;
    if (g_ltLayout.offDrawDebugType >= 0) buf[g_ltLayout.offDrawDebugType] = 0;
    if (g_ltLayout.offIgnoreSelf >= 0) buf[g_ltLayout.offIgnoreSelf] = 1;

    uintptr_t ignoreArr[2] = { localPawn, targetActor };
    int32_t ignoreCnt = 0;
    if (Mem::IsValidPtr(localPawn)) ignoreArr[ignoreCnt++] = localPawn;
    if (Mem::IsValidPtr(targetActor) && targetActor != localPawn) ignoreArr[ignoreCnt++] = targetActor;
    struct { uintptr_t data; int32_t count; int32_t max; } tarr{
        ignoreCnt > 0 ? reinterpret_cast<uintptr_t>(ignoreArr) : 0, ignoreCnt, ignoreCnt
    };
    std::memcpy(buf + g_ltLayout.offActorsToIgnore, &tarr, sizeof(tarr));

    ProcessEvent(g_ltLayout.cdo, g_ltLayout.fn, buf);

    bool hit = (buf[g_ltLayout.offReturnVal] != 0);
    if (!hit && g_ltLayout.offOutHit >= 0) {
        uint32_t flags = 0;
        std::memcpy(&flags, buf + g_ltLayout.offOutHit, sizeof(uint32_t));
        hit = (flags & 1u) != 0;
    }
    return !hit;
}

} // namespace UE4Names
