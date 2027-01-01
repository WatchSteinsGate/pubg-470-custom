#include "autoheal.h"
#include "../core/config.h"
#include "../core/safe_mem.h"
#include "../core/ue4_names.h"
#include "../../offsets.h"
#include <chrono>
#include <cstdlib>

namespace AutoHeal {

namespace {

using Clock = std::chrono::steady_clock;

constexpr int kItemKinds = 5;
constexpr int32_t kIds[kItemKinds] = { 601006, 601005, 601004, 601003, 601001 };
constexpr uintptr_t kBackpackData    = 0x3E0;
constexpr uintptr_t kBackpackCount   = 0x3E8;
constexpr uintptr_t kItemStride      = 0xC8;
constexpr uintptr_t kItemDefineId    = 0xC;
constexpr uintptr_t kItemCountOff    = 0x58;

struct State {
    bool armed = false;
    int32_t itemId = 0;
    Clock::time_point fireAt{};
    Clock::time_point cooldownUntil{};
    Clock::time_point nextScan{};
    int32_t counts[kItemKinds] = {};
};

State g;

void Reset() {
    g.armed = false;
    g.itemId = 0;
    g.fireAt = Clock::time_point{};
}

bool ItemEnabled(const Config::AutoHealConfig& c, int idx) {
    switch (idx) {
        case 0: return c.useMedkit;
        case 1: return c.useFirstAid;
        case 2: return c.useBandage;
        case 3: return c.usePills;
        default: return c.useDrink;
    }
}

void ScanCounts(uintptr_t localPawn, int32_t out[kItemKinds]) {
    for (int i = 0; i < kItemKinds; ++i) out[i] = 0;
    uintptr_t comp = Mem::Read<uintptr_t>(localPawn + Offsets::Char_BackpackComp);
    if (!Mem::IsValidPtr(comp)) return;
    uintptr_t data = Mem::Read<uintptr_t>(comp + kBackpackData);
    int32_t count = Mem::Read<int32_t>(comp + kBackpackCount);
    if (!Mem::IsValidPtr(data) || count <= 0 || count > 1024) return;
    for (int32_t i = 0; i < count; ++i) {
        uintptr_t entry = data + static_cast<uintptr_t>(i) * kItemStride;
        int32_t id = Mem::Read<int32_t>(entry + kItemDefineId);
        int32_t n  = Mem::Read<int32_t>(entry + kItemCountOff);
        if (n <= 0) continue;
        for (int k = 0; k < kItemKinds; ++k) {
            if (id == kIds[k]) out[k] += n;
        }
    }
}

int32_t PickBest(const Config::AutoHealConfig& c, const int32_t counts[kItemKinds]) {
    for (int k = 0; k < kItemKinds; ++k) {
        if (ItemEnabled(c, k) && counts[k] > 0) return kIds[k];
    }
    return 0;
}

bool CallUseItem(uintptr_t pc, int32_t itemId) {
    static uintptr_t s_fn = 0;
    if (!s_fn || !UE4Names::IsLiveUFunction(s_fn)) {
        s_fn = UE4Names::GetCachedFunction("Function ShadowTrackerExtra.STExtraPlayerController.UseItem");
    }
    if (!s_fn) return false;
    // Oversized, zero-initialised parm buffer: ProcessEvent reads ParmsSize bytes from this
    // block, so keep 64 bytes of valid storage even if UseItem declares more than the item id.
    struct Params {
        int32_t itemId;
        uint8_t pad[60];
    } params{};
    params.itemId = itemId;
    UE4Names::ProcessEvent(pc, s_fn, &params);
    return true;
}

} // namespace

void Tick(uintptr_t /*world*/, uintptr_t pc, uintptr_t localPawn) {
    const auto& cfg = Config::Get().autoHeal;
    if (!cfg.enabled || !Mem::IsValidPtr(pc) || !Mem::IsValidPtr(localPawn)) {
        Reset();
        return;
    }

    uint8_t deadFlag = Mem::Read<uint8_t>(localPawn + Offsets::Char_bDead);
    float hp = Mem::Read<float>(localPawn + Offsets::Char_Health);
    float knockHp = Mem::Read<float>(localPawn + Offsets::Char_HealthKnock);
    if ((deadFlag & 1u) != 0 || hp <= 0.0f || knockHp > 0.01f) {
        Reset();
        return;
    }

    const Clock::time_point now = Clock::now();
    const float threshold = cfg.hpThreshold;
    if (threshold <= 0.0f || hp >= threshold) {
        Reset();
        return;
    }

    if (now >= g.nextScan) {
        ScanCounts(localPawn, g.counts);
        g.nextScan = now + std::chrono::milliseconds(250);
    }

    if (now < g.cooldownUntil) return;

    if (!g.armed) {
        int32_t best = PickBest(cfg, g.counts);
        if (best == 0) return;
        int32_t minMs = cfg.minDelayMs < 0 ? 0 : cfg.minDelayMs;
        int32_t maxMs = cfg.maxDelayMs < minMs ? minMs : cfg.maxDelayMs;
        int32_t span = maxMs - minMs;
        int32_t delay = minMs + (span > 0
            ? static_cast<int32_t>(arc4random_uniform(static_cast<uint32_t>(span) + 1u))
            : 0);
        g.itemId = best;
        g.fireAt = now + std::chrono::milliseconds(delay);
        g.armed = true;
        return;
    }

    if (now < g.fireAt) return;

    deadFlag = Mem::Read<uint8_t>(localPawn + Offsets::Char_bDead);
    hp = Mem::Read<float>(localPawn + Offsets::Char_Health);
    knockHp = Mem::Read<float>(localPawn + Offsets::Char_HealthKnock);
    if ((deadFlag & 1u) != 0 || hp <= 0.0f || knockHp > 0.01f || hp >= threshold) {
        Reset();
        return;
    }

    ScanCounts(localPawn, g.counts);
    g.nextScan = now + std::chrono::milliseconds(250);
    int32_t best = PickBest(cfg, g.counts);
    if (best == 0) {
        Reset();
        return;
    }

    if (CallUseItem(pc, best)) {
        g.cooldownUntil = now + std::chrono::milliseconds(cfg.cooldownMs > 0 ? cfg.cooldownMs : 0);
    }
    Reset();
}

} // namespace AutoHeal
