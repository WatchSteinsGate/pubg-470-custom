#include "hook_log.h"
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <mach/mach_time.h>

namespace HookLog {

static constexpr size_t kHookCount = static_cast<size_t>(HookId::Count);
static constexpr size_t kRingCap = 160;
static constexpr uint64_t kPassthroughCooldownMs = 3000;
static constexpr uint64_t kRepeatCoalesceMs = 1200;

static const char* const kHookNames[kHookCount] = {
    "Init/Attach",
    "_dyld_*",
    "vm_region*",
    "task_info",
    "dlopen",
    "dladdr",
    "dlsym",
    "proc_reg",
    "sysctl*",
    "uname",
    "open/fopen",
    "stat/access",
    "dir/link",
    "syscall",
    "SecItem",
    "UIView/Win",
    "ObjC_IMP",
    "IDFV/OS",
    "SVC_Switch",
    "PE_Guard",
    "AC_Zero",
    "AAC_Detail",
    "Blink_UDP",
    "Backtrack",
};

struct HookSlotStats {
    std::atomic<uint64_t> calls{0};
    std::atomic<uint64_t> acted{0};
    std::atomic<uint64_t> lastPassMs{0};
};

struct RingSlot {
    uint64_t seq = 0;
    uint64_t uptimeMs = 0;
    uint32_t repeats = 1;
    bool acted = false;
    char tag[20] = {};
    char detail[76] = {};
};

static HookSlotStats g_stats[kHookCount];
static RingSlot g_ring[kRingCap];
static std::atomic<uint64_t> g_seq{0};
static std::atomic<uint64_t> g_changeToken{0};
static std::atomic_flag g_ringLock = ATOMIC_FLAG_INIT;
static uint64_t g_startMach = 0;
static mach_timebase_info_data_t g_tb = {0, 0};

static std::once_flag g_tbOnce;

static uint64_t UptimeMs() {
    uint64_t now = mach_absolute_time();
    std::call_once(g_tbOnce, [&]() {
        mach_timebase_info(&g_tb);
        if (g_tb.denom == 0) {
            g_tb.numer = 1;
            g_tb.denom = 1;
        }
        g_startMach = now;
    });
    if (now <= g_startMach) return 0;
    uint64_t dt = now - g_startMach;
    uint64_t ns = (g_tb.numer == g_tb.denom) ? dt : (dt * g_tb.numer) / g_tb.denom;
    return ns / 1000000ULL;
}

static void CopyStr(char* dst, size_t dstSize, const char* src) {
    if (!dst || dstSize == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < dstSize && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

static bool TryAcquireLock() {
    for (int i = 0; i < 64; ++i) {
        if (!g_ringLock.test_and_set(std::memory_order_acquire)) {
            return true;
        }
    }
    return false;
}

static void PushRing(bool acted, const char* tag, const char* detail, uint64_t nowMs) {
    if (!TryAcquireLock()) return;

    uint64_t curSeq = g_seq.load(std::memory_order_relaxed);
    if (curSeq > 0) {
        size_t checkBack = (curSeq < 4) ? static_cast<size_t>(curSeq) : 4;
        for (size_t k = 0; k < checkBack; ++k) {
            RingSlot& prev = g_ring[(curSeq - 1 - k) % kRingCap];
            if (prev.seq != 0 && prev.acted == acted &&
                nowMs >= prev.uptimeMs && (nowMs - prev.uptimeMs) <= kRepeatCoalesceMs &&
                strncmp(prev.tag, tag ? tag : "", sizeof(prev.tag)) == 0 &&
                strncmp(prev.detail, detail ? detail : "", sizeof(prev.detail)) == 0) {
                ++prev.repeats;
                prev.uptimeMs = nowMs;
                g_changeToken.fetch_add(1, std::memory_order_relaxed);
                g_ringLock.clear(std::memory_order_release);
                return;
            }
        }
    }

    uint64_t nextSeq = curSeq + 1;
    RingSlot& slot = g_ring[(nextSeq - 1) % kRingCap];
    slot.seq = nextSeq;
    slot.uptimeMs = nowMs;
    slot.repeats = 1;
    slot.acted = acted;
    CopyStr(slot.tag, sizeof(slot.tag), tag ? tag : "hook");
    CopyStr(slot.detail, sizeof(slot.detail), detail ? detail : "");

    g_seq.store(nextSeq, std::memory_order_release);
    g_changeToken.fetch_add(1, std::memory_order_relaxed);
    g_ringLock.clear(std::memory_order_release);
}

void Record(HookId id, bool acted, const char* tag, const char* detail) {
    size_t idx = static_cast<size_t>(id);
    if (idx >= kHookCount) return;

    uint64_t callNum = g_stats[idx].calls.fetch_add(1, std::memory_order_relaxed) + 1;
    if (acted) {
        g_stats[idx].acted.fetch_add(1, std::memory_order_relaxed);
    }
    g_changeToken.fetch_add(1, std::memory_order_relaxed);

    uint64_t nowMs = UptimeMs();
    if (!acted && callNum > 1) {
        uint64_t prev = g_stats[idx].lastPassMs.load(std::memory_order_relaxed);
        if (nowMs >= prev && (nowMs - prev) < kPassthroughCooldownMs) {
            return;
        }
        if (!g_stats[idx].lastPassMs.compare_exchange_strong(prev, nowMs, std::memory_order_relaxed)) {
            return;
        }
    } else if (!acted) {
        g_stats[idx].lastPassMs.store(nowMs, std::memory_order_relaxed);
    }

    PushRing(acted, tag ? tag : kHookNames[idx], detail, nowMs);
}

void RecordFmt(HookId id, bool acted, const char* tag, const char* fmt, ...) {
    size_t idx = static_cast<size_t>(id);
    if (idx >= kHookCount) return;

    uint64_t callNum = g_stats[idx].calls.fetch_add(1, std::memory_order_relaxed) + 1;
    if (acted) {
        g_stats[idx].acted.fetch_add(1, std::memory_order_relaxed);
    }
    g_changeToken.fetch_add(1, std::memory_order_relaxed);

    uint64_t nowMs = UptimeMs();
    if (!acted && callNum > 1) {
        uint64_t prev = g_stats[idx].lastPassMs.load(std::memory_order_relaxed);
        if (nowMs >= prev && (nowMs - prev) < kPassthroughCooldownMs) {
            return;
        }
        if (!g_stats[idx].lastPassMs.compare_exchange_strong(prev, nowMs, std::memory_order_relaxed)) {
            return;
        }
    } else if (!acted) {
        g_stats[idx].lastPassMs.store(nowMs, std::memory_order_relaxed);
    }

    char buf[76] = {};
    if (fmt) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
    }
    PushRing(acted, tag ? tag : kHookNames[idx], buf, nowMs);
}

void Clear() {
    while (g_ringLock.test_and_set(std::memory_order_acquire)) {}
    g_seq.store(0, std::memory_order_relaxed);
    for (size_t i = 0; i < kRingCap; ++i) {
        g_ring[i] = RingSlot{};
    }
    g_changeToken.fetch_add(1, std::memory_order_relaxed);
    g_ringLock.clear(std::memory_order_release);
}

size_t ReadSnapshot(CounterSnapshot* outCounters, size_t maxCounters,
                    EventSnapshot* outEvents, size_t maxEvents,
                    bool actedOnly, uint64_t* outTotalCalls,
                    uint64_t* outTotalActed, uint64_t* outSeq) {
    uint64_t totalCalls = 0;
    uint64_t totalActed = 0;
    for (size_t i = 0; i < kHookCount; ++i) {
        uint64_t c = g_stats[i].calls.load(std::memory_order_relaxed);
        uint64_t a = g_stats[i].acted.load(std::memory_order_relaxed);
        totalCalls += c;
        totalActed += a;
        if (outCounters && i < maxCounters) {
            outCounters[i] = { kHookNames[i], c, a };
        }
    }
    if (outTotalCalls) *outTotalCalls = totalCalls;
    if (outTotalActed) *outTotalActed = totalActed;

    size_t count = 0;
    uint64_t curSeq = 0;
    if (outEvents && maxEvents > 0 && TryAcquireLock()) {
        curSeq = g_seq.load(std::memory_order_relaxed);
        uint64_t firstSeq = (curSeq > kRingCap) ? (curSeq - kRingCap + 1) : 1;
        // Pass 1: count matching items so we emit the newest up to maxEvents in chronological order.
        size_t matchCap = 0;
        for (uint64_t s = firstSeq; s <= curSeq; ++s) {
            const RingSlot& slot = g_ring[(s - 1) % kRingCap];
            if (slot.seq != s) continue;
            if (actedOnly && !slot.acted) continue;
            ++matchCap;
        }
        size_t skip = (matchCap > maxEvents) ? (matchCap - maxEvents) : 0;
        for (uint64_t s = firstSeq; s <= curSeq; ++s) {
            const RingSlot& slot = g_ring[(s - 1) % kRingCap];
            if (slot.seq != s) continue;
            if (actedOnly && !slot.acted) continue;
            if (skip > 0) { --skip; continue; }
            if (count >= maxEvents) break;
            EventSnapshot& dst = outEvents[count++];
            dst.seq = slot.seq;
            dst.uptimeMs = slot.uptimeMs;
            dst.repeats = slot.repeats;
            dst.acted = slot.acted;
            CopyStr(dst.tag, sizeof(dst.tag), slot.tag);
            CopyStr(dst.detail, sizeof(dst.detail), slot.detail);
        }
        g_ringLock.clear(std::memory_order_release);
    }
    if (outSeq) *outSeq = curSeq;
    return count;
}

uint64_t CurrentChangeToken() {
    return g_changeToken.load(std::memory_order_acquire);
}

} // namespace HookLog
