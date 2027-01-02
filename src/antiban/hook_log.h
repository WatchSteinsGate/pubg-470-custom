#pragma once
#include <cstdint>
#include <cstddef>

namespace HookLog {

enum class HookId : uint8_t {
    Init = 0,
    Dyld,
    VmRegion,
    TaskInfo,
    Dlopen,
    Dladdr,
    Dlsym,
    ProcPath,
    Sysctl,
    Uname,
    FileOpen,
    FileStat,
    DirScan,
    Syscall,
    SecItem,
    ObjCUI,
    ObjCSwiz,
    ObjCDev,
    SvcSwitch,
    Ue4Guard,
    Ue4Zero,
    Ue4Detail,
    BlinkNet,
    Backtrack,
    Count
};

struct CounterSnapshot {
    const char* name;
    uint64_t calls;
    uint64_t acted;
};

struct EventSnapshot {
    uint64_t seq;
    uint64_t uptimeMs;
    uint32_t repeats;
    bool acted;
    char tag[20];
    char detail[76];
};

// Hot-path recording: wait-free relaxed atomic counter increment; ring-buffer
// append is rate-limited (cooldown on passthroughs, coalesced on repeats) and
// bounded-spin try-locked so hooks never allocate or block.
void Record(HookId id, bool acted, const char* tag, const char* detail = nullptr);
void RecordFmt(HookId id, bool acted, const char* tag, const char* fmt, ...)
    __attribute__((format(printf, 4, 5)));

void Clear();

// Copies up to maxEvents newest-last (chronological) events and per-hook counters.
size_t ReadSnapshot(CounterSnapshot* outCounters, size_t maxCounters,
                    EventSnapshot* outEvents, size_t maxEvents,
                    bool actedOnly, uint64_t* outTotalCalls,
                    uint64_t* outTotalActed, uint64_t* outSeq);

uint64_t CurrentChangeToken();

} // namespace HookLog
