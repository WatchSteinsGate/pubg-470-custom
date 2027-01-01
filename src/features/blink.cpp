#include "blink.h"
#include "../core/config.h"
#include "../core/safe_mem.h"
#include "../../offsets.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <dispatch/dispatch.h>
#include <time.h>
#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <deque>
#include <thread>
#include <vector>

namespace Blink {

using Clock = std::chrono::steady_clock;

struct QueuedPacket {
    enum class Kind : uint8_t { SendTo, Send };
    Kind kind = Kind::SendTo;
    int sockfd = -1;
    int flags = 0;
    std::vector<uint8_t> payload;
    sockaddr_storage destAddr{};
    socklen_t destLen = 0;
    Clock::time_point releaseAt{};
    Clock::time_point captureAt{};   // when the engine produced the packet (paced drain schedule)
};

// User-visible Blink enabled state (true during both hold AND Pulse gap phases)
static std::atomic<bool> g_active{false};
// Whether HookSend* should enqueue packets instead of passing straight to orig
// True when holding OR while a FIFO drain worker is still emptying g_queue (prevents out-of-order seq!)
static std::atomic<bool> g_capturing{false};
static std::atomic<bool> g_draining{false};
static std::atomic<bool> g_inPulseGap{false};
static std::atomic<int>  g_queuedCount{0};
static std::atomic<uintptr_t> g_localPawn{0};

static std::mutex g_queueMtx;
static std::deque<QueuedPacket> g_queue;
static size_t g_queuedBytes = 0;

static std::mutex g_stateMtx;
static FVector g_anchorPos{};
static std::vector<FVector> g_trail;
static Clock::time_point g_startTime{};       // start of current hold window
static Clock::time_point g_pulseGapEnd{};     // when Pulse sync gap finishes and next hold begins
static Clock::time_point g_lastTrailSample{};
static float g_lastHp = -1.0f;

static constexpr size_t kMaxQueuedPackets = 4096;
static constexpr size_t kMaxQueuedBytes   = 8 * 1024 * 1024; // 8MB cap

// Paced release: the server tolerates at most 0.6s of extra client time per 3s window
// (1.2x wall clock) before logging a time discrepancy; MoveCheat 1.4x and RealtimeMoveSpeed
// 1.48x are looser. Release at 1.15x so the accepted client-time rate stays at ~75% of the
// discrepancy budget regardless of how long the hold was.
static constexpr double kMaxReleasePace = 1.20;   // hard ceiling: 3s * 0.20 = 0.6s budget
static inline double ReleasePace() {
    double p = Config::Get().blink.releasePace;
    if (p < 1.05) p = 1.05;
    if (p > kMaxReleasePace) p = kMaxReleasePace;
    return p;
}

// Hard ceilings on accumulated Blink lag (holds beyond this rely on catching up over tens of
// seconds, which keeps the server-side position lag visible to the movement checks for too long).
static constexpr float kSafeHoldSecOriginal = 1.5f;   // default auto-flush when slider is 0
static constexpr float kMaxHoldSec          = 2.0f;   // hard clamp on any user timer

using SendToFn  = ssize_t (*)(int, const void*, size_t, int, const struct sockaddr*, socklen_t);
using SendFn    = ssize_t (*)(int, const void*, size_t, int);
using SendMsgFn = ssize_t (*)(int, const struct msghdr*, int);

static SendToFn  g_orig_sendto  = &sendto;
static SendFn    g_orig_send    = &send;
static SendMsgFn g_orig_sendmsg = &sendmsg;
static std::atomic<bool> g_flushingOrig{false};
static std::atomic<bool> g_hooksInstalled{false};
static dispatch_queue_t  g_drainSerialQ = nullptr;

static inline bool IsGameUdpSocket(int sockfd, const struct sockaddr* destAddr) {
    // Only hold UDP (SOCK_DGRAM) sockets so TCP lobby/chat/CDN/anogs-heartbeat sockets stay live.
    int sockType = 0;
    socklen_t optLen = sizeof(sockType);
    if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &sockType, &optLen) != 0) {
        return false;
    }
    if (sockType != SOCK_DGRAM) return false;

    // Skip DNS (port 53), mDNS (5353), NTP (123), QUIC (443), and loopback sockets
    uint16_t port = 0;
    bool isLoopback = false;
    sockaddr_storage ss{};
    const sockaddr* sa = destAddr;
    if (!sa) {
        socklen_t sl = sizeof(ss);
        if (getpeername(sockfd, reinterpret_cast<sockaddr*>(&ss), &sl) == 0) {
            sa = reinterpret_cast<const sockaddr*>(&ss);
        }
    }
    if (sa) {
        if (sa->sa_family == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
            port = ntohs(sin->sin_port);
            uint32_t ip = ntohl(sin->sin_addr.s_addr);
            if ((ip >> 24) == 127) isLoopback = true;
        } else if (sa->sa_family == AF_INET6) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
            port = ntohs(sin6->sin6_port);
            if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr)) isLoopback = true;
        }
    }
    if (isLoopback) return false;
    if (port == 53 || port == 5353 || port == 123 || port == 443) return false;
    return true;
}

static inline void TransmitPacket(const QueuedPacket& pkt) {
    if (pkt.sockfd < 0 || pkt.payload.empty()) return;
    SendToFn fnSendTo = g_orig_sendto ? g_orig_sendto : &sendto;
    SendFn   fnSend   = g_orig_send   ? g_orig_send   : &send;
    if (pkt.kind == QueuedPacket::Kind::SendTo && pkt.destLen > 0) {
        fnSendTo(pkt.sockfd, pkt.payload.data(), pkt.payload.size(), pkt.flags,
                 reinterpret_cast<const sockaddr*>(&pkt.destAddr), pkt.destLen);
    } else {
        fnSend(pkt.sockfd, pkt.payload.data(), pkt.payload.size(), pkt.flags);
    }
}

// Lag Sync (mode 4): every captured packet is released exactly syncDelayMs after capture,
// on a serial queue so order is preserved and the cadence stays the engine's own — the server
// sees a steady pipe (normal high-ping client), never a hold-and-burst sawtooth.
static dispatch_queue_t g_delaySerialQ = nullptr;

static void ScheduleConstantDelay(QueuedPacket&& pkt) {
    if (!g_delaySerialQ) {
        static std::once_flag once;
        std::call_once(once, []() {
            g_delaySerialQ = dispatch_queue_create("com.custom.blink.lagsync", DISPATCH_QUEUE_SERIAL);
        });
    }
    auto shared = std::make_shared<QueuedPacket>(std::move(pkt));
    dispatch_async(g_delaySerialQ, ^{
        auto now = Clock::now();
        if (shared->releaseAt > now) {
            std::this_thread::sleep_for(shared->releaseAt - now);
        }
        TransmitPacket(*shared);
    });
}

// Strict FIFO enqueue: used whenever g_capturing OR g_draining is true so that newly generated
// UE4 packets NEVER leapfrog older queued packets and break NetConnection InPacketId sequence!
static bool TryEnqueueLocked(QueuedPacket&& pkt) {
    if (g_queue.size() >= kMaxQueuedPackets || g_queuedBytes + pkt.payload.size() > kMaxQueuedBytes) {
        return false;
    }
    g_queuedBytes += pkt.payload.size();
    g_queue.push_back(std::move(pkt));
    g_queuedCount.store(static_cast<int>(g_queue.size()), std::memory_order_relaxed);
    return true;
}

static inline bool IsLocalFiringNow() {
    uintptr_t pawn = g_localPawn.load(std::memory_order_acquire);
    if (!Mem::IsValidPtr(pawn)) return false;
    uint8_t isFiring = 0;
    return Mem::SafeRead(pawn + Offsets::Char_bIsFiring, &isFiring, sizeof(isFiring)) && isFiring != 0;
}

static void StartStrictFifoFlush();

static inline bool IsFSocketBSDSendToCaller(uintptr_t lr) {
    static uintptr_t s_start = 0;
    static uintptr_t s_end   = 0;
    if (s_start == 0) {
        uintptr_t base = Mem::GetImageBase("ShadowTrackerExtra", true);
        if (base) {
            s_start = base + 0x5621C10; // FSocketBSD::SendTo start
            s_end   = base + 0x5621DA0; // FSocketBSD::SendTo end
        }
    }
    return s_start != 0 && lr >= s_start && lr < s_end;
}

static ssize_t HookSendTo(int sockfd, const void* buf, size_t len, int flags,
                          const struct sockaddr* dest_addr, socklen_t addrlen) {
    SendToFn orig = g_orig_sendto ? g_orig_sendto : &sendto;
    const bool isOriginalMode = (Config::Get().blink.mode == 3);
    if (g_flushingOrig.load(std::memory_order_acquire) ||
        (!g_capturing.load(std::memory_order_acquire) &&
         !g_draining.load(std::memory_order_acquire)) ||
        !buf || len == 0 || len > 65536) {
        return orig(sockfd, buf, len, flags, dest_addr, addrlen);
    }

    if (Config::Get().blink.mode == 4) {
        if (!g_active.load(std::memory_order_acquire) ||
            !IsFSocketBSDSendToCaller(reinterpret_cast<uintptr_t>(__builtin_return_address(0))) ||
            !IsGameUdpSocket(sockfd, dest_addr)) {
            return orig(sockfd, buf, len, flags, dest_addr, addrlen);
        }
        float d = Config::Get().blink.syncDelayMs;
        if (d < 40.0f) d = 40.0f;
        if (d > 240.0f) d = 240.0f;
        QueuedPacket pkt;
        pkt.kind = QueuedPacket::Kind::SendTo;
        pkt.sockfd = sockfd;
        pkt.flags = flags;
        pkt.payload.assign(static_cast<const uint8_t*>(buf), static_cast<const uint8_t*>(buf) + len);
        if (dest_addr && addrlen > 0 && addrlen <= sizeof(pkt.destAddr)) {
            std::memcpy(&pkt.destAddr, dest_addr, addrlen);
            pkt.destLen = addrlen;
        }
        pkt.releaseAt = Clock::now() + std::chrono::microseconds(static_cast<int64_t>(d * 1000.0f));
        ScheduleConstantDelay(std::move(pkt));
        return static_cast<ssize_t>(len);
    }

    if (isOriginalMode) {
        if (!IsGameUdpSocket(sockfd, dest_addr)) {
            return orig(sockfd, buf, len, flags, dest_addr, addrlen);
        }
    } else {
        // Only hold UE4 FSocketBSD::SendTo packets so Apollo / GRomeLink / TConnd / anogs UDP sockets never freeze.
        uintptr_t lr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
        if (!IsFSocketBSDSendToCaller(lr) || !IsGameUdpSocket(sockfd, dest_addr)) {
            return orig(sockfd, buf, len, flags, dest_addr, addrlen);
        }

        // GameThread immediate auto-flush if firing starts between UI frames
        if (g_capturing.load(std::memory_order_acquire) &&
            !g_inPulseGap.load(std::memory_order_acquire) &&
            IsLocalFiringNow()) {
            g_active.store(false, std::memory_order_release);
            g_capturing.store(false, std::memory_order_release);
            StartStrictFifoFlush();
        }
    }

    {
        std::lock_guard<std::mutex> lk(g_queueMtx);
        if (g_capturing.load(std::memory_order_acquire) ||
            g_draining.load(std::memory_order_acquire)) {
            QueuedPacket pkt;
            pkt.kind = QueuedPacket::Kind::SendTo;
            pkt.sockfd = sockfd;
            pkt.flags = flags;
            pkt.captureAt = Clock::now();
            pkt.payload.assign(static_cast<const uint8_t*>(buf),
                               static_cast<const uint8_t*>(buf) + len);
            if (dest_addr && addrlen > 0 && addrlen <= sizeof(pkt.destAddr)) {
                std::memcpy(&pkt.destAddr, dest_addr, addrlen);
                pkt.destLen = addrlen;
            }
            if (TryEnqueueLocked(std::move(pkt))) {
                return static_cast<ssize_t>(len);
            }
        }
    }

    return orig(sockfd, buf, len, flags, dest_addr, addrlen);
}

static ssize_t HookSend(int sockfd, const void* buf, size_t len, int flags) {
    SendFn orig = g_orig_send ? g_orig_send : &send;
    if (Config::Get().blink.mode != 3 ||
        g_flushingOrig.load(std::memory_order_acquire) ||
        (!g_capturing.load(std::memory_order_acquire) &&
         !g_draining.load(std::memory_order_acquire)) ||
        !buf || len == 0 || len > 65536 ||
        !IsGameUdpSocket(sockfd, nullptr)) {
        return orig(sockfd, buf, len, flags);
    }

    std::lock_guard<std::mutex> lk(g_queueMtx);
    if (g_capturing.load(std::memory_order_acquire) ||
        g_draining.load(std::memory_order_acquire)) {
        QueuedPacket pkt;
        pkt.kind = QueuedPacket::Kind::Send;
        pkt.sockfd = sockfd;
        pkt.flags = flags;
        pkt.captureAt = Clock::now();
        pkt.payload.assign(static_cast<const uint8_t*>(buf),
                           static_cast<const uint8_t*>(buf) + len);
        if (TryEnqueueLocked(std::move(pkt))) {
            return static_cast<ssize_t>(len);
        }
    }
    return orig(sockfd, buf, len, flags);
}

static ssize_t HookSendMsg(int sockfd, const struct msghdr* msg, int flags) {
    SendMsgFn orig = g_orig_sendmsg ? g_orig_sendmsg : &sendmsg;
    if (Config::Get().blink.mode != 3 ||
        g_flushingOrig.load(std::memory_order_acquire) ||
        (!g_capturing.load(std::memory_order_acquire) &&
         !g_draining.load(std::memory_order_acquire)) ||
        !msg || msg->msg_iovlen <= 0 || !msg->msg_iov) {
        return orig(sockfd, msg, flags);
    }

    const struct sockaddr* sa = static_cast<const struct sockaddr*>(msg->msg_name);
    if (!IsGameUdpSocket(sockfd, sa)) {
        return orig(sockfd, msg, flags);
    }

    size_t totalLen = 0;
    for (int i = 0; i < msg->msg_iovlen; ++i) {
        totalLen += msg->msg_iov[i].iov_len;
    }
    if (totalLen == 0 || totalLen > 65536) {
        return orig(sockfd, msg, flags);
    }

    std::vector<uint8_t> flat;
    flat.reserve(totalLen);
    for (int i = 0; i < msg->msg_iovlen; ++i) {
        const auto* base = static_cast<const uint8_t*>(msg->msg_iov[i].iov_base);
        size_t l = msg->msg_iov[i].iov_len;
        if (base && l > 0) flat.insert(flat.end(), base, base + l);
    }

    std::lock_guard<std::mutex> lk(g_queueMtx);
    if (g_capturing.load(std::memory_order_acquire) ||
        g_draining.load(std::memory_order_acquire)) {
        QueuedPacket pkt;
        pkt.kind = (sa && msg->msg_namelen > 0) ? QueuedPacket::Kind::SendTo : QueuedPacket::Kind::Send;
        pkt.sockfd = sockfd;
        pkt.flags = flags;
        pkt.captureAt = Clock::now();
        pkt.payload = std::move(flat);
        if (sa && msg->msg_namelen > 0 && msg->msg_namelen <= sizeof(pkt.destAddr)) {
            std::memcpy(&pkt.destAddr, sa, msg->msg_namelen);
            pkt.destLen = msg->msg_namelen;
        }
        if (TryEnqueueLocked(std::move(pkt))) {
            return static_cast<ssize_t>(totalLen);
        }
    }
    return orig(sockfd, msg, flags);
}

// Atomically drains g_queue in STRICT FIFO order.
// While g_draining is true, any new outgoing game UDP packet generated by the engine is
// appended to the TAIL of g_queue instead of leapfrogging older packets, completely
// eliminating UE4 NetConnection InPacketId out-of-order rejection and instant snapback!
//
// Release is paced by each packet's capture timestamp (never burst-dumped): a packet captured
// T seconds after the oldest held packet is transmitted at epoch + T / pace. The server
// therefore sees at most `pace` seconds of client time per wall-clock second, so the
// time-discrepancy (0.6s/3s budget), MoveCheat path-length (1.4x) and RealtimeMoveSpeed (1.48x)
// checks all stay below their thresholds no matter how long the hold ran.
static void StartStrictFifoFlush() {
    if (!g_drainSerialQ) {
        g_drainSerialQ = dispatch_queue_create("com.custom.blink.fifo", DISPATCH_QUEUE_SERIAL);
    }

    {
        std::lock_guard<std::mutex> lk(g_queueMtx);
        g_capturing.store(false, std::memory_order_release);
        if (g_queue.empty()) {
            g_draining.store(false, std::memory_order_release);
            return;
        }
        g_draining.store(true, std::memory_order_release);
    }

    dispatch_async(g_drainSerialQ, ^{
        const double pace = ReleasePace();
        const Clock::time_point epoch = Clock::now();
        Clock::time_point base{};
        bool haveBase = false;
        while (true) {
            QueuedPacket pkt;
            bool havePkt = false;
            Clock::time_point due{};
            {
                std::lock_guard<std::mutex> lk(g_queueMtx);
                // If Blink was cancelled or re-entered hold mode, stop draining cleanly
                if (!g_draining.load(std::memory_order_acquire) ||
                    g_capturing.load(std::memory_order_acquire)) {
                    break;
                }
                if (g_queue.empty()) {
                    // Queue is completely empty under lock -> safe to turn off g_draining so
                    // the very next engine sendto() goes straight through with strict ordering!
                    g_draining.store(false, std::memory_order_release);
                    g_queuedBytes = 0;
                    g_queuedCount.store(0, std::memory_order_relaxed);
                    break;
                }
                const QueuedPacket& front = g_queue.front();
                if (!haveBase) {
                    base = front.captureAt;
                    haveBase = true;
                }
                const double offsetSec = std::chrono::duration<double>(front.captureAt - base).count();
                const int64_t offsetUs = static_cast<int64_t>((offsetSec / pace) * 1e6);
                due = epoch + std::chrono::microseconds(offsetUs);
                if (Clock::now() >= due) {
                    pkt = std::move(g_queue.front());
                    g_queue.pop_front();
                    g_queuedBytes = (g_queuedBytes >= pkt.payload.size())
                        ? (g_queuedBytes - pkt.payload.size()) : 0;
                    g_queuedCount.store(static_cast<int>(g_queue.size()), std::memory_order_relaxed);
                    havePkt = true;
                }
            }

            if (havePkt) {
                TransmitPacket(pkt);
                continue;
            }

            // Not due yet: sleep outside the lock in short slices so a cancel / re-hold is noticed fast.
            auto remain = std::chrono::duration_cast<std::chrono::microseconds>(due - Clock::now());
            if (remain > std::chrono::milliseconds(4)) remain = std::chrono::milliseconds(4);
            if (remain.count() > 0) {
                std::this_thread::sleep_for(remain);
            }
        }
    });
}

void RebindInImage(const ::mach_header* mh, intptr_t slide) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(mh64 + 1);

    const struct symtab_command* symtab = nullptr;
    const struct dysymtab_command* dysymtab = nullptr;
    const struct segment_command_64* linkedit = nullptr;
    const struct segment_command_64* dataSegs[4] = {};
    size_t nDataSegs = 0;

    for (uint32_t i = 0; i < mh64->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(ptr);
        if (lc->cmd == LC_SYMTAB) {
            symtab = reinterpret_cast<const struct symtab_command*>(lc);
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab = reinterpret_cast<const struct dysymtab_command*>(lc);
        } else if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
            if (std::strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                linkedit = seg;
            } else if ((std::strcmp(seg->segname, SEG_DATA) == 0 ||
                        std::strcmp(seg->segname, "__DATA_CONST") == 0) && nDataSegs < 4) {
                dataSegs[nDataSegs++] = seg;
            }
        }
        ptr += lc->cmdsize;
    }
    if (!symtab || !dysymtab || !linkedit || dysymtab->nindirectsyms == 0) return;

    uintptr_t linkeditBase = static_cast<uintptr_t>(slide) + linkedit->vmaddr - linkedit->fileoff;
    const auto* syms = reinterpret_cast<const struct nlist_64*>(linkeditBase + symtab->symoff);
    const char* strs = reinterpret_cast<const char*>(linkeditBase + symtab->stroff);
    const uint32_t* indSyms = reinterpret_cast<const uint32_t*>(linkeditBase + dysymtab->indirectsymoff);

    struct Rebind { const char* name; void* rep; void** orig; };
    Rebind rebinds[] = {
        { "sendto",  reinterpret_cast<void*>(&HookSendTo),  reinterpret_cast<void**>(&g_orig_sendto) },
        { "send",    reinterpret_cast<void*>(&HookSend),    reinterpret_cast<void**>(&g_orig_send) },
        { "sendmsg", reinterpret_cast<void*>(&HookSendMsg), reinterpret_cast<void**>(&g_orig_sendmsg) },
    };

    // Rebind __DATA and __DATA_CONST (skip __TEXT)
    for (size_t s = 0; s < nDataSegs; ++s) {
        const auto* seg = dataSegs[s];
        const bool isConstSeg = (std::strcmp(seg->segname, "__DATA_CONST") == 0);
        const auto* sects = reinterpret_cast<const struct section_64*>(seg + 1);
        for (uint32_t j = 0; j < seg->nsects; ++j) {
            uint32_t type = sects[j].flags & SECTION_TYPE;
            if (type != S_LAZY_SYMBOL_POINTERS && type != S_NON_LAZY_SYMBOL_POINTERS) continue;
            uint32_t indOff = sects[j].reserved1;
            size_t cnt = sects[j].size / sizeof(void*);
            void** table = reinterpret_cast<void**>(static_cast<uintptr_t>(slide) + sects[j].addr);
            vm_address_t pageStart = reinterpret_cast<vm_address_t>(table) & ~(vm_page_size - 1);
            vm_address_t pageEnd = (reinterpret_cast<vm_address_t>(table) + sects[j].size + vm_page_size - 1) & ~(vm_page_size - 1);
            bool unlocked = false;
            for (size_t k = 0; k < cnt; ++k) {
                uint32_t symIdx = indSyms[indOff + k];
                if (symIdx == INDIRECT_SYMBOL_ABS || symIdx == INDIRECT_SYMBOL_LOCAL ||
                    symIdx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
                const char* symName = strs + syms[symIdx].n_un.n_strx;
                if (symName[0] != '_') continue;
                const char* bare = symName + 1;
                for (const auto& rb : rebinds) {
                    if (std::strcmp(bare, rb.name) == 0) {
                        if (!unlocked) {
                            if (vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE,
                                           VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) {
                                break;
                            }
                            unlocked = true;
                        }
                        if (rb.orig && !*rb.orig && table[k] != rb.rep) {
                            *rb.orig = table[k];
                        }
                        table[k] = rb.rep;
                        break;
                    }
                }
            }
            if (unlocked && isConstSeg) {
                vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE, VM_PROT_READ);
            }
        }
    }
}

void InitHooks() {
    bool expected = false;
    if (!g_hooksInstalled.compare_exchange_strong(expected, true)) return;
    uint32_t cnt = Mem::RawDyldImageCount();
    for (uint32_t i = 0; i < cnt; ++i) {
        const char* name = Mem::RawDyldGetImageName(i);
        if (!name) continue;
        // Hook ShadowTrackerExtra main binary (where UE4 UNetDriver / FSocketBSD calls sendto/send)
        if (std::strstr(name, "ShadowTrackerExtra") && !std::strstr(name, ".dylib")) {
            RebindInImage(Mem::RawDyldGetImageHeader(i), Mem::RawDyldGetImageSlide(i));
        }
    }
}

static void BeginHoldPhase(const FVector& currentWorldPos, float currentHp) {
    Clock::time_point now = Clock::now();
    {
        std::lock_guard<std::mutex> lk(g_stateMtx);
        g_anchorPos = currentWorldPos;
        g_trail.clear();
        g_trail.push_back(currentWorldPos);
        g_startTime = now;
        g_lastTrailSample = now;
        if (currentHp >= 0.0f) g_lastHp = currentHp;
    }
    {
        // Under g_queueMtx: pause any active drain and begin holding into the SAME FIFO queue
        // (preserving any tail packets that hadn't gone out yet in strict sequence order).
        std::lock_guard<std::mutex> lk(g_queueMtx);
        g_draining.store(false, std::memory_order_release);
        g_inPulseGap.store(false, std::memory_order_release);
        g_capturing.store(true, std::memory_order_release);
    }
}

void SetActive(bool active, const FVector& currentWorldPos, float currentHp) {
    if (active) {
        InitHooks();
        BeginHoldPhase(currentWorldPos, currentHp);
        g_active.store(true, std::memory_order_release);
    } else {
        bool wasActive = g_active.exchange(false, std::memory_order_acq_rel);
        g_inPulseGap.store(false, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lk(g_stateMtx);
            g_trail.clear();
            g_lastHp = -1.0f;
        }
        if (wasActive) {
            if (Config::Get().blink.mode == 4) {
                // Lag Sync: scheduled packets drain themselves on their own timers — nothing to flush.
                g_capturing.store(false, std::memory_order_release);
                g_draining.store(false, std::memory_order_release);
            } else {
                // Every hold mode (Pulse / Classic / Stutter / Original) releases through the same
                // capture-time paced strict-FIFO drain — no mode ever burst-dumps the backlog.
                StartStrictFifoFlush();
            }
        } else {
            g_capturing.store(false, std::memory_order_release);
        }
    }
}

void Cancel() {
    g_active.store(false, std::memory_order_release);
    g_inPulseGap.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(g_queueMtx);
        g_capturing.store(false, std::memory_order_release);
        g_draining.store(false, std::memory_order_release);
        g_queue.clear();
        g_queuedBytes = 0;
        g_queuedCount.store(0, std::memory_order_relaxed);
    }
    {
        std::lock_guard<std::mutex> lk(g_stateMtx);
        g_trail.clear();
        g_lastHp = -1.0f;
    }
}

void Tick(uintptr_t world, uintptr_t localPawn, const FVector& currentWorldPos, float currentHp, bool isDead) {
    g_localPawn.store((world && !isDead) ? localPawn : 0, std::memory_order_release);
    if (!g_active.load(std::memory_order_relaxed)) return;

    // Flush immediately if we left the match or died
    if (!world || !localPawn || isDead) {
        SetActive(false, currentWorldPos);
        return;
    }

    const auto& cfg = Config::Get().blink;

    // Auto-flush immediately if the local player fires a shot while Blink is holding packets
    // (disabled in Original 4dd4813 mode so user can hold Blink while shooting; Lag Sync is a
    // constant-delay pipe and must never burst, so it skips this too).
    if (cfg.mode != 3 && cfg.mode != 4) {
        uint8_t isFiring = 0;
        if (Mem::SafeRead(localPawn + Offsets::Char_bIsFiring, &isFiring, sizeof(isFiring)) && isFiring != 0) {
            if (!g_inPulseGap.load(std::memory_order_acquire)) {
                SetActive(false, currentWorldPos, currentHp);
                return;
            }
        }
    }

    // Auto-cancel on damage: if local HP dropped since Blink started, drop queued packets & snap back.
    // Original (mode 3) keeps strict 4dd4813 semantics: no auto-cancel.
    if (cfg.cancelOnDamage && cfg.mode != 3 && currentHp >= 0.0f) {
        bool tookHit = false;
        {
            std::lock_guard<std::mutex> lk(g_stateMtx);
            if (g_lastHp < 0.0f) {
                g_lastHp = currentHp;
            } else if (currentHp < g_lastHp - 0.5f) {
                tookHit = true;
            } else if (currentHp > g_lastHp) {
                g_lastHp = currentHp;
            }
        }
        if (tookHit) {
            Cancel();
            return;
        }
    }

    // Lag Sync (mode 4): packets are already scheduled per-packet on the serial delay queue —
    // no hold window, no burst, no distance/duration auto-flush.
    if (cfg.mode == 4) return;

    Clock::time_point now = Clock::now();

    // Pulse Mode (mode == 0): if we're in the short live sync gap between micro-blinks, wait until
    // both the gap timer has elapsed AND the FIFO burst finished draining, then start the next hold!
    if (g_inPulseGap.load(std::memory_order_acquire)) {
        if (cfg.mode != 0) {
            // User switched mode out of Pulse while in a gap -> resume holding immediately
            BeginHoldPhase(currentWorldPos, currentHp);
            return;
        }
        bool gapDone = false;
        {
            std::lock_guard<std::mutex> lk(g_stateMtx);
            gapDone = (now >= g_pulseGapEnd);
        }
        if (gapDone && !g_draining.load(std::memory_order_acquire)) {
            BeginHoldPhase(currentWorldPos, currentHp);
        }
        return;
    }

    float elapsed = 0.0f;
    FVector anchor{};
    {
        std::lock_guard<std::mutex> lk(g_stateMtx);
        elapsed = std::chrono::duration<float>(now - g_startTime).count();
        anchor = g_anchorPos;
        float sinceSample = std::chrono::duration<float>(now - g_lastTrailSample).count();
        if (sinceSample >= 0.08f && g_trail.size() < 256) {
            if (g_trail.empty()) {
                g_trail.push_back(currentWorldPos);
                g_lastTrailSample = now;
            } else {
                const FVector& last = g_trail.back();
                float dx = currentWorldPos.X - last.X;
                float dy = currentWorldPos.Y - last.Y;
                float dz = currentWorldPos.Z - last.Z;
                if (dx * dx + dy * dy + dz * dz > 2500.0f) { // > 50cm moved
                    g_trail.push_back(currentWorldPos);
                    g_lastTrailSample = now;
                }
            }
        }
    }

    float movedM = anchor.DistToMeters(currentWorldPos);

    // Mode 0: Pulse (Auto Micro-Blinks)
    // Automatically bursts the held queue every pulseIntervalMs (or if movedM >= maxDistanceM),
    // pauses briefly (pulseGapMs) so UE4 server ACKs our new position & resets timestamp discrepancy,
    // then starts a fresh micro-blink from our new synced position — zero rubberbanding!
    if (cfg.mode == 0) {
        float pulseSec = cfg.pulseIntervalMs * 0.001f;
        if (pulseSec < 0.15f) pulseSec = 0.15f;
        if (pulseSec > 0.60f) pulseSec = 0.60f;
        bool hitDistCap = (cfg.maxDistanceM > 2.0f && movedM >= cfg.maxDistanceM);
        if (elapsed >= pulseSec || hitDistCap) {
            int gapMs = static_cast<int>(cfg.pulseGapMs);
            if (gapMs < 80) gapMs = 80;
            if (gapMs > 600) gapMs = 600;
            {
                std::lock_guard<std::mutex> lk(g_stateMtx);
                g_pulseGapEnd = now + std::chrono::milliseconds(gapMs);
                g_trail.clear();
            }
            g_inPulseGap.store(true, std::memory_order_release);
            // Burst-flush this short micro-blink in strict FIFO order
            StartStrictFifoFlush();
        }
        return;
    }

    // Mode 1 (Classic Hold) & Mode 3 (Original 4dd4813): auto-release at maxDurationSec,
    // defaulting to a short safe cap and hard-clamped so a hold can never create a multi-second
    // server-side lag. The release itself is paced by StartStrictFifoFlush (1.15x wall clock).
    if (cfg.mode == 1 || cfg.mode == 3) {
        float maxSec = cfg.maxDurationSec;
        if (maxSec <= 0.05f) maxSec = kSafeHoldSecOriginal;
        if (maxSec > kMaxHoldSec) maxSec = kMaxHoldSec;
        if (elapsed >= maxSec) {
            SetActive(false, currentWorldPos);
        }
        return;
    }

    // Mode 2 (Stutter Drain): auto-flush on maxDurationSec or maxDistanceM
    float safeMaxDur = cfg.maxDurationSec;
    if (safeMaxDur > 1.15f) safeMaxDur = 1.15f;
    if (safeMaxDur > 0.05f && elapsed >= safeMaxDur) {
        SetActive(false, currentWorldPos);
        return;
    }
    if (cfg.maxDistanceM > 2.0f && movedM >= cfg.maxDistanceM) {
        SetActive(false, currentWorldPos);
    }
}

bool IsActive() {
    return g_active.load(std::memory_order_relaxed);
}

bool IsDraining() {
    return g_draining.load(std::memory_order_relaxed);
}

bool IsInPulseGap() {
    return g_inPulseGap.load(std::memory_order_relaxed);
}

float GetElapsedSeconds() {
    if (!g_active.load(std::memory_order_relaxed)) return 0.0f;
    if (g_inPulseGap.load(std::memory_order_relaxed)) return 0.0f;
    std::lock_guard<std::mutex> lk(g_stateMtx);
    return std::chrono::duration<float>(Clock::now() - g_startTime).count();
}

int GetQueuedPacketCount() {
    return g_queuedCount.load(std::memory_order_relaxed);
}

FVector GetAnchorPos() {
    std::lock_guard<std::mutex> lk(g_stateMtx);
    return g_anchorPos;
}

const std::vector<FVector>& GetTrail() {
    return g_trail;
}

} // namespace Blink
