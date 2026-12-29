#include "blink.h"
#include "../core/config.h"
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
#include <mutex>
#include <deque>
#include <vector>

namespace Blink {

struct QueuedPacket {
    enum class Kind : uint8_t { SendTo, Send };
    Kind kind = Kind::SendTo;
    int sockfd = -1;
    int flags = 0;
    std::vector<uint8_t> payload;
    sockaddr_storage destAddr{};
    socklen_t destLen = 0;
};

static std::atomic<bool> g_active{false};
static std::atomic<bool> g_flushing{false};
static std::atomic<int>  g_queuedCount{0};
static std::mutex g_queueMtx;
static std::deque<QueuedPacket> g_queue;

static std::mutex g_stateMtx;
static FVector g_anchorPos{};
static std::vector<FVector> g_trail;
static std::chrono::steady_clock::time_point g_startTime{};
static std::chrono::steady_clock::time_point g_lastTrailSample{};
static float g_lastHp = -1.0f;

static constexpr size_t kMaxQueuedPackets = 4096;
static constexpr size_t kMaxQueuedBytes   = 8 * 1024 * 1024; // 8MB cap
static size_t g_queuedBytes = 0;

using SendToFn  = ssize_t (*)(int, const void*, size_t, int, const struct sockaddr*, socklen_t);
using SendFn    = ssize_t (*)(int, const void*, size_t, int);
using SendMsgFn = ssize_t (*)(int, const struct msghdr*, int);

static SendToFn  g_orig_sendto  = nullptr;
static SendFn    g_orig_send    = nullptr;
static SendMsgFn g_orig_sendmsg = nullptr;
static std::atomic<bool> g_hooksInstalled{false};

static inline bool IsGameUdpSocket(int sockfd, const struct sockaddr* destAddr) {
    // Only hold UDP (SOCK_DGRAM) sockets so TCP lobby/chat/CDN/anogs-heartbeat sockets stay live.
    int sockType = 0;
    socklen_t optLen = sizeof(sockType);
    if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &sockType, &optLen) != 0) {
        return false;
    }
    if (sockType != SOCK_DGRAM) return false;

    // Skip DNS (port 53), mDNS (5353), and loopback sockets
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

static ssize_t HookSendTo(int sockfd, const void* buf, size_t len, int flags,
                          const struct sockaddr* dest_addr, socklen_t addrlen) {
    SendToFn orig = g_orig_sendto ? g_orig_sendto : &sendto;
    if (!g_active.load(std::memory_order_relaxed) ||
        g_flushing.load(std::memory_order_relaxed) ||
        !buf || len == 0 || len > 65536) {
        return orig(sockfd, buf, len, flags, dest_addr, addrlen);
    }

    if (!IsGameUdpSocket(sockfd, dest_addr)) {
        return orig(sockfd, buf, len, flags, dest_addr, addrlen);
    }

    // Queue outgoing UE4 game packet and pretend to the engine it was sent immediately
    {
        std::lock_guard<std::mutex> lk(g_queueMtx);
        if (g_active.load(std::memory_order_relaxed) &&
            g_queue.size() < kMaxQueuedPackets &&
            g_queuedBytes + len <= kMaxQueuedBytes) {
            QueuedPacket pkt;
            pkt.kind = QueuedPacket::Kind::SendTo;
            pkt.sockfd = sockfd;
            pkt.flags = flags;
            pkt.payload.assign(static_cast<const uint8_t*>(buf),
                               static_cast<const uint8_t*>(buf) + len);
            if (dest_addr && addrlen > 0 && addrlen <= sizeof(pkt.destAddr)) {
                std::memcpy(&pkt.destAddr, dest_addr, addrlen);
                pkt.destLen = addrlen;
            }
            g_queuedBytes += len;
            g_queue.push_back(std::move(pkt));
            g_queuedCount.store(static_cast<int>(g_queue.size()), std::memory_order_relaxed);
            return static_cast<ssize_t>(len);
        }
    }

    return orig(sockfd, buf, len, flags, dest_addr, addrlen);
}

static ssize_t HookSend(int sockfd, const void* buf, size_t len, int flags) {
    SendFn orig = g_orig_send ? g_orig_send : &send;
    if (!g_active.load(std::memory_order_relaxed) ||
        g_flushing.load(std::memory_order_relaxed) ||
        !buf || len == 0 || len > 65536) {
        return orig(sockfd, buf, len, flags);
    }

    if (!IsGameUdpSocket(sockfd, nullptr)) {
        return orig(sockfd, buf, len, flags);
    }

    {
        std::lock_guard<std::mutex> lk(g_queueMtx);
        if (g_active.load(std::memory_order_relaxed) &&
            g_queue.size() < kMaxQueuedPackets &&
            g_queuedBytes + len <= kMaxQueuedBytes) {
            QueuedPacket pkt;
            pkt.kind = QueuedPacket::Kind::Send;
            pkt.sockfd = sockfd;
            pkt.flags = flags;
            pkt.payload.assign(static_cast<const uint8_t*>(buf),
                               static_cast<const uint8_t*>(buf) + len);
            g_queuedBytes += len;
            g_queue.push_back(std::move(pkt));
            g_queuedCount.store(static_cast<int>(g_queue.size()), std::memory_order_relaxed);
            return static_cast<ssize_t>(len);
        }
    }

    return orig(sockfd, buf, len, flags);
}

static ssize_t HookSendMsg(int sockfd, const struct msghdr* msg, int flags) {
    SendMsgFn orig = g_orig_sendmsg ? g_orig_sendmsg : &sendmsg;
    if (!g_active.load(std::memory_order_relaxed) ||
        g_flushing.load(std::memory_order_relaxed) ||
        !msg || msg->msg_iovlen <= 0 || !msg->msg_iov) {
        return orig(sockfd, msg, flags);
    }

    const struct sockaddr* sa = static_cast<const struct sockaddr*>(msg->msg_name);
    if (!IsGameUdpSocket(sockfd, sa)) {
        return orig(sockfd, msg, flags);
    }

    size_t total = 0;
    for (int i = 0; i < msg->msg_iovlen; ++i) total += msg->msg_iov[i].iov_len;
    if (total == 0 || total > 65536) return orig(sockfd, msg, flags);

    {
        std::lock_guard<std::mutex> lk(g_queueMtx);
        if (g_active.load(std::memory_order_relaxed) &&
            g_queue.size() < kMaxQueuedPackets &&
            g_queuedBytes + total <= kMaxQueuedBytes) {
            QueuedPacket pkt;
            pkt.kind = (sa && msg->msg_namelen > 0) ? QueuedPacket::Kind::SendTo : QueuedPacket::Kind::Send;
            pkt.sockfd = sockfd;
            pkt.flags = flags;
            pkt.payload.reserve(total);
            for (int i = 0; i < msg->msg_iovlen; ++i) {
                const auto* base = static_cast<const uint8_t*>(msg->msg_iov[i].iov_base);
                pkt.payload.insert(pkt.payload.end(), base, base + msg->msg_iov[i].iov_len);
            }
            if (sa && msg->msg_namelen > 0 && msg->msg_namelen <= sizeof(pkt.destAddr)) {
                std::memcpy(&pkt.destAddr, sa, msg->msg_namelen);
                pkt.destLen = msg->msg_namelen;
            }
            g_queuedBytes += total;
            g_queue.push_back(std::move(pkt));
            g_queuedCount.store(static_cast<int>(g_queue.size()), std::memory_order_relaxed);
            return static_cast<ssize_t>(total);
        }
    }

    return orig(sockfd, msg, flags);
}

static void FlushQueuedPacketsAsync(std::deque<QueuedPacket>&& batch) {
    if (batch.empty()) return;
    bool paced = Config::Get().blink.pacedFlush;
    float pps = Config::Get().blink.flushRatePps;
    if (pps < 30.0f) pps = 30.0f;
    if (pps > 300.0f) pps = 300.0f;
    // Pace at ~2 packets per micro-burst so UE4 server's CharacterMovement speed/timestamp
    // validator accepts the replay instead of snapping/rubberbanding the client back.
    uint64_t burstDelayNs = static_cast<uint64_t>((2.0 / static_cast<double>(pps)) * 1e9);

    auto* heapBatch = new std::deque<QueuedPacket>(std::move(batch));
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        g_flushing.store(true, std::memory_order_release);
        SendToFn fnSendTo = g_orig_sendto ? g_orig_sendto : &sendto;
        SendFn   fnSend   = g_orig_send   ? g_orig_send   : &send;
        size_t sentInBurst = 0;
        for (const auto& pkt : *heapBatch) {
            if (pkt.sockfd < 0 || pkt.payload.empty()) continue;
            if (pkt.kind == QueuedPacket::Kind::SendTo && pkt.destLen > 0) {
                fnSendTo(pkt.sockfd, pkt.payload.data(), pkt.payload.size(), pkt.flags,
                         reinterpret_cast<const sockaddr*>(&pkt.destAddr), pkt.destLen);
            } else {
                fnSend(pkt.sockfd, pkt.payload.data(), pkt.payload.size(), pkt.flags);
            }
            if (paced && ++sentInBurst >= 2) {
                sentInBurst = 0;
                struct timespec ts;
                ts.tv_sec = static_cast<time_t>(burstDelayNs / 1000000000ULL);
                ts.tv_nsec = static_cast<long>(burstDelayNs % 1000000000ULL);
                nanosleep(&ts, nullptr);
            }
        }
        g_flushing.store(false, std::memory_order_release);
        delete heapBatch;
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

    for (size_t s = 0; s < nDataSegs; ++s) {
        const auto* seg = dataSegs[s];
        const auto* sects = reinterpret_cast<const struct section_64*>(seg + 1);
        for (uint32_t j = 0; j < seg->nsects; ++j) {
            uint32_t type = sects[j].flags & SECTION_TYPE;
            if (type != S_LAZY_SYMBOL_POINTERS && type != S_NON_LAZY_SYMBOL_POINTERS) continue;
            uint32_t indOff = sects[j].reserved1;
            size_t cnt = sects[j].size / sizeof(void*);
            void** table = reinterpret_cast<void**>(static_cast<uintptr_t>(slide) + sects[j].addr);
            vm_address_t pageStart = reinterpret_cast<vm_address_t>(table) & ~(vm_page_size - 1);
            vm_address_t pageEnd = (reinterpret_cast<vm_address_t>(table) + sects[j].size + vm_page_size - 1) & ~(vm_page_size - 1);
            vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE,
                       VM_PROT_READ | VM_PROT_WRITE);
            for (size_t k = 0; k < cnt; ++k) {
                uint32_t symIdx = indSyms[indOff + k];
                if (symIdx == INDIRECT_SYMBOL_ABS || symIdx == INDIRECT_SYMBOL_LOCAL ||
                    symIdx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
                const char* symName = strs + syms[symIdx].n_un.n_strx;
                if (symName[0] != '_') continue;
                const char* bare = symName + 1;
                for (const auto& rb : rebinds) {
                    if (std::strcmp(bare, rb.name) == 0) {
                        if (rb.orig && !*rb.orig && table[k] != rb.rep) {
                            *rb.orig = table[k];
                        }
                        table[k] = rb.rep;
                        break;
                    }
                }
            }
        }
    }
}

void InitHooks() {
    bool expected = false;
    if (!g_hooksInstalled.compare_exchange_strong(expected, true)) return;
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; ++i) {
        const char* name = _dyld_get_image_name(i);
        if (!name) continue;
        // Hook ShadowTrackerExtra main binary (where UE4 UNetDriver / FSocketBSD calls sendto/send)
        if (std::strstr(name, "ShadowTrackerExtra") && !std::strstr(name, ".dylib")) {
            RebindInImage(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
        }
    }
}

void SetActive(bool active, const FVector& currentWorldPos, float currentHp) {
    if (active) {
        InitHooks();
        {
            std::lock_guard<std::mutex> lk(g_queueMtx);
            g_queue.clear();
            g_queuedBytes = 0;
            g_queuedCount.store(0, std::memory_order_relaxed);
        }
        {
            std::lock_guard<std::mutex> lk(g_stateMtx);
            g_anchorPos = currentWorldPos;
            g_trail.clear();
            g_trail.push_back(currentWorldPos);
            g_startTime = std::chrono::steady_clock::now();
            g_lastTrailSample = g_startTime;
            g_lastHp = currentHp;
        }
        g_active.store(true, std::memory_order_release);
    } else {
        bool wasActive = g_active.exchange(false, std::memory_order_acq_rel);
        std::deque<QueuedPacket> toFlush;
        {
            std::lock_guard<std::mutex> lk(g_queueMtx);
            toFlush.swap(g_queue);
            g_queuedBytes = 0;
            g_queuedCount.store(0, std::memory_order_relaxed);
        }
        {
            std::lock_guard<std::mutex> lk(g_stateMtx);
            g_trail.clear();
        }
        if (wasActive && !toFlush.empty()) {
            FlushQueuedPacketsAsync(std::move(toFlush));
        }
    }
}

void Cancel() {
    g_active.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(g_queueMtx);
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
    if (!g_active.load(std::memory_order_relaxed)) return;

    // Flush immediately if we left the match or died (matches LiquidBounce WorldChange/Death flush)
    if (!world || !localPawn || isDead) {
        SetActive(false, currentWorldPos);
        return;
    }

    // Auto-cancel on damage: if local HP dropped since Blink started (e.g., server hit our frozen body),
    // drop queued packets immediately and stop Blink so we snap back cleanly instead of flushing into fire.
    if (Config::Get().blink.cancelOnDamage && currentHp >= 0.0f) {
        bool tookHit = false;
        {
            std::lock_guard<std::mutex> lk(g_stateMtx);
            if (g_lastHp < 0.0f) {
                g_lastHp = currentHp;
            } else if (currentHp < g_lastHp - 0.5f) {
                tookHit = true;
            } else if (currentHp > g_lastHp) {
                // Allow healing ticks to raise baseline so subsequent hit still triggers cancel
                g_lastHp = currentHp;
            }
        }
        if (tookHit) {
            Cancel();
            return;
        }
    }

    auto now = std::chrono::steady_clock::now();
    float elapsed = 0.0f;
    {
        std::lock_guard<std::mutex> lk(g_stateMtx);
        elapsed = std::chrono::duration<float>(now - g_startTime).count();
        float sinceSample = std::chrono::duration<float>(now - g_lastTrailSample).count();
        if (sinceSample >= 0.08f && g_trail.size() < 256) {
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

    float maxSec = Config::Get().blink.maxDurationSec;
    if (maxSec > 0.5f && elapsed >= maxSec) {
        // Auto-flush before server times out or rubberbands the UDP connection
        SetActive(false, currentWorldPos);
        return;
    }

    float maxDistM = Config::Get().blink.maxDistanceM;
    if (maxDistM > 2.0f) {
        FVector anchor{};
        {
            std::lock_guard<std::mutex> lk(g_stateMtx);
            anchor = g_anchorPos;
        }
        float movedM = anchor.DistToMeters(currentWorldPos);
        if (movedM >= maxDistM) {
            // Auto-flush before exceeding server movement-delta rubberband threshold
            SetActive(false, currentWorldPos);
        }
    }
}

bool IsActive() {
    return g_active.load(std::memory_order_relaxed);
}

float GetElapsedSeconds() {
    if (!g_active.load(std::memory_order_relaxed)) return 0.0f;
    std::lock_guard<std::mutex> lk(g_stateMtx);
    return std::chrono::duration<float>(std::chrono::steady_clock::now() - g_startTime).count();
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
