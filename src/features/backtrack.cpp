#include "backtrack.h"
#include "blink.h"
#include "../antiban/hook_log.h"
#include "../antiban/zolo_hooks.h"
#include "../core/config.h"
#include "../core/ue4_world.h"
#include "../core/ue4_names.h"
#include "../core/safe_mem.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <poll.h>
#include <netinet/in.h>
#include <errno.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstring>
#include <deque>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace Backtrack {

using Clock = std::chrono::steady_clock;

// ============================================================================
// Part 1: Smart Asymmetric Incoming UDP Delay (Mode 1 — Pure Network)
// ============================================================================
struct DelayedDatagram {
    int sockfd = -1;
    std::vector<uint8_t> data;
    sockaddr_storage srcAddr{};
    socklen_t srcLen = 0;
    Clock::time_point arriveTime{};
};

static std::atomic<bool> g_hooksInstalled{false};
static std::atomic<bool> g_holding{false};
static std::atomic<bool> g_flushing{false};
static std::atomic<int>  g_queuedCount{0};
static std::atomic<int>  g_activeDelayMs{0};

static std::mutex g_mtx;
static std::deque<DelayedDatagram> g_inQueue;
static size_t g_queuedBytes = 0;
static constexpr size_t kMaxQueuedPkts  = 1536;
static constexpr size_t kMaxQueuedBytes = 4 * 1024 * 1024;

static Clock::time_point g_lastCombatTime{};
static Clock::time_point g_holdStartTime{};
static Clock::time_point g_cooldownUntil{};
static bool g_hadCombat = false;
static float g_lastLocalHp = -1.0f;

// ============================================================================
// Part 2: True One-Sided Client-Side Actor Rewind (Mode 0 — 0ms Self-Lag)
// ============================================================================
struct ActorPosSample {
    Clock::time_point ts{};
    FVector worldPos{};
    FVector chestPos{};
    FVector headPos{};
    FVector neckPos{};
    FVector pelvisPos{};
    bool visible = false;
};

// Dense fixed-size ring of position samples (~14ms apart => ~450ms of history at 32 slots).
struct SampleRing {
    static constexpr size_t kCapacity = 32;
    std::array<ActorPosSample, kCapacity> slots{};
    size_t head = 0;   // next write index
    size_t count = 0;

    size_t Size() const { return count; }
    bool Empty() const { return count == 0; }
    void Clear() { head = 0; count = 0; }
    void Push(const ActorPosSample& s) {
        slots[head] = s;
        head = (head + 1) % kCapacity;
        if (count < kCapacity) ++count;
    }
    // 0 = oldest retained sample, Size()-1 = newest
    const ActorPosSample& At(size_t i) const {
        return slots[(head + kCapacity - count + i) % kCapacity];
    }
    const ActorPosSample& Back() const { return At(count - 1); }
};

struct ActorHistory {
    SampleRing samples;
    FVector lastLivePos{};
    bool currentlyRewound = false;
    FVector appliedRewindPos{};
    GhostPose appliedGhost{};
    Clock::time_point lastSeen{};
    Clock::time_point restoredAt{};
    FVector restoredPos{};
};

static constexpr int64_t kSampleIntervalMs = 14;
static constexpr float kMinRewindAgeMs = 25.0f;
static constexpr float kMaxRewindAgeMs = 185.0f;
static constexpr float kAgeScanStepMs = 10.0f;
static constexpr float kSelectRadiusPx = 260.0f;
static constexpr float kLockRadiusMul = 1.3f;
static constexpr float kSwitchMarginPx = 40.0f;

// Linear interpolation of root/chest/head between the two bracketing ring samples at an exact age.
// Returns false when the requested age falls outside the recorded history span.
static bool SampleAtAge(const ActorHistory& h, Clock::time_point now, float ageMs, ActorPosSample& out) {
    const size_t n = h.samples.Size();
    if (n < 2) return false;
    Clock::time_point target = now - std::chrono::duration_cast<Clock::duration>(
        std::chrono::duration<float, std::milli>(ageMs));
    const ActorPosSample* older = nullptr;
    const ActorPosSample* newer = nullptr;
    for (size_t i = 0; i < n; ++i) {
        const ActorPosSample& s = h.samples.At(i);
        if (s.ts <= target) {
            older = &s;
        } else {
            newer = &s;
            break;
        }
    }
    if (!older || !newer) return false;
    float spanMs = std::chrono::duration<float, std::milli>(newer->ts - older->ts).count();
    float t = (spanMs > 0.01f)
        ? std::chrono::duration<float, std::milli>(target - older->ts).count() / spanMs
        : 0.0f;
    if (t < 0.0f) t = 0.0f;
    if (t > 1.0f) t = 1.0f;

    out.ts = target;
    out.worldPos = older->worldPos + (newer->worldPos - older->worldPos) * t;
    out.chestPos = older->chestPos + (newer->chestPos - older->chestPos) * t;
    out.headPos = older->headPos + (newer->headPos - older->headPos) * t;
    out.neckPos = older->neckPos + (newer->neckPos - older->neckPos) * t;
    out.pelvisPos = older->pelvisPos + (newer->pelvisPos - older->pelvisPos) * t;
    out.visible = older->visible && newer->visible;
    return true;
}

static std::unordered_map<uintptr_t, ActorHistory> g_actorHist;
static uintptr_t g_btLockActor = 0;
static std::vector<RewindVisual> g_rewindVisuals;
static uintptr_t g_rewoundActor = 0;
static std::atomic<bool> g_rewinding{false};
static Clock::time_point g_lastRewindFireTime{};
static bool g_hadRewindFire = false;

using RecvFromFn = ssize_t (*)(int, void*, size_t, int, struct sockaddr*, socklen_t*);
using RecvFn     = ssize_t (*)(int, void*, size_t, int);
using RecvMsgFn  = ssize_t (*)(int, struct msghdr*, int);
using SelectFn   = int     (*)(int, fd_set*, fd_set*, fd_set*, struct timeval*);
using PollFn     = int     (*)(struct pollfd*, nfds_t, int);

static RecvFromFn g_orig_recvfrom = &recvfrom;
static RecvFn     g_orig_recv     = &recv;
static RecvMsgFn  g_orig_recvmsg  = &recvmsg;
static SelectFn   g_orig_select   = &select;
static PollFn     g_orig_poll     = &poll;

static inline bool IsFSocketBSDRecvCaller(uintptr_t lr) {
    static uintptr_t s_start = 0;
    static uintptr_t s_end   = 0;
    if (s_start == 0) {
        uintptr_t base = Mem::GetImageBase("ShadowTrackerExtra", true);
        if (base) {
            s_start = base + 0x5621EA0; // FSocketBSD::RecvFrom start
            s_end   = base + 0x5622104; // FSocketBSD::Recv end
        }
    }
    return s_start != 0 && lr >= s_start && lr < s_end;
}

static std::atomic<int> g_gameUdpSock{-1};

static inline bool IsGameUdpSocket(int sockfd, const struct sockaddr* addr) {
    int sockType = 0;
    socklen_t optLen = sizeof(sockType);
    if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &sockType, &optLen) != 0) return false;
    if (sockType != SOCK_DGRAM) return false;

    uint16_t port = 0;
    bool isLoopback = false;
    sockaddr_storage ss{};
    const sockaddr* sa = addr;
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
            if ((ntohl(sin->sin_addr.s_addr) >> 24) == 127) isLoopback = true;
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

static constexpr int64_t kMaxPacketAgeMs = 600;
static constexpr int64_t kTickWatchdogMs = 400;
static std::atomic<int64_t> g_lastTickMs{0};

static inline int64_t SteadyNowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
}

// Returns true while Tick is alive and holding. If Tick stops (stall, world unload, menu pause),
// force a flush so the game UDP socket never stays held indefinitely.
static inline bool HoldingActive() {
    if (g_holding.load(std::memory_order_relaxed)) {
        int64_t nowMs = SteadyNowMs();
        int64_t last = g_lastTickMs.load(std::memory_order_relaxed);
        if (last == 0 || (nowMs - last) > kTickWatchdogMs) {
            g_holding.store(false, std::memory_order_release);
            g_flushing.store(true, std::memory_order_release);
        }
    }
    return g_holding.load(std::memory_order_relaxed);
}

static inline bool PacketRipeLocked(const DelayedDatagram& pkt, int delayMs, bool releaseAll,
                                    Clock::time_point now) {
    if (releaseAll) return true;
    auto ageMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - pkt.arriveTime).count();
    return ageMs >= delayMs || ageMs >= kMaxPacketAgeMs;
}

static inline bool HasReadyPacketLocked(int sockfd, Clock::time_point now) {
    if (g_inQueue.empty()) return false;
    int delayMs = g_activeDelayMs.load(std::memory_order_relaxed);
    bool releaseAll = g_flushing.load(std::memory_order_relaxed) || !g_holding.load(std::memory_order_relaxed);
    for (const auto& pkt : g_inQueue) {
        if (pkt.sockfd != sockfd) continue;
        return PacketRipeLocked(pkt, delayMs, releaseAll, now); // preserve FIFO order per socket
    }
    return false;
}

// Milliseconds until the head packet for sockfd becomes ripe, or -1 when nothing is queued for it.
static inline int NextRipeDelayMsLocked(int sockfd, Clock::time_point now) {
    if (g_inQueue.empty()) return -1;
    int delayMs = g_activeDelayMs.load(std::memory_order_relaxed);
    bool releaseAll = g_flushing.load(std::memory_order_relaxed) || !g_holding.load(std::memory_order_relaxed);
    for (const auto& pkt : g_inQueue) {
        if (pkt.sockfd != sockfd) continue;
        if (releaseAll) return 0;
        int64_t effective = (delayMs < kMaxPacketAgeMs) ? delayMs : kMaxPacketAgeMs;
        auto ageMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - pkt.arriveTime).count();
        if (ageMs >= effective) return 0;
        return static_cast<int>(effective - ageMs);
    }
    return -1;
}

static bool PopReadyPacketLocked(int sockfd, Clock::time_point now, DelayedDatagram& out) {
    int delayMs = g_activeDelayMs.load(std::memory_order_relaxed);
    bool releaseAll = g_flushing.load(std::memory_order_relaxed) || !g_holding.load(std::memory_order_relaxed);
    for (auto it = g_inQueue.begin(); it != g_inQueue.end(); ++it) {
        if (it->sockfd != sockfd) continue;
        auto ageMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - it->arriveTime).count();
        if (!releaseAll && ageMs < delayMs && ageMs < kMaxPacketAgeMs) {
            return false; // head packet for this socket isn't ripe yet; preserve order
        }
        out = std::move(*it);
        g_queuedBytes = (g_queuedBytes >= out.data.size()) ? (g_queuedBytes - out.data.size()) : 0;
        g_inQueue.erase(it);
        g_queuedCount.store(static_cast<int>(g_inQueue.size()), std::memory_order_relaxed);
        return true;
    }
    return false;
}

static void DrainKernelIntoQueue(int sockfd) {
    RecvFromFn orig = g_orig_recvfrom ? g_orig_recvfrom : &recvfrom;
    uint8_t tmp[4096];
    for (int iter = 0; iter < 16; ++iter) {
        {
            std::lock_guard<std::mutex> lk(g_mtx);
            if (g_inQueue.size() >= kMaxQueuedPkts || g_queuedBytes >= kMaxQueuedBytes) break;
        }
        sockaddr_storage src{};
        socklen_t srclen = sizeof(src);
        ssize_t n = orig(sockfd, tmp, sizeof(tmp), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&src), &srclen);
        if (n <= 0) break;
        if (!IsGameUdpSocket(sockfd, reinterpret_cast<const sockaddr*>(&src))) {
            DelayedDatagram pkt;
            pkt.sockfd = sockfd;
            pkt.data.assign(tmp, tmp + n);
            if (srclen > 0 && srclen <= sizeof(pkt.srcAddr)) {
                std::memcpy(&pkt.srcAddr, &src, srclen);
                pkt.srcLen = srclen;
            }
            pkt.arriveTime = Clock::time_point{};
            std::lock_guard<std::mutex> lk(g_mtx);
            g_queuedBytes += pkt.data.size();
            g_inQueue.push_front(std::move(pkt));
            g_queuedCount.store(static_cast<int>(g_inQueue.size()), std::memory_order_relaxed);
            break;
        }
        DelayedDatagram pkt;
        pkt.sockfd = sockfd;
        pkt.data.assign(tmp, tmp + n);
        if (srclen > 0 && srclen <= sizeof(pkt.srcAddr)) {
            std::memcpy(&pkt.srcAddr, &src, srclen);
            pkt.srcLen = srclen;
        }
        pkt.arriveTime = Clock::now();
        std::lock_guard<std::mutex> lk(g_mtx);
        g_queuedBytes += pkt.data.size();
        g_inQueue.push_back(std::move(pkt));
        g_queuedCount.store(static_cast<int>(g_inQueue.size()), std::memory_order_relaxed);
    }
}

static ssize_t HookRecvFrom(int sockfd, void* buf, size_t len, int flags,
                            struct sockaddr* src_addr, socklen_t* addrlen) {
    RecvFromFn orig = g_orig_recvfrom ? g_orig_recvfrom : &recvfrom;
    uintptr_t lr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    const bool fromUE4 = IsFSocketBSDRecvCaller(lr);
    if (fromUE4 && IsGameUdpSocket(sockfd, nullptr)) {
        g_gameUdpSock.store(sockfd, std::memory_order_relaxed);
    }
    bool holding = HoldingActive();
    bool hasQueued = g_queuedCount.load(std::memory_order_relaxed) > 0;
    if ((!holding && !hasQueued) || (flags & MSG_PEEK) || !buf || len == 0 || !fromUE4) {
        if (fromUE4) HookLog::Record(HookLog::HookId::Backtrack, false, "recvfrom", "pass");
        return orig(sockfd, buf, len, flags, src_addr, addrlen);
    }
    HookLog::Record(HookLog::HookId::Backtrack, holding, "recvfrom", holding ? "held UDP" : "drain");
    if (!IsGameUdpSocket(sockfd, nullptr)) {
        return orig(sockfd, buf, len, flags, src_addr, addrlen);
    }

    if (holding) {
        DrainKernelIntoQueue(sockfd);
    }

    DelayedDatagram pkt;
    bool got = false;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        got = PopReadyPacketLocked(sockfd, Clock::now(), pkt);
    }
    if (got) {
        size_t copyLen = (pkt.data.size() < len) ? pkt.data.size() : len;
        std::memcpy(buf, pkt.data.data(), copyLen);
        if (src_addr && addrlen && pkt.srcLen > 0) {
            socklen_t cpyAddr = (*addrlen < pkt.srcLen) ? *addrlen : pkt.srcLen;
            std::memcpy(src_addr, &pkt.srcAddr, cpyAddr);
            *addrlen = pkt.srcLen;
        }
        return static_cast<ssize_t>(copyLen);
    }

    if (holding) {
        errno = EAGAIN;
        return -1;
    }
    return orig(sockfd, buf, len, flags, src_addr, addrlen);
}

static ssize_t HookRecv(int sockfd, void* buf, size_t len, int flags) {
    RecvFn orig = g_orig_recv ? g_orig_recv : &recv;
    uintptr_t lr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    const bool fromUE4 = IsFSocketBSDRecvCaller(lr);
    if (fromUE4 && IsGameUdpSocket(sockfd, nullptr)) {
        g_gameUdpSock.store(sockfd, std::memory_order_relaxed);
    }
    bool holding = HoldingActive();
    bool hasQueued = g_queuedCount.load(std::memory_order_relaxed) > 0;
    if ((!holding && !hasQueued) || (flags & MSG_PEEK) || !buf || len == 0 || !fromUE4) {
        return orig(sockfd, buf, len, flags);
    }
    if (!IsGameUdpSocket(sockfd, nullptr)) {
        return orig(sockfd, buf, len, flags);
    }
    if (holding) {
        DrainKernelIntoQueue(sockfd);
    }
    DelayedDatagram pkt;
    bool got = false;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        got = PopReadyPacketLocked(sockfd, Clock::now(), pkt);
    }
    if (got) {
        size_t copyLen = (pkt.data.size() < len) ? pkt.data.size() : len;
        std::memcpy(buf, pkt.data.data(), copyLen);
        return static_cast<ssize_t>(copyLen);
    }
    if (holding) {
        errno = EAGAIN;
        return -1;
    }
    return orig(sockfd, buf, len, flags);
}

static ssize_t HookRecvMsg(int sockfd, struct msghdr* msg, int flags) {
    RecvMsgFn orig = g_orig_recvmsg ? g_orig_recvmsg : &recvmsg;
    uintptr_t lr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    const bool fromUE4 = IsFSocketBSDRecvCaller(lr);
    bool holding = HoldingActive();
    bool hasQueued = g_queuedCount.load(std::memory_order_relaxed) > 0;
    if ((!holding && !hasQueued) || (flags & MSG_PEEK) || !msg || msg->msg_iovlen <= 0 || !msg->msg_iov || !fromUE4) {
        return orig(sockfd, msg, flags);
    }
    if (!IsGameUdpSocket(sockfd, nullptr)) {
        return orig(sockfd, msg, flags);
    }
    if (holding) {
        DrainKernelIntoQueue(sockfd);
    }
    DelayedDatagram pkt;
    bool got = false;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        got = PopReadyPacketLocked(sockfd, Clock::now(), pkt);
    }
    if (got) {
        size_t offset = 0;
        for (int i = 0; i < msg->msg_iovlen && offset < pkt.data.size(); ++i) {
            size_t avail = pkt.data.size() - offset;
            size_t take = (avail < msg->msg_iov[i].iov_len) ? avail : msg->msg_iov[i].iov_len;
            if (take > 0 && msg->msg_iov[i].iov_base) {
                std::memcpy(msg->msg_iov[i].iov_base, pkt.data.data() + offset, take);
                offset += take;
            }
        }
        if (msg->msg_name && msg->msg_namelen > 0 && pkt.srcLen > 0) {
            socklen_t cpy = (msg->msg_namelen < pkt.srcLen) ? msg->msg_namelen : pkt.srcLen;
            std::memcpy(msg->msg_name, &pkt.srcAddr, cpy);
            msg->msg_namelen = pkt.srcLen;
        }
        msg->msg_controllen = 0;
        msg->msg_flags = 0;
        return static_cast<ssize_t>(offset);
    }
    if (holding) {
        errno = EAGAIN;
        return -1;
    }
    return orig(sockfd, msg, flags);
}

static int CountFdSet(const fd_set* s, int nfds) {
    int count = 0;
    int limit = (nfds < FD_SETSIZE) ? nfds : FD_SETSIZE;
    for (int fd = 0; fd < limit; ++fd) {
        if (FD_ISSET(fd, s)) ++count;
    }
    return count;
}

static bool AnyFdSet(const fd_set* s, int nfds) {
    int limit = (nfds < FD_SETSIZE) ? nfds : FD_SETSIZE;
    for (int fd = 0; fd < limit; ++fd) {
        if (FD_ISSET(fd, s)) return true;
    }
    return false;
}

static int HookSelect(int nfds, fd_set* readfds, fd_set* writefds, fd_set* errorfds, struct timeval* timeout) {
    SelectFn orig = g_orig_select ? g_orig_select : &select;
    int gameFd = g_gameUdpSock.load(std::memory_order_relaxed);
    if (!readfds || nfds <= 0 || gameFd < 0 || gameFd >= nfds || gameFd >= FD_SETSIZE ||
        !FD_ISSET(gameFd, readfds)) {
        return orig(nfds, readfds, writefds, errorfds, timeout);
    }
    bool holding = HoldingActive();
    if (!holding && g_queuedCount.load(std::memory_order_relaxed) == 0) {
        return orig(nfds, readfds, writefds, errorfds, timeout);
    }

    const bool hasWrite = writefds != nullptr;
    const bool hasError = errorfds != nullptr;
    fd_set otherRead = *readfds;
    FD_CLR(gameFd, &otherRead);

    Clock::time_point start = Clock::now();
    Clock::time_point deadline{};
    bool haveDeadline = false;
    if (timeout) {
        int64_t us = static_cast<int64_t>(timeout->tv_sec) * 1000000LL + timeout->tv_usec;
        if (us < 0) us = 0;
        deadline = start + std::chrono::microseconds(us);
        haveDeadline = true;
    }

    int stalledLoops = 0;
    for (;;) {
        Clock::time_point now = Clock::now();
        holding = HoldingActive();
        bool drainedAny = false;
        if (holding) {
            {
                std::lock_guard<std::mutex> lk(g_mtx);
                if (g_inQueue.size() >= kMaxQueuedPkts) g_flushing.store(true, std::memory_order_release);
            }
            int qBefore = g_queuedCount.load(std::memory_order_relaxed);
            DrainKernelIntoQueue(gameFd);
            drainedAny = g_queuedCount.load(std::memory_order_relaxed) != qBefore;
        }
        bool qReady = false;
        int nextRipeMs = -1;
        {
            std::lock_guard<std::mutex> lk(g_mtx);
            qReady = HasReadyPacketLocked(gameFd, now);
            if (!qReady) nextRipeMs = NextRipeDelayMsLocked(gameFd, now);
        }
        if (qReady) {
            fd_set r = otherRead;
            fd_set w{};
            fd_set e{};
            if (hasWrite) w = *writefds;
            if (hasError) e = *errorfds;
            timeval zero{0, 0};
            int r2 = orig(nfds, &r, hasWrite ? &w : nullptr, hasError ? &e : nullptr, &zero);
            if (r2 < 0) return -1;
            *readfds = r;
            FD_SET(gameFd, readfds);
            if (hasWrite) *writefds = w;
            if (hasError) *errorfds = e;
            return r2 + 1;
        }

        long waitMs = -1;
        if (haveDeadline) {
            long rem = static_cast<long>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem <= 0) {
                FD_ZERO(readfds);
                if (hasWrite) FD_ZERO(writefds);
                if (hasError) FD_ZERO(errorfds);
                return 0;
            }
            waitMs = rem;
        }
        if (nextRipeMs >= 0 && (waitMs < 0 || nextRipeMs < waitMs)) waitMs = nextRipeMs;
        if (waitMs == 0) waitMs = 1;
        timeval tv{};
        timeval* tvp = nullptr;
        if (waitMs >= 0) {
            tv.tv_sec = waitMs / 1000;
            tv.tv_usec = (waitMs % 1000) * 1000;
            tvp = &tv;
        }
        fd_set r = otherRead;
        FD_SET(gameFd, &r);
        fd_set w{};
        fd_set e{};
        if (hasWrite) w = *writefds;
        if (hasError) e = *errorfds;
        int r2 = orig(nfds, &r, hasWrite ? &w : nullptr, hasError ? &e : nullptr, tvp);
        if (r2 < 0) return -1;
        if (r2 == 0) continue;

        bool gameKernelReady = FD_ISSET(gameFd, &r);
        FD_CLR(gameFd, &r);

        bool anyOther = AnyFdSet(&r, nfds);
        if (!anyOther && hasWrite) anyOther = AnyFdSet(&w, nfds);
        if (!anyOther && hasError) anyOther = AnyFdSet(&e, nfds);
        bool reportGame = gameKernelReady && !holding;
        if (!anyOther && !reportGame) {
            if (drainedAny) {
                stalledLoops = 0;
                continue;
            }
            // Kernel said readable twice in a row without any new datagram (e.g. pending socket
            // error): pass readability through so the game can handle it instead of spinning.
            if (++stalledLoops >= 2) reportGame = true;
            else continue;
        }

        bool qReady2 = false;
        {
            std::lock_guard<std::mutex> lk(g_mtx);
            qReady2 = HasReadyPacketLocked(gameFd, Clock::now());
        }
        *readfds = r;
        if (qReady2 || reportGame) FD_SET(gameFd, readfds);
        if (hasWrite) *writefds = w;
        if (hasError) *errorfds = e;
        int count = CountFdSet(readfds, nfds);
        if (hasWrite) count += CountFdSet(writefds, nfds);
        if (hasError) count += CountFdSet(errorfds, nfds);
        return count;
    }
}

static int HookPoll(struct pollfd* fds, nfds_t nfds, int timeout) {
    PollFn orig = g_orig_poll ? g_orig_poll : &poll;
    if (!fds || nfds == 0) return orig(fds, nfds, timeout);
    int gameFd = g_gameUdpSock.load(std::memory_order_relaxed);
    int gameIdx = -1;
    if (gameFd >= 0) {
        for (nfds_t i = 0; i < nfds; ++i) {
            if (fds[i].fd == gameFd && (fds[i].events & (POLLIN | POLLPRI))) {
                gameIdx = static_cast<int>(i);
                break;
            }
        }
    }
    bool holding = HoldingActive();
    if (gameIdx < 0 || (!holding && g_queuedCount.load(std::memory_order_relaxed) == 0)) {
        return orig(fds, nfds, timeout);
    }

    std::vector<struct pollfd> tmp(nfds);
    Clock::time_point start = Clock::now();
    Clock::time_point deadline{};
    bool haveDeadline = timeout >= 0;
    if (haveDeadline) deadline = start + std::chrono::milliseconds(timeout);

    int stalledLoops = 0;
    for (;;) {
        Clock::time_point now = Clock::now();
        holding = HoldingActive();
        bool drainedAny = false;
        if (holding) {
            {
                std::lock_guard<std::mutex> lk(g_mtx);
                if (g_inQueue.size() >= kMaxQueuedPkts) g_flushing.store(true, std::memory_order_release);
            }
            int qBefore = g_queuedCount.load(std::memory_order_relaxed);
            DrainKernelIntoQueue(gameFd);
            drainedAny = g_queuedCount.load(std::memory_order_relaxed) != qBefore;
        }
        bool qReady = false;
        int nextRipeMs = -1;
        {
            std::lock_guard<std::mutex> lk(g_mtx);
            qReady = HasReadyPacketLocked(gameFd, now);
            if (!qReady) nextRipeMs = NextRipeDelayMsLocked(gameFd, now);
        }
        if (qReady) {
            for (nfds_t i = 0; i < nfds; ++i) tmp[i] = fds[i];
            tmp[gameIdx].fd = -1;
            tmp[gameIdx].revents = 0;
            int r = orig(tmp.data(), nfds, 0);
            if (r < 0) return -1;
            for (nfds_t i = 0; i < nfds; ++i) fds[i].revents = tmp[i].revents;
            fds[gameIdx].revents |= POLLIN;
            return r + 1;
        }

        long waitMs = -1;
        if (haveDeadline) {
            long rem = static_cast<long>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem <= 0) {
                for (nfds_t i = 0; i < nfds; ++i) fds[i].revents = 0;
                return 0;
            }
            waitMs = rem;
        }
        if (nextRipeMs >= 0 && (waitMs < 0 || nextRipeMs < waitMs)) waitMs = nextRipeMs;
        if (waitMs == 0) waitMs = 1;
        int outTimeout = (waitMs < 0) ? -1 : static_cast<int>(waitMs);
        for (nfds_t i = 0; i < nfds; ++i) tmp[i] = fds[i];
        int r = orig(tmp.data(), nfds, outTimeout);
        if (r < 0) return -1;
        if (r == 0) continue;

        bool anyOther = false;
        bool gameKernelReady = false;
        uint16_t gameOtherBits = 0;
        for (nfds_t i = 0; i < nfds; ++i) {
            if (static_cast<int>(i) == gameIdx) {
                if (tmp[i].revents & (POLLIN | POLLPRI)) gameKernelReady = true;
                gameOtherBits = tmp[i].revents & static_cast<uint16_t>(~(POLLIN | POLLPRI));
                if (gameOtherBits != 0) anyOther = true;
                continue;
            }
            if (tmp[i].revents != 0) anyOther = true;
        }
        bool reportGame = gameKernelReady && !holding;
        if (!anyOther && !reportGame) {
            if (drainedAny) {
                stalledLoops = 0;
                continue;
            }
            if (++stalledLoops >= 2) reportGame = true;
            else continue;
        }

        bool qReady2 = false;
        {
            std::lock_guard<std::mutex> lk(g_mtx);
            qReady2 = HasReadyPacketLocked(gameFd, Clock::now());
        }
        for (nfds_t i = 0; i < nfds; ++i) {
            fds[i].revents = (static_cast<int>(i) == gameIdx) ? 0 : tmp[i].revents;
        }
        fds[gameIdx].revents |= gameOtherBits;
        if (qReady2 || reportGame) fds[gameIdx].revents |= POLLIN;
        int count = 0;
        for (nfds_t i = 0; i < nfds; ++i) {
            if (fds[i].revents != 0) ++count;
        }
        return count;
    }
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
    if (!symtab || !dysymtab || !linkedit || dysymtab->nindirectsyms == 0) {
        const Antiban::ChainedGotBinding chained[] = {
            { "recvfrom", reinterpret_cast<void*>(&HookRecvFrom), reinterpret_cast<void**>(&g_orig_recvfrom) },
            { "recv",     reinterpret_cast<void*>(&HookRecv),     reinterpret_cast<void**>(&g_orig_recv) },
            { "recvmsg",  reinterpret_cast<void*>(&HookRecvMsg),  reinterpret_cast<void**>(&g_orig_recvmsg) },
            { "select",   reinterpret_cast<void*>(&HookSelect),   reinterpret_cast<void**>(&g_orig_select) },
            { "poll",     reinterpret_cast<void*>(&HookPoll),     reinterpret_cast<void**>(&g_orig_poll) },
        };
        Antiban::RebindGotTableInImage(mh, slide, chained, sizeof(chained) / sizeof(chained[0]));
        return;
    }

    uintptr_t linkeditBase = static_cast<uintptr_t>(slide) + linkedit->vmaddr - linkedit->fileoff;
    const auto* syms = reinterpret_cast<const struct nlist_64*>(linkeditBase + symtab->symoff);
    const char* strs = reinterpret_cast<const char*>(linkeditBase + symtab->stroff);
    const uint32_t* indSyms = reinterpret_cast<const uint32_t*>(linkeditBase + dysymtab->indirectsymoff);

    struct Rebind { const char* name; void* rep; void** orig; };
    Rebind rebinds[] = {
        { "recvfrom", reinterpret_cast<void*>(&HookRecvFrom), reinterpret_cast<void**>(&g_orig_recvfrom) },
        { "recv",     reinterpret_cast<void*>(&HookRecv),     reinterpret_cast<void**>(&g_orig_recv) },
        { "recvmsg",  reinterpret_cast<void*>(&HookRecvMsg),  reinterpret_cast<void**>(&g_orig_recvmsg) },
        { "select",   reinterpret_cast<void*>(&HookSelect),   reinterpret_cast<void**>(&g_orig_select) },
        { "poll",     reinterpret_cast<void*>(&HookPoll),     reinterpret_cast<void**>(&g_orig_poll) },
    };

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
        if (std::strstr(name, "ShadowTrackerExtra") && !std::strstr(name, ".dylib")) {
            RebindInImage(Mem::RawDyldGetImageHeader(i), Mem::RawDyldGetImageSlide(i));
        }
    }
}

// Self-calibrating Engine.Actor.K2_SetActorLocation caller (updates RootComponent + attached Mesh
// + hitboxes cleanly in UE4's physics Broadphase so client bullet trace hits the rewound enemy!).
struct SetLocLayout {
    bool valid = false;
    uintptr_t fn = 0;
    int32_t offLoc = 0;
    int32_t offSweep = 12;
    int32_t offTeleport = -1;
    int32_t offRet = -1;
};

static bool ResolveSetLocLayout(SetLocLayout& lay) {
    lay = SetLocLayout{};
    uintptr_t fn = UE4Names::GetCachedFunction("Function Engine.Actor.K2_SetActorLocation");
    if (!Mem::IsValidPtr(fn)) return false;
    lay.fn = fn;
    uintptr_t children = Mem::Read<uintptr_t>(fn + 0x38);
    uintptr_t propLoc = 0, propSweep = 0;
    for (uintptr_t p = children; Mem::IsValidPtr(p); p = Mem::Read<uintptr_t>(p + 0x28)) {
        std::string nm = UE4Names::GetObjectName(p);
        if (nm == "NewLocation") propLoc = p;
        else if (nm == "bSweep") propSweep = p;
    }
    int32_t offField = -1;
    if (propLoc && propSweep) {
        for (int32_t cand : { 0x44, 0x48, 0x40, 0x4C, 0x50 }) {
            if (Mem::Read<int32_t>(propLoc + cand) == 0 && Mem::Read<int32_t>(propSweep + cand) == 12) {
                offField = cand;
                break;
            }
        }
    }
    if (offField >= 0) {
        for (uintptr_t p = children; Mem::IsValidPtr(p); p = Mem::Read<uintptr_t>(p + 0x28)) {
            std::string nm = UE4Names::GetObjectName(p);
            int32_t off = Mem::Read<int32_t>(p + offField);
            if (off < 0 || off >= 384) continue;
            if (nm == "NewLocation") lay.offLoc = off;
            else if (nm == "bSweep") lay.offSweep = off;
            else if (nm == "bTeleport") lay.offTeleport = off;
            else if (nm == "ReturnValue") lay.offRet = off;
        }
    }
    lay.valid = true;
    return true;
}

static bool SetActorLocationFast(uintptr_t actor, const FVector& loc) {
    if (!Mem::IsValidPtr(actor)) return false;
    static SetLocLayout s_lay;
    if (!s_lay.valid || !UE4Names::IsLiveUFunction(s_lay.fn)) {
        if (!ResolveSetLocLayout(s_lay)) return false;
    }
    if (!Mem::IsValidPtr(s_lay.fn)) return false;
    uint8_t params[384]{};
    std::memcpy(params + s_lay.offLoc, &loc, sizeof(FVector));
    params[s_lay.offSweep] = 0; // no sweep blockage
    if (s_lay.offTeleport >= 0) params[s_lay.offTeleport] = 1; // bTeleport = true
    UE4Names::ProcessEvent(actor, s_lay.fn, params);
    return true;
}

static void RestoreAllRewoundActors() {
    for (auto& kv : g_actorHist) {
        if (kv.second.currentlyRewound) {
            if (Mem::IsValidPtr(kv.first) && !(Mem::Read<uint8_t>(kv.first + Offsets::Char_bDead) & 1)) {
                SetActorLocationFast(kv.first, kv.second.lastLivePos);
            }
            kv.second.currentlyRewound = false;
            kv.second.restoredAt = Clock::now();
            kv.second.restoredPos = kv.second.lastLivePos;
        }
    }
    g_rewoundActor = 0;
    g_rewinding.store(false, std::memory_order_release);
}

void FlushNow() {
    g_holding.store(false, std::memory_order_release);
    g_flushing.store(true, std::memory_order_release);
    RestoreAllRewoundActors();
}

void Tick(uintptr_t world, uintptr_t localPawn,
          const std::vector<UE4::PlayerSnapshot>& players,
          const FMinimalViewInfo& pov, float screenW, float screenH,
          bool isFiring, bool isADS,
          float localHp, bool isDead) {
    const auto& bt = Config::Get().backtrack;
    Clock::time_point now = Clock::now();
    g_lastTickMs.store(SteadyNowMs(), std::memory_order_relaxed);
    g_rewindVisuals.clear();

    if (!world || !localPawn) {
        RestoreAllRewoundActors();
        std::lock_guard<std::mutex> lk(g_mtx);
        g_inQueue.clear();
        g_queuedBytes = 0;
        g_queuedCount.store(0, std::memory_order_relaxed);
        g_holding.store(false, std::memory_order_relaxed);
        g_flushing.store(false, std::memory_order_relaxed);
        g_rewinding.store(false, std::memory_order_relaxed);
        g_actorHist.clear();
        g_rewoundActor = 0;
        g_btLockActor = 0;
        g_hadCombat = false;
        g_hadRewindFire = false;
        g_lastLocalHp = -1.0f;
        return;
    }

    if (!bt.enabled || isDead || (bt.style == 1 && Config::Get().blink.mode != 3 && (Blink::IsActive() || Blink::IsDraining()))) {
        g_holding.store(false, std::memory_order_release);
        g_flushing.store(g_queuedCount.load(std::memory_order_relaxed) > 0, std::memory_order_release);
        RestoreAllRewoundActors();
        g_btLockActor = 0;
        g_hadCombat = false;
        g_hadRewindFire = false;
        g_lastLocalHp = localHp;
        return;
    }

    // Cap effective delay inside UE4 server lag-compensation envelope so ShootVertify/ProjectileVertify stay clean
    int clampDelay = static_cast<int>(bt.delayMs);
    if (clampDelay < 30) clampDelay = 30;
    if (clampDelay > 240) clampDelay = 240;
    if (isFiring && clampDelay > 185) {
        clampDelay = 185;
    }
    g_activeDelayMs.store(clampDelay, std::memory_order_relaxed);

    // ========================================================================
    // Style 0: True One-Sided Client-Side Actor Rewind (0ms Self-Lag — Most OP)
    // ========================================================================
    if (bt.style == 0) {
        // Ensure zero UDP packet holding when running pure Client Rewind
        g_holding.store(false, std::memory_order_release);
        if (g_queuedCount.load(std::memory_order_relaxed) > 0) {
            g_flushing.store(true, std::memory_order_release);
        } else {
            g_flushing.store(false, std::memory_order_release);
        }
        g_lastLocalHp = localHp;

        // 1. Update rolling position + visibility ring buffer for every live enemy
        float maxWindowMs = static_cast<float>(clampDelay);
        for (const auto& p : players) {
            if (!p.actor || p.isTeammate || p.isKnocked) continue;
            auto& h = g_actorHist[p.actor];
            h.lastSeen = now;

            // If we rewound this actor last frame and replication didn't overwrite it yet
            // (within 15cm of our applied rewind pos), keep its true lastLivePos intact!
            bool isStillAtRewind = h.currentlyRewound &&
                (p.worldPos.DistToMeters(h.appliedRewindPos) < 0.18f);

            if (!isStillAtRewind) {
                // After a restore, replication may still report the restored (stale) position for a
                // few frames; do not push that as a fresh sample (it would look like a recent, far
                // away position and poison the rewind candidate list).
                bool justRestored = h.restoredAt.time_since_epoch().count() != 0 &&
                    std::chrono::duration_cast<std::chrono::milliseconds>(now - h.restoredAt).count() < 120 &&
                    p.worldPos.DistToMeters(h.restoredPos) < 0.35f;
                h.lastLivePos = p.worldPos;
                h.currentlyRewound = false;
                bool shouldSample = !justRestored && h.samples.Empty();
                if (!shouldSample && !justRestored) {
                    auto dtMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - h.samples.Back().ts).count();
                    if (dtMs >= kSampleIntervalMs) shouldSample = true;
                }
                if (shouldSample) {
                    ActorPosSample smp;
                    smp.ts = now;
                    smp.worldPos = p.worldPos;
                    smp.chestPos = p.bones[UE4::B_CHEST];
                    smp.headPos = p.bones[UE4::B_HEAD];
                    smp.neckPos = p.bones[UE4::B_NECK];
                    smp.pelvisPos = p.bones[UE4::B_PELVIS];
                    smp.visible = p.isVisible;
                    h.samples.Push(smp);
                }
            }
        }

        // Prune stale actors no longer in the world
        if (g_actorHist.size() > 96) {
            for (auto it = g_actorHist.begin(); it != g_actorHist.end(); ) {
                float unseenSec = std::chrono::duration<float>(now - it->second.lastSeen).count();
                if (unseenSec > 2.5f) it = g_actorHist.erase(it);
                else ++it;
            }
        }

        // 2. Determine if rewind trigger is active
        bool triggerActive = false;
        if (bt.mode == 0) {
            if (isFiring || (bt.triggerOnADS && isADS)) {
                g_lastRewindFireTime = now;
                g_hadRewindFire = true;
            }
            if (g_hadRewindFire) {
                auto sinceMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - g_lastRewindFireTime).count();
                if (sinceMs <= static_cast<int64_t>(bt.sustainMs)) triggerActive = true;
                else g_hadRewindFire = false;
            }
        } else if (bt.mode == 1) {
            triggerActive = isFiring || isADS;
        } else {
            triggerActive = true;
        }

        // 3. Pick the best rewind candidate per enemy by scanning exact ages (10ms steps) over the
        //    dense sample ring, interpolating root/chest/head between the bracketing samples:
        //    - Enemy visible: pick the age whose interpolated chest is closest to the crosshair.
        //    - Enemy ducked behind cover (!p.isVisible): cover rewind — use the NEWEST sample where
        //      they were still visible inside the rewind window.
        float cx = screenW * 0.5f;
        float cy = screenH * 0.5f;
        const float maxAgeMs = (maxWindowMs < kMaxRewindAgeMs) ? maxWindowMs : kMaxRewindAgeMs;

        struct BtCandidate {
            uintptr_t actor = 0;
            FVector rewindPos{};
            float dPx = 1e9f;
            GhostPose ghost{};
            float ageMs = 0.0f;
        };
        std::vector<BtCandidate> candidates;
        candidates.reserve(players.size());

        for (const auto& p : players) {
            if (!p.actor || p.isTeammate || p.isKnocked || p.distanceMeters > bt.maxRangeM) continue;
            // Skip vehicle / high-speed targets to avoid large ShootVertify hit displacement
            if (std::hypotf(p.velocity.X, p.velocity.Y) > 950.0f) continue;
            auto it = g_actorHist.find(p.actor);
            if (it == g_actorHist.end() || it->second.samples.Size() < 2) continue;
            auto& h = it->second;

            // While the actor is pinned at its rewound position no new samples are pushed; anchor
            // the age scan to the newest sample so the history window does not age out mid-hold.
            Clock::time_point refNow = h.currentlyRewound ? h.samples.Back().ts : now;
            const bool coverRewind = !p.isVisible;
            ActorPosSample bestSmp{};
            float bestAgeMs = 0.0f;
            float bestScore = 1e9f;
            bool found = false;

            for (float ageMs = kMinRewindAgeMs; ageMs <= maxAgeMs + 0.01f; ageMs += kAgeScanStepMs) {
                ActorPosSample smp;
                if (!SampleAtAge(h, refNow, ageMs, smp)) continue;
                if (coverRewind && !smp.visible) continue;
                // Must have actually moved at least 25cm from live pos, and stay within 1.85m
                // server lag-compensation envelope so ShootVertify/ProjectileVertify never flags hit deltas.
                float rewindDistM = smp.worldPos.DistToMeters(h.lastLivePos);
                if (rewindDistM < 0.25f || rewindDistM > 1.85f) continue;
                FVector2D scr{};
                if (!WorldToScreen(smp.chestPos, pov, screenW, screenH, scr)) continue;
                float dPx = std::hypotf(scr.X - cx, scr.Y - cy);
                if (coverRewind) {
                    // Ages ascend from newest to oldest: first visible hit is the newest visible sample.
                    bestSmp = smp;
                    bestAgeMs = ageMs;
                    found = true;
                    break;
                }
                float score = dPx - (smp.visible ? 35.0f : 0.0f);
                if (score < bestScore) {
                    bestScore = score;
                    bestSmp = smp;
                    bestAgeMs = ageMs;
                    found = true;
                }
            }

            if (!found) continue;

            FVector2D scr{};
            float dPx = WorldToScreen(bestSmp.chestPos, pov, screenW, screenH, scr)
                ? std::hypotf(scr.X - cx, scr.Y - cy) : 999.0f;

            RewindVisual vis;
            vis.actor = p.actor;
            vis.livePos = h.lastLivePos;
            vis.rewindPos = bestSmp.worldPos;
            vis.ageMs = bestAgeMs;
            vis.wasVisible = bestSmp.visible;
            vis.activeRewind = false;
            g_rewindVisuals.push_back(vis);

            BtCandidate cand;
            cand.actor = p.actor;
            cand.rewindPos = bestSmp.worldPos;
            cand.dPx = dPx;
            cand.ageMs = bestAgeMs;
            cand.ghost.head = bestSmp.headPos;
            cand.ghost.neck = bestSmp.neckPos;
            cand.ghost.chest = bestSmp.chestPos;
            cand.ghost.pelvis = bestSmp.pelvisPos;
            cand.ghost.ageMs = bestAgeMs;
            cand.ghost.wasVisible = bestSmp.visible;
            candidates.push_back(cand);
        }

        // 3b. Target lock hysteresis: keep the locked actor while it stays inside a 1.3x crosshair
        //     radius, and only switch when another candidate is more than 40px closer.
        uintptr_t chosenActor = 0;
        FVector chosenRewindPos{};
        GhostPose chosenGhost{};
        const BtCandidate* lockedCand = nullptr;
        const BtCandidate* bestCand = nullptr;
        for (const auto& c : candidates) {
            if (c.actor == g_btLockActor) lockedCand = &c;
            if (!bestCand || c.dPx < bestCand->dPx) bestCand = &c;
        }
        const float lockRadiusPx = kSelectRadiusPx * kLockRadiusMul;
        const BtCandidate* selected = nullptr;
        if (lockedCand && lockedCand->dPx <= lockRadiusPx) {
            selected = lockedCand;
            if (bestCand && bestCand->actor != lockedCand->actor &&
                bestCand->dPx < lockedCand->dPx - kSwitchMarginPx) {
                selected = bestCand;
            }
        } else {
            selected = bestCand;
        }
        if (selected) {
            float allowedPx = (selected->actor == g_btLockActor) ? lockRadiusPx : kSelectRadiusPx;
            if (selected->dPx <= allowedPx) {
                chosenActor = selected->actor;
                chosenRewindPos = selected->rewindPos;
                chosenGhost = selected->ghost;
                g_btLockActor = selected->actor;
            } else {
                g_btLockActor = 0;
            }
        } else {
            g_btLockActor = 0;
        }
        // Without an active rewind trigger, no actor may stay rewound (lock state persists).
        if (!triggerActive) chosenActor = 0;

        // 4. Restore any previously rewound actor that is no longer the chosen target
        for (auto& kv : g_actorHist) {
            if (kv.second.currentlyRewound && kv.first != chosenActor) {
                if (Mem::IsValidPtr(kv.first) && !(Mem::Read<uint8_t>(kv.first + Offsets::Char_bDead) & 1)) {
                    SetActorLocationFast(kv.first, kv.second.lastLivePos);
                }
                kv.second.currentlyRewound = false;
                kv.second.restoredAt = now;
                kv.second.restoredPos = kv.second.lastLivePos;
            }
        }

        // 5. Apply one-sided local collider rewind to the chosen enemy while firing/engaging!
        if (triggerActive && chosenActor) {
            auto& h = g_actorHist[chosenActor];
            if (SetActorLocationFast(chosenActor, chosenRewindPos)) {
                h.currentlyRewound = true;
                h.appliedRewindPos = chosenRewindPos;
                h.appliedGhost = chosenGhost;
                g_rewoundActor = chosenActor;
                g_rewinding.store(true, std::memory_order_release);
                for (auto& v : g_rewindVisuals) {
                    if (v.actor == chosenActor) v.activeRewind = true;
                }
            }
        } else {
            g_rewoundActor = 0;
            g_rewinding.store(false, std::memory_order_release);
        }
        return;
    }

    // ========================================================================
    // Style 1: Smart Asymmetric Incoming UDP Delay (Pure Network, 0 Mem Writes)
    // ========================================================================
    RestoreAllRewoundActors();
    g_btLockActor = 0;
    InitHooks();

    // Asymmetric Fix #1: Instant Flush On Damage!
    // The millisecond our HP drops, flush all delayed packets & enter brief cooldown so we NEVER
    // react late in a trade or take stacked burst damage.
    if (bt.flushOnDamage && localHp >= 0.0f) {
        if (g_lastLocalHp >= 0.0f && localHp < g_lastLocalHp - 0.5f) {
            g_lastLocalHp = localHp;
            g_holding.store(false, std::memory_order_release);
            g_flushing.store(true, std::memory_order_release);
            g_hadCombat = false;
            g_cooldownUntil = now + std::chrono::milliseconds(320);
            return;
        }
        g_lastLocalHp = localHp;
    }

    // Asymmetric Fix #2: Smart Peeker & Retreat Guard
    // Compute closest enemy in range AND check whether our target near crosshair is moving laterally
    // or retreating (good for us to freeze!) vs pushing straight toward us while we aren't shooting
    // (bad to delay — would give THEM peeker's advantage!).
    float closestEnemyDistM = 9999.0f;
    bool enemyFavorableToFreeze = false;
    bool enemyAggroPeekingUs = false;
    float cx = screenW * 0.5f;
    float cy = screenH * 0.5f;

    for (const auto& p : players) {
        if (p.isTeammate || p.isKnocked) continue;
        if (p.distanceMeters < closestEnemyDistM) closestEnemyDistM = p.distanceMeters;
        if (p.distanceMeters > bt.maxRangeM) continue;

        float vx = p.velocity.X;
        float vy = p.velocity.Y;
        float spdCm = std::hypotf(vx, vy);
        if (spdCm < 65.0f) continue; // stationary enemy -> delaying packets gains nothing, only lags our ACKs!

        // Vector from us (pov.Location) to enemy
        float rx = p.worldPos.X - pov.Location.X;
        float ry = p.worldPos.Y - pov.Location.Y;
        float rLen = std::hypotf(rx, ry);
        if (rLen > 1.0f) {
            // Radial velocity (>0 = retreating away from us, <0 = rushing toward us)
            float radialSpd = (vx * rx + vy * ry) / rLen;
            float lateralSpd = std::fabsf((-vx * ry + vy * rx) / rLen);
            if (lateralSpd > 85.0f || radialSpd > 40.0f) {
                enemyFavorableToFreeze = true;
            }
            if (!isFiring && radialSpd < -180.0f && p.isVisible) {
                enemyAggroPeekingUs = true;
            }
        }
    }

    bool wantHold = false;
    if (bt.mode == 0) {
        if (isFiring || (bt.triggerOnADS && isADS)) {
            g_lastCombatTime = now;
            g_hadCombat = true;
        }
        if (g_hadCombat) {
            auto sinceCombatMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - g_lastCombatTime).count();
            if (sinceCombatMs <= static_cast<int64_t>(bt.sustainMs) && closestEnemyDistM <= bt.maxRangeM) {
                wantHold = true;
            } else {
                g_hadCombat = false;
            }
        }
    } else if (bt.mode == 1) {
        wantHold = (closestEnemyDistM <= bt.maxRangeM);
    } else {
        wantHold = true;
    }

    if (bt.smartPeekGuard) {
        // Never delay incoming packets against stationary enemies or when an enemy is rushing us before we fire
        if (!enemyFavorableToFreeze || enemyAggroPeekingUs) {
            wantHold = false;
        }
    }

    if (now < g_cooldownUntil) {
        wantHold = false;
    }

    bool wasHolding = g_holding.load(std::memory_order_relaxed);
    if (wantHold) {
        if (!wasHolding) {
            g_holdStartTime = now;
            g_flushing.store(false, std::memory_order_release);
            g_holding.store(true, std::memory_order_release);
        } else {
            float heldSec = std::chrono::duration<float>(now - g_holdStartTime).count();
            float capSec = bt.maxHoldSec;
            if (capSec < 0.1f) capSec = 0.1f;
            if (capSec > 1.2f) capSec = 1.2f;
            if (heldSec >= capSec) {
                g_holding.store(false, std::memory_order_release);
                g_flushing.store(true, std::memory_order_release);
                g_cooldownUntil = now + std::chrono::milliseconds(160);
            }
        }
    } else {
        g_holding.store(false, std::memory_order_release);
        if (g_queuedCount.load(std::memory_order_relaxed) > 0) {
            g_flushing.store(true, std::memory_order_release);
        } else {
            g_flushing.store(false, std::memory_order_release);
        }
    }
    (void)cx; (void)cy;
}

bool IsHolding() {
    return g_holding.load(std::memory_order_relaxed) ||
           g_queuedCount.load(std::memory_order_relaxed) > 0 ||
           g_rewinding.load(std::memory_order_relaxed);
}

bool IsRewinding() {
    return g_rewinding.load(std::memory_order_relaxed);
}

uintptr_t GetRewoundActor() {
    return g_rewinding.load(std::memory_order_acquire) ? g_rewoundActor : 0;
}

bool ShouldSuppressAimbotLead(uintptr_t targetActor) {
    const auto& bt = Config::Get().backtrack;
    if (!bt.enabled || !bt.syncAimbot) return false;
    if (bt.style == 0) {
        return g_rewinding.load(std::memory_order_relaxed) && (targetActor == g_rewoundActor);
    }
    return g_holding.load(std::memory_order_relaxed);
}

bool GetGhostPose(uintptr_t actor, GhostPose& out) {
    const auto& bt = Config::Get().backtrack;
    if (!bt.enabled || !bt.ghostAim) return false;
    if (!actor || actor != g_rewoundActor) return false;
    if (!g_rewinding.load(std::memory_order_acquire)) return false;
    auto it = g_actorHist.find(actor);
    if (it == g_actorHist.end() || !it->second.currentlyRewound) return false;
    out = it->second.appliedGhost;
    return true;
}

int GetQueuedPacketCount() {
    return g_queuedCount.load(std::memory_order_relaxed);
}

int GetActiveDelayMs() {
    return g_activeDelayMs.load(std::memory_order_relaxed);
}

const std::vector<RewindVisual>& GetRewindVisuals() {
    return g_rewindVisuals;
}

} // namespace Backtrack
