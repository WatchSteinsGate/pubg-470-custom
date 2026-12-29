#include "backtrack.h"
#include "blink.h"
#include "../core/config.h"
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
#include <atomic>
#include <chrono>
#include <cstring>
#include <deque>
#include <mutex>
#include <vector>

namespace Backtrack {

using Clock = std::chrono::steady_clock;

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

using RecvFromFn = ssize_t (*)(int, void*, size_t, int, struct sockaddr*, socklen_t*);
using RecvFn     = ssize_t (*)(int, void*, size_t, int);
using RecvMsgFn  = ssize_t (*)(int, struct msghdr*, int);
using SelectFn   = int     (*)(int, fd_set*, fd_set*, fd_set*, struct timeval*);
using PollFn     = int     (*)(struct pollfd*, nfds_t, int);

static RecvFromFn g_orig_recvfrom = nullptr;
static RecvFn     g_orig_recv     = nullptr;
static RecvMsgFn  g_orig_recvmsg  = nullptr;
static SelectFn   g_orig_select   = nullptr;
static PollFn     g_orig_poll     = nullptr;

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

static inline bool HasReadyPacketLocked(int sockfd, Clock::time_point now) {
    if (g_inQueue.empty()) return false;
    int delayMs = g_activeDelayMs.load(std::memory_order_relaxed);
    bool releaseAll = g_flushing.load(std::memory_order_relaxed) || !g_holding.load(std::memory_order_relaxed);
    for (const auto& pkt : g_inQueue) {
        if (pkt.sockfd != sockfd) continue;
        if (releaseAll) return true;
        auto ageMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - pkt.arriveTime).count();
        if (ageMs >= delayMs) return true;
        return false; // preserve FIFO order per socket
    }
    return false;
}

static bool PopReadyPacketLocked(int sockfd, Clock::time_point now, DelayedDatagram& out) {
    int delayMs = g_activeDelayMs.load(std::memory_order_relaxed);
    bool releaseAll = g_flushing.load(std::memory_order_relaxed) || !g_holding.load(std::memory_order_relaxed);
    for (auto it = g_inQueue.begin(); it != g_inQueue.end(); ++it) {
        if (it->sockfd != sockfd) continue;
        auto ageMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - it->arriveTime).count();
        if (!releaseAll && ageMs < delayMs) {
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

// Drain live UDP datagrams from the kernel buffer into our delay queue (non-blocking)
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
            // Put it at front with epoch timestamp so it delivers immediately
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
    bool holding = g_holding.load(std::memory_order_relaxed);
    bool hasQueued = g_queuedCount.load(std::memory_order_relaxed) > 0;
    if ((!holding && !hasQueued) || (flags & MSG_PEEK) || !buf || len == 0) {
        return orig(sockfd, buf, len, flags, src_addr, addrlen);
    }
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
    bool holding = g_holding.load(std::memory_order_relaxed);
    bool hasQueued = g_queuedCount.load(std::memory_order_relaxed) > 0;
    if ((!holding && !hasQueued) || (flags & MSG_PEEK) || !buf || len == 0) {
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
    bool holding = g_holding.load(std::memory_order_relaxed);
    bool hasQueued = g_queuedCount.load(std::memory_order_relaxed) > 0;
    if ((!holding && !hasQueued) || (flags & MSG_PEEK) || !msg || msg->msg_iovlen <= 0 || !msg->msg_iov) {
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

static int HookSelect(int nfds, fd_set* readfds, fd_set* writefds, fd_set* errorfds, struct timeval* timeout) {
    SelectFn orig = g_orig_select ? g_orig_select : &select;
    if (!readfds || nfds <= 0 || g_queuedCount.load(std::memory_order_relaxed) == 0) {
        return orig(nfds, readfds, writefds, errorfds, timeout);
    }
    fd_set ready{};
    FD_ZERO(&ready);
    int readyCnt = 0;
    Clock::time_point now = Clock::now();
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        int limit = (nfds < FD_SETSIZE) ? nfds : FD_SETSIZE;
        for (int fd = 0; fd < limit; ++fd) {
            if (FD_ISSET(fd, readfds) && HasReadyPacketLocked(fd, now)) {
                FD_SET(fd, &ready);
                readyCnt++;
            }
        }
    }
    if (readyCnt > 0) {
        *readfds = ready;
        if (writefds) FD_ZERO(writefds);
        if (errorfds) FD_ZERO(errorfds);
        return readyCnt;
    }
    return orig(nfds, readfds, writefds, errorfds, timeout);
}

static int HookPoll(struct pollfd* fds, nfds_t nfds, int timeout) {
    PollFn orig = g_orig_poll ? g_orig_poll : &poll;
    if (!fds || nfds == 0 || g_queuedCount.load(std::memory_order_relaxed) == 0) {
        return orig(fds, nfds, timeout);
    }
    int readyCnt = 0;
    Clock::time_point now = Clock::now();
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        for (nfds_t i = 0; i < nfds; ++i) {
            fds[i].revents = 0;
            if ((fds[i].events & POLLIN) && fds[i].fd >= 0 && HasReadyPacketLocked(fds[i].fd, now)) {
                fds[i].revents = POLLIN;
                readyCnt++;
            }
        }
    }
    if (readyCnt > 0) return readyCnt;
    return orig(fds, nfds, timeout);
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
        { "recvfrom", reinterpret_cast<void*>(&HookRecvFrom), reinterpret_cast<void**>(&g_orig_recvfrom) },
        { "recv",     reinterpret_cast<void*>(&HookRecv),     reinterpret_cast<void**>(&g_orig_recv) },
        { "recvmsg",  reinterpret_cast<void*>(&HookRecvMsg),  reinterpret_cast<void**>(&g_orig_recvmsg) },
        { "select",   reinterpret_cast<void*>(&HookSelect),   reinterpret_cast<void**>(&g_orig_select) },
        { "poll",     reinterpret_cast<void*>(&HookPoll),     reinterpret_cast<void**>(&g_orig_poll) },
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
        if (std::strstr(name, "ShadowTrackerExtra") && !std::strstr(name, ".dylib")) {
            RebindInImage(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
        }
    }
}

void FlushNow() {
    g_holding.store(false, std::memory_order_release);
    g_flushing.store(true, std::memory_order_release);
}

void Tick(uintptr_t world, uintptr_t localPawn, bool isFiring, bool isADS,
          const FVector& /*localPos*/, float closestEnemyDistM, bool isDead) {
    const auto& bt = Config::Get().backtrack;
    Clock::time_point now = Clock::now();

    // If disabled, dead, out of match, or Blink is active (avoid simultaneous inbound+outbound choke):
    if (!bt.enabled || !world || !localPawn || isDead || Blink::IsActive()) {
        if (!world || !localPawn) {
            // Disconnected / returned to lobby: drop stale buffers
            std::lock_guard<std::mutex> lk(g_mtx);
            g_inQueue.clear();
            g_queuedBytes = 0;
            g_queuedCount.store(0, std::memory_order_relaxed);
            g_holding.store(false, std::memory_order_relaxed);
            g_flushing.store(false, std::memory_order_relaxed);
            g_hadCombat = false;
            return;
        }
        g_holding.store(false, std::memory_order_release);
        g_flushing.store(g_queuedCount.load(std::memory_order_relaxed) > 0, std::memory_order_release);
        g_hadCombat = false;
        return;
    }

    InitHooks();

    int clampDelay = static_cast<int>(bt.delayMs);
    if (clampDelay < 30) clampDelay = 30;
    if (clampDelay > 450) clampDelay = 450;
    g_activeDelayMs.store(clampDelay, std::memory_order_relaxed);

    // LiquidBounce TargetMode:
    //   0 = Attack / Combat (trigger on Fire or Fire+ADS, sustain for sustainMs after last shot)
    //   1 = Range (trigger whenever an enemy is within maxRangeM)
    //   2 = Always (continuous incoming delay window)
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
            // Safety cap: flush briefly if continuous hold exceeds maxHoldSec so server never rubberbands/times out
            float heldSec = std::chrono::duration<float>(now - g_holdStartTime).count();
            if (bt.maxHoldSec > 0.5f && heldSec >= bt.maxHoldSec) {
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
}

bool IsHolding() {
    return g_holding.load(std::memory_order_relaxed) || g_queuedCount.load(std::memory_order_relaxed) > 0;
}

int GetQueuedPacketCount() {
    return g_queuedCount.load(std::memory_order_relaxed);
}

int GetActiveDelayMs() {
    return g_activeDelayMs.load(std::memory_order_relaxed);
}

} // namespace Backtrack
