#include "zolo_hooks.h"
#include "hook_log.h"
#include "../core/safe_mem.h"
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/vm_map.h>
#include <mach/vm_region.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <stdlib.h>
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <cstring>
#include <cctype>
#include <cstdarg>
#include <atomic>
#include <mutex>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <dirent.h>

namespace Antiban {

// Device/OS fingerprint must agree with the physical device: iPhone15,3 (A17 Pro, T8120)
// running iOS 27.3 (24C69). anogs collects iDevHwModel from sysctlbyname("hw.machine")
// (0x38B34), iDevSysVer from -[UIDevice systemVersion] (0x3B040) and reports them together as
// "model:%s;ver:%s" (0x6F8D8). The old 12.x table made that "model:iPhone15,3;ver:12.4",
// a combination that never shipped. The values below default to the real device but are
// refreshed from the live system at first use so UIDevice, NSProcessInfo and sysctl kern.*
// all stay mutually consistent (and stay correct if the device is updated).
static char g_osVersionStr[32]  = "27.3";
static char g_osBuildStr[32]    = "24C69";
static char g_osDarwinRel[32]   = "26.3.0";
static char g_osDarwinKernel[256] =
    "Darwin Kernel Version 26.3.0: root:xnu-12440.3.1~1/RELEASE_ARM64_T8120";
static SpoofedOSVersion g_osVersion = {
    27, 3, 0, g_osVersionStr, g_osBuildStr, g_osDarwinRel, g_osDarwinKernel
};

static void CopyOSString(char* dst, size_t dstSize, const char* src) {
    if (!dst || dstSize == 0 || !src) return;
    strncpy(dst, src, dstSize - 1);
    dst[dstSize - 1] = '\0';
}

static bool ReadRealSysctlString(const char* name, char* out, size_t outSize) {
    if (!out || outSize < 2) return false;
    size_t len = outSize;
    if (sysctlbyname(name, out, &len, nullptr, 0) != 0 || len == 0) return false;
    out[outSize - 1] = '\0';
    return out[0] != '\0';
}

static void InitSpoofedOSVersion() {
    char buf[256] = {};
    if (ReadRealSysctlString("kern.osproductversion", buf, sizeof(buf))) {
        CopyOSString(g_osVersionStr, sizeof(g_osVersionStr), buf);
    }
    if (ReadRealSysctlString("kern.osversion", buf, sizeof(buf))) {
        CopyOSString(g_osBuildStr, sizeof(g_osBuildStr), buf);
    }
    if (ReadRealSysctlString("kern.osrelease", buf, sizeof(buf))) {
        CopyOSString(g_osDarwinRel, sizeof(g_osDarwinRel), buf);
    }
    if (ReadRealSysctlString("kern.version", buf, sizeof(buf))) {
        CopyOSString(g_osDarwinKernel, sizeof(g_osDarwinKernel), buf);
    }
    int major = 0, minor = 0, patch = 0;
    if (sscanf(g_osVersionStr, "%d.%d.%d", &major, &minor, &patch) >= 2 && major > 0) {
        g_osVersion.major = major;
        g_osVersion.minor = minor;
        g_osVersion.patch = patch;
    }
}

const SpoofedOSVersion& GetSpoofedOSVersion() {
    static std::once_flag once;
    std::call_once(once, InitSpoofedOSVersion);
    return g_osVersion;
}

static bool IsSuspiciousImage(const char* name) {
    if (!name) return false;
    if (strstr(name, "ShadowTrackerExtra") && !strstr(name, ".dylib")) return false;
    static const char* kHidden[] = {
        "CoreAudioKitSupport", "CustomCheat", "Dobby", "Cydia", "Frida",
        "Shadow.dylib", "Shadow.framework", "Tweak", "AnogsHooks", "PxExtObjc",
        "MobileSubstrate", "ellekit", "libhooker", "substitute",
        "Service15we", "Support7ha", "Utility8z53", "Utilityyrq"
    };
    for (const char* s : kHidden) {
        if (strcasestr(name, s)) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Consistent dyld image list for anogs: hide our images by skipping their
// raw indices, so count/name/header/slide all agree.
// ---------------------------------------------------------------------------
static std::mutex g_dyldMapMtx;
static bool g_dyldMapReady = false;
static uint32_t g_dyldRawCount = 0;
static std::vector<uint32_t> g_dyldVisToRaw;
static std::atomic<uintptr_t> g_anogsStart{0};
static std::atomic<uintptr_t> g_anogsEnd{0};

struct HiddenSpan {
    std::atomic<uintptr_t> start{0};
    std::atomic<uintptr_t> end{0};
};
static constexpr size_t kMaxHiddenSpans = 8;
static HiddenSpan g_hiddenSpans[kMaxHiddenSpans];

static void ComputeMachOSpan(const struct mach_header* mh, uintptr_t& outStart, uintptr_t& outEnd) {
    outStart = 0;
    outEnd = 0;
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(mh64 + 1);
    intptr_t slide = 0;
    uintptr_t minAddr = UINTPTR_MAX;
    uintptr_t maxAddr = 0;
    for (uint32_t i = 0; i < mh64->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(ptr);
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
            if (strcmp(seg->segname, "__TEXT") == 0) {
                slide = reinterpret_cast<intptr_t>(mh) - static_cast<intptr_t>(seg->vmaddr);
            }
            if (strcmp(seg->segname, "__PAGEZERO") != 0 && seg->vmsize > 0) {
                if (seg->vmaddr < minAddr) minAddr = seg->vmaddr;
                if (seg->vmaddr + seg->vmsize > maxAddr) maxAddr = seg->vmaddr + seg->vmsize;
            }
        }
        ptr += lc->cmdsize;
    }
    if (minAddr < maxAddr) {
        uintptr_t start = static_cast<uintptr_t>(static_cast<intptr_t>(minAddr) + slide);
        uintptr_t end = static_cast<uintptr_t>(static_cast<intptr_t>(maxAddr) + slide);
        const uintptr_t pageMask = static_cast<uintptr_t>(vm_page_size ? (vm_page_size - 1) : 0x3FFFULL);
        outStart = start & ~pageMask;
        outEnd = (end <= UINTPTR_MAX - pageMask) ? ((end + pageMask) & ~pageMask) : UINTPTR_MAX;
    }
}

static void RecordHiddenSpanRange(uintptr_t start, uintptr_t end) {
    if (!start || end <= start) return;
    for (size_t i = 0; i < kMaxHiddenSpans; ++i) {
        uintptr_t cur = g_hiddenSpans[i].start.load(std::memory_order_acquire);
        if (cur == start) {
            uintptr_t curEnd = g_hiddenSpans[i].end.load(std::memory_order_acquire);
            if (end > curEnd) g_hiddenSpans[i].end.store(end, std::memory_order_release);
            return;
        }
        if (cur == 0) {
            uintptr_t expected = 0;
            if (g_hiddenSpans[i].start.compare_exchange_strong(expected, start, std::memory_order_acq_rel)) {
                g_hiddenSpans[i].end.store(end, std::memory_order_release);
                return;
            }
        }
    }
}

static void RecordHiddenSpan(const struct mach_header* mh) {
    uintptr_t start = 0, end = 0;
    ComputeMachOSpan(mh, start, end);
    RecordHiddenSpanRange(start, end);
}

static bool IsHiddenAddress(uintptr_t addr) {
    if (!addr) return false;
    for (size_t i = 0; i < kMaxHiddenSpans; ++i) {
        uintptr_t s = g_hiddenSpans[i].start.load(std::memory_order_acquire);
        if (!s) break;
        uintptr_t e = g_hiddenSpans[i].end.load(std::memory_order_acquire);
        if (addr >= s && addr < e) return true;
    }
    return false;
}

static bool OverlapsHiddenSpan(uintptr_t regStart, uintptr_t regEnd, uintptr_t& skipEnd) {
    skipEnd = 0;
    if (regEnd <= regStart) return false;
    for (size_t i = 0; i < kMaxHiddenSpans; ++i) {
        uintptr_t s = g_hiddenSpans[i].start.load(std::memory_order_acquire);
        if (!s) break;
        uintptr_t e = g_hiddenSpans[i].end.load(std::memory_order_acquire);
        if (e > s && regStart < e && regEnd > s) {
            if (e > skipEnd) skipEnd = e;
        }
    }
    return skipEnd != 0;
}

static uintptr_t SafeRegionEnd(uintptr_t start, uint64_t size) {
    uintptr_t sz = static_cast<uintptr_t>(size);
    return (sz <= UINTPTR_MAX - start) ? (start + sz) : UINTPTR_MAX;
}

static void RecordSelfSpanOnce() {
    static std::once_flag once;
    std::call_once(once, []() {
        Dl_info dli{};
        if (dladdr(reinterpret_cast<const void*>(&RecordSelfSpanOnce), &dli) && dli.dli_fbase) {
            RecordHiddenSpan(static_cast<const struct mach_header*>(dli.dli_fbase));
        }
    });
}

static int (*g_orig_sysctl)(int*, u_int, void*, size_t*, void*, size_t) = &sysctl;
static int (*g_orig_sysctlbyname)(const char*, void*, size_t*, void*, size_t) = &sysctlbyname;
static int (*g_orig_uname)(struct utsname*) = &uname;
static int (*g_orig_access)(const char*, int) = &access;
static int (*g_orig_proc_regionfilename)(int, uint64_t, void*, uint32_t) = nullptr;
static uint32_t (*g_orig_dyld_image_count)(void) = &_dyld_image_count;
static const struct mach_header* (*g_orig_dyld_get_image_header)(uint32_t) = &_dyld_get_image_header;
static intptr_t (*g_orig_dyld_get_image_vmaddr_slide)(uint32_t) = &_dyld_get_image_vmaddr_slide;
static const char* (*g_orig_dyld_get_image_name)(uint32_t) = &_dyld_get_image_name;
static void* (*g_orig_dlsym)(void*, const char*) = &dlsym;
static OSStatus (*g_orig_sec_item_copy_matching)(CFDictionaryRef, CFTypeRef*) = &SecItemCopyMatching;
static kern_return_t (*g_orig_mach_timebase_info)(mach_timebase_info_t) = &mach_timebase_info;
static struct tm* (*g_orig_gmtime)(const time_t*) = &gmtime;
static int (*g_orig_dladdr)(const void*, Dl_info*) = &dladdr;

static uint32_t RawDyldCountFn() {
    return g_orig_dyld_image_count ? g_orig_dyld_image_count() : _dyld_image_count();
}
static const char* RawDyldNameFn(uint32_t idx) {
    return g_orig_dyld_get_image_name ? g_orig_dyld_get_image_name(idx) : _dyld_get_image_name(idx);
}
static const struct mach_header* RawDyldHeaderFn(uint32_t idx) {
    return g_orig_dyld_get_image_header ? g_orig_dyld_get_image_header(idx) : _dyld_get_image_header(idx);
}
static intptr_t RawDyldSlideFn(uint32_t idx) {
    return g_orig_dyld_get_image_vmaddr_slide ? g_orig_dyld_get_image_vmaddr_slide(idx) : _dyld_get_image_vmaddr_slide(idx);
}

static void EnsureDyldMapLocked() {
    uint32_t raw = RawDyldCountFn();
    if (g_dyldMapReady && raw == g_dyldRawCount) return;
    g_dyldVisToRaw.clear();
    for (uint32_t i = 0; i < raw; ++i) {
        const char* nm = RawDyldNameFn(i);
        if (IsSuspiciousImage(nm)) {
            RecordHiddenSpan(RawDyldHeaderFn(i));
        } else {
            g_dyldVisToRaw.push_back(i);
        }
    }
    g_dyldRawCount = raw;
    g_dyldMapReady = true;
}

static void InitDyldIndexMap() {
    std::lock_guard<std::mutex> lk(g_dyldMapMtx);
    EnsureDyldMapLocked();
}

static uint32_t HookDyldImageCount() {
    uint32_t vis = 0;
    uint32_t raw = 0;
    {
        std::lock_guard<std::mutex> lk(g_dyldMapMtx);
        EnsureDyldMapLocked();
        vis = static_cast<uint32_t>(g_dyldVisToRaw.size());
        raw = g_dyldRawCount;
    }
    HookLog::RecordFmt(HookLog::HookId::Dyld, vis < raw, "_dyld_count", "vis=%u raw=%u", vis, raw);
    return vis;
}

static const char* HookDyldGetImageName(uint32_t idx) {
    uint32_t rawIdx = 0;
    {
        std::lock_guard<std::mutex> lk(g_dyldMapMtx);
        EnsureDyldMapLocked();
        if (idx >= g_dyldVisToRaw.size()) return nullptr;
        rawIdx = g_dyldVisToRaw[idx];
    }
    const char* nm = RawDyldNameFn(rawIdx);
    HookLog::RecordFmt(HookLog::HookId::Dyld, false, "_dyld_name", "[%u]->%s", idx, nm ? nm : "null");
    return nm;
}

static const struct mach_header* HookDyldGetImageHeader(uint32_t idx) {
    uint32_t rawIdx = 0;
    {
        std::lock_guard<std::mutex> lk(g_dyldMapMtx);
        EnsureDyldMapLocked();
        if (idx >= g_dyldVisToRaw.size()) return nullptr;
        rawIdx = g_dyldVisToRaw[idx];
    }
    HookLog::RecordFmt(HookLog::HookId::Dyld, false, "_dyld_hdr", "idx=%u raw=%u", idx, rawIdx);
    return RawDyldHeaderFn(rawIdx);
}

static intptr_t HookDyldGetImageVmaddrSlide(uint32_t idx) {
    uint32_t rawIdx = 0;
    {
        std::lock_guard<std::mutex> lk(g_dyldMapMtx);
        EnsureDyldMapLocked();
        if (idx >= g_dyldVisToRaw.size()) return 0;
        rawIdx = g_dyldVisToRaw[idx];
    }
    HookLog::RecordFmt(HookLog::HookId::Dyld, false, "_dyld_slide", "idx=%u raw=%u", idx, rawIdx);
    return RawDyldSlideFn(rawIdx);
}

static IMP (*g_orig_method_get_implementation)(Method) = &method_getImplementation;
static IMP (*g_orig_class_get_method_implementation)(Class, SEL) = &class_getMethodImplementation;
static IMP (*g_orig_method_set_implementation)(Method, IMP) = &method_setImplementation;
static IMP (*g_orig_class_replace_method)(Class, SEL, IMP, const char*) = &class_replaceMethod;
static BOOL (*g_orig_class_add_method)(Class, SEL, IMP, const char*) = &class_addMethod;
static int (*g_orig_syscall)(int, ...) = &syscall;

struct SwizzledMethodEntry {
    Method m;
    Class cls;
    SEL sel;
    IMP origImp;
};
static std::mutex g_swizzleMtx;
static std::vector<SwizzledMethodEntry> g_swizzledMethods;

static int CopySpoofString(void* oldp, size_t* oldlenp, const char* str) {
    size_t len = strlen(str) + 1;
    if (!oldp && oldlenp) { *oldlenp = len; return 0; }
    if (oldp && oldlenp && *oldlenp > 0) {
        size_t copyLen = (*oldlenp < len) ? (*oldlenp - 1) : (len - 1);
        memcpy(oldp, str, copyLen);
        static_cast<char*>(oldp)[copyLen] = '\0';
        *oldlenp = len;
        return 0;
    }
    return -1;
}

static void ApplySysctlSpoof(int* name, u_int namelen, void* oldp, size_t* oldlenp) {
    if (namelen == 4 && name && name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID && oldp) {
        uint32_t* pflag = reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(oldp) + 0x20);
        *pflag &= ~0x800u;
    } else if (namelen == 2 && name && name[0] == CTL_KERN && oldp && oldlenp && *oldlenp > 0) {
        if (name[1] == KERN_OSRELEASE) CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().darwinRel);
        else if (name[1] == KERN_OSVERSION) CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().buildStr);
        else if (name[1] == KERN_VERSION) CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().darwinKernel);
    }
}

static int HookSysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    int ret = g_orig_sysctl ? g_orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    bool spoofed = false;
    if (namelen == 4 && name && name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID && oldp) spoofed = true;
    else if (namelen == 2 && name && name[0] == CTL_KERN && oldp && oldlenp && *oldlenp > 0 &&
             (name[1] == KERN_OSRELEASE || name[1] == KERN_OSVERSION || name[1] == KERN_VERSION)) spoofed = true;
    ApplySysctlSpoof(name, namelen, oldp, oldlenp);
    HookLog::RecordFmt(HookLog::HookId::Sysctl, spoofed, "sysctl", "len=%u n0=%d n1=%d", namelen,
                       (name && namelen > 0) ? name[0] : -1, (name && namelen > 1) ? name[1] : -1);
    return ret;
}

static int HookUname(struct utsname* buf) {
    int ret = g_orig_uname ? g_orig_uname(buf) : uname(buf);
    if (ret == 0 && buf) {
        const auto& os = GetSpoofedOSVersion();
        strncpy(buf->sysname, "Darwin", sizeof(buf->sysname) - 1);
        buf->sysname[sizeof(buf->sysname) - 1] = '\0';
        strncpy(buf->release, os.darwinRel, sizeof(buf->release) - 1);
        buf->release[sizeof(buf->release) - 1] = '\0';
        strncpy(buf->version, os.darwinKernel, sizeof(buf->version) - 1);
        buf->version[sizeof(buf->version) - 1] = '\0';
        HookLog::RecordFmt(HookLog::HookId::Uname, true, "uname", "rel=%s", os.darwinRel);
    } else {
        HookLog::Record(HookLog::HookId::Uname, false, "uname", "err");
    }
    return ret;
}

static bool IsBlockedPath(const char* path) {
    if (!path) return false;
    static const char* kBlocked[] = {
        "CoreAudioKitSupport", "CustomCheat", "PxExtObjc",
        "Cydia", "MobileSubstrate", "ellekit", "libhooker", "substitute",
        "frida", "Frida", "jbroot", "/var/jb", "Sileo", "Zebra",
        ".z_idfv", "UISceneOverlayHostView", "CADisplayTouchObserver",
        "SecureOverlayField", "AnogsHooks", "Dobby",
    };
    for (const char* s : kBlocked) {
        if (strcasestr(path, s)) return true;
    }
    return false;
}

static void ApplySysctlByNameSpoof(const char* name, void* oldp, size_t* oldlenp) {
    if (name && oldp && oldlenp && *oldlenp >= sizeof(int)) {
        if (strcmp(name, "hw.optional.breakpoint") == 0 || strcmp(name, "hw.optional.watchpoint") == 0) {
            *static_cast<int*>(oldp) = 0;
        } else if (strcmp(name, "kern.osversion") == 0) {
            CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().buildStr);
        } else if (strcmp(name, "kern.osproductversion") == 0) {
            CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().versionStr);
        } else if (strcmp(name, "kern.osrelease") == 0) {
            CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().darwinRel);
        } else if (strcmp(name, "kern.version") == 0) {
            CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().darwinKernel);
        }
    }
}

static int HookSysctlByName(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    int ret = g_orig_sysctlbyname ? g_orig_sysctlbyname(name, oldp, oldlenp, newp, newlen) : sysctlbyname(name, oldp, oldlenp, newp, newlen);
    bool spoofed = false;
    if (ret == 0) {
        if (name && oldp && oldlenp && *oldlenp >= sizeof(int) &&
            (strcmp(name, "hw.optional.breakpoint") == 0 || strcmp(name, "hw.optional.watchpoint") == 0 ||
             strcmp(name, "kern.osversion") == 0 || strcmp(name, "kern.osproductversion") == 0 ||
             strcmp(name, "kern.osrelease") == 0 || strcmp(name, "kern.version") == 0)) {
            spoofed = true;
        }
        ApplySysctlByNameSpoof(name, oldp, oldlenp);
    }
    HookLog::RecordFmt(HookLog::HookId::Sysctl, spoofed, "sysctlbyname", "%s", name ? name : "null");
    return ret;
}

// XNU syscall numbers used by the anogs VM (arm64 iOS).
static constexpr long kSyscallOpen         = 5;
static constexpr long kSyscallAccess       = 33;
static constexpr long kSyscallReadlink     = 58;
static constexpr long kSyscallStatfs       = 157;
static constexpr long kSyscallStat         = 188;
static constexpr long kSyscallLstat        = 190;
static constexpr long kSyscallSysctl       = 202;
static constexpr long kSyscallSysctlByName = 274;
static constexpr long kSyscallStat64       = 338;
static constexpr long kSyscallLstat64      = 340;
static constexpr long kSyscallStatfs64     = 345;
static constexpr long kSyscallOpenAt       = 463;

// anogs calls syscall() through its GOT with AAPCS64 Apple variadic convention
// (args on the stack), so the hook must be variadic too.
static long HookSyscall(int number, ...) {
    uint64_t args[8] = {};
    va_list ap;
    va_start(ap, number);
    for (int i = 0; i < 8; ++i) args[i] = va_arg(ap, uint64_t);
    va_end(ap);

    if (number == kSyscallOpen || number == kSyscallAccess || number == kSyscallReadlink ||
        number == kSyscallStatfs || number == kSyscallStat || number == kSyscallLstat ||
        number == kSyscallStat64 || number == kSyscallLstat64 || number == kSyscallStatfs64) {
        if (Mem::IsValidPtr(args[0]) && IsBlockedPath(reinterpret_cast<const char*>(args[0]))) {
            HookLog::RecordFmt(HookLog::HookId::Syscall, true, "syscall_blk", "#%d %s",
                               number, reinterpret_cast<const char*>(args[0]));
            errno = ENOENT;
            return -1;
        }
    } else if (number == kSyscallOpenAt) {
        if (Mem::IsValidPtr(args[1]) && IsBlockedPath(reinterpret_cast<const char*>(args[1]))) {
            HookLog::RecordFmt(HookLog::HookId::Syscall, true, "syscall_blk", "#%d %s",
                               number, reinterpret_cast<const char*>(args[1]));
            errno = ENOENT;
            return -1;
        }
    }

    if (number == kSyscallSysctl) {
        long ret = g_orig_syscall ? g_orig_syscall(number, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7]) : -1;
        ApplySysctlSpoof(reinterpret_cast<int*>(args[0]), static_cast<u_int>(args[1]),
                         reinterpret_cast<void*>(args[2]), reinterpret_cast<size_t*>(args[3]));
        HookLog::Record(HookLog::HookId::Syscall, true, "syscall", "#202 sysctl");
        return ret;
    }
    if (number == kSyscallSysctlByName) {
        long ret = g_orig_syscall ? g_orig_syscall(number, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7]) : -1;
        if (ret == 0) {
            ApplySysctlByNameSpoof(reinterpret_cast<const char*>(args[0]),
                                   reinterpret_cast<void*>(args[2]), reinterpret_cast<size_t*>(args[3]));
        }
        HookLog::RecordFmt(HookLog::HookId::Syscall, ret == 0, "syscall", "#274 %s",
                           Mem::IsValidPtr(args[0]) ? reinterpret_cast<const char*>(args[0]) : "?");
        return ret;
    }
    HookLog::RecordFmt(HookLog::HookId::Syscall, false, "syscall", "#%d", number);
    if (!g_orig_syscall) return -1;
    return g_orig_syscall(number, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7]);
}

static int HookAccess(const char* path, int mode) {
    if (IsBlockedPath(path)) {
        HookLog::RecordFmt(HookLog::HookId::FileStat, true, "access_blk", "%s", path ? path : "");
        errno = ENOENT;
        return -1;
    }
    HookLog::RecordFmt(HookLog::HookId::FileStat, false, "access", "%s", path ? path : "null");
    return g_orig_access ? g_orig_access(path, mode) : ::access(path, mode);
}

static int (*g_orig_open)(const char*, int, ...) = nullptr;
static int (*g_orig_openat)(int, const char*, int, ...) = nullptr;
static FILE* (*g_orig_fopen)(const char*, const char*) = nullptr;
static int (*g_orig_stat)(const char*, struct stat*) = nullptr;
static int (*g_orig_lstat)(const char*, struct stat*) = nullptr;
static int (*g_orig_statfs)(const char*, struct statfs*) = nullptr;
static ssize_t (*g_orig_readlink)(const char*, char*, size_t) = nullptr;
static DIR* (*g_orig_opendir)(const char*) = nullptr;
static struct dirent* (*g_orig_readdir)(DIR*) = nullptr;

static int HookOpen(const char* path, int flags, ...) {
    mode_t mode = 0;
    const bool hasMode = (flags & O_CREAT) != 0;
    if (hasMode) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (IsBlockedPath(path)) {
        HookLog::RecordFmt(HookLog::HookId::FileOpen, true, "open_blk", "%s", path ? path : "");
        errno = ENOENT;
        return -1;
    }
    HookLog::RecordFmt(HookLog::HookId::FileOpen, false, "open", "%s", path ? path : "null");
    if (g_orig_open) {
        return hasMode ? g_orig_open(path, flags, mode) : g_orig_open(path, flags);
    }
    return hasMode ? ::open(path, flags, mode) : ::open(path, flags);
}

static int HookOpenAt(int dirfd, const char* path, int flags, ...) {
    mode_t mode = 0;
    const bool hasMode = (flags & O_CREAT) != 0;
    if (hasMode) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (IsBlockedPath(path)) {
        HookLog::RecordFmt(HookLog::HookId::FileOpen, true, "openat_blk", "%s", path ? path : "");
        errno = ENOENT;
        return -1;
    }
    HookLog::RecordFmt(HookLog::HookId::FileOpen, false, "openat", "%s", path ? path : "null");
    if (g_orig_openat) {
        return hasMode ? g_orig_openat(dirfd, path, flags, mode) : g_orig_openat(dirfd, path, flags);
    }
    return hasMode ? ::openat(dirfd, path, flags, mode) : ::openat(dirfd, path, flags);
}

static FILE* HookFopen(const char* path, const char* mode) {
    if (IsBlockedPath(path)) {
        HookLog::RecordFmt(HookLog::HookId::FileOpen, true, "fopen_blk", "%s", path ? path : "");
        errno = ENOENT;
        return nullptr;
    }
    HookLog::RecordFmt(HookLog::HookId::FileOpen, false, "fopen", "%s", path ? path : "null");
    return g_orig_fopen ? g_orig_fopen(path, mode) : ::fopen(path, mode);
}

static int HookStat(const char* path, struct stat* st) {
    if (IsBlockedPath(path)) {
        HookLog::RecordFmt(HookLog::HookId::FileStat, true, "stat_blk", "%s", path ? path : "");
        errno = ENOENT;
        return -1;
    }
    HookLog::RecordFmt(HookLog::HookId::FileStat, false, "stat", "%s", path ? path : "null");
    return g_orig_stat ? g_orig_stat(path, st) : ::stat(path, st);
}

static int HookLstat(const char* path, struct stat* st) {
    if (IsBlockedPath(path)) {
        HookLog::RecordFmt(HookLog::HookId::FileStat, true, "lstat_blk", "%s", path ? path : "");
        errno = ENOENT;
        return -1;
    }
    HookLog::RecordFmt(HookLog::HookId::FileStat, false, "lstat", "%s", path ? path : "null");
    return g_orig_lstat ? g_orig_lstat(path, st) : ::lstat(path, st);
}

static int HookStatfs(const char* path, struct statfs* buf) {
    if (IsBlockedPath(path)) {
        HookLog::RecordFmt(HookLog::HookId::FileStat, true, "statfs_blk", "%s", path ? path : "");
        errno = ENOENT;
        return -1;
    }
    HookLog::RecordFmt(HookLog::HookId::FileStat, false, "statfs", "%s", path ? path : "null");
    return g_orig_statfs ? g_orig_statfs(path, buf) : ::statfs(path, buf);
}

static ssize_t HookReadlink(const char* path, char* buf, size_t bufsiz) {
    if (IsBlockedPath(path)) {
        HookLog::RecordFmt(HookLog::HookId::DirScan, true, "rdlink_blk", "%s", path ? path : "");
        errno = ENOENT;
        return -1;
    }
    HookLog::RecordFmt(HookLog::HookId::DirScan, false, "readlink", "%s", path ? path : "null");
    return g_orig_readlink ? g_orig_readlink(path, buf, bufsiz) : ::readlink(path, buf, bufsiz);
}

static DIR* HookOpendir(const char* path) {
    if (IsBlockedPath(path)) {
        HookLog::RecordFmt(HookLog::HookId::DirScan, true, "opendir_blk", "%s", path ? path : "");
        errno = ENOENT;
        return nullptr;
    }
    HookLog::RecordFmt(HookLog::HookId::DirScan, false, "opendir", "%s", path ? path : "null");
    return g_orig_opendir ? g_orig_opendir(path) : ::opendir(path);
}

static struct dirent* HookReaddir(DIR* dirp) {
    for (;;) {
        struct dirent* e = g_orig_readdir ? g_orig_readdir(dirp) : ::readdir(dirp);
        if (!e) return nullptr;
        if (IsBlockedPath(e->d_name)) {
            HookLog::RecordFmt(HookLog::HookId::DirScan, true, "readdir_blk", "%s", e->d_name);
            continue;
        }
        HookLog::Record(HookLog::HookId::DirScan, false, "readdir", "entry");
        return e;
    }
}

static uid_t HookGetUid() {
    return 501;
}

static kern_return_t HookMachTimebaseInfo(mach_timebase_info_t info) {
    return g_orig_mach_timebase_info ? g_orig_mach_timebase_info(info) : KERN_SUCCESS;
}

static struct tm* HookGmtime(const time_t* timer) {
    return g_orig_gmtime ? g_orig_gmtime(timer) : nullptr;
}

static int (*ResolveOrigProcRegionFilename())(int, uint64_t, void*, uint32_t) {
    if (!g_orig_proc_regionfilename) {
        g_orig_proc_regionfilename = reinterpret_cast<int(*)(int, uint64_t, void*, uint32_t)>(
            g_orig_dlsym ? g_orig_dlsym(RTLD_DEFAULT, "proc_regionfilename")
                         : dlsym(RTLD_DEFAULT, "proc_regionfilename"));
    }
    return g_orig_proc_regionfilename;
}

static int HookProcRegionFilename(int pid, uint64_t addr, void* buf, uint32_t bufsize) {
    RecordSelfSpanOnce();
    if (buf && bufsize > 0 && IsHiddenAddress(static_cast<uintptr_t>(addr))) {
        const char* spoof = "/usr/lib/libobjc.A.dylib";
        size_t slen = strlen(spoof);
        if (bufsize > slen) {
            memcpy(buf, spoof, slen + 1);
            HookLog::RecordFmt(HookLog::HookId::ProcPath, true, "proc_reg", "spoofed 0x%llx",
                               static_cast<unsigned long long>(addr));
            return static_cast<int>(slen);
        }
    }
    auto origProcReg = ResolveOrigProcRegionFilename();
    int ret = origProcReg ? origProcReg(pid, addr, buf, bufsize) : 0;
    if (buf && ret > 0 && IsSuspiciousImage(static_cast<const char*>(buf))) {
        const char* spoof = "/usr/lib/libobjc.A.dylib";
        size_t slen = strlen(spoof);
        if (bufsize > slen) {
            memcpy(buf, spoof, slen + 1);
            HookLog::RecordFmt(HookLog::HookId::ProcPath, true, "proc_reg", "hid path @0x%llx",
                               static_cast<unsigned long long>(addr));
            return static_cast<int>(slen);
        }
    }
    HookLog::Record(HookLog::HookId::ProcPath, false, "proc_reg", "pass");
    return ret;
}

static void* (*g_orig_dlopen)(const char*, int) = &dlopen;
static kern_return_t (*g_orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t*) = &task_info;
static kern_return_t (*g_orig_vm_region_64)(vm_map_t, vm_address_t*, vm_size_t*, vm_region_flavor_t, vm_region_info_t, mach_msg_type_number_t*, mach_port_t*) = nullptr;
static kern_return_t (*g_orig_vm_region_recurse_64)(vm_map_t, vm_address_t*, vm_size_t*, natural_t*, vm_region_recurse_info_t, mach_msg_type_number_t*) = nullptr;
static kern_return_t (*g_orig_mach_vm_region_recurse)(vm_map_t, uint64_t*, uint64_t*, uint32_t*, vm_region_recurse_info_t, mach_msg_type_number_t*) = nullptr;

static void* HookDlopen(const char* path, int mode) {
    if (path && (IsBlockedPath(path) || IsSuspiciousImage(path))) {
        HookLog::RecordFmt(HookLog::HookId::Dlopen, true, "dlopen_blk", "%s", path);
        return nullptr;
    }
    HookLog::RecordFmt(HookLog::HookId::Dlopen, false, "dlopen", "%s", path ? path : "null");
    return g_orig_dlopen ? g_orig_dlopen(path, mode) : dlopen(path, mode);
}

static kern_return_t HookTaskInfo(task_name_t target_task, task_flavor_t flavor,
                                  task_info_t task_info_out, mach_msg_type_number_t* task_info_outCnt) {
    kern_return_t kr = g_orig_task_info
        ? g_orig_task_info(target_task, flavor, task_info_out, task_info_outCnt)
        : task_info(target_task, flavor, task_info_out, task_info_outCnt);
    // TASK_EXTMOD_INFO (19): anogs 0x945C inspects extmod_statistics (bytes +16..end) for injection activity.
    if (kr == KERN_SUCCESS && target_task == mach_task_self() && flavor == 19 &&
        task_info_out && task_info_outCnt && *task_info_outCnt > 4) {
        size_t totalBytes = static_cast<size_t>(*task_info_outCnt) * sizeof(natural_t);
        if (totalBytes > 16) {
            memset(reinterpret_cast<uint8_t*>(task_info_out) + 16, 0, totalBytes - 16);
        }
        HookLog::Record(HookLog::HookId::TaskInfo, true, "task_info", "zeroed EXTMOD_INFO(19)");
    } else {
        HookLog::RecordFmt(HookLog::HookId::TaskInfo, false, "task_info", "flavor=%d", static_cast<int>(flavor));
    }
    return kr;
}

static bool IsHiddenRegionAdjacentByPath(uintptr_t regStart, uintptr_t regEnd, uintptr_t& skipEnd) {
    static constexpr uintptr_t kBoundaryPad = 0x40000;
    bool nearHidden = false;
    for (size_t i = 0; i < kMaxHiddenSpans; ++i) {
        uintptr_t s = g_hiddenSpans[i].start.load(std::memory_order_acquire);
        if (!s) break;
        uintptr_t e = g_hiddenSpans[i].end.load(std::memory_order_acquire);
        uintptr_t lo = (s > kBoundaryPad) ? (s - kBoundaryPad) : 0;
        uintptr_t hi = (e <= UINTPTR_MAX - kBoundaryPad) ? (e + kBoundaryPad) : UINTPTR_MAX;
        if (regStart < hi && regEnd > lo) {
            nearHidden = true;
            break;
        }
    }
    if (!nearHidden) return false;
    auto origProcReg = ResolveOrigProcRegionFilename();
    if (!origProcReg) return false;
    char pathBuf[512] = {};
    int len = origProcReg(getpid(), static_cast<uint64_t>(regStart), pathBuf, sizeof(pathBuf));
    if (len > 0 && IsSuspiciousImage(pathBuf)) {
        RecordHiddenSpanRange(regStart, regEnd);
        skipEnd = regEnd;
        return true;
    }
    return false;
}

template <typename Fn>
static kern_return_t QueryNextVisibleRegion(vm_map_t target_task, uintptr_t& ioAddr, uint64_t& ioSize,
                                            bool& outSkipped, Fn&& queryStep) {
    outSkipped = false;
    uintptr_t curAddr = ioAddr;
    const uintptr_t pageAlign = static_cast<uintptr_t>(vm_page_size ? vm_page_size : 0x4000);
    for (int iter = 0; iter < 64; ++iter) {
        uint64_t curSize = 0;
        kern_return_t kr = queryStep(curAddr, curSize);
        if (kr != KERN_SUCCESS) return kr;
        if (target_task != mach_task_self()) {
            ioAddr = curAddr;
            ioSize = curSize;
            return KERN_SUCCESS;
        }
        uintptr_t regStart = curAddr;
        uintptr_t regEnd = SafeRegionEnd(regStart, curSize);
        uintptr_t skipEnd = 0;
        if (!OverlapsHiddenSpan(regStart, regEnd, skipEnd) &&
            !IsHiddenRegionAdjacentByPath(regStart, regEnd, skipEnd)) {
            ioAddr = regStart;
            ioSize = curSize;
            return KERN_SUCCESS;
        }
        outSkipped = true;
        // XNU returns the same [regStart, regEnd) region for any query < regEnd;
        // never let a sub-page Mach-O segment end step backward inside regEnd.
        uintptr_t minAdvance = (curSize > 0) ? regEnd : SafeRegionEnd(regStart, pageAlign);
        uintptr_t nextAddr = (skipEnd > minAdvance) ? skipEnd : minAdvance;
        if (nextAddr <= regStart || nextAddr == UINTPTR_MAX) {
            return KERN_INVALID_ADDRESS;
        }
        curAddr = nextAddr;
    }
    return KERN_INVALID_ADDRESS;
}

static kern_return_t HookVmRegion64(vm_map_t target_task, vm_address_t* address, vm_size_t* size,
                                    vm_region_flavor_t flavor, vm_region_info_t info,
                                    mach_msg_type_number_t* infoCnt, mach_port_t* object_name) {
    RecordSelfSpanOnce();
    if (!g_orig_vm_region_64) {
        g_orig_vm_region_64 = reinterpret_cast<kern_return_t(*)(
            vm_map_t, vm_address_t*, vm_size_t*, vm_region_flavor_t, vm_region_info_t,
            mach_msg_type_number_t*, mach_port_t*)>(dlsym(RTLD_DEFAULT, "vm_region_64"));
        if (!g_orig_vm_region_64) g_orig_vm_region_64 = &vm_region_64;
    }
    if (!address || !size) {
        return g_orig_vm_region_64(target_task, address, size, flavor, info, infoCnt, object_name);
    }
    mach_msg_type_number_t inCnt = infoCnt ? *infoCnt : 0;
    mach_msg_type_number_t outCnt = inCnt;
    mach_port_t lastPort = MACH_PORT_NULL;
    uintptr_t ioAddr = static_cast<uintptr_t>(*address);
    uint64_t ioSize = 0;
    bool skipped = false;
    kern_return_t kr = QueryNextVisibleRegion(target_task, ioAddr, ioSize, skipped,
        [&](uintptr_t& stepAddr, uint64_t& stepSize) -> kern_return_t {
            if (lastPort != MACH_PORT_NULL) {
                mach_port_deallocate(mach_task_self(), lastPort);
                lastPort = MACH_PORT_NULL;
            }
            vm_address_t a = static_cast<vm_address_t>(stepAddr);
            vm_size_t s = 0;
            mach_msg_type_number_t cnt = inCnt;
            mach_port_t port = MACH_PORT_NULL;
            kern_return_t stepKr = g_orig_vm_region_64(
                target_task, &a, &s, flavor, info, infoCnt ? &cnt : nullptr, object_name ? &port : nullptr);
            if (stepKr == KERN_SUCCESS) {
                stepAddr = static_cast<uintptr_t>(a);
                stepSize = static_cast<uint64_t>(s);
                outCnt = cnt;
                lastPort = port;
            }
            return stepKr;
        });
    if (kr == KERN_SUCCESS) {
        *address = static_cast<vm_address_t>(ioAddr);
        *size = static_cast<vm_size_t>(ioSize);
        if (infoCnt) *infoCnt = outCnt;
        if (object_name) *object_name = lastPort;
        else if (lastPort != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), lastPort);
    } else if (lastPort != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), lastPort);
    }
    HookLog::RecordFmt(HookLog::HookId::VmRegion, skipped, skipped ? "vm_reg_hid" : "vm_region64",
                       skipped ? "skipped self span" : "pass");
    return kr;
}

static kern_return_t HookVmRegionRecurse64(vm_map_t target_task, vm_address_t* address, vm_size_t* size,
                                           natural_t* nesting_depth, vm_region_recurse_info_t info,
                                           mach_msg_type_number_t* infoCnt) {
    RecordSelfSpanOnce();
    if (!g_orig_vm_region_recurse_64) {
        g_orig_vm_region_recurse_64 = reinterpret_cast<kern_return_t(*)(
            vm_map_t, vm_address_t*, vm_size_t*, natural_t*, vm_region_recurse_info_t,
            mach_msg_type_number_t*)>(dlsym(RTLD_DEFAULT, "vm_region_recurse_64"));
        if (!g_orig_vm_region_recurse_64) g_orig_vm_region_recurse_64 = &vm_region_recurse_64;
    }
    if (!address || !size) {
        return g_orig_vm_region_recurse_64(target_task, address, size, nesting_depth, info, infoCnt);
    }
    natural_t inDepth = nesting_depth ? *nesting_depth : 0;
    natural_t outDepth = inDepth;
    mach_msg_type_number_t inCnt = infoCnt ? *infoCnt : 0;
    mach_msg_type_number_t outCnt = inCnt;
    uintptr_t ioAddr = static_cast<uintptr_t>(*address);
    uint64_t ioSize = 0;
    bool skipped = false;
    kern_return_t kr = QueryNextVisibleRegion(target_task, ioAddr, ioSize, skipped,
        [&](uintptr_t& stepAddr, uint64_t& stepSize) -> kern_return_t {
            vm_address_t a = static_cast<vm_address_t>(stepAddr);
            vm_size_t s = 0;
            natural_t depth = inDepth;
            mach_msg_type_number_t cnt = inCnt;
            kern_return_t stepKr = g_orig_vm_region_recurse_64(
                target_task, &a, &s, nesting_depth ? &depth : nullptr, info, infoCnt ? &cnt : nullptr);
            if (stepKr == KERN_SUCCESS) {
                stepAddr = static_cast<uintptr_t>(a);
                stepSize = static_cast<uint64_t>(s);
                outDepth = depth;
                outCnt = cnt;
            }
            return stepKr;
        });
    if (kr == KERN_SUCCESS) {
        *address = static_cast<vm_address_t>(ioAddr);
        *size = static_cast<vm_size_t>(ioSize);
        if (nesting_depth) *nesting_depth = outDepth;
        if (infoCnt) *infoCnt = outCnt;
    }
    HookLog::RecordFmt(HookLog::HookId::VmRegion, skipped, skipped ? "vm_rec_hid" : "vm_rec64",
                       skipped ? "skipped self span" : "pass");
    return kr;
}

static kern_return_t HookMachVmRegionRecurse(vm_map_t target_task, uint64_t* address, uint64_t* size,
                                              uint32_t* nesting_depth, vm_region_recurse_info_t info,
                                              mach_msg_type_number_t* infoCnt) {
    RecordSelfSpanOnce();
    if (!g_orig_mach_vm_region_recurse) {
        g_orig_mach_vm_region_recurse = reinterpret_cast<kern_return_t(*)(
            vm_map_t, uint64_t*, uint64_t*, uint32_t*, vm_region_recurse_info_t,
            mach_msg_type_number_t*)>(dlsym(RTLD_DEFAULT, "mach_vm_region_recurse"));
    }
    if (!g_orig_mach_vm_region_recurse) {
        vm_address_t a = address ? static_cast<vm_address_t>(*address) : 0;
        vm_size_t s = size ? static_cast<vm_size_t>(*size) : 0;
        natural_t d = nesting_depth ? static_cast<natural_t>(*nesting_depth) : 0;
        kern_return_t kr = HookVmRegionRecurse64(target_task, &a, &s, &d, info, infoCnt);
        if (address) *address = static_cast<uint64_t>(a);
        if (size) *size = static_cast<uint64_t>(s);
        if (nesting_depth) *nesting_depth = static_cast<uint32_t>(d);
        return kr;
    }
    if (!address || !size) {
        return g_orig_mach_vm_region_recurse(target_task, address, size, nesting_depth, info, infoCnt);
    }
    uint32_t inDepth = nesting_depth ? *nesting_depth : 0;
    uint32_t outDepth = inDepth;
    mach_msg_type_number_t inCnt = infoCnt ? *infoCnt : 0;
    mach_msg_type_number_t outCnt = inCnt;
    uintptr_t ioAddr = static_cast<uintptr_t>(*address);
    uint64_t ioSize = 0;
    bool skipped = false;
    kern_return_t kr = QueryNextVisibleRegion(target_task, ioAddr, ioSize, skipped,
        [&](uintptr_t& stepAddr, uint64_t& stepSize) -> kern_return_t {
            uint64_t a = static_cast<uint64_t>(stepAddr);
            uint64_t s = 0;
            uint32_t depth = inDepth;
            mach_msg_type_number_t cnt = inCnt;
            kern_return_t stepKr = g_orig_mach_vm_region_recurse(
                target_task, &a, &s, nesting_depth ? &depth : nullptr, info, infoCnt ? &cnt : nullptr);
            if (stepKr == KERN_SUCCESS) {
                stepAddr = static_cast<uintptr_t>(a);
                stepSize = s;
                outDepth = depth;
                outCnt = cnt;
            }
            return stepKr;
        });
    if (kr == KERN_SUCCESS) {
        *address = static_cast<uint64_t>(ioAddr);
        *size = ioSize;
        if (nesting_depth) *nesting_depth = outDepth;
        if (infoCnt) *infoCnt = outCnt;
    }
    HookLog::RecordFmt(HookLog::HookId::VmRegion, skipped, skipped ? "mach_vm_hid" : "mach_vm_rec",
                       skipped ? "skipped self span" : "pass");
    return kr;
}

static OSStatus HookSecItemCopyMatching(CFDictionaryRef query, CFTypeRef* result) {
    if (query) {
        CFStringRef desc = CFCopyDescription(query);
        if (desc) {
            char buf[512] = {};
            if (CFStringGetCString(desc, buf, sizeof(buf), kCFStringEncodingUTF8)) {
                if (strstr(buf, "com.apple.itunes") || strstr(buf, "UDID")) {
                    CFRelease(desc);
                    HookLog::Record(HookLog::HookId::SecItem, true, "SecItem_blk", "com.apple.itunes/UDID");
                    return errSecItemNotFound;
                }
            }
            CFRelease(desc);
        }
    }
    HookLog::Record(HookLog::HookId::SecItem, false, "SecItem", "pass");
    return g_orig_sec_item_copy_matching ? g_orig_sec_item_copy_matching(query, result) : errSecItemNotFound;
}

static void* GetSpoofLibobjcBase() {
    static void* s_base = nullptr;
    static std::once_flag once;
    std::call_once(once, []() {
        Dl_info objcInfo{};
        const void* sym = reinterpret_cast<const void*>(&sel_registerName);
        int ok = g_orig_dladdr ? g_orig_dladdr(sym, &objcInfo) : dladdr(sym, &objcInfo);
        if (ok != 0 && objcInfo.dli_fbase) {
            s_base = objcInfo.dli_fbase;
        }
    });
    return s_base;
}

static int HookDladdr(const void* addr, Dl_info* info) {
    RecordSelfSpanOnce();
    int ret = g_orig_dladdr ? g_orig_dladdr(addr, info) : dladdr(addr, info);
    if (ret != 0 && info && ((info->dli_fname && IsSuspiciousImage(info->dli_fname)) ||
                             IsHiddenAddress(reinterpret_cast<uintptr_t>(addr)))) {
        info->dli_fname = "/usr/lib/libobjc.A.dylib";
        if (void* spoofBase = GetSpoofLibobjcBase()) {
            info->dli_fbase = spoofBase;
        }
        info->dli_sname = nullptr;
        info->dli_saddr = nullptr;
        HookLog::RecordFmt(HookLog::HookId::Dladdr, true, "dladdr_hid", "0x%llx",
                           static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(addr)));
        return ret;
    }
    HookLog::Record(HookLog::HookId::Dladdr, false, "dladdr", "pass");
    return ret;
}

static IMP HookMethodGetImplementation(Method m) {
    if (m) {
        std::lock_guard<std::mutex> lk(g_swizzleMtx);
        for (const auto& e : g_swizzledMethods) {
            if (e.m == m && e.origImp) {
                HookLog::Record(HookLog::HookId::ObjCSwiz, true, "method_getIMP", "hid swizzle");
                return e.origImp;
            }
        }
    }
    HookLog::Record(HookLog::HookId::ObjCSwiz, false, "method_getIMP", "pass");
    return g_orig_method_get_implementation ? g_orig_method_get_implementation(m) : method_getImplementation(m);
}

static IMP HookClassGetMethodImplementation(Class cls, SEL name) {
    if (cls && name) {
        std::lock_guard<std::mutex> lk(g_swizzleMtx);
        for (const auto& e : g_swizzledMethods) {
            if (e.cls == cls && e.sel == name && e.origImp) {
                HookLog::RecordFmt(HookLog::HookId::ObjCSwiz, true, "cls_getIMP", "%s", sel_getName(name));
                return e.origImp;
            }
        }
    }
    HookLog::Record(HookLog::HookId::ObjCSwiz, false, "cls_getIMP", "pass");
    return g_orig_class_get_method_implementation ? g_orig_class_get_method_implementation(cls, name) : class_getMethodImplementation(cls, name);
}

static bool IsCallerInAnogs(const void* retAddr) {
    if (!retAddr) return false;
    static std::atomic<uintptr_t> s_anogsStart{0};
    static std::atomic<uintptr_t> s_anogsEnd{0};
    uintptr_t start = s_anogsStart.load(std::memory_order_acquire);
    if (!start) {
        uint32_t cnt = Mem::RawDyldImageCount();
        for (uint32_t i = 0; i < cnt; ++i) {
            const char* nm = Mem::RawDyldGetImageName(i);
            if (!nm || !strstr(nm, "anogs")) continue;
            const struct mach_header* mh = Mem::RawDyldGetImageHeader(i);
            if (!mh || mh->magic != MH_MAGIC_64) continue;
            const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
            const uint8_t* p = reinterpret_cast<const uint8_t*>(mh64 + 1);
            intptr_t slide = 0;
            uintptr_t minAddr = UINTPTR_MAX;
            uintptr_t maxAddr = 0;
            for (uint32_t c = 0; c < mh64->ncmds; ++c) {
                const auto* lc = reinterpret_cast<const struct load_command*>(p);
                if (lc->cmd == LC_SEGMENT_64) {
                    const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
                    if (strcmp(seg->segname, "__TEXT") == 0) {
                        slide = reinterpret_cast<intptr_t>(mh) - static_cast<intptr_t>(seg->vmaddr);
                    }
                    if (strcmp(seg->segname, "__PAGEZERO") != 0 && seg->vmsize > 0) {
                        if (seg->vmaddr < minAddr) minAddr = seg->vmaddr;
                        if (seg->vmaddr + seg->vmsize > maxAddr) maxAddr = seg->vmaddr + seg->vmsize;
                    }
                }
                p += lc->cmdsize;
            }
            if (minAddr < maxAddr) {
                start = static_cast<uintptr_t>(static_cast<intptr_t>(minAddr) + slide);
                uintptr_t end = static_cast<uintptr_t>(static_cast<intptr_t>(maxAddr) + slide);
                s_anogsEnd.store(end, std::memory_order_release);
                s_anogsStart.store(start, std::memory_order_release);
                break;
            }
        }
    }
    uintptr_t pc = reinterpret_cast<uintptr_t>(retAddr);
    return start != 0 && pc >= start && pc < s_anogsEnd.load(std::memory_order_acquire);
}

// Returns the IMP we replaced for a Method / (Class,SEL) we swizzled, or nullptr.
// Subclasses of a swizzled class are matched too so anogs cannot shadow the
// swizzle on e.g. a UIDevice subclass with class_addMethod.
static IMP LookupProtectedSwizzleOrig(Method m, Class cls, SEL sel) {
    std::lock_guard<std::mutex> lk(g_swizzleMtx);
    for (const auto& e : g_swizzledMethods) {
        if (!e.origImp) continue;
        if (m && e.m == m) return e.origImp;
        if (cls && sel && e.sel == sel) {
            for (Class c = cls; c; c = class_getSuperclass(c)) {
                if (c == e.cls) return e.origImp;
            }
        }
    }
    return nullptr;
}

static IMP HookMethodSetImplementation(Method m, IMP imp) {
    if (IsCallerInAnogs(__builtin_return_address(0))) {
        if (IMP orig = LookupProtectedSwizzleOrig(m, nullptr, nullptr)) {
            HookLog::Record(HookLog::HookId::ObjCSwiz, true, "setIMP_blk", "protected swizzle");
            return orig;
        }
    }
    return g_orig_method_set_implementation ? g_orig_method_set_implementation(m, imp) : method_setImplementation(m, imp);
}

static IMP HookClassReplaceMethod(Class cls, SEL name, IMP imp, const char* types) {
    if (IsCallerInAnogs(__builtin_return_address(0))) {
        if (IMP orig = LookupProtectedSwizzleOrig(nullptr, cls, name)) {
            HookLog::RecordFmt(HookLog::HookId::ObjCSwiz, true, "repMeth_blk", "%s",
                               name ? sel_getName(name) : "?");
            return orig;
        }
    }
    return g_orig_class_replace_method ? g_orig_class_replace_method(cls, name, imp, types)
                                       : class_replaceMethod(cls, name, imp, types);
}

static BOOL HookClassAddMethod(Class cls, SEL name, IMP imp, const char* types) {
    if (IsCallerInAnogs(__builtin_return_address(0))) {
        if (LookupProtectedSwizzleOrig(nullptr, cls, name)) {
            HookLog::RecordFmt(HookLog::HookId::ObjCSwiz, true, "addMeth_blk", "%s",
                               name ? sel_getName(name) : "?");
            return NO;
        }
    }
    return g_orig_class_add_method ? g_orig_class_add_method(cls, name, imp, types)
                                   : class_addMethod(cls, name, imp, types);
}

static void* g_ioctl_old_hook = nullptr;
static void** g_ioctl_old_orig_out = nullptr;

void* GetSyscallHookPtr() {
    return reinterpret_cast<void*>(&HookSyscall);
}

void RegisterAnoSDKIoctlOldHook(void* hookFn, void** origOut) {
    g_ioctl_old_hook = hookFn;
    g_ioctl_old_orig_out = origOut;
}

static void* HookDlsym(void* handle, const char* symbol);

struct SymbolHookEntry {
    const char* name;
    void* rep;
    void** orig;
    bool anogsOnly;
};

static size_t GetSymbolHookTable(const SymbolHookEntry** outEntries) {
    static SymbolHookEntry entries[] = {
        { "sysctl",                        reinterpret_cast<void*>(&HookSysctl),                       reinterpret_cast<void**>(&g_orig_sysctl),                       false },
        { "sysctlbyname",                  reinterpret_cast<void*>(&HookSysctlByName),                 reinterpret_cast<void**>(&g_orig_sysctlbyname),                 false },
        { "uname",                         reinterpret_cast<void*>(&HookUname),                        reinterpret_cast<void**>(&g_orig_uname),                        false },
        { "SecItemCopyMatching",           reinterpret_cast<void*>(&HookSecItemCopyMatching),          reinterpret_cast<void**>(&g_orig_sec_item_copy_matching),       false },
        { "access",                        reinterpret_cast<void*>(&HookAccess),                       reinterpret_cast<void**>(&g_orig_access),                       false },
        { "getuid",                        reinterpret_cast<void*>(&HookGetUid),                       nullptr,                                                        false },
        { "mach_timebase_info",            reinterpret_cast<void*>(&HookMachTimebaseInfo),             reinterpret_cast<void**>(&g_orig_mach_timebase_info),           false },
        { "gmtime",                        reinterpret_cast<void*>(&HookGmtime),                       reinterpret_cast<void**>(&g_orig_gmtime),                       false },
        { "proc_regionfilename",           reinterpret_cast<void*>(&HookProcRegionFilename),           reinterpret_cast<void**>(&g_orig_proc_regionfilename),          false },
        { "dladdr",                        reinterpret_cast<void*>(&HookDladdr),                       reinterpret_cast<void**>(&g_orig_dladdr),                       false },
        { "dlopen",                        reinterpret_cast<void*>(&HookDlopen),                       reinterpret_cast<void**>(&g_orig_dlopen),                       false },
        { "dlsym",                         reinterpret_cast<void*>(&HookDlsym),                        reinterpret_cast<void**>(&g_orig_dlsym),                        false },
        { "_dyld_image_count",             reinterpret_cast<void*>(&HookDyldImageCount),               nullptr,                                                        false },
        { "_dyld_get_image_name",          reinterpret_cast<void*>(&HookDyldGetImageName),             nullptr,                                                        false },
        { "_dyld_get_image_header",        reinterpret_cast<void*>(&HookDyldGetImageHeader),           nullptr,                                                        false },
        { "_dyld_get_image_vmaddr_slide",  reinterpret_cast<void*>(&HookDyldGetImageVmaddrSlide),      nullptr,                                                        false },
        { "method_getImplementation",      reinterpret_cast<void*>(&HookMethodGetImplementation),      reinterpret_cast<void**>(&g_orig_method_get_implementation),      false },
        { "class_getMethodImplementation", reinterpret_cast<void*>(&HookClassGetMethodImplementation), reinterpret_cast<void**>(&g_orig_class_get_method_implementation), false },
        { "open",                          reinterpret_cast<void*>(&HookOpen),                         reinterpret_cast<void**>(&g_orig_open),                         true  },
        { "openat",                        reinterpret_cast<void*>(&HookOpenAt),                       reinterpret_cast<void**>(&g_orig_openat),                       true  },
        { "fopen",                         reinterpret_cast<void*>(&HookFopen),                        reinterpret_cast<void**>(&g_orig_fopen),                        true  },
        { "stat",                          reinterpret_cast<void*>(&HookStat),                         reinterpret_cast<void**>(&g_orig_stat),                         true  },
        { "lstat",                         reinterpret_cast<void*>(&HookLstat),                        reinterpret_cast<void**>(&g_orig_lstat),                        true  },
        { "statfs",                        reinterpret_cast<void*>(&HookStatfs),                       reinterpret_cast<void**>(&g_orig_statfs),                       true  },
        { "readlink",                      reinterpret_cast<void*>(&HookReadlink),                     reinterpret_cast<void**>(&g_orig_readlink),                     true  },
        { "opendir",                       reinterpret_cast<void*>(&HookOpendir),                      reinterpret_cast<void**>(&g_orig_opendir),                      true  },
        { "readdir",                       reinterpret_cast<void*>(&HookReaddir),                      reinterpret_cast<void**>(&g_orig_readdir),                      true  },
        { "vm_region_64",                  reinterpret_cast<void*>(&HookVmRegion64),                   reinterpret_cast<void**>(&g_orig_vm_region_64),                 true  },
        { "vm_region_recurse_64",          reinterpret_cast<void*>(&HookVmRegionRecurse64),            reinterpret_cast<void**>(&g_orig_vm_region_recurse_64),         true  },
        { "mach_vm_region_recurse",        reinterpret_cast<void*>(&HookMachVmRegionRecurse),          reinterpret_cast<void**>(&g_orig_mach_vm_region_recurse),       true  },
        { "task_info",                     reinterpret_cast<void*>(&HookTaskInfo),                     reinterpret_cast<void**>(&g_orig_task_info),                    false },
        { "method_setImplementation",      reinterpret_cast<void*>(&HookMethodSetImplementation),      reinterpret_cast<void**>(&g_orig_method_set_implementation),      true  },
        { "class_replaceMethod",           reinterpret_cast<void*>(&HookClassReplaceMethod),           reinterpret_cast<void**>(&g_orig_class_replace_method),           true  },
        { "class_addMethod",               reinterpret_cast<void*>(&HookClassAddMethod),               reinterpret_cast<void**>(&g_orig_class_add_method),               true  },
        { "syscall",                       reinterpret_cast<void*>(&HookSyscall),                      reinterpret_cast<void**>(&g_orig_syscall),                      true  },
    };
    *outEntries = entries;
    return sizeof(entries) / sizeof(entries[0]);
}

static void* LookupHookForBareSymbol(const char* bare, bool includeAnogsOnly, void*** outOrig = nullptr) {
    if (!bare) return nullptr;
    if (strcmp(bare, "AnoSDKIoctlOld") == 0 && g_ioctl_old_hook) {
        if (outOrig) *outOrig = g_ioctl_old_orig_out;
        return g_ioctl_old_hook;
    }
    const SymbolHookEntry* entries = nullptr;
    size_t n = GetSymbolHookTable(&entries);
    for (size_t i = 0; i < n; ++i) {
        if (entries[i].anogsOnly && !includeAnogsOnly) continue;
        if (strcmp(bare, entries[i].name) == 0) {
            if (outOrig) *outOrig = entries[i].orig;
            return entries[i].rep;
        }
    }
    return nullptr;
}

static void* HookDlsym(void* handle, const char* symbol) {
    if (symbol) {
        // Match PxExtObjc: only intercept dyld/dl introspection symbols from dlsym.
        // Returning C++ hook addresses for libc/ObjC/mach APIs breaks anogs 0x94b4
        // ("spawn_hooked" opcode check) and 0x202fa0 (sym - libBase range check).
        const bool allowDlsymHook =
            strcmp(symbol, "_dyld_image_count") == 0 ||
            strcmp(symbol, "_dyld_get_image_name") == 0 ||
            strcmp(symbol, "_dyld_get_image_header") == 0 ||
            strcmp(symbol, "_dyld_get_image_vmaddr_slide") == 0 ||
            strcmp(symbol, "dladdr") == 0 ||
            strcmp(symbol, "dlsym") == 0;
        if (allowDlsymHook) {
            if (void* hook = LookupHookForBareSymbol(symbol, false)) {
                HookLog::RecordFmt(HookLog::HookId::Dlsym, true, "dlsym_hit", "%s", symbol);
                return hook;
            }
        }
        HookLog::RecordFmt(HookLog::HookId::Dlsym, false, "dlsym", "%s", symbol);
    }
    return g_orig_dlsym ? g_orig_dlsym(handle, symbol) : dlsym(handle, symbol);
}

// Minimal Mach-O lazy/non-lazy symbol pointer rebinding (fishhook-style) on a single image
static void RebindInImage(const struct mach_header* mh, intptr_t slide, bool isAnogs) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(mh64 + 1);

    const struct symtab_command* symtab = nullptr;
    const struct dysymtab_command* dysymtab = nullptr;
    const struct segment_command_64* linkedit = nullptr;
    const struct segment_command_64* dataSegs[6] = {};
    size_t nDataSegs = 0;

    for (uint32_t i = 0; i < mh64->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(ptr);
        if (lc->cmd == LC_SYMTAB) {
            symtab = reinterpret_cast<const struct symtab_command*>(lc);
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab = reinterpret_cast<const struct dysymtab_command*>(lc);
        } else if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                linkedit = seg;
            } else if ((strcmp(seg->segname, SEG_DATA) == 0 ||
                        strcmp(seg->segname, "__DATA_CONST") == 0 ||
                        strcmp(seg->segname, "__DATA_DIRTY") == 0) && nDataSegs < 6) {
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

    for (size_t s = 0; s < nDataSegs; ++s) {
        const auto* seg = dataSegs[s];
        const bool isConstSeg = (strcmp(seg->segname, "__DATA_CONST") == 0);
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
                if (indOff + k >= dysymtab->nindirectsyms) break;
                uint32_t symIdx = indSyms[indOff + k];
                if (symIdx & (INDIRECT_SYMBOL_ABS | INDIRECT_SYMBOL_LOCAL)) continue;
                if (symIdx >= symtab->nsyms) continue;
                const char* symName = strs + syms[symIdx].n_un.n_strx;
                if (symName[0] != '_') continue;
                const char* bare = symName + 1;
                void** origOut = nullptr;
                void* rep = LookupHookForBareSymbol(bare, isAnogs, &origOut);
                if (!rep) continue;
                if (!unlocked) {
                    if (vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE,
                                   VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) {
                        break;
                    }
                    unlocked = true;
                }
                if (origOut && !*origOut && table[k] != rep) {
                    if (type == S_NON_LAZY_SYMBOL_POINTERS) {
                        *origOut = table[k];
                    } else {
                        void* resolved = g_orig_dlsym ? g_orig_dlsym(RTLD_DEFAULT, bare) : dlsym(RTLD_DEFAULT, bare);
                        *origOut = resolved ? resolved : table[k];
                    }
                }
                table[k] = rep;
            }
            if (unlocked && isConstSeg) {
                vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE, VM_PROT_READ);
            }
        }
    }
}

static uintptr_t StripPtrAuth(uintptr_t ptr) {
    return ptr & 0x0000FFFFFFFFFFFFULL;
}

size_t RebindGotTableInImage(const struct mach_header* mh, intptr_t slide,
                             const ChainedGotBinding* bindings, size_t count) {
    if (!mh || mh->magic != MH_MAGIC_64 || !bindings || count == 0) return 0;
    const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(mh64 + 1);
    const struct dysymtab_command* dysymtab = nullptr;
    bool hasChainedFixups = false;
    const struct segment_command_64* dataSegs[6] = {};
    size_t nDataSegs = 0;

    for (uint32_t i = 0; i < mh64->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(ptr);
        if (lc->cmdsize < 8) break;
        if (lc->cmd == LC_DYSYMTAB) {
            dysymtab = reinterpret_cast<const struct dysymtab_command*>(lc);
        } else if (lc->cmd == 0x80000034u /* LC_DYLD_CHAINED_FIXUPS */) {
            hasChainedFixups = true;
        } else if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
            if ((strcmp(seg->segname, SEG_DATA) == 0 ||
                 strcmp(seg->segname, "__DATA_CONST") == 0 ||
                 strcmp(seg->segname, "__DATA_DIRTY") == 0) && nDataSegs < 6) {
                dataSegs[nDataSegs++] = seg;
            }
        }
        ptr += lc->cmdsize;
    }
    if (!hasChainedFixups || (dysymtab && dysymtab->nindirectsyms > 0)) return 0;

    struct ResolvedTarget {
        uintptr_t strippedReal;
        void* rep;
        void** orig;
    };
    ResolvedTarget targets[48] = {};
    size_t nTargets = 0;
    for (size_t i = 0; i < count && nTargets < 48; ++i) {
        const char* bare = bindings[i].name;
        void* rep = bindings[i].replacement;
        if (!bare || !rep) continue;
        void* resolved = g_orig_dlsym ? g_orig_dlsym(RTLD_DEFAULT, bare) : dlsym(RTLD_DEFAULT, bare);
        if (!resolved) continue;
        uintptr_t stripped = StripPtrAuth(reinterpret_cast<uintptr_t>(resolved));
        if (!stripped || stripped == StripPtrAuth(reinterpret_cast<uintptr_t>(rep))) continue;
        targets[nTargets++] = { stripped, rep, bindings[i].origOut };
    }
    if (nTargets == 0) return 0;

    size_t rebound = 0;
    for (size_t s = 0; s < nDataSegs; ++s) {
        const auto* seg = dataSegs[s];
        const bool isConstSeg = (strcmp(seg->segname, "__DATA_CONST") == 0);
        const auto* sects = reinterpret_cast<const struct section_64*>(seg + 1);
        for (uint32_t j = 0; j < seg->nsects; ++j) {
            if (strncmp(sects[j].sectname, "__got", 5) != 0) continue;
            size_t cnt = sects[j].size / sizeof(void*);
            void** table = reinterpret_cast<void**>(static_cast<uintptr_t>(slide) + sects[j].addr);
            vm_address_t pageStart = reinterpret_cast<vm_address_t>(table) & ~(vm_page_size - 1);
            vm_address_t pageEnd = (reinterpret_cast<vm_address_t>(table) + sects[j].size + vm_page_size - 1) & ~(vm_page_size - 1);
            bool unlocked = false;
            for (size_t k = 0; k < cnt; ++k) {
                uintptr_t cur = StripPtrAuth(reinterpret_cast<uintptr_t>(table[k]));
                if (!cur) continue;
                for (size_t t = 0; t < nTargets; ++t) {
                    if (cur != targets[t].strippedReal) continue;
                    if (!unlocked) {
                        if (vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE,
                                       VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) {
                            break;
                        }
                        unlocked = true;
                    }
                    if (targets[t].orig && !*targets[t].orig && table[k] != targets[t].rep) {
                        *targets[t].orig = table[k];
                    }
                    table[k] = targets[t].rep;
                    ++rebound;
                    break;
                }
            }
            if (unlocked && isConstSeg) {
                vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE, VM_PROT_READ);
            }
        }
    }
    return rebound;
}

static void RebindChainedGotInImage(const struct mach_header* mh, intptr_t slide, bool isAnogs) {
    ChainedGotBinding bindings[40] = {};
    size_t nBindings = 0;
    const SymbolHookEntry* entries = nullptr;
    size_t nEntries = GetSymbolHookTable(&entries);
    for (size_t i = 0; i < nEntries && nBindings < 39; ++i) {
        if (entries[i].anogsOnly && !isAnogs) continue;
        bindings[nBindings++] = { entries[i].name, entries[i].rep, entries[i].orig };
    }
    if (g_ioctl_old_hook && nBindings < 40) {
        bindings[nBindings++] = { "AnoSDKIoctlOld", g_ioctl_old_hook, g_ioctl_old_orig_out };
    }
    size_t rebound = RebindGotTableInImage(mh, slide, bindings, nBindings);
    if (rebound > 0) {
        HookLog::RecordFmt(HookLog::HookId::Init, true, "rebind_got", "chained %zu slot(s)", rebound);
    }
}

static bool IsTargetAppImage(const char* name) {
    if (!name || IsSuspiciousImage(name)) return false;
    return strstr(name, "anogs") != nullptr ||
           strstr(name, ".app/") != nullptr ||
           strstr(name, "ShadowTrackerExtra") != nullptr;
}

// ---------------------------------------------------------------------------
// anogs-only dyld symbol rebinding via LC_DYLD_INFO[_ONLY] bind opcodes.
// Stock anogs binds the four _dyld_* imports lazily in __la_symbol_ptr and has
// no indirect-symbol table, so the generic __got scanner never saw them.
// ---------------------------------------------------------------------------
static void CacheAnogsRange(const struct mach_header* mh) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(mh64 + 1);
    intptr_t slide = 0;
    uintptr_t minAddr = UINTPTR_MAX;
    uintptr_t maxAddr = 0;
    for (uint32_t i = 0; i < mh64->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(ptr);
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
            if (strcmp(seg->segname, "__TEXT") == 0) {
                slide = reinterpret_cast<intptr_t>(mh) - static_cast<intptr_t>(seg->vmaddr);
            }
            if (strcmp(seg->segname, "__PAGEZERO") != 0 && seg->vmsize > 0) {
                if (seg->vmaddr < minAddr) minAddr = seg->vmaddr;
                if (seg->vmaddr + seg->vmsize > maxAddr) maxAddr = seg->vmaddr + seg->vmsize;
            }
        }
        ptr += lc->cmdsize;
    }
    if (minAddr < maxAddr) {
        g_anogsStart.store(static_cast<uintptr_t>(static_cast<intptr_t>(minAddr) + slide), std::memory_order_release);
        g_anogsEnd.store(static_cast<uintptr_t>(static_cast<intptr_t>(maxAddr) + slide), std::memory_order_release);
    }
}

static uint64_t ReadDyldUleb(const uint8_t*& p, const uint8_t* end) {
    uint64_t result = 0;
    unsigned shift = 0;
    while (p < end && shift < 64) {
        uint8_t byte = *p++;
        result |= static_cast<uint64_t>(byte & 0x7F) << shift;
        if ((byte & 0x80) == 0) break;
        shift += 7;
    }
    return result;
}

static void SkipDyldSleb(const uint8_t*& p, const uint8_t* end) {
    while (p < end) {
        if ((*p++ & 0x80) == 0) break;
    }
}

static void* DyldHookForSymbol(const char* sym, bool isAnogs, void*** outOrig = nullptr) {
    if (!sym) return nullptr;
    const char* bare = (sym[0] == '_') ? (sym + 1) : sym;
    return LookupHookForBareSymbol(bare, isAnogs, outOrig);
}

static void RebindDyldBindTable(const uint8_t* table, size_t size,
                                const struct segment_command_64* const* segs, size_t nsegs,
                                intptr_t slide, bool isAnogs) {
    const uint8_t* p = table;
    const uint8_t* end = table + size;
    uint32_t segIndex = 0;
    uint64_t segOffset = 0;
    const char* sym = nullptr;

    auto bindSlot = [&]() {
        if (segIndex >= nsegs) return;
        const struct segment_command_64* seg = segs[segIndex];
        uintptr_t addr = static_cast<uintptr_t>(slide) + static_cast<uintptr_t>(seg->vmaddr) + static_cast<uintptr_t>(segOffset);
        void** origOut = nullptr;
        void* hook = DyldHookForSymbol(sym, isAnogs, &origOut);
        if (hook) {
            vm_address_t page = static_cast<vm_address_t>(addr) & ~(vm_page_size - 1);
            const vm_prot_t restoreProt = (seg->initprot & VM_PROT_WRITE)
                ? (VM_PROT_READ | VM_PROT_WRITE) : VM_PROT_READ;
            if (vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) {
                void** slotPtr = reinterpret_cast<void**>(addr);
                if (origOut && !*origOut && *slotPtr != hook) {
                    const char* bare = (sym && sym[0] == '_') ? (sym + 1) : sym;
                    void* resolved = bare
                        ? (g_orig_dlsym ? g_orig_dlsym(RTLD_DEFAULT, bare) : dlsym(RTLD_DEFAULT, bare))
                        : nullptr;
                    if (resolved && resolved != hook) *origOut = resolved;
                }
                *slotPtr = hook;
                vm_protect(mach_task_self(), page, vm_page_size, FALSE, restoreProt);
            }
        }
    };

    while (p < end) {
        uint8_t byte = *p++;
        uint8_t op = byte & 0xF0;
        uint8_t imm = byte & 0x0F;
        switch (op) {
            case 0x00: break;
            case 0x10: break;
            case 0x20: ReadDyldUleb(p, end); break;
            case 0x30: break;
            case 0x40: {
                const char* s = reinterpret_cast<const char*>(p);
                size_t maxLen = static_cast<size_t>(end - p);
                size_t len = 0;
                while (len < maxLen && p[len] != 0) ++len;
                sym = s;
                p += len + 1;
                break;
            }
            case 0x50: break;
            case 0x60: SkipDyldSleb(p, end); break;
            case 0x70: segIndex = imm; segOffset = ReadDyldUleb(p, end); break;
            case 0x80: segOffset += ReadDyldUleb(p, end); break;
            case 0x90:
                bindSlot();
                segOffset += 8;
                break;
            case 0xA0: {
                uint64_t skip = ReadDyldUleb(p, end);
                bindSlot();
                segOffset += 8 + skip;
                break;
            }
            case 0xB0:
                bindSlot();
                segOffset += 8 + static_cast<uint64_t>(imm) * 8;
                break;
            case 0xC0: {
                uint64_t count = ReadDyldUleb(p, end);
                uint64_t skip = ReadDyldUleb(p, end);
                for (uint64_t k = 0; k < count && k < 4096; ++k) {
                    bindSlot();
                    segOffset += 8 + skip;
                }
                break;
            }
            default:
                return;
        }
    }
}

static void RebindDyldHooksInImage(const struct mach_header* mh, intptr_t slide, bool isAnogs) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(mh64 + 1);
    const struct dyld_info_command* info = nullptr;
    const struct segment_command_64* linkedit = nullptr;
    const struct segment_command_64* segs[16] = {};
    size_t nsegs = 0;
    for (uint32_t i = 0; i < mh64->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(ptr);
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) linkedit = seg;
            if (nsegs < 16) segs[nsegs++] = seg;
        } else if (lc->cmd == LC_DYLD_INFO_ONLY || lc->cmd == LC_DYLD_INFO) {
            info = reinterpret_cast<const struct dyld_info_command*>(lc);
        }
        ptr += lc->cmdsize;
    }
    if (!info || !linkedit) return;
    const uint8_t* linkeditBase = reinterpret_cast<const uint8_t*>(
        static_cast<uintptr_t>(slide) + linkedit->vmaddr - linkedit->fileoff);
    if (info->bind_off && info->bind_size) {
        RebindDyldBindTable(linkeditBase + info->bind_off, info->bind_size, segs, nsegs, slide, isAnogs);
    }
    if (info->lazy_bind_off && info->lazy_bind_size) {
        RebindDyldBindTable(linkeditBase + info->lazy_bind_off, info->lazy_bind_size, segs, nsegs, slide, isAnogs);
    }
}

// ---------------------------------------------------------------------------
// In-memory load-command name scrubbing. Load command bytes precede every
// section, so replacing these strings cannot change any section hash.
// ---------------------------------------------------------------------------
static const char* kSpoofedLoadCommandPath = "/usr/lib/libobjc.A.dylib";

static bool BoundedContains(const char* hay, size_t hayLen, const char* needle) {
    size_t nLen = strlen(needle);
    if (nLen == 0 || nLen > hayLen) return false;
    for (size_t i = 0; i + nLen <= hayLen; ++i) {
        if (memcmp(hay + i, needle, nLen) == 0) return true;
    }
    return false;
}

static bool PatchLoadCommandStringInImage(const struct mach_header* mh, uint32_t cmdType, const char* needle) {
    if (!mh || mh->magic != MH_MAGIC_64 || !needle) return false;
    const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(mh64 + 1);
    const size_t replLen = strlen(kSpoofedLoadCommandPath);
    bool patched = false;
    for (uint32_t i = 0; i < mh64->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(ptr);
        if (lc->cmdsize < 8) break;
        if (lc->cmd == cmdType && lc->cmdsize >= 12) {
            uint32_t nameOff = *reinterpret_cast<const uint32_t*>(ptr + 8);
            if (nameOff < lc->cmdsize) {
                size_t maxLen = lc->cmdsize - nameOff;
                char* name = const_cast<char*>(reinterpret_cast<const char*>(ptr + nameOff));
                if (replLen + 1 <= maxLen && BoundedContains(name, maxLen, needle)) {
                    vm_address_t pageStart = reinterpret_cast<vm_address_t>(name) & ~(vm_page_size - 1);
                    vm_address_t pageEnd = (reinterpret_cast<vm_address_t>(name) + maxLen + vm_page_size - 1) & ~(vm_page_size - 1);
                    if (vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE,
                                   VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) {
                        memset(name, 0, maxLen);
                        memcpy(name, kSpoofedLoadCommandPath, replLen);
                        vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE,
                                   VM_PROT_READ | VM_PROT_EXECUTE);
                        patched = true;
                    }
                }
            }
        }
        ptr += lc->cmdsize;
    }
    return patched;
}

static const struct mach_header* FindRawImageBySubstr(const char* sub, bool wantDylib) {
    uint32_t cnt = RawDyldCountFn();
    for (uint32_t i = 0; i < cnt; ++i) {
        const char* nm = RawDyldNameFn(i);
        if (!nm || !strstr(nm, sub)) continue;
        const bool isDylib = strstr(nm, ".dylib") != nullptr;
        if (isDylib != wantDylib) continue;
        return RawDyldHeaderFn(i);
    }
    return nullptr;
}

void PatchHiddenImageLoadCommands() {
    RecordSelfSpanOnce();
    const struct mach_header* selfMh = FindRawImageBySubstr("CoreAudioKitSupport", true);
    if (!selfMh) selfMh = FindRawImageBySubstr("CustomCheat", true);
    if (selfMh) {
        RecordHiddenSpan(selfMh);
        PatchLoadCommandStringInImage(selfMh, LC_ID_DYLIB, "CoreAudioKitSupport");
        PatchLoadCommandStringInImage(selfMh, LC_ID_DYLIB, "CustomCheat");
    }
    // Never patch ShadowTrackerExtra page 0 in memory; mutating the main executable's
    // Mach-O load commands fails integrity checks.
}

void RebindHooksInImage(const struct mach_header* mh, intptr_t slide, bool isAnogs) {
    RecordSelfSpanOnce();
    RebindInImage(mh, slide, isAnogs);
    RebindDyldHooksInImage(mh, slide, isAnogs);
    RebindChainedGotInImage(mh, slide, isAnogs);
}

void RegisterSwizzledMethod(Method m, Class cls, SEL sel, IMP origImp) {
    if (!m || !origImp) return;
    std::lock_guard<std::mutex> lk(g_swizzleMtx);
    for (auto& e : g_swizzledMethods) {
        if (e.m == m) {
            e.origImp = origImp;
            return;
        }
    }
    g_swizzledMethods.push_back({ m, cls, sel, origImp });
}

void InstallZoloCHooks(uintptr_t /*anogsBase*/) {
    RecordSelfSpanOnce();
    InitDyldIndexMap();
    uint32_t cnt = RawDyldCountFn();
    for (uint32_t i = 0; i < cnt; ++i) {
        const struct mach_header* mh = RawDyldHeaderFn(i);
        const char* name = RawDyldNameFn(i);
        intptr_t slide = RawDyldSlideFn(i);
        const bool isAnogs = (name && strstr(name, "anogs") != nullptr);
        if (isAnogs) {
            CacheAnogsRange(mh);
        }
        if (IsTargetAppImage(name)) {
            RebindHooksInImage(mh, slide, isAnogs);
        }
    }
}

} // namespace Antiban

namespace Mem {
uint32_t RawDyldImageCount() noexcept {
    return Antiban::g_orig_dyld_image_count ? Antiban::g_orig_dyld_image_count() : _dyld_image_count();
}
const char* RawDyldGetImageName(uint32_t idx) noexcept {
    return Antiban::g_orig_dyld_get_image_name ? Antiban::g_orig_dyld_get_image_name(idx) : _dyld_get_image_name(idx);
}
const struct mach_header* RawDyldGetImageHeader(uint32_t idx) noexcept {
    return Antiban::g_orig_dyld_get_image_header ? Antiban::g_orig_dyld_get_image_header(idx) : _dyld_get_image_header(idx);
}
intptr_t RawDyldGetImageSlide(uint32_t idx) noexcept {
    return Antiban::g_orig_dyld_get_image_vmaddr_slide ? Antiban::g_orig_dyld_get_image_vmaddr_slide(idx) : _dyld_get_image_vmaddr_slide(idx);
}
} // namespace Mem
