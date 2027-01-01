#include "zolo_hooks.h"
#include "antiban.h"
#include "../core/safe_mem.h"
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/vm_map.h>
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
        if (!IsSuspiciousImage(nm)) g_dyldVisToRaw.push_back(i);
    }
    g_dyldRawCount = raw;
    g_dyldMapReady = true;
}

static void InitDyldIndexMap() {
    std::lock_guard<std::mutex> lk(g_dyldMapMtx);
    EnsureDyldMapLocked();
}

static uint32_t HookDyldImageCount() {
    std::lock_guard<std::mutex> lk(g_dyldMapMtx);
    EnsureDyldMapLocked();
    return static_cast<uint32_t>(g_dyldVisToRaw.size());
}

static const char* HookDyldGetImageName(uint32_t idx) {
    uint32_t rawIdx = 0;
    {
        std::lock_guard<std::mutex> lk(g_dyldMapMtx);
        EnsureDyldMapLocked();
        if (idx >= g_dyldVisToRaw.size()) return nullptr;
        rawIdx = g_dyldVisToRaw[idx];
    }
    return RawDyldNameFn(rawIdx);
}

static const struct mach_header* HookDyldGetImageHeader(uint32_t idx) {
    uint32_t rawIdx = 0;
    {
        std::lock_guard<std::mutex> lk(g_dyldMapMtx);
        EnsureDyldMapLocked();
        if (idx >= g_dyldVisToRaw.size()) return nullptr;
        rawIdx = g_dyldVisToRaw[idx];
    }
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
    ApplySysctlSpoof(name, namelen, oldp, oldlenp);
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
    }
    return ret;
}

static bool IsBlockedPath(const char* path) {
    if (!path) return false;
    static const char* kBlocked[] = {
        "mrpcs_abort.dat", "CoreAudioKitSupport", "CustomCheat", "PxExtObjc",
        "Cydia", "MobileSubstrate", "ellekit", "libhooker", "substitute",
        "frida", "Frida", "jbroot", "/var/jb", "Sileo", "Zebra",
        "unzipmrpcs.data", "iedsafe", "ios.crashsight",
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
    if (ret == 0) ApplySysctlByNameSpoof(name, oldp, oldlenp);
    return ret;
}

// XNU syscall numbers used by the anogs VM (arm64 iOS).
static constexpr long kSyscallSysctl = 202;
static constexpr long kSyscallSysctlByName = 274;

// anogs calls syscall() through its GOT with AAPCS64 Apple variadic convention
// (args on the stack), so the hook must be variadic too.
static long HookSyscall(int number, ...) {
    uint64_t args[8] = {};
    va_list ap;
    va_start(ap, number);
    for (int i = 0; i < 8; ++i) args[i] = va_arg(ap, uint64_t);
    va_end(ap);

    if (number == kSyscallSysctl) {
        long ret = g_orig_syscall ? g_orig_syscall(number, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7]) : -1;
        ApplySysctlSpoof(reinterpret_cast<int*>(args[0]), static_cast<u_int>(args[1]),
                         reinterpret_cast<void*>(args[2]), reinterpret_cast<size_t*>(args[3]));
        return ret;
    }
    if (number == kSyscallSysctlByName) {
        long ret = g_orig_syscall ? g_orig_syscall(number, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7]) : -1;
        if (ret == 0) {
            ApplySysctlByNameSpoof(reinterpret_cast<const char*>(args[0]),
                                   reinterpret_cast<void*>(args[2]), reinterpret_cast<size_t*>(args[3]));
        }
        return ret;
    }
    if (!g_orig_syscall) return -1;
    return g_orig_syscall(number, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7]);
}

static int HookAccess(const char* path, int mode) {
    if (IsBlockedPath(path)) {
        errno = ENOENT;
        return -1;
    }
    return g_orig_access ? g_orig_access(path, mode) : -1;
}

static int (*g_orig_open)(const char*, int, mode_t) = nullptr;
static int (*g_orig_openat)(int, const char*, int, mode_t) = nullptr;
static FILE* (*g_orig_fopen)(const char*, const char*) = nullptr;
static int (*g_orig_stat)(const char*, struct stat*) = nullptr;
static int (*g_orig_lstat)(const char*, struct stat*) = nullptr;
static int (*g_orig_statfs)(const char*, struct statfs*) = nullptr;
static ssize_t (*g_orig_readlink)(const char*, char*, size_t) = nullptr;
static DIR* (*g_orig_opendir)(const char*) = nullptr;
static struct dirent* (*g_orig_readdir)(DIR*) = nullptr;

static int HookOpen(const char* path, int flags, mode_t mode) {
    if (IsBlockedPath(path)) { errno = ENOENT; return -1; }
    return g_orig_open ? g_orig_open(path, flags, mode) : ::open(path, flags, mode);
}

static int HookOpenAt(int dirfd, const char* path, int flags, mode_t mode) {
    if (IsBlockedPath(path)) { errno = ENOENT; return -1; }
    return g_orig_openat ? g_orig_openat(dirfd, path, flags, mode) : ::openat(dirfd, path, flags, mode);
}

static FILE* HookFopen(const char* path, const char* mode) {
    if (IsBlockedPath(path)) { errno = ENOENT; return nullptr; }
    return g_orig_fopen ? g_orig_fopen(path, mode) : ::fopen(path, mode);
}

static int HookStat(const char* path, struct stat* st) {
    if (IsBlockedPath(path)) { errno = ENOENT; return -1; }
    return g_orig_stat ? g_orig_stat(path, st) : -1;
}

static int HookLstat(const char* path, struct stat* st) {
    if (IsBlockedPath(path)) { errno = ENOENT; return -1; }
    return g_orig_lstat ? g_orig_lstat(path, st) : -1;
}

static int HookStatfs(const char* path, struct statfs* buf) {
    if (IsBlockedPath(path)) { errno = ENOENT; return -1; }
    return g_orig_statfs ? g_orig_statfs(path, buf) : -1;
}

static ssize_t HookReadlink(const char* path, char* buf, size_t bufsiz) {
    if (IsBlockedPath(path)) { errno = ENOENT; return -1; }
    return g_orig_readlink ? g_orig_readlink(path, buf, bufsiz) : -1;
}

static DIR* HookOpendir(const char* path) {
    if (IsBlockedPath(path)) { errno = ENOENT; return nullptr; }
    return g_orig_opendir ? g_orig_opendir(path) : nullptr;
}

static struct dirent* HookReaddir(DIR* dirp) {
    if (!g_orig_readdir) return nullptr;
    for (;;) {
        struct dirent* e = g_orig_readdir(dirp);
        if (!e) return nullptr;
        if (!IsBlockedPath(e->d_name)) return e;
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

static int HookProcRegionFilename(int pid, uint64_t addr, void* buf, uint32_t bufsize) {
    if (!g_orig_proc_regionfilename) {
        g_orig_proc_regionfilename = reinterpret_cast<int(*)(int, uint64_t, void*, uint32_t)>(
            dlsym(RTLD_DEFAULT, "proc_regionfilename"));
    }
    int ret = g_orig_proc_regionfilename ? g_orig_proc_regionfilename(pid, addr, buf, bufsize) : 0;
    if (buf && ret > 0 && IsSuspiciousImage(static_cast<const char*>(buf))) {
        const char* spoof = "/usr/lib/libobjc.A.dylib";
        size_t slen = strlen(spoof);
        if (bufsize > slen) {
            memcpy(buf, spoof, slen + 1);
            return static_cast<int>(slen);
        }
    }
    return ret;
}

static OSStatus HookSecItemCopyMatching(CFDictionaryRef query, CFTypeRef* result) {
    if (query) {
        CFStringRef desc = CFCopyDescription(query);
        if (desc) {
            char buf[512] = {};
            if (CFStringGetCString(desc, buf, sizeof(buf), kCFStringEncodingUTF8)) {
                if (strstr(buf, "com.apple.itunes") || strstr(buf, "UDID")) {
                    CFRelease(desc);
                    return errSecItemNotFound;
                }
            }
            CFRelease(desc);
        }
    }
    return g_orig_sec_item_copy_matching ? g_orig_sec_item_copy_matching(query, result) : errSecItemNotFound;
}

static int HookDladdr(const void* addr, Dl_info* info) {
    int ret = g_orig_dladdr ? g_orig_dladdr(addr, info) : dladdr(addr, info);
    if (ret != 0 && info && info->dli_fname && IsSuspiciousImage(info->dli_fname)) {
        info->dli_fname = "/usr/lib/libobjc.A.dylib";
        info->dli_sname = nullptr;
        info->dli_saddr = nullptr;
    }
    return ret;
}

static IMP HookMethodGetImplementation(Method m) {
    if (m) {
        std::lock_guard<std::mutex> lk(g_swizzleMtx);
        for (const auto& e : g_swizzledMethods) {
            if (e.m == m && e.origImp) return e.origImp;
        }
    }
    return g_orig_method_get_implementation ? g_orig_method_get_implementation(m) : method_getImplementation(m);
}

static IMP HookClassGetMethodImplementation(Class cls, SEL name) {
    if (cls && name) {
        std::lock_guard<std::mutex> lk(g_swizzleMtx);
        for (const auto& e : g_swizzledMethods) {
            if (e.cls == cls && e.sel == name && e.origImp) return e.origImp;
        }
    }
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
        if (IMP orig = LookupProtectedSwizzleOrig(m, nullptr, nullptr)) return orig;
    }
    return g_orig_method_set_implementation ? g_orig_method_set_implementation(m, imp) : method_setImplementation(m, imp);
}

static IMP HookClassReplaceMethod(Class cls, SEL name, IMP imp, const char* types) {
    if (IsCallerInAnogs(__builtin_return_address(0))) {
        if (IMP orig = LookupProtectedSwizzleOrig(nullptr, cls, name)) return orig;
    }
    return g_orig_class_replace_method ? g_orig_class_replace_method(cls, name, imp, types)
                                       : class_replaceMethod(cls, name, imp, types);
}

static BOOL HookClassAddMethod(Class cls, SEL name, IMP imp, const char* types) {
    if (IsCallerInAnogs(__builtin_return_address(0))) {
        if (LookupProtectedSwizzleOrig(nullptr, cls, name)) return NO;
    }
    return g_orig_class_add_method ? g_orig_class_add_method(cls, name, imp, types)
                                   : class_addMethod(cls, name, imp, types);
}

static void* HookDlsym(void* handle, const char* symbol) {
    if (symbol) {
        if (strcmp(symbol, "_dyld_get_image_name") == 0) return reinterpret_cast<void*>(&HookDyldGetImageName);
        if (strcmp(symbol, "_dyld_get_image_vmaddr_slide") == 0) {
            return reinterpret_cast<void*>(&HookDyldGetImageVmaddrSlide);
        }
        if (strcmp(symbol, "_dyld_get_image_header") == 0) {
            return reinterpret_cast<void*>(&HookDyldGetImageHeader);
        }
        if (strcmp(symbol, "dladdr") == 0) {
            return reinterpret_cast<void*>(&HookDladdr);
        }
        if (strcmp(symbol, "_dyld_image_count") == 0) {
            return reinterpret_cast<void*>(&HookDyldImageCount);
        }
        if (strcmp(symbol, "method_getImplementation") == 0) {
            return reinterpret_cast<void*>(&HookMethodGetImplementation);
        }
        if (strcmp(symbol, "class_getMethodImplementation") == 0) {
            return reinterpret_cast<void*>(&HookClassGetMethodImplementation);
        }
        if (strcmp(symbol, "dlsym") == 0) return reinterpret_cast<void*>(&HookDlsym);
    }
    return g_orig_dlsym ? g_orig_dlsym(handle, symbol) : dlsym(handle, symbol);
}

static uintptr_t g_orig_shadow_anosdk_ioctl = 0;
static uintptr_t g_orig_shadow_anosdk_ioctl_old = 0;
static uintptr_t g_orig_shadow_anosdk_get_report = 0;
static uintptr_t g_orig_shadow_anosdk_get_report2 = 0;

static void ScrubAnoBuffer(char* buf, size_t len) {
    if (!Mem::IsValidPtr(reinterpret_cast<uintptr_t>(buf)) || len < 4 || len > 0x10000) return;
    static const char* kScrub[] = {
        "CoreAudioKitSupport", "PxExtObjc", "CustomCheat", "substrate",
        "CydiaSubstrate", "MobileSubstrate", "libhooker", "ellekit",
        "substitute", "frida", "Dobby", "AnogsHooks", "Service15we",
        "Support7ha", "Utility8z53", "Utilityyrq",
        "jailbreak", "jailbroken", "Cydia", "Sileo", "Zebra", "jbroot", "/var/jb",
        "libsubstrate", "FlyJB", "Choicy", "Liberty", "SSLKillSwitch",
        "Dopamine", "Taurine", "palera1n", "checkra1n", "unc0ver",
        "rootless", "rootful",
        ".z_idfv", "z_idfv", "UISceneOverlayHostView", "SecureOverlayField",
        "FloatingMenu", "CADisplayTouchObserver", "identifierForVendor", "advertisingIdentifier"
    };
    for (const char* s : kScrub) {
        size_t nlen = strlen(s);
        if (nlen == 0 || nlen > len) continue;
        for (size_t i = 0; i <= len - nlen; ++i) {
            bool match = true;
            for (size_t j = 0; j < nlen; ++j) {
                if (std::tolower(static_cast<unsigned char>(buf[i + j])) !=
                    std::tolower(static_cast<unsigned char>(s[j]))) {
                    match = false;
                    break;
                }
            }
            if (match) {
                memset(buf + i, ' ', nlen);
            }
        }
    }
}

// New AnoSDKIoctl (anogs export 0xFF46C -> 0x2C31C) is 2-arg (cmd, data) -> heap ptr.
// Forward only: the old 5-arg signature here read stale x2/x3/x4 and double-called orig.
static void* HookShadowAnoSDKIoctl(uint32_t cmd, void* data) {
    if (!g_orig_shadow_anosdk_ioctl) return nullptr;
    using Fn = void*(*)(uint32_t, void*);
    return reinterpret_cast<Fn>(g_orig_shadow_anosdk_ioctl)(cmd, data);
}

// anogs 0x291A4 dispatcher also accepts string-verb commands from the game
// (SetKV|k=v| -> 0xFAA14 flag store; IsEnabled_*; CloseUserTagScan/CloseEmulatorScan/
// CloseCloudPhoneScan/CloseAntiBlackModule/CloseDevInfoCollect/CloseReportData4Collect,
// StartSecScan, EnableGameReport, OpenMrpcsBridge/CloseMrpcsBridge). Those are the
// server->game->anogs remote switches (88 keys read via 0xAEA24); drop them here.
static bool IsServerSwitchCmd(uint64_t p) {
    if (!Mem::IsValidPtr(p)) return false;
    const char* s = reinterpret_cast<const char*>(p);
    static const char* const kPrefix[] = {
        "SetKV|", "IsEnabled_", "CloseUserTagScan", "CloseEmulatorScan",
        "CloseCloudPhoneScan", "CloseAntiBlackModule", "CloseDevInfoCollect",
        "CloseReportData4Collect", "CloseMrpcsBridge", "OpenMrpcsBridge",
        "StartSecScan", "EnableGameReport", "OpenVerificationLog",
    };
    for (const char* pfx : kPrefix) {
        size_t n = strlen(pfx);
        bool ok = true;
        for (size_t i = 0; i < n; ++i) {
            char c = s[i];
            if (c == 0 || tolower(static_cast<unsigned char>(c)) !=
                          tolower(static_cast<unsigned char>(pfx[i]))) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}

// AnoSDKIoctlOld resolves to anogs 0x291A4. On the Zolo-patched anogs that dispatcher is
// additionally intercepted through __HOOK_DATA slot 32 (HookAnoSDKIoctl in antiban.mm), which
// does the kZeroMask (cmds 0x12/0x18/0x3a -> status 0) and the cmd 0x12 outBuf string scrub.
// Stock anogs has no __HOOK_DATA slot table, so that dispatcher hook never installs and this
// path carries the same shields itself.
// cmd 0x25 -> anogs 0x291A4 handler 0x29400 returns the TSS anti-data blob (len-prefixed
// buffer) that the game attaches to kill-flow / bullet-hit reports. Its two callers
// (NeedAddTssData 0x103bbcb60, FetchGlobalTssData 0x103824c24) pre-zero the out slot and
// skip the attach when it stays null, so answer "no data" without calling anogs.
static uint64_t HookShadowAnoSDKIoctlOld(uint32_t cmd, uint64_t a1, char* outBuf, size_t outLen, uint64_t a4) {
    if (!g_orig_shadow_anosdk_ioctl_old) return 0;
    if (cmd == 0x25) return 0;
    if (IsServerSwitchCmd(a1)) return 0;
    using Fn = uint64_t(*)(uint32_t, uint64_t, char*, size_t, uint64_t);
    auto orig = reinterpret_cast<Fn>(g_orig_shadow_anosdk_ioctl_old);
    if (IsZoloHookDataIoctlActive()) {
        // The __HOOK_DATA dispatcher hook (slot 32) already masks cmds 0x12/0x18/0x3a to
        // status 0, double-calls cmd 0x12 and scrubs its reply. Forward once here so cmd 0x12
        // still executes twice, not four times.
        uint64_t ret = orig(cmd, a1, outBuf, outLen, a4);
        if (cmd == 0x12 && Mem::IsValidPtr(reinterpret_cast<uintptr_t>(outBuf)) &&
            outLen >= 4 && outLen <= 0x10000) {
            ScrubAnoBuffer(outBuf, outLen);
        }
        return ret;
    }
    uint64_t ret = orig(cmd, a1, outBuf, outLen, a4);
    if (cmd == 0x18 || cmd == 0x3a) return 0;
    if (cmd == 0x12) {
        if (Mem::IsValidPtr(reinterpret_cast<uintptr_t>(outBuf)) && outLen > 0) {
            ret = orig(cmd, a1, outBuf, outLen, a4);
            if (outLen >= 4 && outLen <= 0x10000) {
                ScrubAnoBuffer(outBuf, outLen);
            }
        } else {
            ret = 0;
        }
    }
    return ret;
}

static void* HookShadowAnoSDKGetReportData() {
    if (!g_orig_shadow_anosdk_get_report) return nullptr;
    using Fn = void*(*)();
    void* res = reinterpret_cast<Fn>(g_orig_shadow_anosdk_get_report)();
    if (Mem::IsValidPtr(reinterpret_cast<uintptr_t>(res))) {
        uint16_t len = *reinterpret_cast<uint16_t*>(res);
        char* payload = nullptr;
        memcpy(&payload, reinterpret_cast<const uint8_t*>(res) + 2, sizeof(payload));
        if (len >= 4 && len <= 0x4000 && Mem::IsValidPtr(reinterpret_cast<uintptr_t>(payload))) {
            ScrubAnoBuffer(payload, len);
            // Report payload is the telemetry blob the server reviews after a report.
            // Blank it entirely so the upload carries no device or check data.
            memset(payload, 0, len);
            // Zero the u16 length prefix too: every game consumer (0x10459a45c, 0x1033a0fa4,
            // 0x104599c60, 0x10459b428, 0x10459b550) guards len == 0 and copies nothing.
            Mem::Write<uint16_t>(reinterpret_cast<uintptr_t>(res), 0);
        }
    }
    return res;
}

static void* HookShadowAnoSDKGetReportData2(void* a0, void* a1, void* a2) {
    if (!g_orig_shadow_anosdk_get_report2) return nullptr;
    using Fn = void*(*)(void*, void*, void*);
    void* res = reinterpret_cast<Fn>(g_orig_shadow_anosdk_get_report2)(a0, a1, a2);
    if (Mem::IsValidPtr(reinterpret_cast<uintptr_t>(res))) {
        uint16_t len = *reinterpret_cast<uint16_t*>(res);
        char* payload = nullptr;
        memcpy(&payload, reinterpret_cast<const uint8_t*>(res) + 2, sizeof(payload));
        if (len >= 4 && len <= 0x4000 && Mem::IsValidPtr(reinterpret_cast<uintptr_t>(payload))) {
            ScrubAnoBuffer(payload, len);
            // Report payload is the telemetry blob the server reviews after a report.
            // Blank it entirely so the upload carries no device or check data.
            memset(payload, 0, len);
            // Zero the u16 length prefix too: every game consumer (0x10459a45c, 0x1033a0fa4,
            // 0x104599c60, 0x10459b428, 0x10459b550) guards len == 0 and copies nothing.
            Mem::Write<uint16_t>(reinterpret_cast<uintptr_t>(res), 0);
        }
    }
    return res;
}

// Minimal Mach-O lazy/non-lazy symbol pointer rebinding (fishhook-style) on a single image
static void RebindInImage(const struct mach_header* mh, intptr_t slide) {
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

    struct Rebind { const char* name; void* rep; void** orig; };
    Rebind rebinds[] = {
        { "sysctl",                        reinterpret_cast<void*>(&HookSysctl),                   reinterpret_cast<void**>(&g_orig_sysctl) },
        { "sysctlbyname",                  reinterpret_cast<void*>(&HookSysctlByName),             reinterpret_cast<void**>(&g_orig_sysctlbyname) },
        { "uname",                         reinterpret_cast<void*>(&HookUname),                    reinterpret_cast<void**>(&g_orig_uname) },
        { "SecItemCopyMatching",           reinterpret_cast<void*>(&HookSecItemCopyMatching),      reinterpret_cast<void**>(&g_orig_sec_item_copy_matching) },
        { "access",                        reinterpret_cast<void*>(&HookAccess),                   reinterpret_cast<void**>(&g_orig_access) },
        { "open",                          reinterpret_cast<void*>(&HookOpen),                     reinterpret_cast<void**>(&g_orig_open) },
        { "openat",                        reinterpret_cast<void*>(&HookOpenAt),                   reinterpret_cast<void**>(&g_orig_openat) },
        { "fopen",                         reinterpret_cast<void*>(&HookFopen),                    reinterpret_cast<void**>(&g_orig_fopen) },
        { "stat",                          reinterpret_cast<void*>(&HookStat),                     reinterpret_cast<void**>(&g_orig_stat) },
        { "lstat",                         reinterpret_cast<void*>(&HookLstat),                    reinterpret_cast<void**>(&g_orig_lstat) },
        { "statfs",                        reinterpret_cast<void*>(&HookStatfs),                   reinterpret_cast<void**>(&g_orig_statfs) },
        { "readlink",                      reinterpret_cast<void*>(&HookReadlink),                 reinterpret_cast<void**>(&g_orig_readlink) },
        { "opendir",                       reinterpret_cast<void*>(&HookOpendir),                  reinterpret_cast<void**>(&g_orig_opendir) },
        { "readdir",                       reinterpret_cast<void*>(&HookReaddir),                  reinterpret_cast<void**>(&g_orig_readdir) },
        { "getuid",                        reinterpret_cast<void*>(&HookGetUid),                   nullptr },
        { "mach_timebase_info",            reinterpret_cast<void*>(&HookMachTimebaseInfo),         reinterpret_cast<void**>(&g_orig_mach_timebase_info) },
        { "gmtime",                        reinterpret_cast<void*>(&HookGmtime),                   reinterpret_cast<void**>(&g_orig_gmtime) },
        { "proc_regionfilename",           reinterpret_cast<void*>(&HookProcRegionFilename),       reinterpret_cast<void**>(&g_orig_proc_regionfilename) },
        { "dladdr",                        reinterpret_cast<void*>(&HookDladdr),                   reinterpret_cast<void**>(&g_orig_dladdr) },
        { "method_getImplementation",      reinterpret_cast<void*>(&HookMethodGetImplementation),  reinterpret_cast<void**>(&g_orig_method_get_implementation) },
        { "class_getMethodImplementation", reinterpret_cast<void*>(&HookClassGetMethodImplementation), reinterpret_cast<void**>(&g_orig_class_get_method_implementation) },
        { "method_setImplementation",      reinterpret_cast<void*>(&HookMethodSetImplementation),  reinterpret_cast<void**>(&g_orig_method_set_implementation) },
        { "class_replaceMethod",           reinterpret_cast<void*>(&HookClassReplaceMethod),       reinterpret_cast<void**>(&g_orig_class_replace_method) },
        { "class_addMethod",               reinterpret_cast<void*>(&HookClassAddMethod),           reinterpret_cast<void**>(&g_orig_class_add_method) },
        { "syscall",                       reinterpret_cast<void*>(&HookSyscall),                   reinterpret_cast<void**>(&g_orig_syscall) },
        { "_dyld_image_count",             reinterpret_cast<void*>(&HookDyldImageCount),            nullptr },
        { "_dyld_get_image_name",          reinterpret_cast<void*>(&HookDyldGetImageName),          nullptr },
        { "_dyld_get_image_header",        reinterpret_cast<void*>(&HookDyldGetImageHeader),        nullptr },
        { "_dyld_get_image_vmaddr_slide",  reinterpret_cast<void*>(&HookDyldGetImageVmaddrSlide),   nullptr },
        { "dlsym",                         reinterpret_cast<void*>(&HookDlsym),                    reinterpret_cast<void**>(&g_orig_dlsym) },
        { "AnoSDKIoctl",                   reinterpret_cast<void*>(&HookShadowAnoSDKIoctl),        reinterpret_cast<void**>(&g_orig_shadow_anosdk_ioctl) },
        { "AnoSDKIoctlOld",                reinterpret_cast<void*>(&HookShadowAnoSDKIoctlOld),     reinterpret_cast<void**>(&g_orig_shadow_anosdk_ioctl_old) },
        { "AnoSDKGetReportData",           reinterpret_cast<void*>(&HookShadowAnoSDKGetReportData),  reinterpret_cast<void**>(&g_orig_shadow_anosdk_get_report) },
        { "AnoSDKGetReportData2",          reinterpret_cast<void*>(&HookShadowAnoSDKGetReportData2), reinterpret_cast<void**>(&g_orig_shadow_anosdk_get_report2) },
    };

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
                for (const auto& rb : rebinds) {
                    if (strcmp(bare, rb.name) == 0) {
                        if (!unlocked) {
                            if (vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE,
                                           VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) {
                                break;
                            }
                            unlocked = true;
                        }
                        if (rb.orig && !*rb.orig && table[k] != rb.rep) {
                            if (type == S_NON_LAZY_SYMBOL_POINTERS) {
                                *rb.orig = table[k];
                            } else {
                                void* resolved = dlsym(RTLD_DEFAULT, bare);
                                *rb.orig = resolved ? resolved : table[k];
                            }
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

static bool IsTargetAppImage(const char* name) {
    if (!name || IsSuspiciousImage(name)) return false;
    return strstr(name, "anogs") != nullptr ||
           strstr(name, ".app/") != nullptr ||
           strstr(name, "ShadowTrackerExtra") != nullptr;
}

void RebindShadowAnoSdkInImage(const struct mach_header* mh, intptr_t slide) {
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

    struct Rebind { const char* name; void* rep; void** orig; };
    Rebind rebinds[] = {
        { "AnoSDKIoctl",          reinterpret_cast<void*>(&HookShadowAnoSDKIoctl),        reinterpret_cast<void**>(&g_orig_shadow_anosdk_ioctl) },
        { "AnoSDKIoctlOld",       reinterpret_cast<void*>(&HookShadowAnoSDKIoctlOld),     reinterpret_cast<void**>(&g_orig_shadow_anosdk_ioctl_old) },
        { "AnoSDKGetReportData",  reinterpret_cast<void*>(&HookShadowAnoSDKGetReportData),  reinterpret_cast<void**>(&g_orig_shadow_anosdk_get_report) },
        { "AnoSDKGetReportData2", reinterpret_cast<void*>(&HookShadowAnoSDKGetReportData2), reinterpret_cast<void**>(&g_orig_shadow_anosdk_get_report2) },
    };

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
                for (const auto& rb : rebinds) {
                    if (strcmp(bare, rb.name) == 0) {
                        if (!unlocked) {
                            if (vm_protect(mach_task_self(), pageStart, pageEnd - pageStart, FALSE,
                                           VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) {
                                break;
                            }
                            unlocked = true;
                        }
                        if (rb.orig && !*rb.orig && table[k] != rb.rep) {
                            if (type == S_NON_LAZY_SYMBOL_POINTERS) {
                                *rb.orig = table[k];
                            } else {
                                void* resolved = dlsym(RTLD_DEFAULT, bare);
                                *rb.orig = resolved ? resolved : table[k];
                            }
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

static const char* StripUnderscores(const char* s) {
    while (s && *s == '_') ++s;
    return s;
}

static void* DyldHookForSymbol(const char* sym) {
    const char* bare = StripUnderscores(sym);
    if (!bare) return nullptr;
    if (strcmp(bare, "dyld_get_image_name") == 0) return reinterpret_cast<void*>(&HookDyldGetImageName);
    if (strcmp(bare, "dyld_get_image_header") == 0) return reinterpret_cast<void*>(&HookDyldGetImageHeader);
    if (strcmp(bare, "dyld_get_image_vmaddr_slide") == 0) return reinterpret_cast<void*>(&HookDyldGetImageVmaddrSlide);
    if (strcmp(bare, "dyld_image_count") == 0) return reinterpret_cast<void*>(&HookDyldImageCount);
    return nullptr;
}

static void RebindDyldBindTable(const uint8_t* table, size_t size,
                                const struct segment_command_64* const* segs, size_t nsegs,
                                intptr_t slide) {
    const uint8_t* p = table;
    const uint8_t* end = table + size;
    uint32_t segIndex = 0;
    uint64_t segOffset = 0;
    const char* sym = nullptr;

    auto bindSlot = [&]() {
        if (segIndex >= nsegs) return;
        const struct segment_command_64* seg = segs[segIndex];
        uintptr_t addr = static_cast<uintptr_t>(slide) + static_cast<uintptr_t>(seg->vmaddr) + static_cast<uintptr_t>(segOffset);
        void* hook = DyldHookForSymbol(sym);
        if (hook) {
            vm_address_t page = static_cast<vm_address_t>(addr) & ~(vm_page_size - 1);
            const vm_prot_t restoreProt = (seg->initprot & VM_PROT_WRITE)
                ? (VM_PROT_READ | VM_PROT_WRITE) : VM_PROT_READ;
            if (vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) {
                *reinterpret_cast<void**>(addr) = hook;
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

static void RebindDyldHooksInAnogs(const struct mach_header* mh, intptr_t slide) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(mh64 + 1);
    const struct dyld_info_command* info = nullptr;
    const struct segment_command_64* segs[16] = {};
    size_t nsegs = 0;
    for (uint32_t i = 0; i < mh64->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(ptr);
        if (lc->cmd == LC_SEGMENT_64) {
            if (nsegs < 16) segs[nsegs++] = reinterpret_cast<const struct segment_command_64*>(lc);
        } else if (lc->cmd == LC_DYLD_INFO_ONLY || lc->cmd == LC_DYLD_INFO) {
            info = reinterpret_cast<const struct dyld_info_command*>(lc);
        }
        ptr += lc->cmdsize;
    }
    if (!info) return;
    const uint8_t* base = reinterpret_cast<const uint8_t*>(mh);
    if (info->bind_off && info->bind_size) {
        RebindDyldBindTable(base + info->bind_off, info->bind_size, segs, nsegs, slide);
    }
    if (info->lazy_bind_off && info->lazy_bind_size) {
        RebindDyldBindTable(base + info->lazy_bind_off, info->lazy_bind_size, segs, nsegs, slide);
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
    const struct mach_header* selfMh = FindRawImageBySubstr("CoreAudioKitSupport", true);
    if (!selfMh) selfMh = FindRawImageBySubstr("CustomCheat", true);
    if (selfMh) {
        PatchLoadCommandStringInImage(selfMh, LC_ID_DYLIB, "CoreAudioKitSupport");
        PatchLoadCommandStringInImage(selfMh, LC_ID_DYLIB, "CustomCheat");
    }
    const struct mach_header* mainMh = FindRawImageBySubstr("ShadowTrackerExtra", false);
    if (mainMh) {
        PatchLoadCommandStringInImage(mainMh, LC_LOAD_DYLIB, "CoreAudioKitSupport");
        PatchLoadCommandStringInImage(mainMh, LC_LOAD_DYLIB, "CustomCheat");
        PatchLoadCommandStringInImage(mainMh, LC_LOAD_WEAK_DYLIB, "CoreAudioKitSupport");
    }
}

void RebindHooksInImage(const struct mach_header* mh, intptr_t slide) {
    RebindInImage(mh, slide);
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
    InitDyldIndexMap();
    uint32_t cnt = RawDyldCountFn();
    for (uint32_t i = 0; i < cnt; ++i) {
        const struct mach_header* mh = RawDyldHeaderFn(i);
        const char* name = RawDyldNameFn(i);
        intptr_t slide = RawDyldSlideFn(i);
        if (IsTargetAppImage(name)) {
            RebindInImage(mh, slide);
        }
        if (name && strstr(name, "anogs") != nullptr) {
            CacheAnogsRange(mh);
            RebindDyldHooksInAnogs(mh, slide);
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
