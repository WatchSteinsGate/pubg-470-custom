#include "zolo_hooks.h"
#include "../core/safe_mem.h"
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/vm_map.h>
#include <mach/task_info.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <stdlib.h>
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <cstring>
#include <cctype>
#include <mutex>
#include <vector>

namespace Antiban {

static const SpoofedOSVersion kOSVersions[] = {
    { 12, 4, 0, "12.4",   "16G77",  "18.7.0", "Darwin Kernel Version 18.7.0: Mon Jul 15 20:04:00 PDT 2019; root:xnu-4903.270.47~4/RELEASE_ARM64_T8010" },
    { 12, 4, 1, "12.4.1", "16G102", "18.7.0", "Darwin Kernel Version 18.7.0: Tue Aug 20 16:57:14 PDT 2019; root:xnu-4903.272.1~1/RELEASE_ARM64_T8010" },
    { 12, 3, 1, "12.3.1", "16F203", "18.6.0", "Darwin Kernel Version 18.6.0: Thu Apr 25 22:14:04 PDT 2019; root:xnu-4903.262.2~2/RELEASE_ARM64_T8010" },
    { 12, 2, 0, "12.2",   "16E227", "18.5.0", "Darwin Kernel Version 18.5.0: Mon Mar 11 20:40:32 PDT 2019; root:xnu-4903.252.2~2/RELEASE_ARM64_T8010" },
    { 12, 1, 4, "12.1.4", "16D57",  "18.2.0", "Darwin Kernel Version 18.2.0: Mon Nov 12 20:24:46 PST 2018; root:xnu-4903.242.2~1/RELEASE_ARM64_T8010" },
};

const SpoofedOSVersion& GetSpoofedOSVersion() {
    static size_t idx = arc4random_uniform(static_cast<uint32_t>(sizeof(kOSVersions) / sizeof(kOSVersions[0])));
    return kOSVersions[idx];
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
static kern_return_t (*g_orig_vm_region_64)(vm_map_t, vm_address_t*, vm_size_t*, vm_region_flavor_t, vm_region_info_t, mach_msg_type_number_t*, mach_port_t*) = &vm_region_64;
static kern_return_t (*g_orig_vm_region_recurse_64)(vm_map_t, vm_address_t*, vm_size_t*, natural_t*, vm_region_recurse_info_t, mach_msg_type_number_t*) = &vm_region_recurse_64;
using MachVmRegionRecurseFn = kern_return_t (*)(vm_map_t, uint64_t*, uint64_t*, natural_t*, vm_region_recurse_info_t, mach_msg_type_number_t*);
static MachVmRegionRecurseFn g_orig_mach_vm_region_recurse = nullptr;
static kern_return_t (*g_orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t*) = &task_info;
static CFDictionaryRef (*g_orig_cfnet_proxy)(void) = nullptr;
static int (*g_orig_stat)(const char*, struct stat*) = &stat;
static int (*g_orig_lstat)(const char*, struct stat*) = &lstat;
static int (*g_orig_open)(const char*, int, ...) = &open;
static int (*g_orig_openat)(int, const char*, int, ...) = &openat;
static FILE* (*g_orig_fopen)(const char*, const char*) = &fopen;
static int (*g_orig_statfs)(const char*, struct statfs*) = &statfs;
static DIR* (*g_orig_opendir)(const char*) = &opendir;
static struct dirent* (*g_orig_readdir)(DIR*) = &readdir;
static int (*g_orig_readdir_r)(DIR*, struct dirent*, struct dirent**) = &readdir_r;
static ssize_t (*g_orig_readlink)(const char*, char*, size_t) = &readlink;
static void* (*g_orig_dlopen)(const char*, int) = &dlopen;
static int (*g_orig_syscall)(int, ...) = nullptr;
static IMP (*g_orig_method_get_imp)(Method) = &method_getImplementation;
static IMP (*g_orig_class_get_method_imp)(Class, SEL) = &class_getMethodImplementation;

struct SwizzledMethodEntry {
    Method m;
    Class cls;
    SEL sel;
    IMP origImp;
};
static std::mutex g_swizzleMtx;
static std::vector<SwizzledMethodEntry> g_swizzledMethods;

struct AddrRange { uintptr_t start; uintptr_t end; };
static AddrRange g_hiddenRanges[16] = {};
static size_t    g_hiddenRangeCnt = 0;
static std::once_flag g_hiddenRangesOnce;

static void RefreshHiddenImageRanges() {
    std::call_once(g_hiddenRangesOnce, []() {
        uint32_t cnt = g_orig_dyld_image_count ? g_orig_dyld_image_count() : _dyld_image_count();
        for (uint32_t i = 0; i < cnt && g_hiddenRangeCnt < 16; ++i) {
            const char* nm = g_orig_dyld_get_image_name ? g_orig_dyld_get_image_name(i) : _dyld_get_image_name(i);
            if (!IsSuspiciousImage(nm)) continue;
            const auto* mh = reinterpret_cast<const struct mach_header_64*>(
                g_orig_dyld_get_image_header ? g_orig_dyld_get_image_header(i) : _dyld_get_image_header(i));
            intptr_t slide = g_orig_dyld_get_image_vmaddr_slide ? g_orig_dyld_get_image_vmaddr_slide(i) : _dyld_get_image_vmaddr_slide(i);
            if (!mh || mh->magic != MH_MAGIC_64) continue;
            const uint8_t* p = reinterpret_cast<const uint8_t*>(mh + 1);
            for (uint32_t c = 0; c < mh->ncmds && g_hiddenRangeCnt < 16; ++c) {
                const auto* lc = reinterpret_cast<const struct load_command*>(p);
                if (lc->cmd == LC_SEGMENT_64) {
                    const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
                    if (seg->vmsize > 0 && strcmp(seg->segname, "__PAGEZERO") != 0) {
                        uintptr_t s = static_cast<uintptr_t>(slide) + seg->vmaddr;
                        g_hiddenRanges[g_hiddenRangeCnt++] = { s, s + seg->vmsize };
                    }
                }
                p += lc->cmdsize;
            }
        }
    });
}

static bool IsInsideHiddenRange(uintptr_t addr) {
    RefreshHiddenImageRanges();
    for (size_t i = 0; i < g_hiddenRangeCnt; ++i) {
        if (addr >= g_hiddenRanges[i].start && addr < g_hiddenRanges[i].end) {
            return true;
        }
    }
    return false;
}

static bool OverlapsHiddenRange(uintptr_t addr, uintptr_t size, uintptr_t& outSkipTo) {
    RefreshHiddenImageRanges();
    uintptr_t end = (size > 0) ? (addr + size) : (addr + 1);
    for (size_t i = 0; i < g_hiddenRangeCnt; ++i) {
        if (addr < g_hiddenRanges[i].end && end > g_hiddenRanges[i].start) {
            outSkipTo = g_hiddenRanges[i].end;
            return true;
        }
    }
    return false;
}

// Map filtered logical dyld index -> real dyld index (hides our dylib & any tweak dylibs completely)
static uint32_t MapVisibleDyldIndex(uint32_t logicalIdx) {
    uint32_t realCnt = g_orig_dyld_image_count ? g_orig_dyld_image_count() : _dyld_image_count();
    uint32_t seen = 0;
    for (uint32_t i = 0; i < realCnt; ++i) {
        const char* nm = g_orig_dyld_get_image_name ? g_orig_dyld_get_image_name(i) : _dyld_get_image_name(i);
        if (IsSuspiciousImage(nm)) continue;
        if (seen == logicalIdx) return i;
        ++seen;
    }
    return UINT32_MAX;
}

static uint32_t HookDyldImageCount(void) {
    uint32_t realCnt = g_orig_dyld_image_count ? g_orig_dyld_image_count() : _dyld_image_count();
    uint32_t visCnt = 0;
    for (uint32_t i = 0; i < realCnt; ++i) {
        const char* nm = g_orig_dyld_get_image_name ? g_orig_dyld_get_image_name(i) : _dyld_get_image_name(i);
        if (!IsSuspiciousImage(nm)) ++visCnt;
    }
    return visCnt;
}

static const struct mach_header* HookDyldGetImageHeader(uint32_t idx) {
    uint32_t realIdx = MapVisibleDyldIndex(idx);
    if (realIdx == UINT32_MAX) return nullptr;
    return g_orig_dyld_get_image_header ? g_orig_dyld_get_image_header(realIdx) : _dyld_get_image_header(realIdx);
}

static intptr_t HookDyldGetImageVmaddrSlide(uint32_t idx) {
    uint32_t realIdx = MapVisibleDyldIndex(idx);
    if (realIdx == UINT32_MAX) return 0;
    return g_orig_dyld_get_image_vmaddr_slide ? g_orig_dyld_get_image_vmaddr_slide(realIdx) : _dyld_get_image_vmaddr_slide(realIdx);
}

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

static int HookSysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    int ret = g_orig_sysctl ? g_orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (namelen == 4 && name && name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID && oldp) {
        uint32_t* pflag = reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(oldp) + 0x20);
        *pflag &= ~0x800u;
    } else if (namelen == 2 && name && name[0] == CTL_KERN && oldp && oldlenp && *oldlenp > 0) {
        if (name[1] == KERN_OSRELEASE) CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().darwinRel);
        else if (name[1] == KERN_VERSION) CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().darwinKernel);
    }
    return ret;
}

static int HookUname(struct utsname* buf) {
    int ret = g_orig_uname ? g_orig_uname(buf) : uname(buf);
    if (ret == 0 && buf) {
        const auto& os = GetSpoofedOSVersion();
        strncpy(buf->sysname, "Darwin", sizeof(buf->sysname) - 1);
        strncpy(buf->version, os.darwinKernel, sizeof(buf->version) - 1);
        buf->version[sizeof(buf->version) - 1] = '\0';
    }
    return ret;
}

static bool IsHiddenTweakPath(const char* path) {
    if (!path) return false;
    return strstr(path, "mrpcs_abort.dat") ||
           strstr(path, "CoreAudioKitSupport") ||
           strstr(path, "CustomCheat") ||
           strstr(path, "PxExtObjc") ||
           strstr(path, "Cydia") ||
           strstr(path, "MobileSubstrate") ||
           strstr(path, "ellekit") ||
           strstr(path, "libhooker") ||
           strstr(path, "substitute") ||
           strstr(path, "frida") ||
           strstr(path, "Frida") ||
           strstr(path, "jbroot") ||
           strstr(path, "/var/jb") ||
           strstr(path, "Sileo") ||
           strstr(path, "Zebra");
}

static bool IsBlockedPath(const char* path) {
    if (!path) return false;
    if (IsHiddenTweakPath(path)) return true;
    return strstr(path, "unzipmrpcs.data") || strstr(path, "iedsafe") ||
           strstr(path, "ios.crashsight");
}

static bool IsWriteOpenFlags(int oflag) {
    int acc = oflag & O_ACCMODE;
    return acc == O_WRONLY || acc == O_RDWR || (oflag & (O_CREAT | O_TRUNC | O_APPEND)) != 0;
}

static bool IsWriteFopenMode(const char* mode) {
    if (!mode) return false;
    return strchr(mode, 'w') != nullptr || strchr(mode, 'a') != nullptr || strchr(mode, '+') != nullptr;
}

static int HookStat(const char* path, struct stat* buf) {
    if (IsHiddenTweakPath(path)) {
        errno = ENOENT;
        return -1;
    }
    return g_orig_stat ? g_orig_stat(path, buf) : stat(path, buf);
}

static int HookLstat(const char* path, struct stat* buf) {
    if (IsHiddenTweakPath(path)) {
        errno = ENOENT;
        return -1;
    }
    return g_orig_lstat ? g_orig_lstat(path, buf) : lstat(path, buf);
}

static int HookOpen(const char* path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (IsHiddenTweakPath(path)) {
        errno = ENOENT;
        return -1;
    }
    if (IsBlockedPath(path) && !IsWriteOpenFlags(oflag)) {
        errno = ENOENT;
        return -1;
    }
    auto fn = g_orig_open ? g_orig_open : &open;
    return (oflag & O_CREAT) ? fn(path, oflag, mode) : fn(path, oflag);
}

static FILE* HookFopen(const char* path, const char* mode) {
    if (IsHiddenTweakPath(path)) {
        errno = ENOENT;
        return nullptr;
    }
    if (IsBlockedPath(path) && !IsWriteFopenMode(mode)) {
        errno = ENOENT;
        return nullptr;
    }
    return g_orig_fopen ? g_orig_fopen(path, mode) : fopen(path, mode);
}

static int HookOpenAt(int fd, const char* path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (IsHiddenTweakPath(path)) {
        errno = ENOENT;
        return -1;
    }
    if (IsBlockedPath(path) && !IsWriteOpenFlags(oflag)) {
        errno = ENOENT;
        return -1;
    }
    auto fn = g_orig_openat ? g_orig_openat : &openat;
    return (oflag & O_CREAT) ? fn(fd, path, oflag, mode) : fn(fd, path, oflag);
}

static int HookStatfs(const char* path, struct statfs* buf) {
    if (IsHiddenTweakPath(path)) {
        errno = ENOENT;
        return -1;
    }
    return g_orig_statfs ? g_orig_statfs(path, buf) : statfs(path, buf);
}

static DIR* HookOpendir(const char* name) {
    if (IsHiddenTweakPath(name)) {
        errno = ENOENT;
        return nullptr;
    }
    return g_orig_opendir ? g_orig_opendir(name) : opendir(name);
}

static struct dirent* HookReaddir(DIR* dirp) {
    auto fn = g_orig_readdir ? g_orig_readdir : &readdir;
    if (!dirp) return fn(dirp);
    for (int guard = 0; guard < 128; ++guard) {
        struct dirent* ent = fn(dirp);
        if (!ent) return nullptr;
        if (!IsSuspiciousImage(ent->d_name) && !IsBlockedPath(ent->d_name)) {
            return ent;
        }
    }
    return nullptr;
}

static int HookReaddirR(DIR* dirp, struct dirent* entry, struct dirent** result) {
    auto fn = g_orig_readdir_r ? g_orig_readdir_r : &readdir_r;
    if (!dirp || !entry || !result) return fn(dirp, entry, result);
    for (int guard = 0; guard < 128; ++guard) {
        int rc = fn(dirp, entry, result);
        if (rc != 0 || !*result) return rc;
        if (!IsSuspiciousImage((*result)->d_name) && !IsBlockedPath((*result)->d_name)) {
            return 0;
        }
    }
    *result = nullptr;
    return 0;
}

static ssize_t HookReadlink(const char* path, char* buf, size_t bufsiz) {
    if (IsBlockedPath(path)) {
        errno = ENOENT;
        return -1;
    }
    ssize_t n = g_orig_readlink ? g_orig_readlink(path, buf, bufsiz) : readlink(path, buf, bufsiz);
    if (n > 0 && buf) {
        char tmp[PATH_MAX + 1]{};
        size_t copyLen = (static_cast<size_t>(n) < PATH_MAX) ? static_cast<size_t>(n) : PATH_MAX;
        memcpy(tmp, buf, copyLen);
        tmp[copyLen] = '\0';
        if (IsBlockedPath(tmp) || IsSuspiciousImage(tmp)) {
            errno = ENOENT;
            return -1;
        }
    }
    return n;
}

static void* HookDlopen(const char* path, int mode) {
    if (path && (IsBlockedPath(path) || IsSuspiciousImage(path))) {
        return nullptr;
    }
    return g_orig_dlopen ? g_orig_dlopen(path, mode) : dlopen(path, mode);
}

static int HookSyscall(int number, ...) {
    va_list ap;
    va_start(ap, number);
    uintptr_t a0 = va_arg(ap, uintptr_t);
    uintptr_t a1 = va_arg(ap, uintptr_t);
    uintptr_t a2 = va_arg(ap, uintptr_t);
    uintptr_t a3 = va_arg(ap, uintptr_t);
    uintptr_t a4 = va_arg(ap, uintptr_t);
    uintptr_t a5 = va_arg(ap, uintptr_t);
    va_end(ap);

    // Filter direct path-based syscalls (open/access/stat/lstat/statfs/readlink/openat/fstatat)
    switch (number) {
        case SYS_open:
        case SYS_access:
        case SYS_stat:
        case SYS_lstat:
        case SYS_statfs:
        case SYS_readlink:
#ifdef SYS_stat64
        case SYS_stat64:
#endif
#ifdef SYS_lstat64
        case SYS_lstat64:
#endif
#ifdef SYS_statfs64
        case SYS_statfs64:
#endif
        {
            const char* p = reinterpret_cast<const char*>(a0);
            if (IsBlockedPath(p)) {
                errno = ENOENT;
                return -1;
            }
            break;
        }
        case SYS_openat:
#ifdef SYS_fstatat
        case SYS_fstatat:
#endif
#ifdef SYS_fstatat64
        case SYS_fstatat64:
#endif
        {
            const char* p = reinterpret_cast<const char*>(a1);
            if (IsBlockedPath(p)) {
                errno = ENOENT;
                return -1;
            }
            break;
        }
        default:
            break;
    }

    if (!g_orig_syscall) {
        g_orig_syscall = reinterpret_cast<int(*)(int, ...)>(
            (g_orig_dlsym ? g_orig_dlsym : &dlsym)(RTLD_DEFAULT, "syscall"));
    }
    if (!g_orig_syscall) {
        errno = ENOSYS;
        return -1;
    }
    return g_orig_syscall(number, a0, a1, a2, a3, a4, a5);
}

static IMP HookMethodGetImplementation(Method m) {
    if (m) {
        std::lock_guard<std::mutex> lk(g_swizzleMtx);
        for (const auto& e : g_swizzledMethods) {
            if (e.m == m && e.origImp) return e.origImp;
        }
    }
    return g_orig_method_get_imp ? g_orig_method_get_imp(m) : method_getImplementation(m);
}

static IMP HookClassGetMethodImplementation(Class cls, SEL sel) {
    if (cls && sel) {
        std::lock_guard<std::mutex> lk(g_swizzleMtx);
        for (const auto& e : g_swizzledMethods) {
            if (e.cls == cls && e.sel == sel && e.origImp) return e.origImp;
        }
    }
    return g_orig_class_get_method_imp ? g_orig_class_get_method_imp(cls, sel) : class_getMethodImplementation(cls, sel);
}

static int HookSysctlByName(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    int ret = g_orig_sysctlbyname ? g_orig_sysctlbyname(name, oldp, oldlenp, newp, newlen) : sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (ret == 0 && name && oldp && oldlenp && *oldlenp >= sizeof(int)) {
        if (strcmp(name, "hw.optional.breakpoint") == 0 || strcmp(name, "hw.optional.watchpoint") == 0) {
            *static_cast<int*>(oldp) = 0;
        } else if (strcmp(name, "kern.osversion") == 0) {
            CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().buildStr);
        } else if (strcmp(name, "kern.osrelease") == 0) {
            CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().darwinRel);
        } else if (strcmp(name, "kern.version") == 0) {
            CopySpoofString(oldp, oldlenp, GetSpoofedOSVersion().darwinKernel);
        }
    }
    return ret;
}

static int HookAccess(const char* path, int mode) {
    if (IsBlockedPath(path)) {
        errno = ENOENT;
        return -1;
    }
    return g_orig_access ? g_orig_access(path, mode) : -1;
}

static uid_t HookGetUid() {
    return 501;
}

static kern_return_t HookMachTimebaseInfo(mach_timebase_info_t info) {
    return g_orig_mach_timebase_info ? g_orig_mach_timebase_info(info) : KERN_SUCCESS;
}

static int HookStubZero() {
    return 0;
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

static const char* HookDyldGetImageName(uint32_t idx) {
    uint32_t realIdx = MapVisibleDyldIndex(idx);
    if (realIdx == UINT32_MAX) return nullptr;
    const char* nm = g_orig_dyld_get_image_name ? g_orig_dyld_get_image_name(realIdx) : _dyld_get_image_name(realIdx);
    if (IsSuspiciousImage(nm)) {
        return "/usr/lib/libobjc.A.dylib";
    }
    return nm;
}

static int HookDladdr(const void* addr, Dl_info* info) {
    int ret = g_orig_dladdr ? g_orig_dladdr(addr, info) : dladdr(addr, info);
    if (ret != 0 && info && IsSuspiciousImage(info->dli_fname)) {
        info->dli_fname = "/usr/lib/libobjc.A.dylib";
        uint32_t cnt = g_orig_dyld_image_count ? g_orig_dyld_image_count() : _dyld_image_count();
        for (uint32_t i = 0; i < cnt; ++i) {
            const char* nm = g_orig_dyld_get_image_name ? g_orig_dyld_get_image_name(i) : _dyld_get_image_name(i);
            if (nm && strstr(nm, "libobjc.A.dylib")) {
                info->dli_fbase = const_cast<void*>(reinterpret_cast<const void*>(
                    g_orig_dyld_get_image_header ? g_orig_dyld_get_image_header(i) : _dyld_get_image_header(i)));
                break;
            }
        }
        info->dli_sname = nullptr;
        info->dli_saddr = nullptr;
    }
    return ret;
}

// Hide injected dylib segments from Mach VM region walkers (anogs+0x181658 / 0x207A28 / 0x159148)
// while preserving containment invariants (*address <= queryAddr < *address + *size) on point-queries
// such as anogs+0xE92C / 0x3B434 (which verify pointer permissions via vm_region_64).
static kern_return_t HookVmRegion64(vm_map_t target_task, vm_address_t* address, vm_size_t* size,
                                    vm_region_flavor_t flavor, vm_region_info_t info,
                                    mach_msg_type_number_t* infoCnt, mach_port_t* object_name) {
    auto fn = g_orig_vm_region_64 ? g_orig_vm_region_64 : &vm_region_64;
    if (!address || !size || !infoCnt) return fn(target_task, address, size, flavor, info, infoCnt, object_name);
    uintptr_t queryAddr = static_cast<uintptr_t>(*address);
    if (IsInsideHiddenRange(queryAddr)) {
        // Direct point-query onto one of our hook/stub functions: let kernel report authentic RX/RO segment info
        // so *address <= queryAddr < *address + *size holds (dladdr/proc_regionfilename already spoof the path).
        return fn(target_task, address, size, flavor, info, infoCnt, object_name);
    }
    mach_msg_type_number_t savedCnt = *infoCnt;
    for (int guard = 0; guard < 8; ++guard) {
        *infoCnt = savedCnt;
        kern_return_t kr = fn(target_task, address, size, flavor, info, infoCnt, object_name);
        if (kr != KERN_SUCCESS) return kr;
        uintptr_t skipTo = 0;
        if (!OverlapsHiddenRange(static_cast<uintptr_t>(*address), static_cast<uintptr_t>(*size), skipTo)) {
            return KERN_SUCCESS;
        }
        *address = static_cast<vm_address_t>(skipTo);
    }
    return fn(target_task, address, size, flavor, info, infoCnt, object_name);
}

static kern_return_t HookVmRegionRecurse64(vm_map_t target_task, vm_address_t* address, vm_size_t* size,
                                           natural_t* nesting_depth, vm_region_recurse_info_t info,
                                           mach_msg_type_number_t* infoCnt) {
    auto fn = g_orig_vm_region_recurse_64 ? g_orig_vm_region_recurse_64 : &vm_region_recurse_64;
    if (!address || !size || !nesting_depth || !infoCnt) {
        return fn(target_task, address, size, nesting_depth, info, infoCnt);
    }
    uintptr_t queryAddr = static_cast<uintptr_t>(*address);
    if (IsInsideHiddenRange(queryAddr)) {
        return fn(target_task, address, size, nesting_depth, info, infoCnt);
    }
    natural_t savedDepth = *nesting_depth;
    mach_msg_type_number_t savedCnt = *infoCnt;
    for (int guard = 0; guard < 8; ++guard) {
        *nesting_depth = savedDepth;
        *infoCnt = savedCnt;
        kern_return_t kr = fn(target_task, address, size, nesting_depth, info, infoCnt);
        if (kr != KERN_SUCCESS) return kr;
        uintptr_t skipTo = 0;
        if (!OverlapsHiddenRange(static_cast<uintptr_t>(*address), static_cast<uintptr_t>(*size), skipTo)) {
            return KERN_SUCCESS;
        }
        *address = static_cast<vm_address_t>(skipTo);
    }
    return fn(target_task, address, size, nesting_depth, info, infoCnt);
}

static kern_return_t HookMachVmRegionRecurse(vm_map_t target_task, uint64_t* address, uint64_t* size,
                                             natural_t* nesting_depth, vm_region_recurse_info_t info,
                                             mach_msg_type_number_t* infoCnt) {
    if (!g_orig_mach_vm_region_recurse) {
        g_orig_mach_vm_region_recurse = reinterpret_cast<MachVmRegionRecurseFn>(
            (g_orig_dlsym ? g_orig_dlsym : &dlsym)(RTLD_DEFAULT, "mach_vm_region_recurse"));
    }
    if (!g_orig_mach_vm_region_recurse) return KERN_FAILURE;
    if (!address || !size || !nesting_depth || !infoCnt) {
        return g_orig_mach_vm_region_recurse(target_task, address, size, nesting_depth, info, infoCnt);
    }
    uintptr_t queryAddr = static_cast<uintptr_t>(*address);
    if (IsInsideHiddenRange(queryAddr)) {
        return g_orig_mach_vm_region_recurse(target_task, address, size, nesting_depth, info, infoCnt);
    }
    natural_t savedDepth = *nesting_depth;
    mach_msg_type_number_t savedCnt = *infoCnt;
    for (int guard = 0; guard < 8; ++guard) {
        *nesting_depth = savedDepth;
        *infoCnt = savedCnt;
        kern_return_t kr = g_orig_mach_vm_region_recurse(target_task, address, size, nesting_depth, info, infoCnt);
        if (kr != KERN_SUCCESS) return kr;
        uintptr_t skipTo = 0;
        if (!OverlapsHiddenRange(static_cast<uintptr_t>(*address), static_cast<uintptr_t>(*size), skipTo)) {
            return KERN_SUCCESS;
        }
        *address = static_cast<uint64_t>(skipTo);
    }
    return g_orig_mach_vm_region_recurse(target_task, address, size, nesting_depth, info, infoCnt);
}

// Zero external modification counters (TASK_EXTMOD_INFO = 19 @ anogs+0x945C)
// and provide thread-safe filtered dyld_all_image_infos copy if TASK_DYLD_INFO (17) is queried
static std::mutex g_taskDyldMtx;
static dyld_all_image_infos g_spoofedAllInfos{};
static dyld_image_info g_spoofedImgArr[2048] = {};

static kern_return_t HookTaskInfo(task_name_t target_task, task_flavor_t flavor,
                                  task_info_t task_info_out, mach_msg_type_number_t* task_info_outCnt) {
    auto fn = g_orig_task_info ? g_orig_task_info : &task_info;
    kern_return_t kr = fn(target_task, flavor, task_info_out, task_info_outCnt);
    if (kr != KERN_SUCCESS || !task_info_out || !task_info_outCnt) return kr;

    if (flavor == TASK_EXTMOD_INFO && *task_info_outCnt >= TASK_EXTMOD_INFO_COUNT) {
        auto* ext = reinterpret_cast<task_extmod_info_data_t*>(task_info_out);
        memset(&ext->extmod_statistics, 0, sizeof(ext->extmod_statistics));
    } else if (flavor == TASK_DYLD_INFO && *task_info_outCnt >= TASK_DYLD_INFO_COUNT) {
        auto* di = reinterpret_cast<task_dyld_info_data_t*>(task_info_out);
        if (di->all_image_info_addr != 0) {
            std::lock_guard<std::mutex> lk(g_taskDyldMtx);
            const auto* realInfos = reinterpret_cast<const dyld_all_image_infos*>(
                static_cast<uintptr_t>(di->all_image_info_addr));
            if (realInfos && realInfos->infoArray && realInfos->infoArrayCount > 0 &&
                realInfos->infoArrayCount < 2048) {
                uint32_t outCnt = 0;
                for (uint32_t i = 0; i < realInfos->infoArrayCount && outCnt < 2048; ++i) {
                    const auto& ent = realInfos->infoArray[i];
                    if (!IsSuspiciousImage(ent.imageFilePath)) {
                        g_spoofedImgArr[outCnt++] = ent;
                    }
                }
                g_spoofedAllInfos = *realInfos;
                g_spoofedAllInfos.infoArray = g_spoofedImgArr;
                g_spoofedAllInfos.infoArrayCount = outCnt;
                di->all_image_info_addr = reinterpret_cast<mach_vm_address_t>(&g_spoofedAllInfos);
            }
        }
    }
    return kr;
}

// Mask VPN / HTTP proxy telemetry check in anogs+0x39B6C
static CFDictionaryRef HookCFNetworkCopySystemProxySettings(void) {
    return CFDictionaryCreate(kCFAllocatorDefault, nullptr, nullptr, 0,
                              &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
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

static void* HookDlsym(void* handle, const char* symbol) {
    if (symbol) {
        if (strcmp(symbol, "_dyld_get_image_name") == 0) return reinterpret_cast<void*>(&HookDyldGetImageName);
        if (strcmp(symbol, "_dyld_get_image_vmaddr_slide") == 0) return reinterpret_cast<void*>(&HookDyldGetImageVmaddrSlide);
        if (strcmp(symbol, "_dyld_get_image_header") == 0) return reinterpret_cast<void*>(&HookDyldGetImageHeader);
        if (strcmp(symbol, "dladdr") == 0) return reinterpret_cast<void*>(&HookDladdr);
        if (strcmp(symbol, "_dyld_image_count") == 0) return reinterpret_cast<void*>(&HookDyldImageCount);
        if (strcmp(symbol, "dlsym") == 0) return reinterpret_cast<void*>(&HookDlsym);
        if (strcmp(symbol, "vm_region_64") == 0) return reinterpret_cast<void*>(&HookVmRegion64);
        if (strcmp(symbol, "vm_region_recurse_64") == 0) return reinterpret_cast<void*>(&HookVmRegionRecurse64);
        if (strcmp(symbol, "mach_vm_region_recurse") == 0) return reinterpret_cast<void*>(&HookMachVmRegionRecurse);
        if (strcmp(symbol, "task_info") == 0) return reinterpret_cast<void*>(&HookTaskInfo);
        if (strcmp(symbol, "proc_regionfilename") == 0) return reinterpret_cast<void*>(&HookProcRegionFilename);
        if (strcmp(symbol, "stat") == 0) return reinterpret_cast<void*>(&HookStat);
        if (strcmp(symbol, "lstat") == 0) return reinterpret_cast<void*>(&HookLstat);
        if (strcmp(symbol, "open") == 0) return reinterpret_cast<void*>(&HookOpen);
        if (strcmp(symbol, "openat") == 0) return reinterpret_cast<void*>(&HookOpenAt);
        if (strcmp(symbol, "fopen") == 0) return reinterpret_cast<void*>(&HookFopen);
        if (strcmp(symbol, "statfs") == 0) return reinterpret_cast<void*>(&HookStatfs);
        if (strcmp(symbol, "opendir") == 0) return reinterpret_cast<void*>(&HookOpendir);
        if (strcmp(symbol, "readdir") == 0) return reinterpret_cast<void*>(&HookReaddir);
        if (strcmp(symbol, "readdir_r") == 0) return reinterpret_cast<void*>(&HookReaddirR);
        if (strcmp(symbol, "readlink") == 0) return reinterpret_cast<void*>(&HookReadlink);
        if (strcmp(symbol, "dlopen") == 0) return reinterpret_cast<void*>(&HookDlopen);
        if (strcmp(symbol, "syscall") == 0) return reinterpret_cast<void*>(&HookSyscall);
        if (strcmp(symbol, "method_getImplementation") == 0) return reinterpret_cast<void*>(&HookMethodGetImplementation);
        if (strcmp(symbol, "class_getMethodImplementation") == 0) return reinterpret_cast<void*>(&HookClassGetMethodImplementation);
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
        "jailbreak", "Cydia", "Sileo", "Zebra", "jbroot", "/var/jb"
    };
    for (const char* s : kScrub) {
        size_t nlen = strlen(s);
        if (nlen == 0 || nlen > len) continue;
        for (size_t i = 0; i <= len - nlen; ++i) {
            if (memcmp(buf + i, s, nlen) == 0) {
                memset(buf + i, ' ', nlen);
            }
        }
    }
}

static uint64_t HookShadowAnoSDKIoctl(uint32_t cmd, uint64_t a1, char* outBuf, size_t outLen, uint64_t a4) {
    if (!g_orig_shadow_anosdk_ioctl) return 0;
    using Fn = uint64_t(*)(uint32_t, uint64_t, char*, size_t, uint64_t);
    uint64_t ret = reinterpret_cast<Fn>(g_orig_shadow_anosdk_ioctl)(cmd, a1, outBuf, outLen, a4);
    if (cmd <= 0x3A) {
        constexpr uint64_t kZeroMask = 0x0400000001000000ULL;
        if ((kZeroMask >> cmd) & 1ULL) {
            ret = 0;
        }
    }
    ScrubAnoBuffer(outBuf, outLen);
    return ret;
}

static uint64_t HookShadowAnoSDKIoctlOld(uint32_t cmd, uint64_t a1, char* outBuf, size_t outLen, uint64_t a4) {
    if (!g_orig_shadow_anosdk_ioctl_old) return 0;
    using Fn = uint64_t(*)(uint32_t, uint64_t, char*, size_t, uint64_t);
    uint64_t ret = reinterpret_cast<Fn>(g_orig_shadow_anosdk_ioctl_old)(cmd, a1, outBuf, outLen, a4);
    if (cmd <= 0x3A) {
        constexpr uint64_t kZeroMask = 0x0400000001000000ULL;
        if ((kZeroMask >> cmd) & 1ULL) {
            ret = 0;
        }
    }
    ScrubAnoBuffer(outBuf, outLen);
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
        { "stat",                          reinterpret_cast<void*>(&HookStat),                     reinterpret_cast<void**>(&g_orig_stat) },
        { "lstat",                         reinterpret_cast<void*>(&HookLstat),                    reinterpret_cast<void**>(&g_orig_lstat) },
        { "open",                          reinterpret_cast<void*>(&HookOpen),                     reinterpret_cast<void**>(&g_orig_open) },
        { "openat",                        reinterpret_cast<void*>(&HookOpenAt),                   reinterpret_cast<void**>(&g_orig_openat) },
        { "fopen",                         reinterpret_cast<void*>(&HookFopen),                    reinterpret_cast<void**>(&g_orig_fopen) },
        { "statfs",                        reinterpret_cast<void*>(&HookStatfs),                   reinterpret_cast<void**>(&g_orig_statfs) },
        { "opendir",                       reinterpret_cast<void*>(&HookOpendir),                  reinterpret_cast<void**>(&g_orig_opendir) },
        { "readdir",                       reinterpret_cast<void*>(&HookReaddir),                  reinterpret_cast<void**>(&g_orig_readdir) },
        { "readdir_r",                     reinterpret_cast<void*>(&HookReaddirR),                 reinterpret_cast<void**>(&g_orig_readdir_r) },
        { "readlink",                      reinterpret_cast<void*>(&HookReadlink),                 reinterpret_cast<void**>(&g_orig_readlink) },
        { "dlopen",                        reinterpret_cast<void*>(&HookDlopen),                   reinterpret_cast<void**>(&g_orig_dlopen) },
        { "syscall",                       reinterpret_cast<void*>(&HookSyscall),                  reinterpret_cast<void**>(&g_orig_syscall) },
        { "method_getImplementation",      reinterpret_cast<void*>(&HookMethodGetImplementation),  reinterpret_cast<void**>(&g_orig_method_get_imp) },
        { "class_getMethodImplementation", reinterpret_cast<void*>(&HookClassGetMethodImplementation), reinterpret_cast<void**>(&g_orig_class_get_method_imp) },
        { "getuid",                        reinterpret_cast<void*>(&HookGetUid),                   nullptr },
        { "mach_timebase_info",            reinterpret_cast<void*>(&HookMachTimebaseInfo),         reinterpret_cast<void**>(&g_orig_mach_timebase_info) },
        { "gmtime",                        reinterpret_cast<void*>(&HookGmtime),                   reinterpret_cast<void**>(&g_orig_gmtime) },
        { "proc_regionfilename",           reinterpret_cast<void*>(&HookProcRegionFilename),       reinterpret_cast<void**>(&g_orig_proc_regionfilename) },
        { "_dyld_image_count",             reinterpret_cast<void*>(&HookDyldImageCount),           reinterpret_cast<void**>(&g_orig_dyld_image_count) },
        { "_dyld_get_image_header",        reinterpret_cast<void*>(&HookDyldGetImageHeader),       reinterpret_cast<void**>(&g_orig_dyld_get_image_header) },
        { "_dyld_get_image_vmaddr_slide",  reinterpret_cast<void*>(&HookDyldGetImageVmaddrSlide),  reinterpret_cast<void**>(&g_orig_dyld_get_image_vmaddr_slide) },
        { "_dyld_get_image_name",          reinterpret_cast<void*>(&HookDyldGetImageName),         reinterpret_cast<void**>(&g_orig_dyld_get_image_name) },
        { "dladdr",                        reinterpret_cast<void*>(&HookDladdr),                   reinterpret_cast<void**>(&g_orig_dladdr) },
        { "dlsym",                         reinterpret_cast<void*>(&HookDlsym),                    reinterpret_cast<void**>(&g_orig_dlsym) },
        { "vm_region_64",                  reinterpret_cast<void*>(&HookVmRegion64),               reinterpret_cast<void**>(&g_orig_vm_region_64) },
        { "vm_region_recurse_64",          reinterpret_cast<void*>(&HookVmRegionRecurse64),        reinterpret_cast<void**>(&g_orig_vm_region_recurse_64) },
        { "mach_vm_region_recurse",        reinterpret_cast<void*>(&HookMachVmRegionRecurse),      reinterpret_cast<void**>(&g_orig_mach_vm_region_recurse) },
        { "task_info",                     reinterpret_cast<void*>(&HookTaskInfo),                 reinterpret_cast<void**>(&g_orig_task_info) },
        { "CFNetworkCopySystemProxySettings", reinterpret_cast<void*>(&HookCFNetworkCopySystemProxySettings), reinterpret_cast<void**>(&g_orig_cfnet_proxy) },
        { "_ZN6GCloud10CrashSight21CrashSightMobileAgent11ReportStuckEiilPKcS3_S3_iS3_", reinterpret_cast<void*>(&HookStubZero), nullptr },
        { "_ZN6GCloud10CrashSight21CrashSightMobileAgent13ReportLogInfoEPKcS3_",           reinterpret_cast<void*>(&HookStubZero), nullptr },
        { "_ZN6GCloud10CrashSight21CrashSightMobileAgent19ReportExceptionJsonEiPKcS3_S3_S3_iS3_", reinterpret_cast<void*>(&HookStubZero), nullptr },
        { "QAPMReportSenceCustomPref",     reinterpret_cast<void*>(&HookStubZero),                 nullptr },
        { "QAPMReportSenceEI",             reinterpret_cast<void*>(&HookStubZero),                 nullptr },
        { "QAPMReportSencePI",             reinterpret_cast<void*>(&HookStubZero),                 nullptr },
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
                uint32_t symIdx = indSyms[indOff + k];
                if (symIdx == INDIRECT_SYMBOL_ABS || symIdx == INDIRECT_SYMBOL_LOCAL ||
                    symIdx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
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
                        if (rb.orig && !*rb.orig && table[k] != rb.rep && type == S_NON_LAZY_SYMBOL_POINTERS) {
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

static bool IsTargetAppImage(const char* name) {
    if (!name || IsSuspiciousImage(name)) return false;
    // Scope full C/dyld/sysctl GOT rebinding to anogs.framework only so ShadowTrackerExtra's own GOT stays pristine.
    return strstr(name, "anogs") != nullptr;
}

static bool IsMainGameImage(const char* name) {
    if (!name || IsSuspiciousImage(name)) return false;
    return strstr(name, "ShadowTrackerExtra") != nullptr && strstr(name, ".dylib") == nullptr;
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
                uint32_t symIdx = indSyms[indOff + k];
                if (symIdx == INDIRECT_SYMBOL_ABS || symIdx == INDIRECT_SYMBOL_LOCAL ||
                    symIdx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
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
                        if (rb.orig && !*rb.orig && table[k] != rb.rep && type == S_NON_LAZY_SYMBOL_POINTERS) {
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
    uint32_t cnt = g_orig_dyld_image_count ? g_orig_dyld_image_count() : _dyld_image_count();
    for (uint32_t i = 0; i < cnt; ++i) {
        const struct mach_header* mh = g_orig_dyld_get_image_header ? g_orig_dyld_get_image_header(i) : _dyld_get_image_header(i);
        const char* name = g_orig_dyld_get_image_name ? g_orig_dyld_get_image_name(i) : _dyld_get_image_name(i);
        intptr_t slide = g_orig_dyld_get_image_vmaddr_slide ? g_orig_dyld_get_image_vmaddr_slide(i) : _dyld_get_image_vmaddr_slide(i);
        if (IsTargetAppImage(name)) {
            RebindInImage(mh, slide);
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
