#include "zolo_hooks.h"
#include "../core/safe_mem.h"
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <dlfcn.h>
#include <fcntl.h>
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

static int (*g_orig_sysctl)(int*, u_int, void*, size_t*, void*, size_t) = nullptr;
static int (*g_orig_sysctlbyname)(const char*, void*, size_t*, void*, size_t) = nullptr;
static int (*g_orig_uname)(struct utsname*) = nullptr;
static int (*g_orig_access)(const char*, int) = nullptr;
static int (*g_orig_stat)(const char*, struct stat*) = nullptr;
static int (*g_orig_lstat)(const char*, struct stat*) = nullptr;
static int (*g_orig_open)(const char*, int, ...) = nullptr;
static FILE* (*g_orig_fopen)(const char*, const char*) = nullptr;
static int (*g_orig_proc_regionfilename)(int, uint64_t, void*, uint32_t) = nullptr;
static uint32_t (*g_orig_dyld_image_count)(void) = nullptr;
static const struct mach_header* (*g_orig_dyld_get_image_header)(uint32_t) = nullptr;
static intptr_t (*g_orig_dyld_get_image_vmaddr_slide)(uint32_t) = nullptr;
static const char* (*g_orig_dyld_get_image_name)(uint32_t) = nullptr;
static void* (*g_orig_dlsym)(void*, const char*) = nullptr;
static OSStatus (*g_orig_sec_item_copy_matching)(CFDictionaryRef, CFTypeRef*) = nullptr;
static kern_return_t (*g_orig_mach_timebase_info)(mach_timebase_info_t) = nullptr;
static struct tm* (*g_orig_gmtime)(const time_t*) = nullptr;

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

static bool IsBlockedPath(const char* path) {
    if (!path) return false;
    return strstr(path, "unzipmrpcs.data") || strstr(path, "iedsafe") ||
           strstr(path, "ios.crashsight") || strstr(path, "CoreAudioKitSupport") ||
           strstr(path, "CustomCheat") || strstr(path, "PxExtObjc") ||
           strstr(path, "Cydia") || strstr(path, "MobileSubstrate") ||
           strstr(path, "ellekit") || strstr(path, "libhooker") ||
           strstr(path, "frida");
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

static int HookStat(const char* path, struct stat* st) {
    if (IsBlockedPath(path)) {
        errno = ENOENT;
        return -1;
    }
    return g_orig_stat ? g_orig_stat(path, st) : stat(path, st);
}

static int HookLstat(const char* path, struct stat* st) {
    if (IsBlockedPath(path)) {
        errno = ENOENT;
        return -1;
    }
    return g_orig_lstat ? g_orig_lstat(path, st) : lstat(path, st);
}

static int HookOpen(const char* path, int oflag, ...) {
    if (IsBlockedPath(path)) {
        errno = ENOENT;
        return -1;
    }
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
        return g_orig_open ? g_orig_open(path, oflag, mode) : open(path, oflag, mode);
    }
    return g_orig_open ? g_orig_open(path, oflag) : open(path, oflag);
}

static FILE* HookFopen(const char* path, const char* mode) {
    if (IsBlockedPath(path)) {
        errno = ENOENT;
        return nullptr;
    }
    return g_orig_fopen ? g_orig_fopen(path, mode) : fopen(path, mode);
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
    int ret = dladdr(addr, info);
    if (ret != 0 && info && IsSuspiciousImage(info->dli_fname)) {
        info->dli_fname = "/usr/lib/libobjc.A.dylib";
        info->dli_sname = nullptr;
        info->dli_saddr = nullptr;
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

static void* HookDlsym(void* handle, const char* symbol) {
    if (symbol) {
        if (strcmp(symbol, "_dyld_get_image_name") == 0) return reinterpret_cast<void*>(&HookDyldGetImageName);
        if (strcmp(symbol, "_dyld_get_image_vmaddr_slide") == 0) return reinterpret_cast<void*>(&HookDyldGetImageVmaddrSlide);
        if (strcmp(symbol, "_dyld_get_image_header") == 0) return reinterpret_cast<void*>(&HookDyldGetImageHeader);
        if (strcmp(symbol, "dladdr") == 0) return reinterpret_cast<void*>(&HookDladdr);
        if (strcmp(symbol, "_dyld_image_count") == 0) return reinterpret_cast<void*>(&HookDyldImageCount);
        if (strcmp(symbol, "dlsym") == 0) return reinterpret_cast<void*>(&HookDlsym);
    }
    return g_orig_dlsym ? g_orig_dlsym(handle, symbol) : dlsym(handle, symbol);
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
        { "fopen",                         reinterpret_cast<void*>(&HookFopen),                    reinterpret_cast<void**>(&g_orig_fopen) },
        { "getuid",                        reinterpret_cast<void*>(&HookGetUid),                   nullptr },
        { "mach_timebase_info",            reinterpret_cast<void*>(&HookMachTimebaseInfo),         reinterpret_cast<void**>(&g_orig_mach_timebase_info) },
        { "gmtime",                        reinterpret_cast<void*>(&HookGmtime),                   reinterpret_cast<void**>(&g_orig_gmtime) },
        { "proc_regionfilename",           reinterpret_cast<void*>(&HookProcRegionFilename),       reinterpret_cast<void**>(&g_orig_proc_regionfilename) },
        { "_dyld_image_count",             reinterpret_cast<void*>(&HookDyldImageCount),           reinterpret_cast<void**>(&g_orig_dyld_image_count) },
        { "_dyld_get_image_header",        reinterpret_cast<void*>(&HookDyldGetImageHeader),       reinterpret_cast<void**>(&g_orig_dyld_get_image_header) },
        { "_dyld_get_image_vmaddr_slide",  reinterpret_cast<void*>(&HookDyldGetImageVmaddrSlide),  reinterpret_cast<void**>(&g_orig_dyld_get_image_vmaddr_slide) },
        { "_dyld_get_image_name",          reinterpret_cast<void*>(&HookDyldGetImageName),         reinterpret_cast<void**>(&g_orig_dyld_get_image_name) },
        { "dladdr",                        reinterpret_cast<void*>(&HookDladdr),                   nullptr },
        { "dlsym",                         reinterpret_cast<void*>(&HookDlsym),                    reinterpret_cast<void**>(&g_orig_dlsym) },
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
                    if (strcmp(bare, rb.name) == 0) {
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

void RebindHooksInImage(const struct mach_header* mh, intptr_t slide) {
    RebindInImage(mh, slide);
}

void InstallZoloCHooks(uintptr_t /*anogsBase*/) {
    uint32_t cnt = g_orig_dyld_image_count ? g_orig_dyld_image_count() : _dyld_image_count();
    for (uint32_t i = 0; i < cnt; ++i) {
        const struct mach_header* mh = g_orig_dyld_get_image_header ? g_orig_dyld_get_image_header(i) : _dyld_get_image_header(i);
        const char* name = g_orig_dyld_get_image_name ? g_orig_dyld_get_image_name(i) : _dyld_get_image_name(i);
        if (!name || IsSuspiciousImage(name)) continue;
        intptr_t slide = g_orig_dyld_get_image_vmaddr_slide ? g_orig_dyld_get_image_vmaddr_slide(i) : _dyld_get_image_vmaddr_slide(i);
        RebindInImage(mh, slide);
    }
}

} // namespace Antiban
