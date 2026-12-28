#include "zolo_hooks.h"
#include "../core/safe_mem.h"
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <dlfcn.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <cstring>
#include <cctype>

namespace Antiban {

static bool IsSuspiciousImage(const char* name) {
    if (!name) return false;
    if (strstr(name, "ShadowTrackerExtra") && !strstr(name, ".dylib")) return false;
    static const char* kHidden[] = {
        "CustomCheat", "Dobby", "Cydia", "Frida", "Shadow.dylib",
        "Shadow.framework", "Tweak", "AnogsHooks", "PxExtObjc",
        "MobileSubstrate", "ellekit", "libhooker", "substitute"
    };
    for (const char* s : kHidden) {
        if (strcasestr(name, s)) return true;
    }
    return false;
}

static int (*g_orig_sysctl)(int*, u_int, void*, size_t*, void*, size_t) = nullptr;
static int (*g_orig_sysctlbyname)(const char*, void*, size_t*, void*, size_t) = nullptr;
static int (*g_orig_access)(const char*, int) = nullptr;
static int (*g_orig_stat)(const char*, struct stat*) = nullptr;
static int (*g_orig_lstat)(const char*, struct stat*) = nullptr;
static FILE* (*g_orig_fopen)(const char*, const char*) = nullptr;
static int (*g_orig_open)(const char*, int, ...) = nullptr;
static void* (*g_orig_dlopen)(const char*, int) = nullptr;
static int (*g_orig_proc_regionfilename)(int, uint64_t, void*, uint32_t) = nullptr;
static const char* (*g_orig_dyld_get_image_name)(uint32_t) = nullptr;
static int (*g_orig_dladdr)(const void*, Dl_info*) = nullptr;
static void* (*g_orig_dlsym)(void*, const char*) = nullptr;
static OSStatus (*g_orig_sec_item_copy_matching)(CFDictionaryRef, CFTypeRef*) = nullptr;

static int HookSysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    int ret = g_orig_sysctl ? g_orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
    // Strip P_TRACED (0x800) from kinfo_proc.kp_proc.p_flag (+0x20) on CTL_KERN/KERN_PROC/KERN_PROC_PID
    if (ret == 0 && namelen == 4 && name && name[0] == 1 && name[1] == 14 && name[2] == 1 && oldp) {
        uint32_t* pflag = reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(oldp) + 0x20);
        *pflag &= ~0x800u;
    }
    return ret;
}

static bool IsBlockedPath(const char* path) {
    if (!path) return false;
    return strstr(path, "unzipmrpcs.data") || strstr(path, "iedsafe") ||
           strstr(path, "ios.crashsight");
}

static int HookSysctlByName(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    int ret = g_orig_sysctlbyname ? g_orig_sysctlbyname(name, oldp, oldlenp, newp, newlen) : -1;
    if (ret == 0 && name && oldp && oldlenp && *oldlenp >= sizeof(int)) {
        if (strcmp(name, "hw.optional.breakpoint") == 0) {
            *static_cast<int*>(oldp) = 0;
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
    return g_orig_stat ? g_orig_stat(path, st) : -1;
}

static int HookLstat(const char* path, struct stat* st) {
    if (IsBlockedPath(path)) {
        errno = ENOENT;
        return -1;
    }
    return g_orig_lstat ? g_orig_lstat(path, st) : -1;
}

static FILE* HookFopen(const char* path, const char* mode) {
    if (IsBlockedPath(path)) {
        errno = ENOENT;
        return nullptr;
    }
    return g_orig_fopen ? g_orig_fopen(path, mode) : nullptr;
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
    }
    return g_orig_open ? g_orig_open(path, oflag, mode) : -1;
}

static void* HookDlopen(const char* path, int mode) {
    if (IsBlockedPath(path)) return nullptr;
    return g_orig_dlopen ? g_orig_dlopen(path, mode) : nullptr;
}

static uid_t HookGetUid() {
    return 501;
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
    const char* name = g_orig_dyld_get_image_name ? g_orig_dyld_get_image_name(idx) : nullptr;
    if (IsSuspiciousImage(name)) {
        return "/usr/lib/libobjc.A.dylib";
    }
    return name;
}

static int HookDladdr(const void* addr, Dl_info* info) {
    int ret = g_orig_dladdr ? g_orig_dladdr(addr, info) : 0;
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
        if (strcmp(symbol, "dladdr") == 0) return reinterpret_cast<void*>(&HookDladdr);
        if (strcmp(symbol, "dlsym") == 0) return reinterpret_cast<void*>(&HookDlsym);
    }
    return g_orig_dlsym ? g_orig_dlsym(handle, symbol) : nullptr;
}

// Minimal Mach-O lazy/non-lazy symbol pointer rebinding (fishhook-style) on a single image
static void RebindInImage(const struct mach_header* mh, intptr_t slide) {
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
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                linkedit = seg;
            } else if ((strcmp(seg->segname, SEG_DATA) == 0 || strcmp(seg->segname, "__DATA_CONST") == 0) && nDataSegs < 4) {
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
        { "sysctl",               reinterpret_cast<void*>(&HookSysctl),              reinterpret_cast<void**>(&g_orig_sysctl) },
        { "sysctlbyname",         reinterpret_cast<void*>(&HookSysctlByName),        reinterpret_cast<void**>(&g_orig_sysctlbyname) },
        { "access",               reinterpret_cast<void*>(&HookAccess),              reinterpret_cast<void**>(&g_orig_access) },
        { "stat",                 reinterpret_cast<void*>(&HookStat),                reinterpret_cast<void**>(&g_orig_stat) },
        { "lstat",                reinterpret_cast<void*>(&HookLstat),               reinterpret_cast<void**>(&g_orig_lstat) },
        { "fopen",                reinterpret_cast<void*>(&HookFopen),               reinterpret_cast<void**>(&g_orig_fopen) },
        { "open",                 reinterpret_cast<void*>(&HookOpen),                reinterpret_cast<void**>(&g_orig_open) },
        { "dlopen",               reinterpret_cast<void*>(&HookDlopen),              reinterpret_cast<void**>(&g_orig_dlopen) },
        { "getuid",               reinterpret_cast<void*>(&HookGetUid),              nullptr },
        { "proc_regionfilename",  reinterpret_cast<void*>(&HookProcRegionFilename),  reinterpret_cast<void**>(&g_orig_proc_regionfilename) },
        { "_dyld_get_image_name", reinterpret_cast<void*>(&HookDyldGetImageName),    reinterpret_cast<void**>(&g_orig_dyld_get_image_name) },
        { "dladdr",               reinterpret_cast<void*>(&HookDladdr),              reinterpret_cast<void**>(&g_orig_dladdr) },
        { "dlsym",                reinterpret_cast<void*>(&HookDlsym),               reinterpret_cast<void**>(&g_orig_dlsym) },
        { "SecItemCopyMatching",  reinterpret_cast<void*>(&HookSecItemCopyMatching), reinterpret_cast<void**>(&g_orig_sec_item_copy_matching) },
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

void InstallZoloCHooks(uintptr_t anogsBase) {
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; ++i) {
        const struct mach_header* mh = _dyld_get_image_header(i);
        const char* name = _dyld_get_image_name(i);
        if (reinterpret_cast<uintptr_t>(mh) == anogsBase ||
            (name && strstr(name, "ShadowTrackerExtra") && !strstr(name, ".dylib"))) {
            RebindInImage(mh, _dyld_get_image_vmaddr_slide(i));
        }
    }
}

} // namespace Antiban
