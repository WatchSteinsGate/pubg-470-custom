#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include "antiban.h"
#include "hook_log.h"
#include "zolo_hooks.h"
#include "../../offsets.h"
#include "../core/config.h"
#include "../core/safe_mem.h"
#include "../core/ue4_names.h"
#include "../features/blink.h"
#include "../features/backtrack.h"
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <libkern/OSCacheControl.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <unistd.h>
#include <libgen.h>
#include <limits.h>
#include <sys/stat.h>
#include <cstring>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <atomic>
#include <unordered_map>
#include <string>

namespace Antiban {

static bool g_antibanOff = false;
static bool g_skipAnogsSlots = false;
static bool g_skipRebinds = false;
static bool g_skipObjc = false;

bool HasBundleMarker(const char* name) {
    if (!name || !*name) return false;
    char exePath[PATH_MAX] = {};
    uint32_t size = sizeof(exePath);
    if (_NSGetExecutablePath(exePath, &size) != 0) return false;
    char* dir = dirname(exePath);
    char marker[PATH_MAX];
    snprintf(marker, sizeof(marker), "%s/%s", dir, name);
    struct stat st{};
    return stat(marker, &st) == 0;
}

// ============================================================================
// Zolo 112 anogs.__HOOK_DATA slot handlers
// ============================================================================
static uint64_t g_orig_ioctl = 0;
static void*    g_orig_ioctl_got = nullptr;
static uint64_t g_orig_chk_a = 0;
static uint64_t g_orig_chk_b = 0;

static uint64_t StubRetZero() { return 0; }
static uint32_t StubRetOne()  { return 1; }
static void     StubRetVoid() {}
static const char* StubRetTag() { return "ETLKTHSMRZ"; }

static uintptr_t FindMainImageBase() {
    return Mem::GetImageBase("ShadowTrackerExtra", true);
}

static uint64_t HookCheckImgA(uintptr_t arg0, uint32_t* outOff, uint32_t* outSize) {
    uint64_t origRet = 0;
    if (g_orig_chk_a) {
        origRet = reinterpret_cast<uint64_t(*)(uintptr_t, uint32_t*, uint32_t*)>(g_orig_chk_a)(arg0, outOff, outSize);
    }
    uintptr_t mainBase = FindMainImageBase();
    if (mainBase && arg0 == mainBase) {
        HookLog::Record(HookLog::HookId::Init, true, "ChkImgA", "spoofed cryptid=1");
        return 1;
    }
    return origRet;
}

static uint64_t HookCheckImgB(uintptr_t arg0, uint32_t* outOff, uint32_t* outSize) {
    uint64_t origRet = 0;
    if (g_orig_chk_b) {
        origRet = reinterpret_cast<uint64_t(*)(uintptr_t, uint32_t*, uint32_t*)>(g_orig_chk_b)(arg0, outOff, outSize);
    }
    uintptr_t mainBase = FindMainImageBase();
    if (mainBase && arg0 == mainBase) {
        HookLog::Record(HookLog::HookId::Init, true, "ChkImgB", "spoofed cryptid=1");
        return 1;
    }
    return origRet;
}

static void ScrubStr(char* buf, size_t len, const char* needle) {
    if (!buf || !len || !needle) return;
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > len) return;
    for (size_t i = 0; i <= len - nlen; ++i) {
        bool match = true;
        for (size_t j = 0; j < nlen; ++j) {
            if (std::tolower(static_cast<unsigned char>(buf[i + j])) !=
                std::tolower(static_cast<unsigned char>(needle[j]))) {
                match = false;
                break;
            }
        }
        if (match) {
            memset(buf + i, ' ', nlen);
        }
    }
}

static uint64_t HookAnoSDKIoctl(uint32_t cmd, uint64_t a1, char* outBuf, size_t outLen, uint64_t a4) {
    using Fn = uint64_t(*)(uint32_t, uint64_t, char*, size_t, uint64_t);
    Fn orig = g_orig_ioctl ? reinterpret_cast<Fn>(g_orig_ioctl)
                           : reinterpret_cast<Fn>(g_orig_ioctl_got);
    if (!orig) return 0;
    uint64_t ret = orig(cmd, a1, outBuf, outLen, a4);

    bool acted = false;
    if (cmd == 0x12) {
        if (Mem::IsValidPtr(reinterpret_cast<uintptr_t>(outBuf)) && outLen >= 4 && outLen <= 0x10000) {
            static const char* kScrub[] = {
                "CoreAudioKitSupport", "PxExtObjc", "CustomCheat", "substrate",
                "CydiaSubstrate", "MobileSubstrate", "libhooker", "ellekit",
                "substitute", "frida", "Dobby", "AnogsHooks", "Service15we",
                "Support7ha", "Utility8z53", "Utilityyrq",
                "UISceneOverlayHostView", "CADisplayTouchObserver",
                "SecureOverlayField", "FloatingMenu", ".z_idfv",
                "jailbreak", "Cydia", "Sileo", "Zebra", "jbroot", "/var/jb"
            };
            for (const char* s : kScrub) {
                ScrubStr(outBuf, outLen, s);
            }
            acted = true;
        }
    } else if (cmd <= 0x3A) {
        constexpr uint64_t kZeroMask = 0x0400000001040000ULL;
        if ((kZeroMask >> cmd) & 1ULL) {
            ret = 0;
            acted = true;
        }
    }
    HookLog::RecordFmt(HookLog::HookId::SvcSwitch, acted, "AnoIoctlOld", "cmd=0x%x", cmd);
    return ret;
}

static bool InList(uint64_t rva, const uint64_t* arr, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (arr[i] == rva) return true;
    }
    return false;
}

static bool ActivateZoloHookData(uintptr_t anogs) {
    static const uint64_t kRetStubs[77] = {
        0xDFB58, 0x8FA00, 0xAEA24, 0x90544, 0x6C8A4, 0x985B8, 0x9800C, 0x6D06C,
        0x11537C, 0x1130B8, 0x1E5230, 0x19785C, 0x216660, 0xA1AA8, 0x7FACC, 0x212A7C,
        0x13AECC, 0x1477E0, 0x1180DC, 0x12DE8C, 0x12E7D0, 0x12F7E4, 0x13103C, 0x6CAD0,
        0x74998, 0x77314, 0x700E0, 0x4B274, 0x5E3E4, 0x3504C, 0x3F344, 0x3F3D8,
        0x3F43C, 0x3F628, 0x3F65C, 0x3F694, 0x45A48, 0x3A020, 0x38FE0, 0x3B104,
        0x1A894, 0x884DC, 0x11327C, 0xE078, 0x7080C, 0x70888, 0x70504, 0xA1E14,
        0xA1E3C, 0xA1E68, 0xA1E94, 0xA1EC0, 0xA1EEC, 0xA1F18, 0xA1F44, 0xA1F70,
        0xA1F9C, 0xA1FC8, 0xA1FF4, 0xA2020, 0xA204C, 0xA2078, 0xA20A4, 0xA20D0,
        0xA20FC, 0xA2128, 0xA2154, 0xE9C74, 0xEDB3C, 0x12DA84, 0x13AB50, 0x13AC20,
        0x13AD70, 0x1585BC, 0x2073C4, 0x2074DC, 0x207524
    };
    static const uint64_t kMov0[20] = {
        0x36C44, 0x39840, 0x39A48, 0x8C9C, 0x12FEC, 0xBED8C, 0x822C8, 0x828F0,
        0xF3C4, 0x47B04, 0x6CF4C, 0x13BB0, 0x6FFEC, 0x489F4, 0x7BC64, 0xA6D8,
        0xE5E5C, 0xEFF08, 0xDDB5C, 0xAA080
    };
    static const uint64_t kMov1[2] = { 0x36E80, 0x3B1C0 };
    static const uint64_t kRetVoid[9] = {
        0xCF24, 0xD530, 0x1F7E0, 0x1F980, 0x33F3C, 0x7A0C8, 0xB1970, 0xB20D0, 0xDDD84
    };

    constexpr uintptr_t kHookDataRva = 0x2DC000;
    constexpr size_t    kSlotSize    = 0x58;
    constexpr size_t    kSlotCount   = 112;

    uintptr_t table = anogs + kHookDataRva;
    if (!Mem::IsValidPtr(table)) return false;

    // __HOOK_DATA only exists in the Zolo-patched anogs. A stock anogs has code-signature
    // bytes at this RVA, so verify the slot table before writing anything.
    size_t knownSlots = 0;
    for (size_t i = 0; i < kSlotCount; ++i) {
        uint64_t rva = 0;
        if (!Mem::SafeRead(table + i * kSlotSize, &rva, sizeof(rva))) continue;
        if (rva == 0x291A4 || rva == 0xE980 || rva == 0x3950C || rva == 0x6FCD8 ||
            InList(rva, kMov1, 2) || InList(rva, kMov0, 20) || InList(rva, kRetVoid, 9) ||
            InList(rva, kRetStubs, 77)) {
            ++knownSlots;
        }
    }
    if (knownSlots < 64) return false;

    vm_protect(mach_task_self(), table & ~(vm_page_size - 1), 0x4000, FALSE,
               VM_PROT_READ | VM_PROT_WRITE);

    for (size_t i = 0; i < kSlotCount; ++i) {
        uintptr_t slot = table + i * kSlotSize;
        uint64_t rva = *reinterpret_cast<uint64_t*>(slot + 0x00);
        uint64_t origTrampRva = *reinterpret_cast<uint64_t*>(slot + 0x28);
        uint64_t stubTargetRva = *reinterpret_cast<uint64_t*>(slot + 0x20);

        uint64_t handler = 0;
        if (rva == 0x291A4) {
            g_orig_ioctl = anogs + origTrampRva;
            handler = reinterpret_cast<uint64_t>(&HookAnoSDKIoctl);
        } else if (rva == 0xE980) {
            g_orig_chk_a = anogs + origTrampRva;
            handler = reinterpret_cast<uint64_t>(&HookCheckImgA);
        } else if (rva == 0x3950C) {
            g_orig_chk_b = anogs + origTrampRva;
            handler = reinterpret_cast<uint64_t>(&HookCheckImgB);
        } else if (rva == 0x6FCD8) {
            handler = reinterpret_cast<uint64_t>(&StubRetTag);
        } else if (InList(rva, kMov1, 2)) {
            handler = reinterpret_cast<uint64_t>(&StubRetOne);
        } else if (InList(rva, kMov0, 20)) {
            handler = reinterpret_cast<uint64_t>(&StubRetZero);
        } else if (InList(rva, kRetVoid, 9)) {
            handler = reinterpret_cast<uint64_t>(&StubRetVoid);
        } else if (InList(rva, kRetStubs, 77)) {
            handler = anogs + stubTargetRva;
        }

        if (handler) {
            *reinterpret_cast<uint64_t*>(slot + 0x48) = handler;
        }
    }
    return true;
}

static IMP SafeSwizzleMethod(Class cls, SEL sel, IMP newImp) {
    if (!cls || !sel || !newImp) return nullptr;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return nullptr;
    IMP orig = method_setImplementation(m, newImp);
    if (orig && orig != newImp) {
        RegisterSwizzledMethod(m, cls, sel, orig);
    }
    return orig;
}

static std::atomic<uintptr_t> g_stockAnogsBase{0};

static void HookStockAnogsIntegrityScanner(void* obj) {
    if (Mem::IsValidPtr(reinterpret_cast<uintptr_t>(obj))) {
        Mem::Write<uint8_t>(reinterpret_cast<uintptr_t>(obj) + 0x48, 1);
    }
    HookLog::Record(HookLog::HookId::SvcSwitch, true, "anogs_0xefbac", "blocked SVC/cryptid scan");
}

template <uint32_t Rva>
static uint64_t HookStockAnogsSlotRet0() {
    HookLog::RecordFmt(HookLog::HookId::SvcSwitch, true, "anogs_vt0", "0x%x -> 0", Rva);
    return 0;
}

template <uint32_t Rva>
static void* HookStockAnogsSlotRetSelf(void* obj) {
    HookLog::RecordFmt(HookLog::HookId::SvcSwitch, true, "anogs_vts", "0x%x -> self", Rva);
    return obj;
}

static bool WriteAnogsDataPtr(uintptr_t addr, void* val) {
    uintptr_t cur = 0;
    if (!Mem::SafeRead(addr, &cur, sizeof(cur))) return false;
    if (cur == reinterpret_cast<uintptr_t>(val)) return true;
    vm_address_t page = addr & ~(vm_page_size - 1);
    if (vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_WRITE) != KERN_SUCCESS) {
        return false;
    }
    *reinterpret_cast<uintptr_t*>(addr) = reinterpret_cast<uintptr_t>(val);
    return true;
}

static void PatchStockAnogsSvcDispatch(uintptr_t anogsBase, size_t* outSvcCount = nullptr) {
    void* syscallHook = GetSyscallHookPtr();
    if (!syscallHook || !Mem::IsValidPtr(anogsBase)) return;
    uintptr_t hookAddr = reinterpret_cast<uintptr_t>(syscallHook);
    size_t count = 0;

    // 31 indirect SVC #0x80 stubs (0xadb84..0xae64c) indexed via 0x9ffac into 0x2c3bc0
    for (size_t i = 0; i < 31; ++i) {
        uintptr_t slot = anogsBase + 0x2AF520 + i * sizeof(uintptr_t);
        uintptr_t cur = 0;
        if (Mem::SafeRead(slot, &cur, sizeof(cur)) &&
            cur >= anogsBase + 0xADB84 && cur < anogsBase + 0xAE6B0 && cur != hookAddr) {
            if (WriteAnogsDataPtr(slot, syscallHook)) ++count;
        }
    }
    uintptr_t curBB8 = 0;
    if (Mem::SafeRead(anogsBase + 0x2C3BB8, &curBB8, sizeof(curBB8)) &&
        (curBB8 == 0 || curBB8 == anogsBase + 0xADB14)) {
        if (WriteAnogsDataPtr(anogsBase + 0x2C3BB8, syscallHook)) ++count;
    }
    uintptr_t curBC0 = 0;
    if (Mem::SafeRead(anogsBase + 0x2C3BC0, &curBC0, sizeof(curBC0)) &&
        (curBC0 == 0 || (curBC0 >= anogsBase + 0xADB4C && curBC0 < anogsBase + 0xAE6B0))) {
        if (WriteAnogsDataPtr(anogsBase + 0x2C3BC0, syscallHook)) ++count;
    }
    if (outSvcCount) *outSvcCount = count;
}

static void HookStockAnogsInit48Scanner0xA1AA8(void* obj) {
    if (Mem::IsValidPtr(reinterpret_cast<uintptr_t>(obj))) {
        Mem::Write<uint8_t>(reinterpret_cast<uintptr_t>(obj) + 0x48, 1);
    }
    HookLog::Record(HookLog::HookId::SvcSwitch, true, "anogs_0xa1aa8", "blocked +0x48 scan");
}

static void ScrubStockAnogsSvcSwitches(uintptr_t anogsBase) {
    if (!Mem::IsValidPtr(anogsBase)) return;
    // 0x2d4e68: raw SVC #0x80 syscall bypass mask in 0x106250..0x106680 (1 = raw SVC 0xadb14, 0 = libc).
    // Note: 0x2c34d0 has INVERTED polarity (1 = normal libc sleep/gettimeofday/mmap/munmap/mprotect,
    // 0 = cbz -> 0x23c31c MVM bytecode syscall dispatcher), so leave 0x2c34d0 untouched!
    uint32_t svcMask = 0;
    if (Mem::SafeRead(anogsBase + 0x2d4e68, &svcMask, sizeof(svcMask)) && svcMask != 0) {
        Mem::Write<uint32_t>(anogsBase + 0x2d4e68, 0);
        HookLog::RecordFmt(HookLog::HookId::SvcSwitch, true, "SVC_mask", "cleared 0x%x -> 0", svcMask);
    }
    size_t svcRepatched = 0;
    PatchStockAnogsSvcDispatch(anogsBase, &svcRepatched);
    if (svcRepatched > 0) {
        HookLog::RecordFmt(HookLog::HookId::SvcSwitch, true, "SVC_tbl", "routed %zu slot(s)", svcRepatched);
    }
}

// On stock anogs (no __HOOK_DATA / __HOOK_TEXT), patch writable __DATA vtable checks
// (especially 0x2b1700 -> 0xefbac raw-SVC disk/cryptid/access scanner), route indirect
// SVC #0x80 dispatch slots through HookSyscall, and clear runtime SVC bypass switches.
static void PatchAnogsWritableDataTables(uintptr_t guardBase) {
    if (!Mem::IsValidPtr(guardBase)) return;
    const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(guardBase);
    if (mh64->magic != MH_MAGIC_64 || mh64->ncmds > 64) return;
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(mh64 + 1);
    bool hasHookData = false;
    bool hasStockDataSpan = false;
    for (uint32_t i = 0; i < mh64->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(ptr);
        if (lc->cmdsize < 8) break;
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
            if (strcmp(seg->segname, "__HOOK_DATA") == 0) hasHookData = true;
            if (strcmp(seg->segname, SEG_DATA) == 0 &&
                seg->vmaddr <= 0x2ac000 && (seg->vmaddr + seg->vmsize) >= 0x2d4e6C) {
                hasStockDataSpan = true;
            }
        }
        ptr += lc->cmdsize;
    }
    if (!hasHookData && hasStockDataSpan) {
        uintptr_t prev = g_stockAnogsBase.exchange(guardBase, std::memory_order_acq_rel);
        struct DataSlotPatch { uint32_t slotRva; uint32_t targetRva; void* hookFn; };
        static const DataSlotPatch kStockSlots[] = {
            { 0x2B1700, 0x0EFBAC, reinterpret_cast<void*>(&HookStockAnogsIntegrityScanner) },
            { 0x2B4CA8, 0x212A7C, reinterpret_cast<void*>(&HookStockAnogsSlotRetSelf<0x212A7C>) },
            { 0x2AF668, 0x0A1AA8, reinterpret_cast<void*>(&HookStockAnogsInit48Scanner0xA1AA8) },
            { 0x2ACF08, 0x00A6D8, reinterpret_cast<void*>(&HookStockAnogsSlotRet0<0x00A6D8>) },
            { 0x2AD1A0, 0x013BB0, reinterpret_cast<void*>(&HookStockAnogsSlotRet0<0x013BB0>) },
            { 0x2AD350, 0x033F3C, reinterpret_cast<void*>(&HookStockAnogsSlotRetSelf<0x033F3C>) },
            { 0x2AD3B8, 0x03504C, reinterpret_cast<void*>(&HookStockAnogsSlotRetSelf<0x03504C>) },
            { 0x2AE670, 0x0489F4, reinterpret_cast<void*>(&HookStockAnogsSlotRet0<0x0489F4>) },
            { 0x2AE6D0, 0x04B274, reinterpret_cast<void*>(&HookStockAnogsSlotRetSelf<0x04B274>) },
            { 0x2AE768, 0x05E3E4, reinterpret_cast<void*>(&HookStockAnogsSlotRetSelf<0x05E3E4>) },
            { 0x2AEFD0, 0x07A0C8, reinterpret_cast<void*>(&HookStockAnogsSlotRetSelf<0x07A0C8>) },
            { 0x2AF098, 0x07FACC, reinterpret_cast<void*>(&HookStockAnogsSlotRetSelf<0x07FACC>) },
            { 0x2AF3D0, 0x090544, reinterpret_cast<void*>(&HookStockAnogsSlotRetSelf<0x090544>) },
            { 0x2B14F0, 0x0E9C74, reinterpret_cast<void*>(&HookStockAnogsSlotRetSelf<0x0E9C74>) },
            { 0x2BF988, 0x0B20D0, reinterpret_cast<void*>(&HookStockAnogsSlotRetSelf<0x0B20D0>) },
            { 0x2C1448, 0x0BED8C, reinterpret_cast<void*>(&HookStockAnogsSlotRet0<0x0BED8C>) },
        };
        size_t vtCount = 0;
        for (const auto& s : kStockSlots) {
            uintptr_t cur = 0;
            if (Mem::SafeRead(guardBase + s.slotRva, &cur, sizeof(cur)) &&
                cur == guardBase + s.targetRva) {
                if (WriteAnogsDataPtr(guardBase + s.slotRva, s.hookFn)) ++vtCount;
            }
        }
        size_t svcCount = 0;
        PatchStockAnogsSvcDispatch(guardBase, &svcCount);
        if (prev != guardBase || vtCount > 0) {
            HookLog::RecordFmt(HookLog::HookId::SvcSwitch, true, "anogs_mode",
                               "stock @0x%llx vt=%zu svc=%zu",
                               static_cast<unsigned long long>(guardBase), vtCount, svcCount);
        }
        ScrubStockAnogsSvcSwitches(guardBase);
    }
}

bool ApplySafeAnogsPatches() {
    if (!g_skipRebinds) {
        RegisterAnoSDKIoctlOldHook(reinterpret_cast<void*>(&HookAnoSDKIoctl), &g_orig_ioctl_got);
    }
    uintptr_t anogs = Mem::GetImageBase("anogs");
    if (anogs) {
        bool ok = ActivateZoloHookData(anogs);
        PatchAnogsWritableDataTables(anogs);
        if (!g_skipRebinds) InstallZoloCHooks(anogs);
        return ok;
    }
    if (!g_skipRebinds) InstallZoloCHooks(0);
    return false;
}

// ============================================================================
// ObjC Spoofers (UIDevice / ASIdentifierManager / NSProcessInfo) & Cleaner
// ============================================================================
static NSString* const kIDFVKeychainService = @"com.apple.idfv.store";
static NSString* const kIDFVKeychainAccount = @"idfv";

static bool ReadKeychainIDFV(NSUUID* __strong* out) {
    NSDictionary* query = @{
        (__bridge id)kSecClass:       (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kIDFVKeychainService,
        (__bridge id)kSecAttrAccount: kIDFVKeychainAccount,
        (__bridge id)kSecReturnData:  @YES,
        (__bridge id)kSecMatchLimit:  (__bridge id)kSecMatchLimitOne,
    };
    CFTypeRef res = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &res) != errSecSuccess || !res) {
        return false;
    }
    if (CFGetTypeID(res) != CFDataGetTypeID()) {
        CFRelease(res);
        return false;
    }
    NSData* data = (__bridge_transfer NSData*)res;
    NSString* s = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (s.length < 32) return false;
    NSUUID* parsed = [[NSUUID alloc] initWithUUIDString:
        [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]];
    if (!parsed) return false;
    *out = parsed;
    return true;
}

static void StoreKeychainIDFV(NSUUID* value) {
    NSDictionary* item = @{
        (__bridge id)kSecClass:          (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:    kIDFVKeychainService,
        (__bridge id)kSecAttrAccount:    kIDFVKeychainAccount,
        (__bridge id)kSecValueData:      [value.UUIDString dataUsingEncoding:NSUTF8StringEncoding],
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    };
    SecItemAdd((__bridge CFDictionaryRef)item, NULL);
}

static id HookIdentifierForVendor(id /*self*/, SEL /*_cmd*/) {
    static NSUUID* cached = nil;
    static std::mutex mtx;
    std::lock_guard<std::mutex> lk(mtx);
    if (cached) return cached;

    static dispatch_once_t legacyOnce;
    dispatch_once(&legacyOnce, ^{
        NSString* legacy = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Preferences/.z_idfv"];
        [[NSFileManager defaultManager] removeItemAtPath:legacy error:nil];
    });

    NSUUID* stored = nil;
    if (ReadKeychainIDFV(&stored)) {
        cached = stored;
        HookLog::Record(HookLog::HookId::ObjCDev, true, "IDFV", "returned keychain UUID");
        return cached;
    }
    cached = [NSUUID UUID];
    StoreKeychainIDFV(cached);
    HookLog::Record(HookLog::HookId::ObjCDev, true, "IDFV", "generated + stored UUID");
    return cached;
}

static id HookAdvertisingIdentifier(id /*self*/, SEL /*_cmd*/) {
    static NSUUID *zero = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        zero = [[NSUUID alloc] initWithUUIDString:@"00000000-0000-0000-0000-000000000000"];
    });
    HookLog::Record(HookLog::HookId::ObjCDev, true, "IDFA", "spoofed zero UUID");
    return zero;
}

static id HookSystemVersion(id /*self*/, SEL /*_cmd*/) {
    const auto& os = GetSpoofedOSVersion();
    HookLog::RecordFmt(HookLog::HookId::ObjCDev, false, "sysVer", "%s", os.versionStr);
    return [NSString stringWithUTF8String:os.versionStr];
}

static id HookOSVersionString(id /*self*/, SEL /*_cmd*/) {
    const auto& os = GetSpoofedOSVersion();
    HookLog::RecordFmt(HookLog::HookId::ObjCDev, false, "osVerStr", "%s (%s)", os.versionStr, os.buildStr);
    return [NSString stringWithFormat:@"Version %s (Build %s)", os.versionStr, os.buildStr];
}

static NSOperatingSystemVersion HookOSVersion(id /*self*/, SEL /*_cmd*/) {
    const auto& os = GetSpoofedOSVersion();
    HookLog::RecordFmt(HookLog::HookId::ObjCDev, false, "osVer", "%d.%d.%d", os.major, os.minor, os.patch);
    return NSOperatingSystemVersion{ os.major, os.minor, os.patch };
}

static IMP g_orig_view_subviews = nullptr;
static IMP g_orig_window_subviews = nullptr;
static IMP g_orig_view_gestures = nullptr;
static IMP g_orig_window_gestures = nullptr;

static bool IsCallerAnogs(const void* retAddr) {
    if (!retAddr) return false;
    static std::atomic<uintptr_t> s_anogsStart{0};
    static std::atomic<uintptr_t> s_anogsEnd{0};
    static std::atomic<uintptr_t> s_mainStart{0};
    static std::atomic<uintptr_t> s_mainEnd{0};
    static std::mutex s_rangeMtx;

    uintptr_t anogsStart = s_anogsStart.load(std::memory_order_acquire);
    uintptr_t anogsEnd = s_anogsEnd.load(std::memory_order_acquire);
    uintptr_t mainStart = s_mainStart.load(std::memory_order_acquire);
    uintptr_t mainEnd = s_mainEnd.load(std::memory_order_acquire);

    if (!anogsStart || !mainStart) {
        std::lock_guard<std::mutex> lk(s_rangeMtx);
        auto cacheImg = [](const struct mach_header* mh, uintptr_t& outStart, uintptr_t& outEnd) {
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
                outStart = static_cast<uintptr_t>(static_cast<intptr_t>(minAddr) + slide);
                outEnd   = static_cast<uintptr_t>(static_cast<intptr_t>(maxAddr) + slide);
            }
        };
        uint32_t cnt = Mem::RawDyldImageCount();
        for (uint32_t i = 0; i < cnt; ++i) {
            const char* nm = Mem::RawDyldGetImageName(i);
            if (!nm) continue;
            if (!anogsStart && strstr(nm, "anogs") != nullptr) {
                cacheImg(Mem::RawDyldGetImageHeader(i), anogsStart, anogsEnd);
                s_anogsEnd.store(anogsEnd, std::memory_order_release);
                s_anogsStart.store(anogsStart, std::memory_order_release);
            } else if (!mainStart && strstr(nm, "ShadowTrackerExtra") != nullptr && !strstr(nm, ".dylib")) {
                cacheImg(Mem::RawDyldGetImageHeader(i), mainStart, mainEnd);
                s_mainEnd.store(mainEnd, std::memory_order_release);
                s_mainStart.store(mainStart, std::memory_order_release);
            }
        }
    }

    uintptr_t pc = reinterpret_cast<uintptr_t>(retAddr);
    if (anogsStart && pc >= anogsStart && pc < anogsEnd) return true;
    if (mainStart && pc >= mainStart && pc < mainEnd) return true;
    return false;
}

static bool IsOurOverlayClassName(const char* name) {
    if (!name) return false;
    return strstr(name, "UISceneOverlayHostView") != nullptr ||
           strstr(name, "CADisplayTouchObserver") != nullptr ||
           strstr(name, "SecureOverlayField") != nullptr ||
           strstr(name, "FloatingMenu") != nullptr;
}

static NSArray* FilterOverlayItems(NSArray* orig) {
    if (!orig || orig.count == 0) return orig;
    bool hasOurs = false;
    for (id obj in orig) {
        if (IsOurOverlayClassName(object_getClassName(obj))) {
            hasOurs = true;
            break;
        }
    }
    if (!hasOurs) return orig;
    NSMutableArray* filtered = [NSMutableArray arrayWithCapacity:orig.count];
    for (id obj in orig) {
        if (!IsOurOverlayClassName(object_getClassName(obj))) {
            [filtered addObject:obj];
        }
    }
    return filtered;
}

static NSArray* HookViewSubviews(id self, SEL _cmd) {
    using Fn = NSArray*(*)(id, SEL);
    NSArray* orig = g_orig_view_subviews ? reinterpret_cast<Fn>(g_orig_view_subviews)(self, _cmd) : nil;
    if (!IsCallerAnogs(__builtin_return_address(0))) return orig;
    NSArray* res = FilterOverlayItems(orig);
    HookLog::Record(HookLog::HookId::ObjCUI, res != orig, "UIView.sub",
                    (res != orig) ? "hid overlay view" : "pass");
    return res;
}

static NSArray* HookWindowSubviews(id self, SEL _cmd) {
    using Fn = NSArray*(*)(id, SEL);
    NSArray* orig = g_orig_window_subviews ? reinterpret_cast<Fn>(g_orig_window_subviews)(self, _cmd) : nil;
    if (!IsCallerAnogs(__builtin_return_address(0))) return orig;
    NSArray* res = FilterOverlayItems(orig);
    HookLog::Record(HookLog::HookId::ObjCUI, res != orig, "UIWin.sub",
                    (res != orig) ? "hid overlay view" : "pass");
    return res;
}

static NSArray* HookViewGestureRecognizers(id self, SEL _cmd) {
    using Fn = NSArray*(*)(id, SEL);
    NSArray* orig = g_orig_view_gestures ? reinterpret_cast<Fn>(g_orig_view_gestures)(self, _cmd) : nil;
    if (!IsCallerAnogs(__builtin_return_address(0))) return orig;
    NSArray* res = FilterOverlayItems(orig);
    HookLog::Record(HookLog::HookId::ObjCUI, res != orig, "UIView.gest",
                    (res != orig) ? "hid touch rec" : "pass");
    return res;
}

static NSArray* HookWindowGestureRecognizers(id self, SEL _cmd) {
    using Fn = NSArray*(*)(id, SEL);
    NSArray* orig = g_orig_window_gestures ? reinterpret_cast<Fn>(g_orig_window_gestures)(self, _cmd) : nil;
    if (!IsCallerAnogs(__builtin_return_address(0))) return orig;
    NSArray* res = FilterOverlayItems(orig);
    HookLog::Record(HookLog::HookId::ObjCUI, res != orig, "UIWin.gest",
                    (res != orig) ? "hid touch rec" : "pass");
    return res;
}

static void InstallObjCSpoofers() {
    if (Class devCls = objc_getClass("UIDevice")) {
        SafeSwizzleMethod(devCls, sel_registerName("identifierForVendor"), reinterpret_cast<IMP>(&HookIdentifierForVendor));
        SafeSwizzleMethod(devCls, sel_registerName("advertisingIdentifier"), reinterpret_cast<IMP>(&HookAdvertisingIdentifier));
        SafeSwizzleMethod(devCls, sel_registerName("systemVersion"), reinterpret_cast<IMP>(&HookSystemVersion));
    }
    if (Class idMgr = objc_getClass("ASIdentifierManager")) {
        SafeSwizzleMethod(idMgr, sel_registerName("advertisingIdentifier"), reinterpret_cast<IMP>(&HookAdvertisingIdentifier));
    }
    if (Class procCls = objc_getClass("NSProcessInfo")) {
        SafeSwizzleMethod(procCls, sel_registerName("operatingSystemVersionString"), reinterpret_cast<IMP>(&HookOSVersionString));
        SafeSwizzleMethod(procCls, sel_registerName("operatingSystemVersion"), reinterpret_cast<IMP>(&HookOSVersion));
    }
    Class viewCls = objc_getClass("UIView");
    Class winCls = objc_getClass("UIWindow");
    SEL svSel = sel_registerName("subviews");
    SEL grSel = sel_registerName("gestureRecognizers");
    Method viewSvM = viewCls ? class_getInstanceMethod(viewCls, svSel) : nullptr;
    Method viewGrM = viewCls ? class_getInstanceMethod(viewCls, grSel) : nullptr;

    if (viewSvM) {
        IMP orig = SafeSwizzleMethod(viewCls, svSel, reinterpret_cast<IMP>(&HookViewSubviews));
        if (orig && orig != reinterpret_cast<IMP>(&HookViewSubviews)) g_orig_view_subviews = orig;
    }
    if (viewGrM) {
        IMP orig = SafeSwizzleMethod(viewCls, grSel, reinterpret_cast<IMP>(&HookViewGestureRecognizers));
        if (orig && orig != reinterpret_cast<IMP>(&HookViewGestureRecognizers)) g_orig_view_gestures = orig;
    }
    if (winCls) {
        Method winSvM = class_getInstanceMethod(winCls, svSel);
        if (winSvM && winSvM != viewSvM) {
            IMP orig = SafeSwizzleMethod(winCls, svSel, reinterpret_cast<IMP>(&HookWindowSubviews));
            if (orig && orig != reinterpret_cast<IMP>(&HookWindowSubviews)) g_orig_window_subviews = orig;
        }
        Method winGrM = class_getInstanceMethod(winCls, grSel);
        if (winGrM && winGrM != viewGrM) {
            IMP orig = SafeSwizzleMethod(winCls, grSel, reinterpret_cast<IMP>(&HookWindowGestureRecognizers));
            if (orig && orig != reinterpret_cast<IMP>(&HookWindowGestureRecognizers)) g_orig_window_gestures = orig;
        }
    }
}

static void OnDyldImageAdd(const struct mach_header* mh, intptr_t slide) {
    Dl_info info{};
    if (dladdr(mh, &info) && info.dli_fname) {
        if (strstr(info.dli_fname, "CustomCheat") || strstr(info.dli_fname, "CoreAudioKitSupport")) return;
        const bool isAnogs = (strstr(info.dli_fname, "anogs") != nullptr);
        const bool isAppImg = isAnogs || (strstr(info.dli_fname, ".app/") != nullptr) ||
                              (strstr(info.dli_fname, "ShadowTrackerExtra") != nullptr);
        if (!isAppImg) return;
        PatchHiddenImageLoadCommands();
        if (isAnogs) {
            uintptr_t base = reinterpret_cast<uintptr_t>(mh);
            bool zoloOk = false;
            if (!g_skipAnogsSlots) {
                zoloOk = ActivateZoloHookData(base);
                PatchAnogsWritableDataTables(base);
            }
            if (!g_skipRebinds) InstallZoloCHooks(base);
            HookLog::RecordFmt(HookLog::HookId::Init, true, "anogs_add", "zolo=%d base=0x%llx",
                               zoloOk ? 1 : 0, static_cast<unsigned long long>(base));
        } else if (strstr(info.dli_fname, "ShadowTrackerExtra") && !strstr(info.dli_fname, ".dylib")) {
            HookLog::Record(HookLog::HookId::Init, true, "ST_add", "rebound shared C hooks");
        }
        if (!g_skipRebinds) RebindHooksInImage(mh, slide, isAnogs);
        if (strstr(info.dli_fname, "ShadowTrackerExtra") && !strstr(info.dli_fname, ".dylib")) {
            if (Blink::IsActive()) {
                Blink::RebindInImage(mh, slide);
            }
            if (Config::Get().backtrack.enabled && Config::Get().backtrack.style == 1) {
                Backtrack::RebindInImage(mh, slide);
            }
        }
    }
}

void InitOnLoad() {
    static std::once_flag once;
    std::call_once(once, []() {
        g_antibanOff     = HasBundleMarker("antiban_off");
        g_skipAnogsSlots = HasBundleMarker("antiban_no_slots");
        g_skipRebinds    = HasBundleMarker("antiban_no_rebind");
        g_skipObjc       = HasBundleMarker("antiban_no_objc");
        if (g_antibanOff) {
            HookLog::Record(HookLog::HookId::Init, false, "InitOnLoad", "antiban_off marker");
            return;
        }
        if (!g_skipRebinds) {
            RegisterAnoSDKIoctlOldHook(reinterpret_cast<void*>(&HookAnoSDKIoctl), &g_orig_ioctl_got);
        }
        if (!g_skipAnogsSlots) ApplySafeAnogsPatches();
        else if (!g_skipRebinds) InstallZoloCHooks(0);
        PatchHiddenImageLoadCommands();
        _dyld_register_func_for_add_image(&OnDyldImageAdd);
        if (!g_skipObjc) InstallObjCSpoofers();
        HookLog::RecordFmt(HookLog::HookId::Init, true, "InitOnLoad", "slots=%d rebind=%d objc=%d",
                           g_skipAnogsSlots ? 0 : 1, g_skipRebinds ? 0 : 1, g_skipObjc ? 0 : 1);
    });
}

static bool IsComponentClassMatch(uintptr_t comp, const char* expectedSubstr) {
    if (!Mem::IsValidPtr(comp)) return false;
    uintptr_t cls = Mem::Read<uintptr_t>(comp + Offsets::UObject_ClassPrivate);
    if (!Mem::IsValidPtr(cls)) return false;

    static std::unordered_map<uintptr_t, std::string> s_clsCache;
    auto it = s_clsCache.find(cls);
    if (it == s_clsCache.end()) {
        std::string name = UE4Names::GetObjectName(cls);
        if (s_clsCache.size() > 2048) s_clsCache.clear();
        it = s_clsCache.emplace(cls, std::move(name)).first;
    }
    return it->second.find(expectedSubstr) != std::string::npos;
}

static void CleanShootWeaponAntiCheat(uintptr_t wpn) {
    if (!IsComponentClassMatch(wpn, "STExtraShootWeapon")) return;

    uintptr_t bulletUpload = Mem::Read<uintptr_t>(wpn + 0xFA0);
    if (IsComponentClassMatch(bulletUpload, "BulletHitInfoUploadComponent")) {
        if (Mem::Read<uint8_t>(bulletUpload + 0x1E8) != 1) {
            Mem::Write<uint8_t>(bulletUpload + 0x1E8, 1);
            HookLog::Record(HookLog::HookId::Ue4Zero, true, "BulletUp", "+0x1E8=1");
        }
        if (Mem::Read<uint32_t>(bulletUpload + 0x1E4) != 0x1000000u) {
            Mem::Write<uint32_t>(bulletUpload + 0x1E4, 0x1000000u);
            HookLog::Record(HookLog::HookId::Ue4Zero, true, "BulletUp", "+0x1E4=0x1000000");
        }
    }

    uintptr_t wpnAc = Mem::Read<uintptr_t>(wpn + 0xCC0);
    if (IsComponentClassMatch(wpnAc, "WeaponAntiCheatComp")) {
        if (Mem::Read<uint8_t>(wpnAc + 0x284) != 0) {
            Mem::Write<uint8_t>(wpnAc + 0x284, 0);
            HookLog::Record(HookLog::HookId::Ue4Zero, true, "WpnAC", "+0x284=0");
        }
        if (Mem::Read<uint8_t>(wpnAc + 0x294) != 0) {
            Mem::Write<uint8_t>(wpnAc + 0x294, 0);
            HookLog::Record(HookLog::HookId::Ue4Zero, true, "WpnAC", "+0x294=0");
        }
    }
}

// UPlayerAntiCheatManager (local PC + 0x2528) holds the per-match anti-cheat
// detail counters the server reviews after a report. Each counter is an
// embedded AAC counter object (vtable at +0x00, AAC id at +0x08, value at
// +0x10: base initialiser 0x1038259b0 zeroes [obj+0x10] and the value getter
// at 0x10381ff1c is `ldr w0,[x0,#0x10]; ret`). The offsets below are the
// manager-relative offsets of those objects, taken from the class property
// descriptors (0x109217f10..0x10921c800). The object header must not be
// touched - only the value at obj+0x10 is cleared.
static const uint32_t kAntiCheatDetailFields[] = {
    0x0230, // VsNoHitDetail
    0x0258, // VsMuzzleRangeCircle
    0x0280, // VsMuzzleRangeUp
    0x02A8, // VsHitBoneNameNone
    0x02D0, // VsHitBoneHitMissMatch
    0x02F8, // VsBulletID
    0x0320, // VsVehicleTimeStampError
    0x0348, // VsWatchTimeStampError
    0x0390, // VsBoneInfo
    0x03B8, // VsJumpMaxHeight
    0x03E0, // VsJumpMaxHeight15
    0x0408, // VsJumpMaxHeight2
    0x0430, // VsShootRpgShootTimeVerify
    0x0458, // VsShootLockShootTimeVerify
    0x0480, // VsShootRpgHitNewVerify
    0x04A8, // VsShootTimeConDelta
    0x04D0, // VsServerNoOldShoot
    0x04F8, // VsClientNotConnectShoot
    0x0520, // VsShootRpgShootIntervalVerify
    0x0560, // VsImpactPointAndBulletDisBig
    0x0588, // VsShootVerifyInvalid
    0x05B8, // VsImpactActorPosWithNoHisPos
    0x05E0, // FarJump
    0x0608, // VsShootAngleInVaild
    0x0630, // VsMuzzleAndTailPosInVaild
    0x0658, // VsMuzzleAndImpactPassWall
    0x0680, // VsMuzzleAndTailPassWall
    0x06A8, // VsImpactActorPosOffsetBig
    0x06D0, // VsImpactPointChangeSmall
    0x06F8, // VsImpactBulletPosOffsetBig
    0x0720, // VsTotalImactCharacterNum
    0x0860, // DSSpeedOver10FailedCnt
    0x0888, // DSSpeedOver15FailedCnt
    0x08B0, // DSSpeedOver20FailedCnt
    0x1AE8, // LargeRotateLockShooting
    0x1B10, // SmallRotateLockShooting
    0x1B38, // OneClipShootCount
    0x1B60, // ClientWeaponFastReload
    0x1B88, // WalkSpeedFailedCnt
    0x1DE0, // DSCheckClientTimeMoveDistance2D
    0x1F40, // ReplayMaxSingleShotDamage
    0x1F68, // UndergroundCount
    0x20F8, // DistanceToGroundAnomaly
    0x2120, // SingleShotDamageAnomaly
    0x2148, // DSSpeedOver10BurstCount
    0x21C8, // BandaCount
    0x21F0, // ParachuteSpeedBurst
    0x2270, // ClientTimestampBurst
    0x27A8, // VerifySwitchCameraRotation
    0x27D0, // VerifySwitchPeekShootThroughWall
    0x27F8, // VerifySwitchCameraLocation
    0x2820, // VerifySwitchAutoAimByLockView
    0x2848, // VerifySwitchControlRotation
    0x2870, // VerifySwitchRecoilFaildCount
    0x2898, // VerifySwitchMarcoPolo
    0x28C0, // VerifySwitchMarcoPolo2
    0x28E8, // VerifySwitchMarcoPolo3
    0x2910, // VerifySwitchMeshScaleDiff
    0x2938, // VerifySwitchOfflineMove
    0x2960, // VerifySwitchFastAimShootHit
    0x2988, // VerifySwitchNoRecoilOnWeaponShoot
    0x29B0, // VerifySwitchLessRecoilOnWeaponShoot
    0x29D8, // VerifySwitchNoRecoilOnKickBack
    0x2A00, // VerifySwitchLessRecoilOnKickBack
    0x2A28, // VerifySwitchDivingBoost
    0x2A50, // VerifySwitchRecoilCurveFailed
    0x2A78, // PlayerQuickProne
    0x2E00, // VsTeammateRescue
    0x2E28, // VsTeammateRescueVictim
    0x2E50, // VsTeammateRecall
    0x2E78, // VsTeammateRecallVictim
    0x2EA0, // VsAutoClicker
    0x2ED8, // VsAbnormalShootingRotation
};

static void ScrubAntiCheatDetailData(uintptr_t pc) {
    uintptr_t mgr = Mem::Read<uintptr_t>(pc + Offsets::PC_AntiCheatManager);
    if (!IsComponentClassMatch(mgr, "PlayerAntiCheatManager")) return;
    int cleared = 0;
    for (uint32_t off : kAntiCheatDetailFields) {
        uintptr_t obj = mgr + off;
        uintptr_t vt = Mem::Read<uintptr_t>(obj);
        if (vt < 0x100000000ULL || vt >= 0x8000000000ULL) continue;
        if (Mem::Read<uint32_t>(obj + 0x10) != 0) {
            Mem::Write<uint32_t>(obj + 0x10, 0);
            ++cleared;
        }
    }
    if (cleared > 0) {
        HookLog::RecordFmt(HookLog::HookId::Ue4Detail, true, "AAC_scrub", "zeroed %d counter(s)", cleared);
    }
}

void ZeroUE4AntiCheat(uintptr_t localPawn) {
    if (!Mem::IsValidPtr(localPawn)) return;
    if ((Mem::Read<uint8_t>(localPawn + Offsets::Char_bDead) & 1u) != 0 ||
        Mem::Read<float>(localPawn + Offsets::Char_Health) <= 0.0f) {
        return;
    }

    // 1. MoveAntiCheatComponent (+0x1870): clear violation flag bit 0
    uintptr_t moveAc = Mem::Read<uintptr_t>(localPawn + 0x1870);
    if (IsComponentClassMatch(moveAc, "MoveAntiCheatComponent")) {
        uint8_t fl = Mem::Read<uint8_t>(moveAc + 0x178);
        if (fl & 1u) {
            Mem::Write<uint8_t>(moveAc + 0x178, static_cast<uint8_t>(fl & ~1u));
            HookLog::Record(HookLog::HookId::Ue4Zero, true, "MoveAC", "cleared flag bit 0");
        }
    }

    // 2. LagCompensationComponentBase (+0x1878): clear lag/rewind discrepancy counters (matches PxExtObjc 0x27367d8)
    uintptr_t lagComp = Mem::Read<uintptr_t>(localPawn + 0x1878);
    if (IsComponentClassMatch(lagComp, "LagCompensationComponentBase")) {
        bool clearedLag = false;
        if (Mem::Read<uint16_t>(lagComp + 0x178) != 0) { Mem::Write<uint16_t>(lagComp + 0x178, 0); clearedLag = true; }
        if (Mem::Read<uint8_t>(lagComp + 0x17A) != 0)  { Mem::Write<uint8_t>(lagComp + 0x17A, 0); clearedLag = true; }
        if (Mem::Read<uint8_t>(lagComp + 0x194) != 0)  { Mem::Write<uint8_t>(lagComp + 0x194, 0); clearedLag = true; }
        if (Mem::Read<uint64_t>(lagComp + 0x184) != 0) { Mem::Write<uint64_t>(lagComp + 0x184, 0); clearedLag = true; }
        if (Mem::Read<uint64_t>(lagComp + 0x18C) != 0) { Mem::Write<uint64_t>(lagComp + 0x18C, 0); clearedLag = true; }
        if (clearedLag) {
            HookLog::Record(HookLog::HookId::Ue4Zero, true, "LagComp", "zeroed discrepancy");
        }
    }

    // 3. WeaponManagerComponent -> CurrentWeapon + all equipped weapon slots
    uintptr_t wpnMgr = Mem::Read<uintptr_t>(localPawn + Offsets::Char_WeaponMgr);
    if (!IsComponentClassMatch(wpnMgr, "WeaponManagerComponent")) return;

    uintptr_t currWpn = Mem::Read<uintptr_t>(wpnMgr + Offsets::WeaponMgr_CurrWeapon);
    CleanShootWeaponAntiCheat(currWpn);
}

// UE4 ProcessEvent vtable hooks removed (matches PxExtObjc)

void TickUE4AntiCheat(uintptr_t /*world*/, uintptr_t localPC, uintptr_t localPawn) {
    if (uintptr_t stockAnogs = g_stockAnogsBase.load(std::memory_order_acquire)) {
        ScrubStockAnogsSvcSwitches(stockAnogs);
    }
    const auto& ab = Config::Get().antiban;
    const bool guardOn = ab.blockSafeReports || ab.blockFlowRecords || ab.blockRiskyReports;
    if (guardOn) {
        if (localPC) {
            UE4Names::EnsureObjectProcessEventGuarded(localPC);
            uintptr_t mgr = Mem::Read<uintptr_t>(localPC + Offsets::PC_AntiCheatManager);
            if (mgr) UE4Names::EnsureObjectProcessEventGuarded(mgr);
        }
        if (localPawn) {
            UE4Names::EnsureObjectProcessEventGuarded(localPawn);
        }
    }
    if (localPawn) {
        ZeroUE4AntiCheat(localPawn);
    }
    if (Mem::IsValidPtr(localPC) && ab.scrubDetailCounters) {
        ScrubAntiCheatDetailData(localPC);
    }
}

} // namespace Antiban
