#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include "antiban.h"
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
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <unistd.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <unordered_map>
#include <string>

namespace Antiban {

// ============================================================================
// Zolo 112 anogs.__HOOK_DATA slot handlers
// ============================================================================
static uint64_t g_orig_ioctl = 0;
static uint64_t g_orig_chk_a = 0;
static uint64_t g_orig_chk_b = 0;
static uint64_t g_orig_feat_enabled = 0;

static uint64_t StubRetZero() { return 0; }
static uint32_t StubRetOne()  { return 1; }
static void     StubRetVoid() {}
static const char* StubRetTag() { return "ETLKTHSMRZ"; }

// Selective filter for anogs IsFeatureEnabled(mgr, name, def1, def2) @ 0xAEA24 (slot 37):
// In anogs.__HOOK_TEXT, 0x2D8D74 is a bare `ret` (no `mov w0, #0`), so w0 retains the
// non-zero config-manager pointer and `cbz w0, skip_scanner` NEVER skips!
// Return 0 for security/scanner/telemetry feature flags while forwarding network/QoS flags.
static uint32_t HookAnogsFeatureEnabled(uintptr_t mgr, const char* name, uint32_t def1, uint32_t def2) {
    if (name && Mem::IsValidPtr(reinterpret_cast<uintptr_t>(name))) {
        static const char* const kDisabledSecurityFeatures[] = {
            "black_module_macho",
            "bmc",
            "ts2_mod",
            "ts2_iih",
            "sc_protect",
            "screenshot",
            "enable_ios_aac",
            "tcj_protect",
            "pub_tcj",
            "mrpcs_lib",
            "shell_report",
            "tdm_report",
            "tdm_dev_info",
            "time_sc",
            "sc_idle",
            "sc_dlp",
            "amci2",
            "afci2",
            "ac_dc",
        };
        for (const char* f : kDisabledSecurityFeatures) {
            if (strcmp(name, f) == 0) {
                return 0;
            }
        }
    }
    if (g_orig_feat_enabled) {
        using Fn = uint32_t(*)(uintptr_t, const char*, uint32_t, uint32_t);
        return reinterpret_cast<Fn>(g_orig_feat_enabled)(mgr, name, def1, def2);
    }
    return 0;
}

static uintptr_t FindMainImageBase() {
    return Mem::GetImageBase("ShadowTrackerExtra", true);
}

static uint64_t HookCheckImgA(uintptr_t arg0) {
    uint64_t origRet = 0;
    if (g_orig_chk_a) {
        origRet = reinterpret_cast<uint64_t(*)(uintptr_t)>(g_orig_chk_a)(arg0);
    }
    uintptr_t mainBase = FindMainImageBase();
    if (mainBase && arg0 == mainBase) return 1;
    uintptr_t selfBase = Mem::GetImageBase("CoreAudioKitSupport");
    if (selfBase && arg0 == selfBase) return 1;
    return origRet;
}

static uint64_t HookCheckImgB(uintptr_t arg0) {
    uint64_t origRet = 0;
    if (g_orig_chk_b) {
        origRet = reinterpret_cast<uint64_t(*)(uintptr_t)>(g_orig_chk_b)(arg0);
    }
    uintptr_t mainBase = FindMainImageBase();
    if (mainBase && arg0 == mainBase) return 1;
    uintptr_t selfBase = Mem::GetImageBase("CoreAudioKitSupport");
    if (selfBase && arg0 == selfBase) return 1;
    return origRet;
}

static void ScrubStr(char* buf, size_t len, const char* needle) {
    if (!buf || !len || !needle) return;
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > len) return;
    for (size_t i = 0; i <= len - nlen; ++i) {
        if (memcmp(buf + i, needle, nlen) == 0) {
            memset(buf + i, ' ', nlen);
        }
    }
}

static uint64_t HookAnoSDKIoctl(uint32_t cmd, uint64_t a1, char* outBuf, size_t outLen, uint64_t a4) {
    if (!g_orig_ioctl) return 0;
    using Fn = uint64_t(*)(uint32_t, uint64_t, char*, size_t, uint64_t);
    uint64_t ret = reinterpret_cast<Fn>(g_orig_ioctl)(cmd, a1, outBuf, outLen, a4);

    if (cmd <= 0x3A) {
        constexpr uint64_t kZeroMask = 0x0400000001040000ULL;
        if ((kZeroMask >> cmd) & 1ULL) {
            ret = 0;
        }
    }
    if (Mem::IsValidPtr(reinterpret_cast<uintptr_t>(outBuf)) && outLen >= 4 && outLen <= 0x10000) {
        static const char* kScrub[] = {
            "CoreAudioKitSupport", "PxExtObjc", "CustomCheat", "substrate",
            "CydiaSubstrate", "MobileSubstrate", "libhooker", "ellekit",
            "substitute", "frida", "Dobby", "AnogsHooks", "Service15we",
            "Support7ha", "Utility8z53", "Utilityyrq",
            "jailbreak", "Cydia", "Sileo", "Zebra", "jbroot", "/var/jb"
        };
        for (const char* s : kScrub) {
            ScrubStr(outBuf, outLen, s);
        }
    }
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
        } else if (rva == 0xAEA24) {
            g_orig_feat_enabled = anogs + origTrampRva;
            handler = reinterpret_cast<uint64_t>(&HookAnogsFeatureEnabled);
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

static id HookScreenShotReturnNil(id /*self*/, SEL /*_cmd*/, id /*arg*/) {
    return nil;
}

static void* HookScreenShotReturnNullPtr(id /*self*/, SEL /*_cmd*/, id /*arg*/) {
    return nullptr;
}

static void HookScreenShotNoop(id /*self*/, SEL /*_cmd*/, id /*arg*/) {
    // Blind anogs report-time ScreenShot capture
}

static void SafeSwizzleMethod(Class cls, SEL sel, IMP newImp) {
    if (!cls || !sel || !newImp) return;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    IMP orig = method_setImplementation(m, newImp);
    if (orig && orig != newImp) {
        RegisterSwizzledMethod(m, cls, sel, orig);
    }
}

static void InstallAnogsScreenShotBlinder() {
    if (Class ssCls = objc_getClass("ScreenShot")) {
        SafeSwizzleMethod(ssCls, sel_registerName("takeScreenShotEx:"), reinterpret_cast<IMP>(&HookScreenShotNoop));
        SafeSwizzleMethod(ssCls, sel_registerName("screenshotOfView:"), reinterpret_cast<IMP>(&HookScreenShotReturnNil));
        SafeSwizzleMethod(ssCls, sel_registerName("getAppWindowsForScreen:"), reinterpret_cast<IMP>(&HookScreenShotReturnNil));
        SafeSwizzleMethod(ssCls, sel_registerName("getBufFromImage:"), reinterpret_cast<IMP>(&HookScreenShotReturnNullPtr));
    }
}

// Safely redirect anogs writable __DATA vtable / dispatch pointers at runtime
// (touches ONLY RW __DATA pages — zero __TEXT modification, zero CODESIGNING SIGKILL!)
static void PatchAnogsWritableDataTables(uintptr_t anogs) {
    if (!Mem::IsValidPtr(anogs)) return;
    // Neutralize direct RW __DATA function pointers for scanners/checks (zero __TEXT modification):
    //   0x2AF1E8 -> 0x83A70  (enable_ios_aac / UIApplication sendEvent: touch audit)
    //   0x2B0D20 -> 0xC1C30  (jailbroken_check)
    //   0x2BCB38 -> 0x880A4  (DoRiskFileTCJTask+4)
    struct DataSlotPatch {
        uintptr_t slotRva;
        uintptr_t expectedRva;
    };
    static const DataSlotPatch kDataPatches[] = {
        { 0x2AF1E8, 0x83A70 },
        { 0x2B0D20, 0xC1C30 },
        { 0x2BCB38, 0x880A4 },
    };
    for (const auto& p : kDataPatches) {
        uintptr_t slotAddr = anogs + p.slotRva;
        if (!Mem::IsValidPtr(slotAddr)) continue;
        vm_address_t page = slotAddr & ~(vm_page_size - 1);
        vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_WRITE);
        uint64_t cur = *reinterpret_cast<uint64_t*>(slotAddr);
        if (cur == (anogs + p.expectedRva) || cur == p.expectedRva) {
            *reinterpret_cast<uint64_t*>(slotAddr) = reinterpret_cast<uint64_t>(&StubRetZero);
        }
    }
    InstallAnogsScreenShotBlinder();
}

bool ApplySafeAnogsPatches() {
    uintptr_t anogs = Mem::GetImageBase("anogs");
    if (!anogs) return false;
    bool ok = ActivateZoloHookData(anogs);
    PatchAnogsWritableDataTables(anogs);
    InstallZoloCHooks(anogs);
    return ok;
}

// ============================================================================
// ObjC Spoofers (UIDevice / ASIdentifierManager / NSProcessInfo) & Cleaner
// ============================================================================
static id HookIdentifierForVendor(id /*self*/, SEL /*_cmd*/) {
    static NSUUID *cached = nil;
    static std::mutex mtx;
    std::lock_guard<std::mutex> lk(mtx);
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Preferences/.z_idfv"];
    if (!cached || ![[NSFileManager defaultManager] fileExistsAtPath:path]) {
        NSString *saved = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
        NSUUID *parsed = saved.length >= 32 ? [[NSUUID alloc] initWithUUIDString:[saved stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]] : nil;
        cached = parsed ?: [NSUUID UUID];
        [cached.UUIDString writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    return cached;
}

static id HookAdvertisingIdentifier(id /*self*/, SEL /*_cmd*/) {
    return nil;
}

static id HookSystemVersion(id /*self*/, SEL /*_cmd*/) {
    const auto& os = GetSpoofedOSVersion();
    return [NSString stringWithUTF8String:os.versionStr];
}

static id HookOSVersionString(id /*self*/, SEL /*_cmd*/) {
    const auto& os = GetSpoofedOSVersion();
    return [NSString stringWithFormat:@"Version %s (Build %s)", os.versionStr, os.buildStr];
}

static NSOperatingSystemVersion HookOSVersion(id /*self*/, SEL /*_cmd*/) {
    const auto& os = GetSpoofedOSVersion();
    return NSOperatingSystemVersion{ os.major, os.minor, os.patch };
}

static IMP g_orig_window_subviews = nullptr;
static IMP g_orig_view_gestures = nullptr;
static IMP g_orig_window_gestures = nullptr;

static bool IsCallerAnogs(const void* retAddr) {
    if (!retAddr) return false;
    static uintptr_t s_anogsStart = 0;
    static uintptr_t s_anogsEnd = 0;
    static uintptr_t s_mainStart = 0;
    static uintptr_t s_mainEnd = 0;
    static std::once_flag s_rangeOnce;
    std::call_once(s_rangeOnce, []() {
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
            if (!s_anogsStart && strstr(nm, "anogs") != nullptr) {
                cacheImg(Mem::RawDyldGetImageHeader(i), s_anogsStart, s_anogsEnd);
            } else if (!s_mainStart && strstr(nm, "ShadowTrackerExtra") != nullptr && !strstr(nm, ".dylib")) {
                cacheImg(Mem::RawDyldGetImageHeader(i), s_mainStart, s_mainEnd);
            }
        }
    });
    uintptr_t pc = reinterpret_cast<uintptr_t>(retAddr);
    if (s_anogsStart && pc >= s_anogsStart && pc < s_anogsEnd) return true;
    if (s_mainStart && pc >= s_mainStart && pc < s_mainEnd) return true;
    return false;
}

static bool IsOurOverlayClassName(const char* name) {
    if (!name) return false;
    return strstr(name, "UISceneOverlayHostView") != nullptr ||
           strstr(name, "CADisplayTouchObserver") != nullptr ||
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

static NSArray* HookWindowSubviews(id self, SEL _cmd) {
    using Fn = NSArray*(*)(id, SEL);
    NSArray* orig = g_orig_window_subviews ? reinterpret_cast<Fn>(g_orig_window_subviews)(self, _cmd) : nil;
    if (!IsCallerAnogs(__builtin_return_address(0))) return orig;
    return FilterOverlayItems(orig);
}

static NSArray* HookViewGestureRecognizers(id self, SEL _cmd) {
    using Fn = NSArray*(*)(id, SEL);
    NSArray* orig = g_orig_view_gestures ? reinterpret_cast<Fn>(g_orig_view_gestures)(self, _cmd) : nil;
    if (!IsCallerAnogs(__builtin_return_address(0))) return orig;
    return FilterOverlayItems(orig);
}

static NSArray* HookWindowGestureRecognizers(id self, SEL _cmd) {
    using Fn = NSArray*(*)(id, SEL);
    NSArray* orig = g_orig_window_gestures ? reinterpret_cast<Fn>(g_orig_window_gestures)(self, _cmd) : nil;
    if (!IsCallerAnogs(__builtin_return_address(0))) return orig;
    return FilterOverlayItems(orig);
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
    if (Class winCls = objc_getClass("UIWindow")) {
        SEL svSel = sel_registerName("subviews");
        if (Method m = class_getInstanceMethod(winCls, svSel)) {
            IMP orig = method_setImplementation(m, reinterpret_cast<IMP>(&HookWindowSubviews));
            if (orig && orig != reinterpret_cast<IMP>(&HookWindowSubviews)) {
                g_orig_window_subviews = orig;
                RegisterSwizzledMethod(m, winCls, svSel, orig);
            }
        }
        SEL grSel = sel_registerName("gestureRecognizers");
        if (Method m = class_getInstanceMethod(winCls, grSel)) {
            IMP orig = method_setImplementation(m, reinterpret_cast<IMP>(&HookWindowGestureRecognizers));
            if (orig && orig != reinterpret_cast<IMP>(&HookWindowGestureRecognizers)) {
                g_orig_window_gestures = orig;
                RegisterSwizzledMethod(m, winCls, grSel, orig);
            }
        }
    }
    if (Class viewCls = objc_getClass("UIView")) {
        SEL grSel = sel_registerName("gestureRecognizers");
        if (Method m = class_getInstanceMethod(viewCls, grSel)) {
            IMP orig = method_setImplementation(m, reinterpret_cast<IMP>(&HookViewGestureRecognizers));
            if (orig && orig != reinterpret_cast<IMP>(&HookViewGestureRecognizers)) {
                g_orig_view_gestures = orig;
                RegisterSwizzledMethod(m, viewCls, grSel, orig);
            }
        }
    }
}

static void StartDocumentsCleaner() {
    static dispatch_source_t timer = nullptr;
    if (timer) return;
    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
        dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0));
    if (!timer) return;
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC),
                              1 * NSEC_PER_SEC, 200 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{
        const char* home = getenv("HOME");
        if (!home) return;
        const char* targets[] = {
            "/Documents/unzipmrpcs.data",
            "/Documents/mrpcs_abort.dat",
            "/Documents/iedsafe",
            "/Documents/ios.crashsight",
            "/Documents/bmc.dat",
            "/Library/Caches/unzipmrpcs.data",
            "/Library/Caches/mrpcs_abort.dat",
            "/Library/Caches/ios.crashsight"
        };
        char path[512];
        for (const char* t : targets) {
            snprintf(path, sizeof(path), "%s%s", home, t);
            unlink(path);
        }
    });
    dispatch_resume(timer);
}

static void OnDyldImageAdd(const struct mach_header* mh, intptr_t slide) {
    Dl_info info{};
    if (dladdr(mh, &info) && info.dli_fname) {
        if (strstr(info.dli_fname, "CustomCheat") || strstr(info.dli_fname, "CoreAudioKitSupport")) return;
        const bool isAnogs = (strstr(info.dli_fname, "anogs") != nullptr);
        const bool isAppImg = isAnogs || (strstr(info.dli_fname, ".app/") != nullptr) ||
                              (strstr(info.dli_fname, "ShadowTrackerExtra") != nullptr);
        if (!isAppImg) return;
        if (isAnogs) {
            uintptr_t base = reinterpret_cast<uintptr_t>(mh);
            ActivateZoloHookData(base);
            PatchAnogsWritableDataTables(base);
            InstallZoloCHooks(base);
            RebindHooksInImage(mh, slide);
        } else if (strstr(info.dli_fname, "ShadowTrackerExtra") && !strstr(info.dli_fname, ".dylib")) {
            RebindHooksInImage(mh, slide);
            Blink::RebindInImage(mh, slide);
            if (Config::Get().backtrack.enabled && Config::Get().backtrack.style == 1) {
                Backtrack::RebindInImage(mh, slide);
            }
        }
    }
}

void InitOnLoad() {
    static std::once_flag once;
    std::call_once(once, []() {
        ApplySafeAnogsPatches();
        Blink::InitHooks();
        _dyld_register_func_for_add_image(&OnDyldImageAdd);
        InstallObjCSpoofers();
        StartDocumentsCleaner();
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
        }
        if (Mem::Read<uint32_t>(bulletUpload + 0x1E4) != 0x1000000u) {
            Mem::Write<uint32_t>(bulletUpload + 0x1E4, 0x1000000u);
        }
    }

    uintptr_t wpnAc = Mem::Read<uintptr_t>(wpn + 0xCC0);
    if (IsComponentClassMatch(wpnAc, "WeaponAntiCheatComp")) {
        if (Mem::Read<uint8_t>(wpnAc + 0x284) != 0) Mem::Write<uint8_t>(wpnAc + 0x284, 0);
        if (Mem::Read<uint8_t>(wpnAc + 0x294) != 0) Mem::Write<uint8_t>(wpnAc + 0x294, 0);
    }
}

void ZeroUE4AntiCheat(uintptr_t localPawn) {
    if (!Mem::IsValidPtr(localPawn)) return;

    // 1. MoveAntiCheatComponent (+0x1870): clear violation flag bit 0
    uintptr_t moveAc = Mem::Read<uintptr_t>(localPawn + 0x1870);
    if (IsComponentClassMatch(moveAc, "MoveAntiCheatComponent")) {
        uint8_t fl = Mem::Read<uint8_t>(moveAc + 0x178);
        if (fl & 1u) {
            Mem::Write<uint8_t>(moveAc + 0x178, static_cast<uint8_t>(fl & ~1u));
        }
    }

    // 2. LagCompensationComponentBase (+0x1878): clear lag/rewind discrepancy counters (matches PxExtObjc 0x27367d8)
    uintptr_t lagComp = Mem::Read<uintptr_t>(localPawn + 0x1878);
    if (IsComponentClassMatch(lagComp, "LagCompensationComponentBase")) {
        if (Mem::Read<uint16_t>(lagComp + 0x178) != 0) Mem::Write<uint16_t>(lagComp + 0x178, 0);
        if (Mem::Read<uint8_t>(lagComp + 0x17A) != 0)  Mem::Write<uint8_t>(lagComp + 0x17A, 0);
        if (Mem::Read<uint8_t>(lagComp + 0x194) != 0)  Mem::Write<uint8_t>(lagComp + 0x194, 0);
        if (Mem::Read<uint64_t>(lagComp + 0x184) != 0) Mem::Write<uint64_t>(lagComp + 0x184, 0);
        if (Mem::Read<uint64_t>(lagComp + 0x18C) != 0) Mem::Write<uint64_t>(lagComp + 0x18C, 0);
    }

    // 3. WeaponManagerComponent -> CurrentWeapon + all equipped weapon slots
    uintptr_t wpnMgr = Mem::Read<uintptr_t>(localPawn + Offsets::Char_WeaponMgr);
    if (!IsComponentClassMatch(wpnMgr, "WeaponManagerComponent")) return;

    uintptr_t currWpn = Mem::Read<uintptr_t>(wpnMgr + Offsets::WeaponMgr_CurrWeapon);
    CleanShootWeaponAntiCheat(currWpn);

    // Clear WeaponAntiCheatComp & BulletHitInfoUploadComponent on secondary/holstered weapons (+0x4D8/+0x4E8/+0x5E8)
    // Check common weapon slot pointers directly without scanning arbitrary offsets.
    uintptr_t wpnSlots[4] = {
        Mem::Read<uintptr_t>(wpnMgr + 0x5E8),
        Mem::Read<uintptr_t>(wpnMgr + 0x5F0),
        Mem::Read<uintptr_t>(wpnMgr + 0x5F8),
        Mem::Read<uintptr_t>(wpnMgr + 0x600),
    };
    for (uintptr_t wpn : wpnSlots) {
        if (wpn && wpn != currWpn) {
            CleanShootWeaponAntiCheat(wpn);
        }
    }
}

// UE4 ProcessEvent vtable hooks removed (matches PxExtObjc)

void TickUE4AntiCheat(uintptr_t /*world*/, uintptr_t /*localPC*/, uintptr_t localPawn) {
    if (localPawn) {
        ZeroUE4AntiCheat(localPawn);
    }
}

} // namespace Antiban
