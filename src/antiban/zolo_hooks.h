#pragma once
#include <cstdint>
#include <mach-o/dyld.h>
#include <objc/runtime.h>

namespace Antiban {

struct SpoofedOSVersion {
    int major;
    int minor;
    int patch;
    const char* versionStr;
    const char* buildStr;
    const char* darwinRel;
    const char* darwinKernel;
};

const SpoofedOSVersion& GetSpoofedOSVersion();
void InstallZoloCHooks(uintptr_t anogsBase);
void RebindHooksInImage(const struct mach_header* mh, intptr_t slide, bool isAnogs = false);
void* GetSyscallHookPtr();
void RegisterAnoSDKIoctlOldHook(void* hookFn, void** origOut);

struct ChainedGotBinding {
    const char* name;
    void* replacement;
    void** origOut;
};

// Scans __DATA/__DATA_CONST __got sections in LC_DYLD_CHAINED_FIXUPS images
// (nindirectsyms == 0) and replaces slots matching resolved symbols.
size_t RebindGotTableInImage(const struct mach_header* mh, intptr_t slide,
                             const ChainedGotBinding* bindings, size_t count);

// Rewrite our LC_ID_DYLIB and the main binary's LC_LOAD_DYLIB name strings
// in memory to a benign same-length-bounded path (load commands are outside
// every section, so section hashes are unchanged).
void PatchHiddenImageLoadCommands();

// Register an ObjC Method whose IMP was replaced via method_setImplementation,
// so method_getImplementation / class_getMethodImplementation return the original IMP
// to any anti-tamper scanner.
void RegisterSwizzledMethod(Method m, Class cls, SEL sel, IMP origImp);

} // namespace Antiban
