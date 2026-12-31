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
void RebindHooksInImage(const struct mach_header* mh, intptr_t slide);
void RebindShadowAnoSdkInImage(const struct mach_header* mh, intptr_t slide);

// Register an ObjC Method whose IMP was replaced via method_setImplementation,
// so method_getImplementation / class_getMethodImplementation return the original IMP
// to any anti-tamper scanner.
void RegisterSwizzledMethod(Method m, Class cls, SEL sel, IMP origImp);

} // namespace Antiban
