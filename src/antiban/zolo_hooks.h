#pragma once
#include <cstdint>
#include <mach-o/dyld.h>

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

} // namespace Antiban
