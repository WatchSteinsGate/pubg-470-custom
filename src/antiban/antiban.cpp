#include "antiban.h"
#include "../../offsets.h"
#include "../core/safe_mem.h"
#include <mach/mach.h>

namespace Antiban {

static bool PatchRetZero(uintptr_t addr) {
    if (!Mem::IsValidPtr(addr)) return false;
    // ARM64: mov w0, #0; ret
    static const uint32_t insns[2] = { 0x52800000u, 0xD65F03C0u };
    vm_address_t page = addr & ~0xFFFULL;
    kern_return_t kr = vm_protect(
        mach_task_self(), page, 0x1000, FALSE,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY
    );
    if (kr != KERN_SUCCESS) return false;
    kr = vm_write(
        mach_task_self(),
        static_cast<vm_address_t>(addr),
        reinterpret_cast<vm_offset_t>(insns),
        sizeof(insns)
    );
    vm_protect(mach_task_self(), page, 0x1000, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
    return kr == KERN_SUCCESS;
}

bool ApplySafeAnogsPatches() {
    uintptr_t anogs = Mem::GetImageBase("anogs");
    if (!anogs) return false;

    const uintptr_t targets[] = {
        Offsets::Anogs::black_module_macho,
        Offsets::Anogs::bmc,
        Offsets::Anogs::scan_engine_objvm,
        Offsets::Anogs::crack_scaner_objvm,
        Offsets::Anogs::jailbroken_check,
        Offsets::Anogs::sysctl_P_TRACED,
        Offsets::Anogs::debugger_report,
        Offsets::Anogs::shell_report,
        Offsets::Anogs::DoRiskFileTCJTask,
        Offsets::Anogs::sc_protect,
        Offsets::Anogs::ts2_mod,
        Offsets::Anogs::ts2_iih,
        Offsets::Anogs::enable_ios_aac,
        Offsets::Anogs::dyld_enum_180f54,
    };

    bool allOk = true;
    for (uintptr_t rva : targets) {
        if (!PatchRetZero(anogs + rva)) {
            allOk = false;
        }
    }
    return allOk;
}

} // namespace Antiban
