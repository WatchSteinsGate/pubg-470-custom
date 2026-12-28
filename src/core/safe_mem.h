#pragma once
#include <cstdint>
#include <cstring>
#include <mach/mach.h>
#include <mach-o/dyld.h>

namespace Mem {

inline bool IsValidPtr(uintptr_t ptr) {
    return ptr >= 0x100000000ULL && ptr < 0x8000000000ULL;
}

inline bool SafeRead(uintptr_t addr, void* out, size_t size) {
    if (!IsValidPtr(addr) || !out || size == 0) return false;
    vm_size_t bytesRead = 0;
    kern_return_t kr = vm_read_overwrite(
        mach_task_self(),
        static_cast<vm_address_t>(addr),
        static_cast<vm_size_t>(size),
        reinterpret_cast<vm_address_t>(out),
        &bytesRead
    );
    return kr == KERN_SUCCESS && bytesRead == size;
}

template <typename T>
inline T Read(uintptr_t addr) {
    T val{};
    SafeRead(addr, &val, sizeof(T));
    return val;
}

template <typename T>
inline bool Write(uintptr_t addr, const T& val) {
    if (!IsValidPtr(addr)) return false;
    // Verify page is readable first (matches PxExtObjc IsReadablePtr) before direct store
    uint8_t probe[sizeof(T)]{};
    if (SafeRead(addr, probe, sizeof(T))) {
        std::memcpy(reinterpret_cast<void*>(addr), &val, sizeof(T));
        return true;
    }
    kern_return_t kr = vm_write(
        mach_task_self(),
        static_cast<vm_address_t>(addr),
        reinterpret_cast<vm_offset_t>(&val),
        static_cast<mach_msg_type_number_t>(sizeof(T))
    );
    return kr == KERN_SUCCESS;
}

inline uintptr_t GetImageBase(const char* imageName) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const char* name = _dyld_get_image_name(i);
        if (name && strstr(name, imageName)) {
            return reinterpret_cast<uintptr_t>(_dyld_get_image_header(i));
        }
    }
    return 0;
}

} // namespace Mem
