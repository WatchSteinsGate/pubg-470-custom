#pragma once
#include <cstdint>
#include <cstring>
#include <mach/mach.h>
#include <mach-o/dyld.h>

namespace Mem {

uint32_t RawDyldImageCount() noexcept;
const char* RawDyldGetImageName(uint32_t idx) noexcept;
const struct mach_header* RawDyldGetImageHeader(uint32_t idx) noexcept;
intptr_t RawDyldGetImageSlide(uint32_t idx) noexcept;

inline bool IsValidPtr(uintptr_t ptr) {
    return ptr >= 0x100000000ULL && ptr < 0x8000000000ULL;
}

namespace detail {
    // Per-frame direct-mapped 16KB readable-page cache (invalidated every frame via BeginFrame).
    // Cuts redundant mach vm_read_overwrite kernel traps without changing any read semantics.
    constexpr size_t kPageCacheSize = 256;
    inline uintptr_t g_validPages[kPageCacheSize] = {};
    inline uint32_t  g_pageGen[kPageCacheSize] = {};
    inline uint32_t  g_curGen = 1;
}

inline void BeginFrame() {
    if (++detail::g_curGen == 0) {
        std::memset(detail::g_pageGen, 0, sizeof(detail::g_pageGen));
        detail::g_curGen = 1;
    }
}

inline bool SafeRead(uintptr_t addr, void* out, size_t size) {
    if (!IsValidPtr(addr) || !out || size == 0) return false;
    uintptr_t p0 = addr & ~0x3FFFULL;
    uintptr_t p1 = (addr + size - 1) & ~0x3FFFULL;
    if (p0 == p1) {
        size_t slot = (p0 >> 14) & (detail::kPageCacheSize - 1);
        if (detail::g_pageGen[slot] == detail::g_curGen && detail::g_validPages[slot] == p0) {
            std::memcpy(out, reinterpret_cast<const void*>(addr), size);
            return true;
        }
        vm_size_t bytesRead = 0;
        kern_return_t kr = vm_read_overwrite(
            mach_task_self(),
            static_cast<vm_address_t>(addr),
            static_cast<vm_size_t>(size),
            reinterpret_cast<vm_address_t>(out),
            &bytesRead
        );
        if (kr == KERN_SUCCESS && bytesRead == size) {
            detail::g_validPages[slot] = p0;
            detail::g_pageGen[slot] = detail::g_curGen;
            return true;
        }
        return false;
    }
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

inline uintptr_t GetImageBase(const char* imageName, bool excludeDylib = false) {
    uint32_t count = RawDyldImageCount();
    for (uint32_t i = 0; i < count; ++i) {
        const char* name = RawDyldGetImageName(i);
        if (!name || !strstr(name, imageName)) continue;
        if (excludeDylib && strstr(name, ".dylib")) continue;
        return reinterpret_cast<uintptr_t>(RawDyldGetImageHeader(i));
    }
    return 0;
}

} // namespace Mem
