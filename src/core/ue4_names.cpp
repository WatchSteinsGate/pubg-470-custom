#include "ue4_names.h"
#include "ue4_world.h"
#include "safe_mem.h"
#include "../../offsets.h"

namespace UE4Names {

static uintptr_t g_gnames = 0;

uintptr_t GetGNamesArray() {
    if (Mem::IsValidPtr(g_gnames)) return g_gnames;
    uintptr_t base = UE4::GetGameBase();
    if (!base) return 0;

    using GetGNamesFn = uintptr_t(*)();
    auto fn = reinterpret_cast<GetGNamesFn>(base + Offsets::GetGNames);
    uintptr_t arr = fn();
    if (Mem::IsValidPtr(arr)) {
        g_gnames = arr;
    }
    return g_gnames;
}

std::string GetNameById(int32_t id) {
    if (id < 0) return "";
    uintptr_t gnames = GetGNamesArray();
    if (!Mem::IsValidPtr(gnames)) return "";

    int32_t chunkIdx = id >> 14;         // id / 0x4000
    int32_t withinChunk = id & 0x3FFF;   // id % 0x4000
    uintptr_t chunk = Mem::Read<uintptr_t>(gnames + static_cast<uintptr_t>(chunkIdx) * 8);
    if (!Mem::IsValidPtr(chunk)) return "";

    uintptr_t entry = Mem::Read<uintptr_t>(chunk + static_cast<uintptr_t>(withinChunk) * 8);
    if (!Mem::IsValidPtr(entry)) return "";

    char buf[128]{};
    if (!Mem::SafeRead(entry + 0xC, buf, sizeof(buf) - 1)) return "";
    buf[sizeof(buf) - 1] = '\0';
    return std::string(buf);
}

std::string GetObjectName(uintptr_t obj) {
    if (!Mem::IsValidPtr(obj)) return "";
    int32_t id = Mem::Read<int32_t>(obj + 0x18);
    return GetNameById(id);
}

std::string GetObjectFullName(uintptr_t obj) {
    if (!Mem::IsValidPtr(obj)) return "";
    uintptr_t cls = Mem::Read<uintptr_t>(obj + 0x10);
    if (!Mem::IsValidPtr(cls)) return "";

    std::string temp;
    uintptr_t outer = Mem::Read<uintptr_t>(obj + 0x20);
    int depth = 0;
    while (Mem::IsValidPtr(outer) && depth++ < 8) {
        std::string n = GetObjectName(outer);
        if (!n.empty()) {
            temp = n + "." + temp;
        }
        outer = Mem::Read<uintptr_t>(outer + 0x20);
    }
    std::string clsName = GetObjectName(cls);
    std::string objName = GetObjectName(obj);
    return clsName + " " + temp + objName;
}

uintptr_t FindObject(const char* fullName) {
    if (!fullName) return 0;
    uintptr_t base = UE4::GetGameBase();
    if (!base) return 0;
    uintptr_t objArrayPtr = Mem::Read<uintptr_t>(base + Offsets::GUObjectArray);
    if (!Mem::IsValidPtr(objArrayPtr)) return 0;

    uintptr_t objects = Mem::Read<uintptr_t>(objArrayPtr + 0x10);
    int32_t count = Mem::Read<int32_t>(objArrayPtr + 0x1C);
    if (!Mem::IsValidPtr(objects) || count <= 0 || count > 2000000) return 0;

    for (int32_t i = 0; i < count; ++i) {
        uintptr_t obj = Mem::Read<uintptr_t>(objects + static_cast<uintptr_t>(i) * 0x18);
        if (!Mem::IsValidPtr(obj)) continue;
        if (GetObjectFullName(obj) == fullName) {
            return obj;
        }
    }
    return 0;
}

void ProcessEvent(uintptr_t obj, uintptr_t func, void* params) {
    if (!Mem::IsValidPtr(obj) || !Mem::IsValidPtr(func)) return;
    uintptr_t vtable = Mem::Read<uintptr_t>(obj);
    if (!Mem::IsValidPtr(vtable)) return;
    uintptr_t fnPtr = Mem::Read<uintptr_t>(vtable + Offsets::UObject_ProcessEvent_VIdx * sizeof(uintptr_t));
    if (!Mem::IsValidPtr(fnPtr)) return;

    using ProcessEventFn = void(*)(uintptr_t, uintptr_t, void*);
    reinterpret_cast<ProcessEventFn>(fnPtr)(obj, func, params);
}

} // namespace UE4Names
