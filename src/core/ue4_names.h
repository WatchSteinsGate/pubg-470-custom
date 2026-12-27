#pragma once
#include <cstdint>
#include <string>

namespace UE4Names {

// Resolves TNameEntryArray* via ShadowTrackerExtra's GetGNames()
uintptr_t GetGNamesArray();

// Reads FName string from TNameEntryArray (chunk = id / 0x4000, idx = id % 0x4000, string at entry + 0xC)
std::string GetNameById(int32_t id);

// Reads UObject::NamePrivate (+0x18) as std::string
std::string GetObjectName(uintptr_t obj);

// Reads full UE4 object path (e.g., "Function ShadowTrackerExtra.STExtraPlayerCharacter.GetBonePos")
std::string GetObjectFullName(uintptr_t obj);

// Finds UObject* in GUObjectArray by exact full name
uintptr_t FindObject(const char* fullName);

// Calls UObject::ProcessEvent (vtable[76] / +0x260)
void ProcessEvent(uintptr_t obj, uintptr_t func, void* params);

} // namespace UE4Names
