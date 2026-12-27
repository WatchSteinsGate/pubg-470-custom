#pragma once
#include <cstdint>

namespace Config {

struct EspConfig {
    bool enabled = true;
    bool box = true;
    bool line = false;
    bool skeleton = true;
    bool health = true;
    bool name = true;
    bool distance = true;
    bool weapon = true;
    bool hideBot = false;
    bool enemyCount = true;
    bool arrow360 = true;
    float maxDistance = 300.0f;
    float arrowRadius = 110.0f;

    bool itemsEnabled = false;
    bool vehiclesEnabled = false;
    float itemMaxDistance = 80.0f;
    float vehicleMaxDistance = 300.0f;
};

struct AimConfig {
    bool enabled = false;        // Input-level aimbot (no memory ControlRotation writes)
    bool ignoreBot = false;
    bool ignoreKnock = true;
    bool checkVisible = true;
    bool drawFov = true;
    bool drawLine = false;
    float fovRadius = 90.0f;     // screen pixels
    float smooth = 6.0f;         // higher = slower/more human
    float maxStepPx = 18.0f;     // max per-frame touch delta
    float maxDistance = 200.0f;
    int targetBone = 0;          // 0 = Head, 1 = Neck, 2 = Chest
    int triggerMode = 0;         // 0 = On Fire/Touch, 1 = Always in FOV
};

struct MemoryConfig {
    bool ipadView = false;
    float ipadFov = 105.0f;
    bool smallCrosshair = false;
    bool overlayCrosshair = true; // Safe 0-memory-write crosshair dot
    bool noRecoil = false;
    bool noSpread = false;
    bool speedBoost = false;
};

struct SkinConfig {
    bool modSkin = false;
    int32_t outfitId = 1405628;    // X-Suit / Mythic outfit ID
    int32_t helmetId = 1501003001; // Lv3 Helmet skin ID
    int32_t bagId = 1502003001;    // Lv3 Bag skin ID
    int32_t weaponSkinId = 1101004046; // M416 Glacier / Mythic weapon skin
};

struct CheatConfig {
    bool menuOpen = true;
    int activeTab = 0;           // 0 = ESP, 1 = Aim, 2 = Memory, 3 = Skin/Misc
    EspConfig esp;
    AimConfig aim;
    MemoryConfig mem;
    SkinConfig skin;
};

inline CheatConfig& Get() {
    static CheatConfig cfg;
    return cfg;
}

} // namespace Config
