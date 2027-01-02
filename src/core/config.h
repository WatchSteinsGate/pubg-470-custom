#pragma once
#include <cstdint>

namespace Config {

struct PlayerEspConfig {
    bool enabled = true;
    bool line = false;
    bool box = true;
    bool bone = true;
    bool health = true;
    bool name = true;
    bool distance = true;
    bool weapon = true;
    bool armorLv = false;      // enemy helmet / vest / bag level badges
    bool ammo = false;         // enemy magazine readout (clip / max)
    bool reload = false;       // enemy reloading indicator
    bool ads = false;          // enemy aiming-down-sights indicator
    bool skipBot = false;
    bool showTeammates = false;
    bool enemyCount = true;
    bool arrow360 = true;
    bool grenadeWarning = true;
    bool grenadeTimer = false;      // fuse countdown + blast radius ring + trajectory/landing marker
    float arrowRadius = 120.0f;
    float espDistance = 300.0f;
};

struct ItemEspConfig {
    bool drawItem = false;
    bool drawTombBox = false;
    bool drawAirdrop = false;
    bool drawVehicles = false;
    // Offscreen edge arrows for airdrops / tomb crates / vehicles (default OFF)
    bool itemArrows = false;
    // Vehicle telemetry ESP (all default OFF)
    bool vehTelemetry = false;   // master toggle: vehicle speed/health/occupants
    bool vehHealthBar = false;   // health-state bar next to vehicle label
    bool vehSpeed = false;       // speed readout (km/h)
    bool vehOccupants = false;   // occupant count readout

    // 30 Item categories (matches Zolo 1:1)
    bool ar = true;
    bool srDmr = true;
    bool smg = true;
    bool shotgun = true;
    bool lmg = true;
    bool pistol = true;
    bool melee = true;
    bool ammo9mm = true;
    bool ammo762 = true;
    bool ammo556 = true;
    bool ammo12g = true;
    bool ammo45 = true;
    bool ammo300 = true;
    bool ammoBolt = true;
    bool scopeRedDot = true;
    bool scopeHolo = true;
    bool scope2x = true;
    bool scope3x = true;
    bool scope4x = true;
    bool scope6x = true;
    bool scope8x = true;
    bool heal = true;
    bool grenade = true;
    bool smoke = true;
    bool stun = true;
    bool molotov = true;
    bool bagLv3 = true;
    bool helmetLv3 = true;
    bool vestLv3 = true;
    bool lootBox = false;

    // 27 Vehicle toggles (matches Zolo 1:1)
    bool veh[27] = {
        true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true
    };

    float itemDistance = 150.0f;
    float vehicleDistance = 150.0f;
};

struct ZoloAimConfig {
    bool enabled = false;
    bool skipBot = false;
    bool skipKnock = true;
    bool checkVisible = true;
    bool shotgunAim = false;
    bool drawTargetLine = false;
    bool drawFov = false;
    int targetBone = 1;       // 0=Head, 1=Neck, 2=Chest, 3=Pelvis, 4=Auto
    int triggerMode = 0;      // 0=Fire, 1=ADS, 2=Fire or ADS, 3=Always
    float aimDistance = 90.0f;
    float fov = 32.0f;
    float aimSpeed = 8.0f;
    bool distRecoilComp = false;
    float recoilValue = 1.0f;
    bool macroRecoil = false;
    float macroValue = 1.0f;
};

struct ZoloMemoryConfig {
    bool ipadView = false;
    float cameraValue = 90.0f;
    bool hitX = false;
    bool smallCrosshair = false; // "Tâm Cộng" (memory weapon crosshair tighten)
    bool noWeaponShake = false;
    bool noRecoil = false;       // scale recoil/spread multiplier factors on local weapon entity
    float noRecoilStrength = 0.55f; // fraction removed (0 = off, 1 = full zero); 0.55 keeps ~45% recoil
    bool fastChute = false;
};

struct SkinModConfig {
    bool enableModSkin = false;
    bool modOutfit = true;
    bool modWeapon = true;
    bool modVehicle = true;
    bool gunInBag = true;
    bool modBackpack = true;
    bool modHelmet = true;
    bool modArmor = false;         // armor/vest skin (OFF by default)
    uint32_t armorSkinId = 0;      // target vest skin item id (0 = off)
    bool modParachute = true;
    bool modGlider = true;
    bool lobbySkin = true;
    bool killFeed = true;
    bool deathBox = true;
    int selected[62] = {};    // index into each kSkinCategories[i]
};

struct CustomTouchAimConfig {
    bool enabled = false;
    bool drawFov = true;
    bool drawTargetLine = true;
    bool ignoreBots = false;
    bool ignoreKnock = true;
    bool checkVisible = true;
    int targetBone = 1;       // 0=Head, 1=Neck, 2=Chest, 3=Pelvis, 4=Auto
    int targetPriority = 0;   // 0=Crosshair (FOV), 1=Closest Distance, 2=Lowest Health, 3=Smart (Hybrid)
    int triggerMode = 2;      // 0=Fire Only, 1=ADS Only, 2=Fire or ADS, 3=Camera Touch, 4=Always
    int touchZone = 0;        // 0=Right Half, 1=Full Screen
    float fovRadius = 80.0f;  // px
    float maxDistance = 160.0f;
    float xSpeed = 1.0f;
    float ySpeed = 1.0f;
    float smooth = 5.5f;      // 1.5..15.0
    float maxStepPx = 16.0f;  // 2..35 px/frame
    float recoilPull = 0.0f;  // 0..8 px/frame while firing
    float predScale = 0.75f;  // 0..1.5 velocity prediction
    float deadzone = 2.0f;    // 0..10 px
    bool humanize = true;     // ramp + organic curve + bone scatter
    bool autoCalib = true;    // closed-loop per-scope sensitivity gain
    bool longRangeAssist = true; // auto long-range aim: Neck/Chest shift + full ballistic lead + bullet drop + tighter lock
    float switchDelayMs = 180.0f; // 0..400 ms cooldown after target loss
};

struct TriggerbotConfig {
    bool enabled = false;
    bool shotgun = true;           // Auto-fire shotguns (S686, S1897, S12K, DBS, M1014, NS2000, Sawed-off)
    bool fastTap = true;           // Rapid-tap extension for semi-auto / manual-tap guns (Mini14, SLR, SKS, QBU, Mk12, etc.)
    bool includeBurstAR = true;    // Include M16A4 and Mk47 Mutant in Fast Tap
    bool includePistols = false;   // Include semi-auto pistols in Fast Tap
    bool checkVisible = true;      // Require visible line of sight on target bones
    bool ignoreBots = false;       // Skip AI bots
    bool ignoreKnock = true;       // Skip downed players
    bool showFireMarker = false;   // Show draggable FIRE ring to align with HUD fire button
    bool drawIndicator = true;     // Draw subtle crosshair status ring when weapon is armed
    int fastTapMode = 0;           // 0=Triggerbot (On Target), 1=Hold ADS, 2=On Target or ADS
    int condition = 0;             // 0=Always (Crosshair), 1=While ADS Only, 2=While Touching Screen
    float tapCps = 12.0f;          // Customizable Fast Tap speed in taps/sec (4.0..20.0)
    float shotgunDelayMs = 160.0f; // Cooldown between shotgun shots in ms (80..500)
    float tolerancePx = 16.0f;     // Extra crosshair hitbox slack in px (4..40)
    float maxDistance = 120.0f;    // Max engagement distance in meters (10..250)
    float fireBtnX = 0.84f;        // Normalized HUD fire button X (0.05..0.95)
    float fireBtnY = 0.72f;        // Normalized HUD fire button Y (0.05..0.95)
};

struct BlinkConfig {
    bool showBubble = false;       // shows floating Blink bubble on screen (OFF by default)
    bool drawOriginMarker = true;  // draws anchor marker + trail at server-side start position
    bool cancelOnDamage = true;    // auto-cancel Blink (drop queue & snap back) if local HP drops while blinking
    int  mode = 3;                 // 0=Pulse (Auto micro-blinks), 1=Classic Hold (burst flush), 2=Stutter (ordered FIFO drain), 3=Original (4dd4813, default), 4=Lag Sync (constant delay, no burst)
    float maxDurationSec = 0.0f;   // 0.0s = manual hold in Original (mode 3) / 1.5s safe default in Classic; >0 = auto-flush timer (s)
    float maxDistanceM = 3.5f;     // Pulse/Stutter distance cap (meters); ignored in Classic mode
    float pulseIntervalMs = 220.0f;// Pulse mode: hold duration per micro-blink before auto-releasing (clamped 150..600ms)
    float pulseGapMs = 400.0f;     // Pulse mode: live pass-through sync window between micro-blinks (ms)
    float drainRatePps = 120.0f;   // legacy: FIFO drain is now paced by packet capture timestamps (see releasePace)
    float releasePace = 1.15f;     // paced release rate: client-seconds released per wall-second (clamped 1.05..1.20; 1.20 = 0.6s per 3s discrepancy budget)
    float syncDelayMs = 90.0f;     // Lag Sync mode: fixed per-packet delay (clamped 40..240ms, stays under MovementTimeDiscrepancyMaxTimeMargin 0.25s)
};

struct BacktrackConfig {
    bool enabled = false;          // Backtrack master toggle
    bool showBubble = false;       // optional floating quick-toggle pill
    bool drawGhost = true;         // render rewind ghost marker on targets
    bool triggerOnADS = false;     // in Combat mode, also activate while ADS (not just firing)
    bool flushOnDamage = true;     // Smart Packet Delay: instantly flush queue if local HP drops
    bool smartPeekGuard = true;    // Smart Packet Delay: only hold on strafing/retreating enemies (never late-peek)
    bool syncAimbot = true;        // suppress forward velocity lead when target is rewound/frozen
    bool ghostAim = true;          // aimbot locks the rewound ghost pose (historical bones) instead of live bones
    int style = 0;                 // 0=Client Rewind (0ms Self-Lag, default), 1=Smart Packet Delay (Pure UDP)
    int mode = 0;                  // 0=Combat (Fire), 1=Range / ADS, 2=Always
    float delayMs = 90.0f;         // rewind history window / packet delay (40..420ms)
    float maxRangeM = 45.0f;       // target distance range to engage backtrack (m)
    float sustainMs = 250.0f;      // keep active for X ms after last shot
    float maxHoldSec = 0.35f;      // Smart Packet Delay: brief auto-flush cap to prevent server timeout
};

struct HitMarkerConfig {
    bool enabled = false;          // Master toggle (default OFF)
    bool damageNumbers = true;     // Floating damage number over the hit target
    bool hitMarker = true;         // Crosshair hit-marker X flash (needs local fire)
    bool killConfirm = true;       // Kill confirm banner + kill counter
    bool killFeed = true;          // Feed line: You killed <name>
    bool knockIndicator = true;    // KNOCKDOWN banner when target is downed, not dead
    float durationMs = 1000.0f;    // Damage number lifetime (ms)
    float markerSize = 1.0f;       // Hit-marker X scale (0.6..2.0)
    float fireWindowMs = 900.0f;   // Hit marker only shows this long after local fire
};

struct AutoHealConfig {
    bool enabled = false;
    float hpThreshold = 75.0f;
    bool useBandage = true;
    bool useFirstAid = true;
    bool useMedkit = true;
    bool usePills = true;
    bool useDrink = true;
    int minDelayMs = 150;
    int maxDelayMs = 450;
    int cooldownMs = 5000;
};

struct ZoneInfoConfig {
    bool enabled = false;          // safe-zone timer + edge distance HUD (default OFF)
    bool airdropState = true;      // airdrop crate state labels (falling / landed / smoke / super)
};

struct AntiBanConfig {
    bool blockSafeReports = true;     // Tier 1: blocks post-report anomaly/alarm RPCs (stopping post-report client-side error ban)
    bool blockFlowRecords = false;    // Tier 2: per-match flow records (report evidence)
    bool blockRiskyReports = false;   // Tier 3: gameplay/net/state UFunctions - breaks gameplay
    bool scrubDetailCounters = true;  // scrubs UPlayerAntiCheatManager detail counters alongside Tier-1 report guard
};

struct CheatConfig {
    bool menuOpen = false;
    bool hideRecording = true;
    int activeTab = 0;        // 0=PLAYER, 1=iTEM, 2=AIMBOT, 3=MEMORY, 4=SKIN, 5=CUSTOM
    PlayerEspConfig player;
    ItemEspConfig item;
    ZoloAimConfig aim;
    ZoloMemoryConfig mem;
    SkinModConfig skin;
    CustomTouchAimConfig custom;
    TriggerbotConfig trigger;
    BlinkConfig blink;
    BacktrackConfig backtrack;
    HitMarkerConfig hitmarker;
    AutoHealConfig autoHeal;
    ZoneInfoConfig zone;
    AntiBanConfig antiban;
};

inline CheatConfig& Get() {
    static CheatConfig cfg;
    return cfg;
}

} // namespace Config