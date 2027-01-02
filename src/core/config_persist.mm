#include "config_persist.h"
#include "config.h"
#import <Foundation/Foundation.h>

namespace Config {

static NSString *const kStoreKey = @"ud_sdk_cfg";

static void SaveB(NSMutableDictionary *d, NSString *k, bool v) { d[k] = @(v ? 1 : 0); }
static void SaveI(NSMutableDictionary *d, NSString *k, int v)  { d[k] = @(v); }
static void SaveF(NSMutableDictionary *d, NSString *k, float v){ d[k] = @((double)v); }

static bool LoadB(NSDictionary *d, NSString *k, bool def) {
    id v = d[k];
    return [v isKindOfClass:[NSNumber class]] ? [v boolValue] : def;
}
static int LoadI(NSDictionary *d, NSString *k, int def) {
    id v = d[k];
    return [v isKindOfClass:[NSNumber class]] ? [v intValue] : def;
}
static float LoadF(NSDictionary *d, NSString *k, float def) {
    id v = d[k];
    return [v isKindOfClass:[NSNumber class]] ? [v floatValue] : def;
}

static void SaveBoolArr(NSMutableDictionary *d, NSString *k, const bool *v, int n) {
    NSMutableArray *a = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
    for (int i = 0; i < n; ++i) [a addObject:@(v[i] ? 1 : 0)];
    d[k] = a;
}
static void LoadBoolArr(NSDictionary *d, NSString *k, bool *v, int n) {
    id a = d[k];
    if (![a isKindOfClass:[NSArray class]]) return;
    NSArray *arr = (NSArray *)a;
    for (int i = 0; i < n && i < (int)arr.count; ++i) {
        if ([arr[i] isKindOfClass:[NSNumber class]]) v[i] = [arr[i] boolValue];
    }
}
static void SaveIntArr(NSMutableDictionary *d, NSString *k, const int *v, int n) {
    NSMutableArray *a = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
    for (int i = 0; i < n; ++i) [a addObject:@(v[i])];
    d[k] = a;
}
static void LoadIntArr(NSDictionary *d, NSString *k, int *v, int n) {
    id a = d[k];
    if (![a isKindOfClass:[NSArray class]]) return;
    NSArray *arr = (NSArray *)a;
    for (int i = 0; i < n && i < (int)arr.count; ++i) {
        if ([arr[i] isKindOfClass:[NSNumber class]]) v[i] = [arr[i] intValue];
    }
}

// Light obfuscation so the stored preference is not a readable cheat config.
static void Scramble(NSMutableData *m) {
    uint8_t *p = (uint8_t *)m.mutableBytes;
    NSUInteger len = m.length;
    for (NSUInteger i = 0; i < len; ++i) p[i] ^= (uint8_t)(0x5A + (i * 31));
}

static void WriteStore(NSDictionary *dict) {
    NSData *plain = [NSPropertyListSerialization dataWithPropertyList:dict
                                                              format:NSPropertyListBinaryFormat_v1_0
                                                             options:0
                                                               error:nil];
    if (plain.length == 0) return;
    NSMutableData *blob = [NSMutableData dataWithData:plain];
    Scramble(blob);
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setObject:blob forKey:kStoreKey];
    [ud synchronize];
}

static NSDictionary *ReadStore() {
    id blob = [[NSUserDefaults standardUserDefaults] objectForKey:kStoreKey];
    if (![blob isKindOfClass:[NSData class]]) return nil;
    NSMutableData *plain = [NSMutableData dataWithData:(NSData *)blob];
    if (plain.length == 0) return nil;
    Scramble(plain);
    NSPropertyListFormat fmt = NSPropertyListBinaryFormat_v1_0;
    id pl = [NSPropertyListSerialization propertyListWithData:plain
                                                      options:NSPropertyListImmutable
                                                       format:&fmt
                                                        error:nil];
    return [pl isKindOfClass:[NSDictionary class]] ? (NSDictionary *)pl : nil;
}

#define KEY(g, f) [NSString stringWithFormat:@"%s.%s", #g, #f]
#define SB(g, f) SaveB(d, KEY(g, f), c.g.f)
#define SI(g, f) SaveI(d, KEY(g, f), c.g.f)
#define SF(g, f) SaveF(d, KEY(g, f), c.g.f)
#define LB(g, f) c.g.f = LoadB(d, KEY(g, f), c.g.f)
#define LI(g, f) c.g.f = LoadI(d, KEY(g, f), c.g.f)
#define LF(g, f) c.g.f = LoadF(d, KEY(g, f), c.g.f)

void SavePersisted() {
    @try {
        CheatConfig &c = Get();
        NSMutableDictionary *d = [NSMutableDictionary dictionary];

        SaveB(d, @"hideRecording", c.hideRecording);

        SB(player, enabled); SB(player, line); SB(player, box); SB(player, bone);
        SB(player, health); SB(player, name); SB(player, distance); SB(player, weapon);
        SB(player, armorLv); SB(player, ammo); SB(player, reload); SB(player, ads);
        SB(player, skipBot); SB(player, showTeammates); SB(player, enemyCount);
        SB(player, arrow360); SB(player, grenadeWarning); SB(player, grenadeTimer);
        SF(player, arrowRadius); SF(player, espDistance);

        SB(item, drawItem); SB(item, drawTombBox); SB(item, drawAirdrop); SB(item, drawVehicles);
        SB(item, vehTelemetry); SB(item, vehHealthBar); SB(item, vehSpeed); SB(item, vehOccupants);
        SB(item, ar); SB(item, srDmr); SB(item, smg); SB(item, shotgun); SB(item, lmg);
        SB(item, pistol); SB(item, melee);
        SB(item, ammo9mm); SB(item, ammo762); SB(item, ammo556); SB(item, ammo12g);
        SB(item, ammo45); SB(item, ammo300); SB(item, ammoBolt);
        SB(item, scopeRedDot); SB(item, scopeHolo); SB(item, scope2x); SB(item, scope3x);
        SB(item, scope4x); SB(item, scope6x); SB(item, scope8x);
        SB(item, heal); SB(item, grenade); SB(item, smoke); SB(item, stun);
        SB(item, molotov); SB(item, bagLv3); SB(item, helmetLv3); SB(item, vestLv3);
        SB(item, lootBox);
        SaveBoolArr(d, @"item.veh", c.item.veh, 27);
        SF(item, itemDistance); SF(item, vehicleDistance);

        SB(aim, enabled); SB(aim, skipBot); SB(aim, skipKnock); SB(aim, checkVisible);
        SB(aim, shotgunAim); SB(aim, drawTargetLine); SB(aim, drawFov);
        SI(aim, targetBone); SI(aim, triggerMode);
        SF(aim, aimDistance); SF(aim, fov); SF(aim, aimSpeed);
        SB(aim, distRecoilComp); SF(aim, recoilValue);
        SB(aim, macroRecoil); SF(aim, macroValue);

        SB(mem, ipadView); SF(mem, cameraValue); SB(mem, hitX); SB(mem, smallCrosshair);
        SB(mem, noWeaponShake); SB(mem, fastChute);

        SB(skin, enableModSkin); SB(skin, modOutfit); SB(skin, modWeapon); SB(skin, modVehicle);
        SB(skin, gunInBag); SB(skin, modBackpack); SB(skin, modHelmet); SB(skin, modParachute);
        SB(skin, modGlider); SB(skin, lobbySkin); SB(skin, killFeed); SB(skin, deathBox);
        SaveIntArr(d, @"skin.selected", c.skin.selected, 62);

        SB(custom, enabled); SB(custom, drawFov); SB(custom, drawTargetLine);
        SB(custom, ignoreBots); SB(custom, ignoreKnock); SB(custom, checkVisible);
        SI(custom, targetBone); SI(custom, targetPriority); SI(custom, triggerMode); SI(custom, touchZone);
        SF(custom, fovRadius); SF(custom, maxDistance); SF(custom, xSpeed); SF(custom, ySpeed);
        SF(custom, smooth); SF(custom, maxStepPx); SF(custom, recoilPull); SF(custom, predScale);
        SF(custom, deadzone); SB(custom, humanize); SB(custom, autoCalib);
        SB(custom, longRangeAssist); SF(custom, switchDelayMs);

        SB(trigger, enabled); SB(trigger, shotgun); SB(trigger, fastTap);
        SB(trigger, includeBurstAR); SB(trigger, includePistols);
        SB(trigger, checkVisible); SB(trigger, ignoreBots); SB(trigger, ignoreKnock);
        SB(trigger, showFireMarker); SB(trigger, drawIndicator);
        SI(trigger, fastTapMode); SI(trigger, condition);
        SF(trigger, tapCps); SF(trigger, shotgunDelayMs);
        SF(trigger, tolerancePx); SF(trigger, maxDistance);
        SF(trigger, fireBtnX); SF(trigger, fireBtnY);

        SB(blink, showBubble); SB(blink, drawOriginMarker); SB(blink, cancelOnDamage);
        SI(blink, mode); SF(blink, maxDurationSec); SF(blink, maxDistanceM);
        SF(blink, pulseIntervalMs); SF(blink, pulseGapMs); SF(blink, drainRatePps);
        SF(blink, releasePace); SF(blink, syncDelayMs);

        SB(backtrack, enabled); SB(backtrack, showBubble); SB(backtrack, drawGhost);
        SB(backtrack, triggerOnADS); SB(backtrack, flushOnDamage); SB(backtrack, smartPeekGuard);
        SB(backtrack, syncAimbot); SB(backtrack, ghostAim);
        SI(backtrack, style); SI(backtrack, mode);
        SF(backtrack, delayMs); SF(backtrack, maxRangeM); SF(backtrack, sustainMs); SF(backtrack, maxHoldSec);

        SB(hitmarker, enabled); SB(hitmarker, damageNumbers); SB(hitmarker, hitMarker);
        SB(hitmarker, killConfirm); SF(hitmarker, durationMs); SF(hitmarker, markerSize);

        SB(autoHeal, enabled); SF(autoHeal, hpThreshold);
        SB(autoHeal, useBandage); SB(autoHeal, useFirstAid); SB(autoHeal, useMedkit);
        SB(autoHeal, usePills); SB(autoHeal, useDrink);
        SI(autoHeal, minDelayMs); SI(autoHeal, maxDelayMs); SI(autoHeal, cooldownMs);

        SB(zone, enabled); SB(zone, airdropState);

        WriteStore(d);
    } @catch (...) {
    }
}

void LoadPersisted() {
    static bool s_loaded = false;
    if (s_loaded) return;
    s_loaded = true;
    @try {
        NSDictionary *d = ReadStore();
        if (!d) return;
        CheatConfig &c = Get();

        c.hideRecording = LoadB(d, @"hideRecording", c.hideRecording);

        LB(player, enabled); LB(player, line); LB(player, box); LB(player, bone);
        LB(player, health); LB(player, name); LB(player, distance); LB(player, weapon);
        LB(player, armorLv); LB(player, ammo); LB(player, reload); LB(player, ads);
        LB(player, skipBot); LB(player, showTeammates); LB(player, enemyCount);
        LB(player, arrow360); LB(player, grenadeWarning); LB(player, grenadeTimer);
        LF(player, arrowRadius); LF(player, espDistance);

        LB(item, drawItem); LB(item, drawTombBox); LB(item, drawAirdrop); LB(item, drawVehicles);
        LB(item, vehTelemetry); LB(item, vehHealthBar); LB(item, vehSpeed); LB(item, vehOccupants);
        LB(item, ar); LB(item, srDmr); LB(item, smg); LB(item, shotgun); LB(item, lmg);
        LB(item, pistol); LB(item, melee);
        LB(item, ammo9mm); LB(item, ammo762); LB(item, ammo556); LB(item, ammo12g);
        LB(item, ammo45); LB(item, ammo300); LB(item, ammoBolt);
        LB(item, scopeRedDot); LB(item, scopeHolo); LB(item, scope2x); LB(item, scope3x);
        LB(item, scope4x); LB(item, scope6x); LB(item, scope8x);
        LB(item, heal); LB(item, grenade); LB(item, smoke); LB(item, stun);
        LB(item, molotov); LB(item, bagLv3); LB(item, helmetLv3); LB(item, vestLv3);
        LB(item, lootBox);
        LoadBoolArr(d, @"item.veh", c.item.veh, 27);
        LF(item, itemDistance); LF(item, vehicleDistance);

        LB(aim, enabled); LB(aim, skipBot); LB(aim, skipKnock); LB(aim, checkVisible);
        LB(aim, shotgunAim); LB(aim, drawTargetLine); LB(aim, drawFov);
        LI(aim, targetBone); LI(aim, triggerMode);
        LF(aim, aimDistance); LF(aim, fov); LF(aim, aimSpeed);
        LB(aim, distRecoilComp); LF(aim, recoilValue);
        LB(aim, macroRecoil); LF(aim, macroValue);

        LB(mem, ipadView); LF(mem, cameraValue); LB(mem, hitX); LB(mem, smallCrosshair);
        LB(mem, noWeaponShake); LB(mem, fastChute);

        LB(skin, enableModSkin); LB(skin, modOutfit); LB(skin, modWeapon); LB(skin, modVehicle);
        LB(skin, gunInBag); LB(skin, modBackpack); LB(skin, modHelmet); LB(skin, modParachute);
        LB(skin, modGlider); LB(skin, lobbySkin); LB(skin, killFeed); LB(skin, deathBox);
        LoadIntArr(d, @"skin.selected", c.skin.selected, 62);

        LB(custom, enabled); LB(custom, drawFov); LB(custom, drawTargetLine);
        LB(custom, ignoreBots); LB(custom, ignoreKnock); LB(custom, checkVisible);
        LI(custom, targetBone); LI(custom, targetPriority); LI(custom, triggerMode); LI(custom, touchZone);
        LF(custom, fovRadius); LF(custom, maxDistance); LF(custom, xSpeed); LF(custom, ySpeed);
        LF(custom, smooth); LF(custom, maxStepPx); LF(custom, recoilPull); LF(custom, predScale);
        LF(custom, deadzone); LB(custom, humanize); LB(custom, autoCalib);
        LB(custom, longRangeAssist); LF(custom, switchDelayMs);

        LB(trigger, enabled); LB(trigger, shotgun); LB(trigger, fastTap);
        LB(trigger, includeBurstAR); LB(trigger, includePistols);
        LB(trigger, checkVisible); LB(trigger, ignoreBots); LB(trigger, ignoreKnock);
        LB(trigger, showFireMarker); LB(trigger, drawIndicator);
        LI(trigger, fastTapMode); LI(trigger, condition);
        LF(trigger, tapCps); LF(trigger, shotgunDelayMs);
        LF(trigger, tolerancePx); LF(trigger, maxDistance);
        LF(trigger, fireBtnX); LF(trigger, fireBtnY);

        LB(blink, showBubble); LB(blink, drawOriginMarker); LB(blink, cancelOnDamage);
        LI(blink, mode); LF(blink, maxDurationSec); LF(blink, maxDistanceM);
        LF(blink, pulseIntervalMs); LF(blink, pulseGapMs); LF(blink, drainRatePps);
        LF(blink, releasePace); LF(blink, syncDelayMs);

        LB(backtrack, enabled); LB(backtrack, showBubble); LB(backtrack, drawGhost);
        LB(backtrack, triggerOnADS); LB(backtrack, flushOnDamage); LB(backtrack, smartPeekGuard);
        LB(backtrack, syncAimbot); LB(backtrack, ghostAim);
        LI(backtrack, style); LI(backtrack, mode);
        LF(backtrack, delayMs); LF(backtrack, maxRangeM); LF(backtrack, sustainMs); LF(backtrack, maxHoldSec);

        LB(hitmarker, enabled); LB(hitmarker, damageNumbers); LB(hitmarker, hitMarker);
        LB(hitmarker, killConfirm); LF(hitmarker, durationMs); LF(hitmarker, markerSize);

        LB(autoHeal, enabled); LF(autoHeal, hpThreshold);
        LB(autoHeal, useBandage); LB(autoHeal, useFirstAid); LB(autoHeal, useMedkit);
        LB(autoHeal, usePills); LB(autoHeal, useDrink);
        LI(autoHeal, minDelayMs); LI(autoHeal, maxDelayMs); LI(autoHeal, cooldownMs);

        LB(zone, enabled); LB(zone, airdropState);
    } @catch (...) {
    }
}

#undef KEY
#undef SB
#undef SI
#undef SF
#undef LB
#undef LI
#undef LF

} // namespace Config
