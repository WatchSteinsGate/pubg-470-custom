#include "features.h"
#include "../core/config.h"
#include "../../offsets.h"
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <cmath>
#include <cstdlib>

namespace Features {

void ApplyMemoryFeatures(uintptr_t localPawn) {
    if (!Mem::IsValidPtr(localPawn)) return;
    const auto& mem = Config::Get().mem;

    if (mem.ipadView) {
        uintptr_t cam = Mem::Read<uintptr_t>(localPawn + Offsets::Char_ThirdPersonCam);
        if (Mem::IsValidPtr(cam)) {
            Mem::Write<float>(cam + Offsets::CameraComp_FOV, mem.ipadFov);
        }
    }

    uintptr_t wpnMgr = Mem::Read<uintptr_t>(localPawn + Offsets::Char_WeaponMgr);
    if (!Mem::IsValidPtr(wpnMgr)) return;
    uintptr_t currWpn = Mem::Read<uintptr_t>(wpnMgr + Offsets::WeaponMgr_CurrWeapon);
    if (!Mem::IsValidPtr(currWpn)) return;

    uintptr_t shootEnt = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_ShootEntityAlt);
    if (!Mem::IsValidPtr(shootEnt)) {
        shootEnt = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_ShootEntity);
    }
    if (!Mem::IsValidPtr(shootEnt)) return;

    if (mem.smallCrosshair) {
        struct { float a; float b; } dev = {100.0f, 1.0f};
        Mem::Write(shootEnt + Offsets::ShootEntity_Crosshair, dev);
    }

    if (mem.noSpread) {
        uintptr_t attr = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_AttrComp);
        if (Mem::IsValidPtr(attr)) {
            Mem::Write<float>(attr + 0x2E8, 0.0f);
            Mem::Write<float>(attr + 0x2EC, 0.0f);
            Mem::Write<float>(attr + 0x2F0, 0.0f);
        }
        Mem::Write<double>(shootEnt + 0xD20, 0.0);
    }

    if (mem.noRecoil) {
        static const uint8_t zeros[16] = {};
        for (uintptr_t off = 0xB90; off <= 0xC60; off += 0x10) {
            vm_write(mach_task_self(), shootEnt + off, reinterpret_cast<vm_offset_t>(zeros), 16);
        }
    }

    if (mem.speedBoost) {
        uintptr_t moveComp = Mem::Read<uintptr_t>(localPawn + Offsets::Char_MoveSpeedComp);
        if (Mem::IsValidPtr(moveComp)) {
            Mem::Write<float>(moveComp + 0x230, 8300.0f);
            Mem::Write<float>(moveComp + 0x258, 25000.0f);
            Mem::Write<float>(moveComp + 0x25C, 25000.0f);
        }
    }
}

void ApplySkinMod(uintptr_t pc, uintptr_t localPawn) {
    const auto& skin = Config::Get().skin;
    if (!skin.modSkin) return;

    if (Mem::IsValidPtr(pc)) {
        uintptr_t lobbyWpnMgr = Mem::Read<uintptr_t>(pc + Offsets::PC_LobbyWeaponMgr);
        if (Mem::IsValidPtr(lobbyWpnMgr)) {
            uintptr_t arr = Mem::Read<uintptr_t>(lobbyWpnMgr + 0x3F0);
            int32_t cnt = Mem::Read<int32_t>(lobbyWpnMgr + 0x3F8);
            if (Mem::IsValidPtr(arr) && cnt > 0 && cnt <= 200) {
                for (int32_t i = 0; i < cnt; ++i) {
                    uintptr_t item = arr + static_cast<uintptr_t>(i) * 0x50;
                    int32_t curId = Mem::Read<int32_t>(item + 0x4);
                    if (curId > 0 && skin.weaponSkinId > 0) {
                        Mem::Write<int32_t>(item + 0x4, skin.weaponSkinId);
                    }
                }
            }
        }
    }

    if (Mem::IsValidPtr(localPawn)) {
        uintptr_t avatar = Mem::Read<uintptr_t>(localPawn + Offsets::Char_AvatarComp2);
        if (Mem::IsValidPtr(avatar)) {
            uintptr_t slotArr = Mem::Read<uintptr_t>(avatar + 0x440);
            int32_t slotCnt = Mem::Read<int32_t>(avatar + 0x448);
            if (Mem::IsValidPtr(slotArr) && slotCnt > 0 && slotCnt <= 50) {
                for (int32_t i = 0; i < slotCnt; ++i) {
                    uintptr_t slot = slotArr + static_cast<uintptr_t>(i) * 0x10;
                    int32_t slotType = Mem::Read<int32_t>(slot + 0x8);
                    if (slotType == 5 && skin.outfitId > 0) {
                        Mem::Write<int32_t>(slot, skin.outfitId);
                    } else if (slotType == 2 && skin.helmetId > 0) {
                        Mem::Write<int32_t>(slot, skin.helmetId);
                    } else if (slotType == 3 && skin.bagId > 0) {
                        Mem::Write<int32_t>(slot, skin.bagId);
                    }
                }
            }
        }
    }
}

void ResetGuestAccount() {
    // Clear Keychain entries (guest token / IDFV / UDID)
    NSArray *secClasses = @[
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword,
        (__bridge id)kSecClassCertificate,
        (__bridge id)kSecClassKey,
        (__bridge id)kSecClassIdentity
    ];
    for (id secClass in secClasses) {
        SecItemDelete((__bridge CFDictionaryRef)@{ (__bridge id)kSecClass : secClass });
    }

    // Clear NSUserDefaults
    NSString *bundleId = [[NSBundle mainBundle] bundleIdentifier];
    if (bundleId) {
        [[NSUserDefaults standardUserDefaults] removePersistentDomainForName:bundleId];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }

    // Clear app Library caches, Preferences, Cookies, WebKit, and SQLite/DB files
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *libDirs = NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, YES);
    NSString *libPath = libDirs.firstObject;
    if (libPath) {
        for (NSString *sub in @[@"WebKit", @"Cookies", @"Preferences", @"Application Support"]) {
            NSString *p = [libPath stringByAppendingPathComponent:sub];
            [fm removeItemAtPath:p error:nil];
        }
    }
    NSArray<NSString *> *docDirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docPath = docDirs.firstObject;
    if (docPath) {
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:docPath];
        NSString *file = nil;
        while ((file = [en nextObject])) {
            if ([file hasSuffix:@".sqlite"] || [file hasSuffix:@".db"] || [file hasSuffix:@".realm"] || [file containsString:@"Login"]) {
                [fm removeItemAtPath:[docPath stringByAppendingPathComponent:file] error:nil];
            }
        }
    }
}

AimDelta UpdateInputAimbot(const std::vector<UE4::PlayerSnapshot>& players, float screenW, float screenH, bool touchFiring) {
    AimDelta res;
    const auto& aim = Config::Get().aim;
    if (!aim.enabled) return res;
    if (aim.triggerMode == 0 && !touchFiring) return res;

    float cx = screenW * 0.5f;
    float cy = screenH * 0.5f;
    float bestDist = aim.fovRadius;
    FVector2D bestTarget{};
    bool found = false;

    for (const auto& p : players) {
        if (!p.onScreen) continue;
        if (aim.ignoreBot && p.isBot) continue;
        if (aim.ignoreKnock && p.isKnocked) continue;
        if (p.distanceMeters > aim.maxDistance) continue;

        FVector2D pt = (aim.targetBone == 0) ? p.screenHead :
                       (aim.targetBone == 1) ? p.screenNeck : p.screenPelvis;

        float dx = pt.X - cx;
        float dy = pt.Y - cy;
        float d = std::sqrtf(dx * dx + dy * dy);
        if (d < bestDist) {
            bestDist = d;
            bestTarget = pt;
            found = true;
        }
    }

    if (!found || bestDist < 2.5f) return res;

    float smooth = (aim.smooth < 1.5f) ? 1.5f : aim.smooth;
    float stepX = (bestTarget.X - cx) / smooth;
    float stepY = (bestTarget.Y - cy) / smooth;

    float mag = std::sqrtf(stepX * stepX + stepY * stepY);
    if (mag > aim.maxStepPx && mag > 0.001f) {
        float scale = aim.maxStepPx / mag;
        stepX *= scale;
        stepY *= scale;
    }

    float jitterX = (static_cast<float>(std::rand() % 100) / 100.0f - 0.5f) * 0.35f;
    float jitterY = (static_cast<float>(std::rand() % 100) / 100.0f - 0.5f) * 0.35f;

    res.dx = stepX + jitterX;
    res.dy = stepY + jitterY;
    res.targetScreen = bestTarget;
    res.active = true;
    return res;
}

} // namespace Features
