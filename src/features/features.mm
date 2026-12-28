#include "features.h"
#include "skin_tables.h"
#include "../core/config.h"
#include "../core/ue4_names.h"
#include "../../offsets.h"
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#include <cmath>
#include <cstdlib>
#include <cstring>

namespace Features {

static uint32_t SelectedSkinID(int catIdx) {
    const auto& sk = Config::Get().skin;
    if (catIdx < 0 || catIdx >= 62) return 0;
    const auto& cat = kSkinCategories[catIdx];
    int idx = sk.selected[catIdx];
    if (idx <= 0 || idx >= cat.count) return 0;
    return cat.ids[idx];
}

static uint32_t MapWeaponIdToSkinId(int32_t baseWpnId) {
    for (int i = 5; i < 54; ++i) {
        const auto& cat = kSkinCategories[i];
        if (cat.count > 0 && static_cast<int32_t>(cat.ids[0]) == baseWpnId) {
            return SelectedSkinID(i);
        }
    }
    return 0;
}

static uint32_t MapVehicleIdToSkinId(int32_t curVehId) {
    for (int i = 54; i < 62; ++i) {
        const auto& cat = kSkinCategories[i];
        for (int j = 0; j < cat.count; ++j) {
            if (static_cast<int32_t>(cat.ids[j]) == curVehId) {
                return SelectedSkinID(i);
            }
        }
    }
    return 0;
}

void ApplyMemoryFeatures(uintptr_t /*world*/, uintptr_t /*pc*/, uintptr_t localPawn) {
    if (!Mem::IsValidPtr(localPawn)) return;
    const auto& mem = Config::Get().mem;

    if (mem.ipadView) {
        uintptr_t cam = Mem::Read<uintptr_t>(localPawn + Offsets::Char_ThirdPersonCam);
        if (Mem::IsValidPtr(cam)) {
            Mem::Write<float>(cam + Offsets::CameraComp_FOV, mem.cameraValue);
        }
    }

    if (mem.fastChute) {
        uintptr_t moveComp = Mem::Read<uintptr_t>(localPawn + Offsets::Char_MoveSpeedComp);
        if (Mem::IsValidPtr(moveComp)) {
            Mem::Write<float>(moveComp + 0x230, 8300.0f);
            float h = 25000.0f;
            Mem::Write<float>(moveComp + 0x258, h);
            Mem::Write<float>(moveComp + 0x25C, h);
            Mem::Write<float>(moveComp + 0x264, h);
            Mem::Write<float>(moveComp + 0x270, h);
            float f = 5000.0f;
            for (uintptr_t o = 0x2A4; o <= 0x2B8; o += 4) Mem::Write<float>(moveComp + o, f);
            Mem::Write<float>(moveComp + 0x398, 40000.0f);
            Mem::Write<float>(moveComp + 0x3A4, 40000.0f);
        }
    }

    uintptr_t wpnMgr = Mem::Read<uintptr_t>(localPawn + Offsets::Char_WeaponMgr);
    if (!Mem::IsValidPtr(wpnMgr)) return;
    uintptr_t currWpn = Mem::Read<uintptr_t>(wpnMgr + Offsets::WeaponMgr_CurrWeapon);
    if (!Mem::IsValidPtr(currWpn)) return;
    if (!UE4Names::IsActorA(currWpn, "STExtraShootWeapon")) return;

    uintptr_t shootEnt = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_ShootEntityAlt);
    uintptr_t attr = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_AttrComp);
    if (!Mem::IsValidPtr(shootEnt)) return;

    if (mem.hitX) {
        struct { float a; float b; } dev = { 100.0f, 1.0f };
        Mem::Write(shootEnt + Offsets::ShootEntity_Crosshair, dev);
    }

    if (mem.smallCrosshair) {
        static const uint8_t zeros[16] = {};
        for (uintptr_t off = 0xB90; off <= 0xC70; off += 0x10) {
            uint8_t probe[16]{};
            if (Mem::SafeRead(shootEnt + off, probe, 16)) {
                std::memcpy(reinterpret_cast<void*>(shootEnt + off), zeros, 16);
            }
        }
        Mem::Write<uint64_t>(shootEnt + 0xC74, 0);
        Mem::Write<uint32_t>(shootEnt + 0xC7C, 0);
    }

    if (mem.noWeaponShake && Mem::IsValidPtr(attr)) {
        Mem::Write<float>(attr + 0x2E8, 0.0f);
        Mem::Write<float>(attr + 0x2EC, 0.0f);
        Mem::Write<float>(attr + 0x2F0, 0.0f);
        Mem::Write<double>(shootEnt + 0xD20, 0.0);
    }
}

void RandomizeSkins() {
    auto& sk = Config::Get().skin;
    for (int i = 0; i < 62; ++i) {
        int cnt = kSkinCategories[i].count;
        sk.selected[i] = (cnt > 1) ? (1 + static_cast<int>(arc4random_uniform(static_cast<uint32_t>(cnt - 1)))) : 0;
    }
}

static bool IsSlotHelm(int32_t id) {
    return (id >= 502001 && id <= 502006) || (id >= 1502001001 && id <= 1502999999);
}

static bool IsSlotBag(int32_t id) {
    return (id >= 501001 && id <= 501015) || (id >= 1501001001 && id <= 1501999999);
}

void ApplySkinMod(uintptr_t world, uintptr_t pc, uintptr_t localPawn) {
    const auto& sk = Config::Get().skin;
    if (!sk.enableModSkin) return;

    uint32_t outfitId = SelectedSkinID(0);
    uint32_t bagId = SelectedSkinID(1);
    uint32_t helmId = SelectedSkinID(2);
    uint32_t chuteId = SelectedSkinID(3);
    uint32_t gliderId = SelectedSkinID(4);

    if (Mem::IsValidPtr(pc) && (sk.lobbySkin || sk.gunInBag || sk.modWeapon)) {
        uintptr_t lobbyWpnMgr = Mem::Read<uintptr_t>(pc + Offsets::PC_LobbyWeaponMgr);
        if (Mem::IsValidPtr(lobbyWpnMgr)) {
            uintptr_t arr = Mem::Read<uintptr_t>(lobbyWpnMgr + Offsets::LobbyWpnMgr_Data);
            int32_t cnt = Mem::Read<int32_t>(lobbyWpnMgr + Offsets::LobbyWpnMgr_Cnt);
            if (Mem::IsValidPtr(arr) && cnt > 0 && cnt <= 200) {
                for (int32_t i = 0; i < cnt; ++i) {
                    uintptr_t item = arr + static_cast<uintptr_t>(i) * Offsets::LobbyWpnMgr_Stride;
                    int32_t curId = Mem::Read<int32_t>(item + 0x4);
                    uint32_t target = MapWeaponIdToSkinId(curId);
                    if (target == 0) continue;
                    uintptr_t subArr = Mem::Read<uintptr_t>(item + 0x20);
                    int32_t subCnt = Mem::Read<int32_t>(item + 0x28);
                    if (Mem::IsValidPtr(subArr) && subCnt > 0 && subCnt <= 32) {
                        for (int32_t j = 0; j < subCnt; ++j) {
                            uintptr_t entry = subArr + static_cast<uintptr_t>(j) * 0x28;
                            uint8_t tag = Mem::Read<uint8_t>(entry);
                            if ((tag == 6 && (sk.lobbySkin || sk.modWeapon)) || (tag == 7 && sk.gunInBag)) {
                                if (Mem::Read<int32_t>(entry + 0x4) != static_cast<int32_t>(target)) {
                                    Mem::Write<int32_t>(entry + 0x4, static_cast<int32_t>(target));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (Mem::IsValidPtr(localPawn)) {
        uintptr_t avatar = Mem::Read<uintptr_t>(localPawn + Offsets::Char_AvatarComp2);
        if (Mem::IsValidPtr(avatar)) {
            uintptr_t slotArr = Mem::Read<uintptr_t>(avatar + Offsets::AvatarComp2_SlotsData);
            int32_t slotCnt = Mem::Read<int32_t>(avatar + Offsets::AvatarComp2_SlotsCnt);
            bool dirty = false;
            if (Mem::IsValidPtr(slotArr) && slotCnt > 0 && slotCnt <= 50) {
                for (int32_t i = 0; i < slotCnt; ++i) {
                    uintptr_t slot = slotArr + static_cast<uintptr_t>(i) * Offsets::AvatarComp2_SlotStride;
                    int32_t curId = Mem::Read<int32_t>(slot + 0x0);
                    int32_t sType = Mem::Read<int32_t>(slot + 0x8);
                    uint32_t want = 0;
                    if (sType == 5 && sk.modOutfit) want = outfitId;
                    else if (sType == 2 && sk.modOutfit && outfitId > 0) want = outfitId;
                    else if (sType == 8 && sk.modHelmet && IsSlotHelm(curId)) want = helmId;
                    else if (sType == 9 && sk.modBackpack && IsSlotBag(curId)) want = bagId;
                    else if (sType == 11 && sk.modParachute) want = chuteId;
                    else if (sType == 15 && sk.modGlider) want = gliderId;
                    if (want > 0 && curId != static_cast<int32_t>(want)) {
                        Mem::Write<int32_t>(slot + 0x0, static_cast<int32_t>(want));
                        dirty = true;
                    }
                }
            }
            if (dirty) {
                uintptr_t fnBody = UE4Names::GetCachedFunction("Function ShadowTrackerExtra.CharacterAvatarComponent2.OnRep_BodySlotStateChanged");
                uintptr_t fnSync = UE4Names::GetCachedFunction("Function ShadowTrackerExtra.CharacterAvatarComponent2.PostBuildAvatarSyncData");
                if (fnBody) { uint32_t zero = 0; UE4Names::ProcessEvent(avatar, fnBody, &zero); }
                if (fnSync) { uint32_t zero = 0; UE4Names::ProcessEvent(avatar, fnSync, &zero); }
            }
        }

        if (sk.modWeapon || sk.killFeed) {
            uintptr_t wMgr = Mem::Read<uintptr_t>(localPawn + Offsets::Char_WeaponMgr);
            uintptr_t currWpn = Mem::IsValidPtr(wMgr) ? Mem::Read<uintptr_t>(wMgr + Offsets::WeaponMgr_CurrWeapon) : 0;
            if (Mem::IsValidPtr(currWpn)) {
                int32_t wid = UE4Names::GetWeaponID(currWpn);
                uint32_t wantWpn = MapWeaponIdToSkinId(wid);
                if (wantWpn > 0) {
                    uintptr_t attData = Mem::Read<uintptr_t>(currWpn + 0x828);
                    int32_t attCnt = Mem::Read<int32_t>(currWpn + 0x830);
                    bool changed = false;
                    if (Mem::IsValidPtr(attData) && attCnt > 0 && attCnt <= 32) {
                        for (int32_t i = 0; i < attCnt; ++i) {
                            uintptr_t slot = attData + static_cast<uintptr_t>(i) * 0x28 + 4;
                            if (Mem::Read<int32_t>(slot) != static_cast<int32_t>(wantWpn)) {
                                Mem::Write<int32_t>(slot, static_cast<int32_t>(wantWpn));
                                changed = true;
                            }
                        }
                    }
                    if (changed) {
                        uintptr_t fnRep = UE4Names::GetCachedFunction("Function ShadowTrackerExtra.STExtraWeapon.OnRep_CurrentWeaponReplicated");
                        uintptr_t fnMesh = UE4Names::GetCachedFunction("Function ShadowTrackerExtra.STExtraWeapon.DelayHandleAvatarMeshChanged");
                        if (fnRep) { uint32_t z = 0; UE4Names::ProcessEvent(currWpn, fnRep, &z); }
                        if (fnMesh) { uint32_t z = 0; UE4Names::ProcessEvent(currWpn, fnMesh, &z); }
                    }
                }
            }
        }

        if (sk.modVehicle) {
            uintptr_t movComp = Mem::Read<uintptr_t>(localPawn + Offsets::Char_MovementComp);
            uintptr_t vehAvatar = Mem::IsValidPtr(movComp) ? Mem::Read<uintptr_t>(movComp + Offsets::CharMove_VehAvatar) : 0;
            if (Mem::IsValidPtr(vehAvatar)) {
                uintptr_t fnGet = UE4Names::GetCachedFunction("Function ShadowTrackerExtra.VehicleAvatarComponent.GetCurrentAvatarID");
                uintptr_t fnSet = UE4Names::GetCachedFunction("Function ShadowTrackerExtra.VehicleAvatarComponent.ChangeItemAvatar");
                if (fnGet && fnSet) {
                    int32_t curVeh = 0;
                    UE4Names::ProcessEvent(vehAvatar, fnGet, &curVeh);
                    uint32_t wantVeh = MapVehicleIdToSkinId(curVeh);
                    if (wantVeh == 0) wantVeh = SelectedSkinID(55);
                    if (wantVeh > 0 && curVeh != static_cast<int32_t>(wantVeh)) {
                        struct { int32_t NewId; bool bSync; } p{ static_cast<int32_t>(wantVeh), true };
                        UE4Names::ProcessEvent(vehAvatar, fnSet, &p);
                    }
                }
            }
        }

        if (sk.deathBox && Mem::IsValidPtr(world) && Mem::IsValidPtr(pc)) {
            int32_t pcTeam = Mem::Read<int32_t>(pc + Offsets::PC_TeamOrID);
            uintptr_t level = Mem::Read<uintptr_t>(world + Offsets::UWorld_PersistentLevel);
            std::vector<uintptr_t> actors;
            if (pcTeam > 0 && UE4::DecryptActorArray(level, actors)) {
                for (uintptr_t a : actors) {
                    if (!Mem::IsValidPtr(a) || !UE4Names::IsActorA(a, "PlayerTombBox")) continue;
                    uintptr_t inst = Mem::Read<uintptr_t>(a + Offsets::TombBox_Instigator);
                    if (!Mem::IsValidPtr(inst) || Mem::Read<int32_t>(inst + Offsets::Char_TeamID) != pcTeam) continue;
                    int32_t wId = Mem::Read<int32_t>(a + Offsets::TombBox_WeaponID);
                    uint32_t skinId = MapWeaponIdToSkinId(wId);
                    if (skinId == 0) continue;
                    uintptr_t boxComp = Mem::Read<uintptr_t>(a + Offsets::TombBox_AvatarComp);
                    uintptr_t vt = Mem::IsValidPtr(boxComp) ? Mem::Read<uintptr_t>(boxComp) : 0;
                    uintptr_t fn = Mem::IsValidPtr(vt) ? Mem::Read<uintptr_t>(vt + Offsets::TombBox_AvatarVIdx * sizeof(uintptr_t)) : 0;
                    if (Mem::IsValidPtr(fn)) {
                        reinterpret_cast<void(*)(uintptr_t, uint32_t, int)>(fn)(boxComp, skinId, 1);
                    }
                }
            }
        }
    }
}

void ResetGuestAccount() {
    NSArray *secClasses = @[
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword,
        (__bridge id)kSecClassCertificate,
        (__bridge id)kSecClassKey,
        (__bridge id)kSecClassIdentity
    ];
    for (id secClass in secClasses) {
        // Enumerate all matching keychain items (including access-group & sync items) and delete individually
        for (id syncVal in @[ (__bridge id)kCFBooleanFalse, (__bridge id)kCFBooleanTrue, (__bridge id)kSecAttrSynchronizableAny ]) {
            CFTypeRef res = nullptr;
            NSDictionary *q = @{
                (__bridge id)kSecClass : secClass,
                (__bridge id)kSecAttrSynchronizable : syncVal,
                (__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitAll,
                (__bridge id)kSecReturnAttributes : @YES
            };
            if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &res) == errSecSuccess && res) {
                NSArray *items = CFBridgingRelease(res);
                if ([items isKindOfClass:[NSArray class]]) {
                    for (NSDictionary *attrs in items) {
                        NSMutableDictionary *delQ = [NSMutableDictionary dictionary];
                        delQ[(__bridge id)kSecClass] = secClass;
                        if (attrs[(__bridge id)kSecAttrAccount]) delQ[(__bridge id)kSecAttrAccount] = attrs[(__bridge id)kSecAttrAccount];
                        if (attrs[(__bridge id)kSecAttrService]) delQ[(__bridge id)kSecAttrService] = attrs[(__bridge id)kSecAttrService];
                        if (attrs[(__bridge id)kSecAttrAccessGroup]) delQ[(__bridge id)kSecAttrAccessGroup] = attrs[(__bridge id)kSecAttrAccessGroup];
                        if (attrs[(__bridge id)kSecAttrServer]) delQ[(__bridge id)kSecAttrServer] = attrs[(__bridge id)kSecAttrServer];
                        if (attrs[(__bridge id)kSecAttrGeneric]) delQ[(__bridge id)kSecAttrGeneric] = attrs[(__bridge id)kSecAttrGeneric];
                        SecItemDelete((__bridge CFDictionaryRef)delQ);
                    }
                }
            }
        }
        SecItemDelete((__bridge CFDictionaryRef)@{ (__bridge id)kSecClass : secClass });
        SecItemDelete((__bridge CFDictionaryRef)@{
            (__bridge id)kSecClass : secClass,
            (__bridge id)kSecAttrSynchronizable : (__bridge id)kSecAttrSynchronizableAny
        });
    }

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    for (NSString *key in [[ud dictionaryRepresentation] allKeys]) {
        [ud removeObjectForKey:key];
    }
    NSString *bundleId = [[NSBundle mainBundle] bundleIdentifier];
    if (bundleId) {
        [ud removePersistentDomainForName:bundleId];
    }
    [ud synchronize];
    [NSUserDefaults resetStandardUserDefaults];

    NSHTTPCookieStorage *cs = [NSHTTPCookieStorage sharedHTTPCookieStorage];
    for (NSHTTPCookie *ck in [cs.cookies copy]) [cs deleteCookie:ck];
    [[NSURLCache sharedURLCache] removeAllCachedResponses];
    [UIPasteboard generalPasteboard].items = @[];

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *home = NSHomeDirectory();
    NSArray<NSString *> *wipeDirs = @[
        @"Library/Preferences",
        @"Library/Caches",
        @"Library/Cookies",
        @"Library/WebKit",
        @"Library/Application Support",
        @"Library/HTTPStorages",
        @"Library/Saved Application State",
        @"Library/SplashBoard",
        @"tmp"
    ];
    for (NSString *rel in wipeDirs) {
        NSString *dir = [home stringByAppendingPathComponent:rel];
        NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:dir error:nil];
        for (NSString *item in items) {
            [fm removeItemAtPath:[dir stringByAppendingPathComponent:item] error:nil];
        }
    }

    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject
                     ?: [home stringByAppendingPathComponent:@"Documents"];
    // Top-level Documents cleanup: keep ShadowTrackerExtra (handled selectively) and paks/content, wipe everything else (INTL, MSDK, iTop, GCloud, VNG, mmkv, etc.)
    NSArray<NSString *> *docTop = [fm contentsOfDirectoryAtPath:docs error:nil];
    for (NSString *item in docTop) {
        NSString *low = item.lowercaseString;
        if ([low isEqualToString:@"shadowtrackerextra"] || [low containsString:@"pak"] || [low isEqualToString:@"content"]) {
            continue;
        }
        [fm removeItemAtPath:[docs stringByAppendingPathComponent:item] error:nil];
    }

    // Inside Documents/ShadowTrackerExtra: wipe sibling folders/files except Saved, Content, Paks
    NSString *stDir = [docs stringByAppendingPathComponent:@"ShadowTrackerExtra"];
    NSArray<NSString *> *stTop = [fm contentsOfDirectoryAtPath:stDir error:nil];
    for (NSString *item in stTop) {
        NSString *low = item.lowercaseString;
        if ([low isEqualToString:@"saved"] || [low isEqualToString:@"content"] || [low containsString:@"pak"]) {
            continue;
        }
        [fm removeItemAtPath:[stDir stringByAppendingPathComponent:item] error:nil];
    }

    // Inside Documents/ShadowTrackerExtra/Saved: wipe all account/save/SDK/config folders while keeping Paks/Content/Movies
    NSString *savedDir = [stDir stringByAppendingPathComponent:@"Saved"];
    NSArray<NSString *> *savedTop = [fm contentsOfDirectoryAtPath:savedDir error:nil];
    for (NSString *item in savedTop) {
        NSString *low = item.lowercaseString;
        if ([low containsString:@"pak"] || [low isEqualToString:@"movies"] || [low isEqualToString:@"content"]) {
            continue;
        }
        [fm removeItemAtPath:[savedDir stringByAppendingPathComponent:item] error:nil];
    }
}

static FVector2D PickPlayerBoneScreen(const UE4::PlayerSnapshot& p, int boneMode, float cx, float cy) {
    if (boneMode == 0 && p.bonesScreenOk[UE4::B_HEAD]) return p.screenBones[UE4::B_HEAD];
    if (boneMode == 1 && p.bonesScreenOk[UE4::B_NECK]) return p.screenBones[UE4::B_NECK];
    if (boneMode == 2 && p.bonesScreenOk[UE4::B_PELVIS]) return p.screenBones[UE4::B_PELVIS];
    if (boneMode == 3) {
        int idxs[3] = { UE4::B_HEAD, UE4::B_NECK, UE4::B_PELVIS };
        float bestD = 1e9f;
        FVector2D best = p.screenHead;
        for (int idx : idxs) {
            if (!p.bonesScreenOk[idx]) continue;
            float dx = p.screenBones[idx].X - cx, dy = p.screenBones[idx].Y - cy;
            float d = dx * dx + dy * dy;
            if (d < bestD) { bestD = d; best = p.screenBones[idx]; }
        }
        return best;
    }
    return p.screenHead;
}

AimTargetInfo UpdateZoloAimbot(uintptr_t /*world*/, uintptr_t /*pc*/, uintptr_t localPawn,
    const std::vector<UE4::PlayerSnapshot>& players, float screenW, float screenH)
{
    AimTargetInfo out;
    const auto& aim = Config::Get().aim;
    if (!aim.enabled || !Mem::IsValidPtr(localPawn)) return out;

    float cx = screenW * 0.5f, cy = screenH * 0.5f;
    out.aimFovCenter = { cx, cy };
    out.fovRadiusPx = aim.fov;

    bool isFiring = (Mem::Read<uint8_t>(localPawn + Offsets::Char_bIsFiring) & 1) != 0;
    bool isADS = (Mem::Read<uint8_t>(localPawn + 0x5D4) & 1) != 0 ||
                 (Mem::Read<uint8_t>(localPawn + 0x114C) != 0);
    if (!isADS) {
        static uintptr_t fnAds = 0;
        if (!fnAds) fnAds = UE4Names::GetCachedFunction("Function ShadowTrackerExtra.STExtraPlayerCharacter.GetIsGunADS");
        if (fnAds) {
            uint8_t adsRet = 0;
            UE4Names::ProcessEvent(localPawn, fnAds, &adsRet);
            isADS = (adsRet & 1) != 0;
        }
    }
    bool trigOk = (aim.triggerMode == 3) ||
                  (aim.triggerMode == 0 && isFiring) ||
                  (aim.triggerMode == 1 && isADS) ||
                  (aim.triggerMode == 2 && (isFiring || isADS));
    out.firing = isFiring;
    if (!trigOk) return out;

    float bestD = aim.fov;
    const UE4::PlayerSnapshot* bestP = nullptr;
    FVector2D bestPt{};

    for (const auto& p : players) {
        if (!p.onScreen || p.isTeammate) continue;
        if (aim.skipBot && p.isBot) continue;
        if (aim.skipKnock && p.isKnocked) continue;
        if (aim.checkVisible && !p.isVisible) continue;
        if (p.distanceMeters > aim.aimDistance) continue;

        FVector2D pt = PickPlayerBoneScreen(p, aim.targetBone, cx, cy);
        float dx = pt.X - cx, dy = pt.Y - cy;
        float d = std::sqrtf(dx * dx + dy * dy);
        if (d < bestD) { bestD = d; bestP = &p; bestPt = pt; }
    }
    if (!bestP) return out;

    out.hasTarget = true;
    out.targetScreen = bestPt;

    static uintptr_t fnYaw = 0, fnPitch = 0;
    if (!fnYaw) fnYaw = UE4Names::GetCachedFunction("Function Engine.Pawn.AddControllerYawInput");
    if (!fnPitch) fnPitch = UE4Names::GetCachedFunction("Function Engine.Pawn.AddControllerPitchInput");
    if (fnYaw && fnPitch) {
        float smooth = (aim.aimSpeed < 1.0f) ? 1.0f : aim.aimSpeed;
        float dyaw = ((bestPt.X - cx) / cx) * (20.0f / smooth);
        float dpitch = -((bestPt.Y - cy) / cy) * (20.0f / smooth);
        if (aim.macroRecoil && isFiring) dpitch -= aim.macroValue * 0.1f;
        if (aim.distRecoilComp && isFiring) dpitch -= (bestP->distanceMeters / 100.0f) * aim.recoilValue * 0.08f;
        UE4Names::ProcessEvent(localPawn, fnYaw, &dyaw);
        UE4Names::ProcessEvent(localPawn, fnPitch, &dpitch);
    }
    return out;
}

AimTargetInfo UpdateTouchAimbot(uintptr_t localPawn,
    const FMinimalViewInfo& pov,
    const std::vector<UE4::PlayerSnapshot>& players,
    float screenW, float screenH, bool hasCameraTouch)
{
    AimTargetInfo out;
    const auto& ca = Config::Get().custom;
    if (!ca.enabled) return out;

    float cx = screenW * 0.5f, cy = screenH * 0.5f;
    out.aimFovCenter = { cx, cy };
    out.fovRadiusPx = ca.fovRadius;

    bool isFiring = Mem::IsValidPtr(localPawn) && ((Mem::Read<uint8_t>(localPawn + Offsets::Char_bIsFiring) & 1) != 0);
    bool isADS = Mem::IsValidPtr(localPawn) &&
                 (((Mem::Read<uint8_t>(localPawn + 0x5D4) & 1) != 0) ||
                  (Mem::Read<uint8_t>(localPawn + 0x114C) != 0));
    if (!isADS && Mem::IsValidPtr(localPawn)) {
        static uintptr_t fnAds = 0;
        if (!fnAds) fnAds = UE4Names::GetCachedFunction("Function ShadowTrackerExtra.STExtraPlayerCharacter.GetIsGunADS");
        if (fnAds) {
            uint8_t adsRet = 0;
            UE4Names::ProcessEvent(localPawn, fnAds, &adsRet);
            isADS = (adsRet & 1) != 0;
        }
    }
    out.firing = isFiring;

    bool trigOk = (ca.triggerMode == 3 && (hasCameraTouch || isFiring || isADS)) ||
                  (ca.triggerMode == 0 && isFiring) ||
                  (ca.triggerMode == 1 && (hasCameraTouch || isADS)) ||
                  (ca.triggerMode == 2 && (isFiring || hasCameraTouch || isADS));

    static uintptr_t s_lockedActor = 0;
    const UE4::PlayerSnapshot* target = nullptr;
    FVector2D targetPt{};

    auto pickBone3D = [&](const UE4::PlayerSnapshot& p, FVector2D& outPt) -> FVector {
        int bIdx = UE4::B_HEAD;
        if (ca.targetBone == 1) bIdx = UE4::B_NECK;
        else if (ca.targetBone == 2) bIdx = UE4::B_PELVIS;
        else if (ca.targetBone == 3) {
            int idxs[5] = { UE4::B_HEAD, UE4::B_NECK, UE4::B_PELVIS, UE4::B_R_UPPERARM, UE4::B_L_UPPERARM };
            float bestD = 1e9f;
            for (int idx : idxs) {
                if (!p.bonesScreenOk[idx]) continue;
                if (ca.checkVisible && !p.boneVisible[idx]) continue;
                float d = std::hypotf(p.screenBones[idx].X - cx, p.screenBones[idx].Y - cy);
                if (d < bestD) { bestD = d; bIdx = idx; }
            }
        }
        outPt = p.bonesScreenOk[bIdx] ? p.screenBones[bIdx] : p.screenHead;
        return p.bones[bIdx];
    };

    FVector targetBone3D{};
    if (s_lockedActor) {
        for (const auto& p : players) {
            if (p.actor != s_lockedActor || !p.onScreen || p.isTeammate) continue;
            if (ca.ignoreBots && p.isBot) break;
            if (ca.ignoreKnock && p.isKnocked) break;
            if (ca.checkVisible && !p.isVisible) break;
            if (p.distanceMeters > ca.maxDistance) break;
            FVector2D pt{};
            FVector b3 = pickBone3D(p, pt);
            float d = std::hypotf(pt.X - cx, pt.Y - cy);
            if (d <= ca.fovRadius * 1.25f) {
                target = &p; targetPt = pt; targetBone3D = b3;
            }
            break;
        }
        if (!target) s_lockedActor = 0;
    }

    if (!target) {
        float bestD = ca.fovRadius;
        for (const auto& p : players) {
            if (!p.onScreen || p.isTeammate) continue;
            if (ca.ignoreBots && p.isBot) continue;
            if (ca.ignoreKnock && p.isKnocked) continue;
            if (ca.checkVisible && !p.isVisible) continue;
            if (p.distanceMeters > ca.maxDistance) continue;
            FVector2D pt{};
            FVector b3 = pickBone3D(p, pt);
            float d = std::hypotf(pt.X - cx, pt.Y - cy);
            if (d < bestD) { bestD = d; target = &p; targetPt = pt; targetBone3D = b3; }
        }
        if (target) s_lockedActor = target->actor;
    }

    if (!target) return out;
    out.hasTarget = true;
    out.targetScreen = targetPt;

    if (!trigOk) return out;

    float bulletSpeed = 820.0f;
    uintptr_t wMgr = Mem::IsValidPtr(localPawn) ? Mem::Read<uintptr_t>(localPawn + Offsets::Char_WeaponMgr) : 0;
    uintptr_t currWpn = Mem::IsValidPtr(wMgr) ? Mem::Read<uintptr_t>(wMgr + Offsets::WeaponMgr_CurrWeapon) : 0;
    if (Mem::IsValidPtr(currWpn)) {
        uintptr_t se = 0;
        uintptr_t wpn0 = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_ShootEntity);
        if (Mem::IsValidPtr(wpn0)) {
            uintptr_t sub = Mem::Read<uintptr_t>(wpn0 + Offsets::ShootEntity_BulletEnt);
            if (Mem::IsValidPtr(sub)) se = sub;
        }
        if (!Mem::IsValidPtr(se)) se = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_ShootEntityAlt);
        float spd = Mem::IsValidPtr(se) ? Mem::Read<float>(se + Offsets::Bullet_FireSpeed) : 0.0f;
        if (spd > 5000.0f) bulletSpeed = spd / 100.0f; // cm/s -> m/s
    }

    float leadTime = (target->distanceMeters / bulletSpeed) * ca.predScale;
    FVector predWorld{
        targetBone3D.X + target->velocity.X * leadTime,
        targetBone3D.Y + target->velocity.Y * leadTime,
        targetBone3D.Z + target->velocity.Z * leadTime
    };
    FVector2D predScreen = targetPt;
    WorldToScreen(predWorld, pov, screenW, screenH, predScreen);
    out.targetScreen = predScreen;

    float errX = predScreen.X - cx;
    float errY = predScreen.Y - cy;
    float errMag = std::hypotf(errX, errY);

    if (errMag > ca.deadzone) {
        float smooth = (ca.smooth < 1.2f) ? 1.2f : ca.smooth;
        float sx = (errX / smooth) * ca.xSpeed;
        float sy = (errY / smooth) * ca.ySpeed;
        if (isFiring && ca.recoilPull > 0.0f) {
            sy += ca.recoilPull;
        }
        float mag = std::hypotf(sx, sy);
        if (mag > ca.maxStepPx && mag > 0.001f) {
            float k = ca.maxStepPx / mag;
            sx *= k;
            sy *= k;
        }
        out.dx = sx;
        out.dy = sy;
    } else if (isFiring && ca.recoilPull > 0.0f) {
        out.dy = ca.recoilPull * 0.5f;
    }
    return out;
}

} // namespace Features