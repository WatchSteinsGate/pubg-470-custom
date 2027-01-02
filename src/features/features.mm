#include "features.h"
#include "backtrack.h"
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

template <typename T>
static inline void WriteIfChanged(uintptr_t addr, const T& val) {
    T cur{};
    if (Mem::SafeRead(addr, &cur, sizeof(T)) && std::memcmp(&cur, &val, sizeof(T)) == 0) {
        return;
    }
    Mem::Write<T>(addr, val);
}

void ApplyMemoryFeatures(uintptr_t /*world*/, uintptr_t /*pc*/, uintptr_t localPawn) {
    if (!Mem::IsValidPtr(localPawn)) return;
    if ((Mem::Read<uint8_t>(localPawn + Offsets::Char_bDead) & 1u) != 0 ||
        Mem::Read<float>(localPawn + Offsets::Char_Health) <= 0.0f) {
        return;
    }
    const auto& mem = Config::Get().mem;

    if (mem.ipadView) {
        uintptr_t cam = Mem::Read<uintptr_t>(localPawn + Offsets::Char_ThirdPersonCam);
        if (Mem::IsValidPtr(cam)) {
            WriteIfChanged<float>(cam + Offsets::CameraComp_FOV, mem.cameraValue);
        }
    }

    if (mem.fastChute) {
        uintptr_t moveComp = Mem::Read<uintptr_t>(localPawn + Offsets::Char_MoveSpeedComp);
        if (Mem::IsValidPtr(moveComp)) {
            WriteIfChanged<float>(moveComp + 0x230, 8300.0f);
            float h = 25000.0f;
            WriteIfChanged<float>(moveComp + 0x258, h);
            WriteIfChanged<float>(moveComp + 0x25C, h);
            WriteIfChanged<float>(moveComp + 0x264, h);
            WriteIfChanged<float>(moveComp + 0x270, h);
            float f = 5000.0f;
            for (uintptr_t o = 0x2A4; o <= 0x2B8; o += 4) WriteIfChanged<float>(moveComp + o, f);
            WriteIfChanged<float>(moveComp + 0x398, 40000.0f);
            WriteIfChanged<float>(moveComp + 0x3A4, 40000.0f);
        }
    }

    uintptr_t wpnMgr = Mem::Read<uintptr_t>(localPawn + Offsets::Char_WeaponMgr);
    if (!Mem::IsValidPtr(wpnMgr)) return;
    uintptr_t currWpn = Mem::Read<uintptr_t>(wpnMgr + Offsets::WeaponMgr_CurrWeapon);
    if (!Mem::IsValidPtr(currWpn)) return;
    if (!UE4Names::IsActorA(currWpn, "STExtraShootWeapon")) return;
    int32_t wpnId = Mem::Read<int32_t>(currWpn + Offsets::Weapon_ItemID);
    if (wpnId >= 108000 && wpnId <= 108007) return;

    uintptr_t shootEnt = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_ShootEntityAlt);
    uintptr_t attr = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_AttrComp);
    if (!Mem::IsValidPtr(shootEnt)) return;

    if (mem.hitX) {
        struct { float a; float b; } dev = { 100.0f, 1.0f };
        WriteIfChanged(shootEnt + Offsets::ShootEntity_Crosshair, dev);
    }

    if (mem.smallCrosshair) {
        // Exact PxExtObjc range (0x277520c..0x2775248): skips 0xBF8..0xC24 so weapon damage/hitreg stays intact
        static const uint8_t zeros[32] = {};
        for (uintptr_t off = 0xB90; off <= 0xBE0; off += 0x10) {
            uint8_t probe[16]{};
            if (Mem::SafeRead(shootEnt + off, probe, 16) && std::memcmp(probe, zeros, 16) != 0) {
                std::memcpy(reinterpret_cast<void*>(shootEnt + off), zeros, 16);
            }
        }
        WriteIfChanged<uint64_t>(shootEnt + 0xBF0, 0);
        uint8_t probe32[32]{};
        if (Mem::SafeRead(shootEnt + 0xC24, probe32, 32) && std::memcmp(probe32, zeros, 32) != 0) {
            std::memcpy(reinterpret_cast<void*>(shootEnt + 0xC24), zeros, 32);
        }
        if (Mem::SafeRead(shootEnt + 0xC44, probe32, 32) && std::memcmp(probe32, zeros, 32) != 0) {
            std::memcpy(reinterpret_cast<void*>(shootEnt + 0xC44), zeros, 32);
        }
        if (Mem::SafeRead(shootEnt + 0xC60, probe32, 16) && std::memcmp(probe32, zeros, 16) != 0) {
            std::memcpy(reinterpret_cast<void*>(shootEnt + 0xC60), zeros, 16);
        }
        WriteIfChanged<uint64_t>(shootEnt + 0xC74, 0);
        WriteIfChanged<uint32_t>(shootEnt + 0xC7C, 0);
    }

    if (mem.noRecoil) {
        static constexpr uintptr_t kRecoilFactors[] = {
            Offsets::ShootEnt_AccVRecoil, Offsets::ShootEnt_AccRecovery,
            Offsets::ShootEnt_AccHRecoil, Offsets::ShootEnt_AccDeviation,
            Offsets::ShootEnt_GameDeviation, Offsets::ShootEnt_GameDevAccuracy,
            Offsets::ShootEnt_ShotGunCenterPerc, Offsets::ShootEnt_ShotGunVSpread,
            Offsets::ShootEnt_ShotGunHSpread, Offsets::ShootEnt_VehDevAngle,
        };
        constexpr int kNumRecoilFactors = static_cast<int>(sizeof(kRecoilFactors) / sizeof(kRecoilFactors[0]));
        static uintptr_t s_lastShootEnt = 0;
        static float s_base[kNumRecoilFactors] = {};
        static float s_written[kNumRecoilFactors] = {};
        float strength = mem.noRecoilStrength;
        if (strength < 0.0f) strength = 0.0f;
        if (strength > 1.0f) strength = 1.0f;
        float keep = 1.0f - strength;
        if (s_lastShootEnt != shootEnt) {
            s_lastShootEnt = shootEnt;
            std::memset(s_base, 0, sizeof(s_base));
            std::memset(s_written, 0, sizeof(s_written));
        }
        for (int i = 0; i < kNumRecoilFactors; ++i) {
            uintptr_t off = kRecoilFactors[i];
            float v = Mem::Read<float>(shootEnt + off);
            if (!std::isfinite(v) || v == 0.0f || v <= -4.0f || v >= 4.0f) continue;
            if (s_base[i] == 0.0f) {
                s_base[i] = v;
            } else if (std::fabsf(v - s_written[i]) > 0.02f && std::fabsf(v - s_base[i]) > 0.02f) {
                s_base[i] = v;
            }
            s_written[i] = s_base[i] * keep;
            WriteIfChanged<float>(shootEnt + off, s_written[i]);
        }
    }

    if (mem.noWeaponShake && Mem::IsValidPtr(attr)) {
        WriteIfChanged<float>(attr + 0x2E8, 0.0f);
        WriteIfChanged<float>(attr + 0x2EC, 0.0f);
        WriteIfChanged<float>(attr + 0x2F0, 0.0f);
        WriteIfChanged<double>(shootEnt + 0xD20, 0.0);
    }
}

void RandomizeSkins() {
    auto& sk = Config::Get().skin;
    for (int i = 0; i < 62; ++i) {
        int cnt = kSkinCategories[i].count;
        sk.selected[i] = (cnt > 1) ? (1 + static_cast<int>(arc4random_uniform(static_cast<uint32_t>(cnt - 1)))) : 0;
    }
}

enum GearKind {
    kGearNone = 0,
    kGearBackpack = 1,
    kGearHelmet = 2,
    kGearArmor = 3,
    kGearAttachment = 4,
};

// Item-ID families (4.7.0): 501xxx backpack, 502xxx helmet, 503xxx armor/vest,
// 1501.. / 1502.. / 1503.. skinned variants; 201xxx..209xxx weapon attachments.
static int GearKindFromId(int32_t id) {
    if ((id >= 501001 && id <= 501999) || (id >= 1501001001 && id <= 1501999999)) return kGearBackpack;
    if ((id >= 502001 && id <= 502999) || (id >= 1502001001 && id <= 1502999999)) return kGearHelmet;
    if ((id >= 503001 && id <= 503999) || (id >= 1503001001 && id <= 1503999999)) return kGearArmor;
    if (id >= 201001 && id <= 209999) return kGearAttachment;
    return kGearNone;
}

// Gear families repeat Lv1..Lv3 (xx1/xx4 = Lv1, xx2/xx5 = Lv2, xx3/xx6 = Lv3).
static int GearLevelFromId(int32_t id) {
    int32_t tail = id % 100;
    if (tail <= 0) return 0;
    int32_t lv = tail % 3;
    return lv == 0 ? 3 : lv;
}

static bool IsWeaponId(int32_t id) {
    int32_t cat = id / 1000;
    return cat >= 101 && cat <= 108;
}

static bool IsSlotHelm(int32_t id) { return GearKindFromId(id) == kGearHelmet && GearLevelFromId(id) >= 1; }
static bool IsSlotBag(int32_t id) { return GearKindFromId(id) == kGearBackpack && GearLevelFromId(id) >= 1; }
static bool IsSlotVest(int32_t id) { return GearKindFromId(id) == kGearArmor && GearLevelFromId(id) >= 1; }

void ApplySkinMod(uintptr_t world, uintptr_t pc, uintptr_t localPawn) {
    const auto& sk = Config::Get().skin;
    if (!sk.enableModSkin) return;

    uint32_t outfitId = SelectedSkinID(0);
    uint32_t bagId = SelectedSkinID(1);
    uint32_t helmId = SelectedSkinID(2);
    uint32_t chuteId = SelectedSkinID(3);
    uint32_t gliderId = SelectedSkinID(4);
    uint32_t armorId = sk.modArmor ? sk.armorSkinId : 0;

    // EAvatarSlotType (4.7.0 survey): 8 = Backpack, 9 = Helmet, 10 = Armor.
    constexpr int32_t kSlotBackpack = 8;
    constexpr int32_t kSlotHelmet = 9;
    constexpr int32_t kSlotArmor = 10;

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
                    else if (sType == kSlotBackpack && sk.modBackpack && IsSlotBag(curId)) want = bagId;
                    else if (sType == kSlotHelmet && sk.modHelmet && IsSlotHelm(curId)) want = helmId;
                    else if (sType == kSlotArmor && sk.modArmor && armorId > 0 && IsSlotVest(curId)) want = armorId;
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
                            int32_t entryId = Mem::Read<int32_t>(slot);
                            if (entryId != 0 && GearKindFromId(entryId) != kGearAttachment && !IsWeaponId(entryId)) continue;
                            if (entryId != static_cast<int32_t>(wantWpn)) {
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
                        if (attrs[(__bridge id)kSecAttrLabel]) delQ[(__bridge id)kSecAttrLabel] = attrs[(__bridge id)kSecAttrLabel];
                        if (attrs[(__bridge id)kSecAttrApplicationTag]) delQ[(__bridge id)kSecAttrApplicationTag] = attrs[(__bridge id)kSecAttrApplicationTag];
                        if (attrs[(__bridge id)kSecAttrSynchronizable]) delQ[(__bridge id)kSecAttrSynchronizable] = attrs[(__bridge id)kSecAttrSynchronizable];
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
    [fm removeItemAtPath:[home stringByAppendingPathComponent:@"Library/Preferences/.z_idfv"] error:nil];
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

static float WrapAngle180(float deg) {
    while (deg > 180.0f) deg -= 360.0f;
    while (deg < -180.0f) deg += 360.0f;
    return deg;
}

struct WeaponBallistics {
    float speedCm = 80000.0f;   // muzzle velocity in cm/s
    float dragPerM = 0.00075f;  // aerodynamic slowdown per meter past 80m
    float gravityScale = 0.85f; // PUBG Mobile effective gravity factor vs 980 cm/s^2
    float zeroDistM = 100.0f;   // PUBG default sight zeroing distance (m)
    bool  isSniper = false;     // bolt-action SR (AWM/M24/Kar98k/Mosin/AMR/Win94)
    bool  isDMR = false;        // DMR (Mini14/SLR/SKS/Mk14/QBU/VSS/Mk12)
};

static WeaponBallistics GetWeaponBallistics(uintptr_t localPawn) {
    WeaponBallistics wb;
    uintptr_t wMgr = Mem::IsValidPtr(localPawn) ? Mem::Read<uintptr_t>(localPawn + Offsets::Char_WeaponMgr) : 0;
    uintptr_t currWpn = Mem::IsValidPtr(wMgr) ? Mem::Read<uintptr_t>(wMgr + Offsets::WeaponMgr_CurrWeapon) : 0;
    if (!Mem::IsValidPtr(currWpn)) return wb;

    int32_t wid = UE4Names::GetWeaponID(currWpn);
    // Known PUBG Mobile weapon ballistic profiles (fallback & class classification)
    switch (wid) {
        // Bolt-action Snipers
        case 103003: wb = { 94500.0f, 0.00050f, 0.80f, 100.0f, true,  false }; break; // AWM
        case 103002: wb = { 79000.0f, 0.00060f, 0.82f, 100.0f, true,  false }; break; // M24
        case 103001: wb = { 76000.0f, 0.00065f, 0.82f, 100.0f, true,  false }; break; // Kar98k
        case 103011: wb = { 76000.0f, 0.00065f, 0.82f, 100.0f, true,  false }; break; // Mosin
        case 103012: wb = { 98000.0f, 0.00045f, 0.78f, 100.0f, true,  false }; break; // AMR
        case 103004: wb = { 76000.0f, 0.00070f, 0.82f, 100.0f, true,  false }; break; // Win94
        // DMRs
        case 103007: wb = { 99000.0f, 0.00055f, 0.80f, 100.0f, false, true  }; break; // Mini14
        case 103010: wb = { 94500.0f, 0.00055f, 0.80f, 100.0f, false, true  }; break; // QBU
        case 103008: wb = { 85300.0f, 0.00065f, 0.82f, 100.0f, false, true  }; break; // Mk14
        case 103009: wb = { 84000.0f, 0.00065f, 0.82f, 100.0f, false, true  }; break; // SLR
        case 103005: wb = { 80000.0f, 0.00070f, 0.82f, 100.0f, false, true  }; break; // SKS
        case 103102: wb = { 79000.0f, 0.00060f, 0.82f, 100.0f, true,  false }; break; // DSR
        case 103103: wb = { 87000.0f, 0.00065f, 0.82f, 100.0f, false, true  }; break; // M1 Garand
        case 103100: wb = { 93000.0f, 0.00055f, 0.80f, 100.0f, false, true  }; break; // Mk12
        case 103006: wb = { 33000.0f, 0.00120f, 0.90f, 100.0f, false, true  }; break; // VSS (subsonic!)
        // 5.56 ARs
        case 101004: wb = { 88000.0f, 0.00075f, 0.82f, 100.0f, false, false }; break; // M416
        case 101003: wb = { 87000.0f, 0.00075f, 0.82f, 100.0f, false, false }; break; // SCAR-L
        case 101002: wb = { 90000.0f, 0.00070f, 0.82f, 100.0f, false, false }; break; // M16A4
        case 101006: wb = { 94000.0f, 0.00070f, 0.82f, 100.0f, false, false }; break; // AUG
        case 101007: wb = { 87000.0f, 0.00075f, 0.82f, 100.0f, false, false }; break; // QBZ
        case 101010: wb = { 87000.0f, 0.00075f, 0.82f, 100.0f, false, false }; break; // G36C
        case 101100: wb = { 92500.0f, 0.00070f, 0.82f, 100.0f, false, false }; break; // FAMAS
        case 101101: wb = { 87000.0f, 0.00075f, 0.82f, 100.0f, false, false }; break; // ASM Abakan
        case 101102: wb = { 71500.0f, 0.00085f, 0.85f, 100.0f, false, false }; break; // ACE32
        // 7.62 ARs
        case 101001: wb = { 71500.0f, 0.00085f, 0.85f, 100.0f, false, false }; break; // AKM
        case 101005: wb = { 71500.0f, 0.00085f, 0.85f, 100.0f, false, false }; break; // Groza
        case 101008: wb = { 71500.0f, 0.00085f, 0.85f, 100.0f, false, false }; break; // M762
        case 101009: wb = { 78000.0f, 0.00080f, 0.84f, 100.0f, false, false }; break; // Mk47
        case 101012: wb = { 72000.0f, 0.00085f, 0.85f, 100.0f, false, false }; break; // HoneyBadger
        // LMGs
        case 105001: wb = { 91500.0f, 0.00075f, 0.82f, 100.0f, false, false }; break; // M249
        case 105002: wb = { 71500.0f, 0.00085f, 0.85f, 100.0f, false, false }; break; // DP-28
        case 105010: wb = { 82000.0f, 0.00080f, 0.84f, 100.0f, false, false }; break; // MG3
        // SMGs
        case 102001: wb = { 35000.0f, 0.00120f, 0.90f,  50.0f, false, false }; break; // UZI
        case 102002: wb = { 36000.0f, 0.00110f, 0.90f,  50.0f, false, false }; break; // UMP
        case 102003: wb = { 35000.0f, 0.00120f, 0.90f,  50.0f, false, false }; break; // Vector
        case 102004: wb = { 28000.0f, 0.00120f, 0.90f,  50.0f, false, false }; break; // Thompson
        case 102005: wb = { 40800.0f, 0.00110f, 0.90f,  50.0f, false, false }; break; // Bizon
        case 102007: wb = { 40000.0f, 0.00110f, 0.90f,  50.0f, false, false }; break; // MP5K
        case 102105: wb = { 40000.0f, 0.00110f, 0.90f,  50.0f, false, false }; break; // P90
        case 106008: wb = { 38000.0f, 0.00120f, 0.90f,  50.0f, false, false }; break; // Skorpion
        case 106011: wb = { 38000.0f, 0.00120f, 0.90f,  50.0f, false, false }; break; // Dual MP7
        default:
            if (wid / 1000 == 103) wb.isDMR = true;
            else if (wid / 1000 == 102) { wb.speedCm = 38000.0f; wb.zeroDistM = 50.0f; }
            break;
    }

    // Override speed with live engine value when valid (handles attachments / game patches / custom WOW guns)
    float fnSpd = UE4Names::GetWeaponBulletFireSpeed(currWpn);
    if (fnSpd >= 20000.0f && fnSpd <= 180000.0f) {
        wb.speedCm = fnSpd;
        return wb;
    }
    uintptr_t se = 0;
    uintptr_t wpn0 = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_ShootEntity);
    if (Mem::IsValidPtr(wpn0)) {
        uintptr_t sub = Mem::Read<uintptr_t>(wpn0 + Offsets::ShootEntity_BulletEnt);
        if (Mem::IsValidPtr(sub)) se = sub;
    }
    if (!Mem::IsValidPtr(se)) se = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_ShootEntityAlt);
    float spd = Mem::IsValidPtr(se) ? Mem::Read<float>(se + Offsets::Bullet_FireSpeed) : 0.0f;
    if (spd >= 20000.0f && spd <= 180000.0f) wb.speedCm = spd;
    return wb;
}

static FVector GetActorVelocityRobust(uintptr_t actor) {
    FVector v{};
    if (!Mem::IsValidPtr(actor)) return v;
    uintptr_t movComp = Mem::Read<uintptr_t>(actor + Offsets::Char_MovementComp);
    if (Mem::IsValidPtr(movComp)) {
        v = Mem::Read<FVector>(movComp + Offsets::CharMove_Velocity);
    }
    float magSq = v.X * v.X + v.Y * v.Y + v.Z * v.Z;
    if (magSq < 1.0f || magSq > 36000000.0f) {
        float gv[3]{};
        if (UE4Names::GetActorVelocity(actor, gv)) {
            v = { gv[0], gv[1], gv[2] };
            magSq = v.X * v.X + v.Y * v.Y + v.Z * v.Z;
        }
    }
    if (magSq < 1.0f || magSq > 36000000.0f) {
        uintptr_t veh = UE4Names::GetCurrentVehicle(actor);
        if (veh) {
            float vv[3]{};
            if (UE4Names::GetActorVelocity(veh, vv)) {
                v = { vv[0], vv[1], vv[2] };
                magSq = v.X * v.X + v.Y * v.Y + v.Z * v.Z;
            }
        }
    }
    if (magSq > 36000000.0f || std::isnan(v.X) || std::isnan(v.Y) || std::isnan(v.Z)) {
        return FVector{};
    }
    return v;
}

// Three-pass ballistic intercept solver with shooter-motion compensation & calibrated PUBG drop:
// 1. Compensates own movement velocity (strafing / running / drive-by) for frame+touch latency so
//    moving+shooting stays locked onto the target instead of dragging behind.
// 2. Uses realistic PUBG bullet drop above sight zeroing distance without over-leading distant targets.
static FVector SolveBallisticIntercept(
    const FVector& origin, const FVector& shooterVel,
    const FVector& targetPos, const FVector& targetVel,
    const WeaponBallistics& wb, float leadScale, float dropScale)
{
    float spd = (wb.speedCm >= 20000.0f) ? wb.speedCm : 80000.0f;
    // Project own muzzle forward ~1.5 frames (25ms) for touch-to-fire latency while strafing/moving
    constexpr float kShooterLatencySec = 0.025f;
    FVector effOrigin = {
        origin.X + shooterVel.X * kShooterLatencySec,
        origin.Y + shooterVel.Y * kShooterLatencySec,
        origin.Z + shooterVel.Z * kShooterLatencySec
    };

    FVector aim = targetPos;
    float t = 0.0f;
    float distM = 0.0f;
    for (int iter = 0; iter < 3; ++iter) {
        float dx = aim.X - effOrigin.X;
        float dy = aim.Y - effOrigin.Y;
        float dz = aim.Z - effOrigin.Z;
        float distCm = std::sqrtf(dx * dx + dy * dy + dz * dz);
        distM = distCm * 0.01f;
        float dragFactor = 1.0f + (distM > 100.0f ? (distM - 100.0f) * (wb.dragPerM * 0.50f) : 0.0f);
        t = (distCm / spd) * dragFactor;
        float leadT = t * leadScale;
        // Compensate target velocity during bullet flight + own pre-fire lateral parallax shift
        float selfComp = kShooterLatencySec + ((distM < 60.0f) ? (t * 0.35f) : (t * 0.15f));
        aim.X = targetPos.X + targetVel.X * leadT - shooterVel.X * selfComp;
        aim.Y = targetPos.Y + targetVel.Y * leadT - shooterVel.Y * selfComp;
        aim.Z = targetPos.Z + targetVel.Z * leadT - shooterVel.Z * kShooterLatencySec;
    }

    // Calibrated zeroing-corrected gravity drop:
    // PUBG sights are zeroed at zeroDistM (100m rifles/snipers, 50m SMGs).
    if (dropScale > 0.0f && distM > wb.zeroDistM) {
        float tZero = (wb.zeroDistM * 100.0f) / spd;
        float gEff = 980.0f * wb.gravityScale * 0.55f;
        float netDropCm = 0.5f * gEff * (t * t - t * tZero);
        if (netDropCm > 0.0f) {
            if (netDropCm > 420.0f) netDropCm = 420.0f;
            aim.Z += netDropCm * dropScale;
        }
    }
    return aim;
}

static FVector PickSmartBone3D(const UE4::PlayerSnapshot& p, int boneMode, bool checkVis,
                               float cx, float cy, FVector2D& outPt)
{
    static const int kFallbackOrder[] = {
        UE4::B_HEAD, UE4::B_NECK, UE4::B_CHEST, UE4::B_PELVIS,
        UE4::B_R_UPPERARM, UE4::B_L_UPPERARM,
        UE4::B_R_FOREARM, UE4::B_L_FOREARM,
        UE4::B_R_HAND, UE4::B_L_HAND,
        UE4::B_R_THIGH, UE4::B_L_THIGH,
        UE4::B_R_CALF, UE4::B_L_CALF
    };
    int bIdx = UE4::B_HEAD;
    if (boneMode == 1) bIdx = UE4::B_NECK;
    else if (boneMode == 2) bIdx = UE4::B_CHEST;
    else if (boneMode == 3) bIdx = UE4::B_PELVIS;
    else if (boneMode == 4) {
        int idxs[6] = { UE4::B_HEAD, UE4::B_NECK, UE4::B_CHEST, UE4::B_PELVIS, UE4::B_R_UPPERARM, UE4::B_L_UPPERARM };
        float bestD = 1e9f;
        int bestVis = -1;
        for (int idx : idxs) {
            if (!p.bonesScreenOk[idx]) continue;
            if (checkVis && !p.boneVisible[idx]) continue;
            float d = std::hypotf(p.screenBones[idx].X - cx, p.screenBones[idx].Y - cy);
            if (d < bestD) { bestD = d; bestVis = idx; }
        }
        if (bestVis >= 0) bIdx = bestVis;
    }
    if (checkVis && p.bonesValid && !p.boneVisible[bIdx]) {
        for (int idx : kFallbackOrder) {
            if (p.bonesScreenOk[idx] && p.boneVisible[idx]) {
                bIdx = idx;
                break;
            }
        }
    }
    outPt = p.bonesScreenOk[bIdx] ? p.screenBones[bIdx] : p.screenHead;
    return p.bones[bIdx];
}

// Ghost aim: returns the historical (rewound) bone pose of a backtracked actor so the aimbot
// locks the rewound hitbox instead of the live body. outWasVisible is the visibility state
// captured with the ghost sample (lets checkVisible be bypassed for a shot that was valid).
static bool PickGhostBone3D(const UE4::PlayerSnapshot& p, int boneMode,
                            const FMinimalViewInfo& pov, float screenW, float screenH,
                            float cx, float cy, FVector& outBone3D, FVector2D& outPt,
                            bool& outWasVisible)
{
    Backtrack::GhostPose gp;
    if (!Backtrack::GetGhostPose(p.actor, gp)) return false;
    outWasVisible = gp.wasVisible;

    const FVector* ghostBones[4] = { &gp.head, &gp.neck, &gp.chest, &gp.pelvis }; // B_HEAD..B_PELVIS
    int bIdx = 0;
    if (boneMode == 1) bIdx = 1;
    else if (boneMode == 2) bIdx = 2;
    else if (boneMode == 3) bIdx = 3;
    else if (boneMode == 4) {
        float bestD = 1e9f;
        int bestVis = -1;
        for (int i = 0; i < 4; ++i) {
            FVector2D s{};
            if (!WorldToScreen(*ghostBones[i], pov, screenW, screenH, s)) continue;
            float d = std::hypotf(s.X - cx, s.Y - cy);
            if (d < bestD) { bestD = d; bestVis = i; }
        }
        if (bestVis >= 0) bIdx = bestVis;
    }
    outBone3D = *ghostBones[bIdx];
    if (!WorldToScreen(outBone3D, pov, screenW, screenH, outPt)) {
        outBone3D = gp.chest;
        if (!WorldToScreen(outBone3D, pov, screenW, screenH, outPt)) return false;
    }
    return true;
}

AimTargetInfo UpdateZoloAimbot(uintptr_t /*world*/, uintptr_t /*pc*/, uintptr_t localPawn,
    const FMinimalViewInfo& pov,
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
    FVector bestBone3D{};
    bool bestIsBt = false;
    bool bestUsedGhost = false;
    const uintptr_t btActor = Backtrack::GetRewoundActor();

    for (const auto& p : players) {
        if (!p.onScreen || p.isTeammate) continue;
        if (aim.skipBot && p.isBot) continue;
        if (aim.skipKnock && p.isKnocked) continue;
        if (p.distanceMeters > aim.aimDistance) continue;

        FVector2D pt{};
        FVector b3{};
        bool usedGhost = false;
        bool ghostWasVisible = false;
        if (PickGhostBone3D(p, aim.targetBone, pov, screenW, screenH, cx, cy, b3, pt, ghostWasVisible)) {
            // Ghost pose is the rewound hitbox: bypass visibility when the sample was visible.
            usedGhost = !aim.checkVisible || p.isVisible || ghostWasVisible;
        }
        if (!usedGhost) {
            if (aim.checkVisible && !p.isVisible) continue;
            b3 = PickSmartBone3D(p, aim.targetBone, aim.checkVisible, cx, cy, pt);
        }
        float dx = pt.X - cx, dy = pt.Y - cy;
        float d = std::sqrtf(dx * dx + dy * dy);
        bool isBt = (btActor != 0 && p.actor == btActor && d <= aim.fov * 1.6f);
        if (isBt) {
            if (!bestIsBt || d < bestD) {
                bestIsBt = true; bestUsedGhost = usedGhost; bestD = d;
                bestP = &p; bestPt = pt; bestBone3D = b3;
            }
        } else if (!bestIsBt && d < bestD) {
            bestUsedGhost = usedGhost; bestD = d;
            bestP = &p; bestPt = pt; bestBone3D = b3;
        }
    }
    if (!bestP) return out;

    WeaponBallistics wb = GetWeaponBallistics(localPawn);
    FVector myVel = GetActorVelocityRobust(localPawn);
    float zLead = (bestUsedGhost || Backtrack::ShouldSuppressAimbotLead(bestP->actor)) ? 0.0f : 1.0f;
    FVector predWorld = SolveBallisticIntercept(pov.Location, myVel, bestBone3D, bestP->velocity, wb, zLead, 1.0f);
    if (aim.distRecoilComp && isFiring) {
        predWorld.Z -= bestP->distanceMeters * aim.recoilValue;
    }

    FVector2D predScreen = bestPt;
    WorldToScreen(predWorld, pov, screenW, screenH, predScreen);
    out.hasTarget = true;
    out.targetScreen = predScreen;

    constexpr float RAD2DEG = 180.0f / 3.14159265358979323846f;
    float dx = predWorld.X - pov.Location.X;
    float dy = predWorld.Y - pov.Location.Y;
    float dz = predWorld.Z - pov.Location.Z;
    float horiz = std::hypotf(dx, dy);
    float targetYaw = std::atan2f(dy, dx) * RAD2DEG;
    float targetPitch = std::atan2f(dz, horiz) * RAD2DEG;
    float dYaw = WrapAngle180(targetYaw - pov.Rotation.Yaw);
    float dPitch = WrapAngle180(targetPitch - pov.Rotation.Pitch);

    static uintptr_t fnYaw = 0, fnPitch = 0;
    if (!fnYaw) fnYaw = UE4Names::GetCachedFunction("Function Engine.Pawn.AddControllerYawInput");
    if (!fnPitch) fnPitch = UE4Names::GetCachedFunction("Function Engine.Pawn.AddControllerPitchInput");
    if (fnYaw && fnPitch) {
        float smooth = (aim.aimSpeed < 1.0f) ? 1.0f : aim.aimSpeed;
        float yawIn = dYaw / smooth;
        float pitchIn = dPitch / smooth;
        if (aim.macroRecoil && isFiring) {
            float mult = isADS ? 0.6f : 1.0f;
            pitchIn -= (aim.macroValue * mult) / 10.0f;
        }
        UE4Names::ProcessEvent(localPawn, fnYaw, &yawIn);
        UE4Names::ProcessEvent(localPawn, fnPitch, &pitchIn);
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

    // Trigger modes: 0=Fire Only, 1=ADS Only, 2=Fire or ADS, 3=Camera Touch, 4=Always
    bool trigOk = (ca.triggerMode == 4) ||
                  (ca.triggerMode == 0 && isFiring) ||
                  (ca.triggerMode == 1 && isADS) ||
                  (ca.triggerMode == 2 && (isFiring || isADS)) ||
                  (ca.triggerMode == 3 && hasCameraTouch);

    static uintptr_t s_lockedActor = 0;
    static int s_lockFrames = 0;
    static NSTimeInterval s_cooldownUntil = 0.0;
    static float s_scatterX = 0.0f, s_scatterY = 0.0f, s_scatterZ = 0.0f;
    static float s_phase = 0.0f;

    // Closed-loop per-scope sensitivity gain calibration (5 FOV buckets: hipfire, reddot, 2-3x, 4x, 6-8x)
    static float s_scopeGain[5] = { 1.0f, 1.0f, 1.0f, 1.0f, 1.0f };
    static float s_prevYaw = 0.0f;
    static float s_prevInjDx = 0.0f;
    static int   s_prevBucket = -1;
    static bool  s_hadPrevInj = false;

    auto fovBucket = [](float fov) -> int {
        if (fov >= 68.0f) return 0; // hipfire
        if (fov >= 45.0f) return 1; // red dot / holo
        if (fov >= 26.0f) return 2; // 2x / 3x
        if (fov >= 14.0f) return 3; // 4x
        return 4;                   // 6x / 8x
    };

    int curBucket = fovBucket(pov.FOV);
    float clampedFov = (pov.FOV > 6.0f) ? pov.FOV : 6.0f;
    // PUBG Mobile scoped touch sensitivity scales roughly with sqrt(80/FOV), NOT linear (80/FOV).
    // Linear 80/FOV over-amplifies 4x/6x/8x by 2x-3x, causing long-range overthrow/oscillation.
    float basePxPerDeg = 4.6f * std::sqrtf(80.0f / clampedFov);

    if (ca.autoCalib && s_hadPrevInj && s_prevBucket == curBucket && std::fabsf(s_prevInjDx) > 0.9f) {
        float actualYawDelta = WrapAngle180(pov.Rotation.Yaw - s_prevYaw);
        if (std::fabsf(actualYawDelta) > 0.03f && (actualYawDelta * s_prevInjDx) > 0.0f) {
            float measuredPxPerDeg = std::fabsf(s_prevInjDx / actualYawDelta);
            float targetGain = measuredPxPerDeg / basePxPerDeg;
            if (targetGain > 0.25f && targetGain < 4.0f) {
                s_scopeGain[curBucket] = s_scopeGain[curBucket] * 0.82f + targetGain * 0.18f;
            }
        }
    }
    s_hadPrevInj = false;
    s_prevYaw = pov.Rotation.Yaw;
    s_prevBucket = curBucket;

    NSTimeInterval now = [[NSProcessInfo processInfo] systemUptime];
    const UE4::PlayerSnapshot* target = nullptr;
    FVector2D targetPt{};
    FVector targetBone3D{};
    bool targetUsedGhost = false;
    const uintptr_t btActor = Backtrack::GetRewoundActor();

    WeaponBallistics wb = GetWeaponBallistics(localPawn);
    auto effectiveBone = [&](const UE4::PlayerSnapshot& p) -> int {
        if (!ca.longRangeAssist) return ca.targetBone;
        // Bolt-action snipers keep Head/Neck precision; automatic weapons shift to Neck/Chest at long range so spray connects
        if (wb.isSniper) return ca.targetBone;
        if (wb.isDMR) {
            if (ca.targetBone == 0 && p.distanceMeters > 120.0f) return 1; // Neck for long DMR taps
            return ca.targetBone;
        }
        if (ca.targetBone == 0) {
            if (p.distanceMeters > 90.0f) return 2; // Chest (spine_02)
            if (p.distanceMeters > 45.0f) return 1; // Neck (neck_01)
        } else if (ca.targetBone == 1 && p.distanceMeters > 115.0f) {
            return 2; // Chest
        }
        return ca.targetBone;
    };

    // If Backtrack is actively rewinding an enemy inside expanded FOV, break non-BT lock and sync immediately
    if (btActor != 0 && s_lockedActor != btActor) {
        for (const auto& p : players) {
            if (p.actor != btActor || !p.onScreen || p.isTeammate) continue;
            if (ca.ignoreBots && p.isBot) break;
            if (ca.ignoreKnock && p.isKnocked) break;
            if (p.distanceMeters > ca.maxDistance) break;
            FVector2D pt{};
            FVector b3{};
            bool usedGhost = false;
            bool ghostWasVisible = false;
            if (PickGhostBone3D(p, effectiveBone(p), pov, screenW, screenH, cx, cy, b3, pt, ghostWasVisible)) {
                usedGhost = !ca.checkVisible || p.isVisible || ghostWasVisible;
            }
            if (!usedGhost) {
                if (ca.checkVisible && !p.isVisible) break;
                b3 = PickSmartBone3D(p, effectiveBone(p), ca.checkVisible, cx, cy, pt);
            }
            float d = std::hypotf(pt.X - cx, pt.Y - cy);
            if (d <= ca.fovRadius * 1.6f) {
                target = &p; targetPt = pt; targetBone3D = b3; targetUsedGhost = usedGhost;
                s_lockedActor = btActor;
            }
            break;
        }
    }

    if (!target && s_lockedActor) {
        for (const auto& p : players) {
            if (p.actor != s_lockedActor || !p.onScreen || p.isTeammate) continue;
            if (ca.ignoreBots && p.isBot) break;
            if (ca.ignoreKnock && p.isKnocked) break;
            if (p.distanceMeters > ca.maxDistance) break;
            FVector2D pt{};
            FVector b3{};
            bool usedGhost = false;
            bool ghostWasVisible = false;
            if (PickGhostBone3D(p, effectiveBone(p), pov, screenW, screenH, cx, cy, b3, pt, ghostWasVisible)) {
                usedGhost = !ca.checkVisible || p.isVisible || ghostWasVisible;
            }
            if (!usedGhost) {
                if (ca.checkVisible && !p.isVisible) break;
                b3 = PickSmartBone3D(p, effectiveBone(p), ca.checkVisible, cx, cy, pt);
            }
            float d = std::hypotf(pt.X - cx, pt.Y - cy);
            float lockFovMult = (p.actor == btActor) ? 1.6f : 1.35f;
            if (d <= ca.fovRadius * lockFovMult) {
                target = &p; targetPt = pt; targetBone3D = b3; targetUsedGhost = usedGhost;
            }
            break;
        }
        if (!target) {
            s_lockedActor = 0;
            s_lockFrames = 0;
            if (ca.humanize && ca.switchDelayMs > 1.0f) {
                s_cooldownUntil = now + (ca.switchDelayMs / 1000.0);
            }
        }
    }

    if (!target && (now >= s_cooldownUntil || btActor != 0)) {
        float bestScore = 1e9f;
        bool bestIsBt = false;
        float invFov = (ca.fovRadius > 1.0f) ? (1.0f / ca.fovRadius) : 0.01f;
        float invMaxDist = (ca.maxDistance > 1.0f) ? (1.0f / ca.maxDistance) : 0.005f;
        for (const auto& p : players) {
            if (!p.onScreen || p.isTeammate) continue;
            if (ca.ignoreBots && p.isBot) continue;
            if (ca.ignoreKnock && p.isKnocked) continue;
            if (p.distanceMeters > ca.maxDistance) continue;
            FVector2D pt{};
            FVector b3{};
            bool usedGhost = false;
            bool ghostWasVisible = false;
            if (PickGhostBone3D(p, effectiveBone(p), pov, screenW, screenH, cx, cy, b3, pt, ghostWasVisible)) {
                usedGhost = !ca.checkVisible || p.isVisible || ghostWasVisible;
            }
            if (!usedGhost) {
                if (ca.checkVisible && !p.isVisible) continue;
                b3 = PickSmartBone3D(p, effectiveBone(p), ca.checkVisible, cx, cy, pt);
            }
            float d = std::hypotf(pt.X - cx, pt.Y - cy);
            bool isBt = (btActor != 0 && p.actor == btActor && d <= ca.fovRadius * 1.6f);
            if (!isBt) {
                if (now < s_cooldownUntil || d > ca.fovRadius) continue;
            }

            float score = d; // 0 = Crosshair (closest px to reticle)
            if (ca.targetPriority == 1) {
                // 1 = Closest Distance (meters), slight tie-break by crosshair proximity
                score = p.distanceMeters + (d * invFov) * 1.5f;
            } else if (ca.targetPriority == 2) {
                // 2 = Lowest Health (%), tie-break by crosshair proximity so full-HP targets pick nearest reticle
                float hpPct = (p.healthMax > 1.0f) ? (p.health / p.healthMax) : (p.health * 0.01f);
                if (hpPct < 0.0f) hpPct = 0.0f;
                if (hpPct > 1.0f) hpPct = 1.0f;
                score = hpPct * 100.0f + (d * invFov) * 12.0f;
            } else if (ca.targetPriority == 3) {
                // 3 = Smart Hybrid: combines crosshair (45%), distance (35%), low HP (20%), plus real-player priority
                float normFov = d * invFov;
                float normDist = p.distanceMeters * invMaxDist;
                float hpPct = (p.healthMax > 1.0f) ? (p.health / p.healthMax) : (p.health * 0.01f);
                if (hpPct < 0.0f) hpPct = 0.0f;
                if (hpPct > 1.0f) hpPct = 1.0f;
                score = normFov * 0.45f + normDist * 0.35f + hpPct * 0.20f + (p.isBot ? 0.18f : 0.0f);
            }
            if (isBt) {
                if (!bestIsBt || score < bestScore) {
                    bestIsBt = true; bestScore = score;
                    target = &p; targetPt = pt; targetBone3D = b3; targetUsedGhost = usedGhost;
                }
            } else if (!bestIsBt && score < bestScore) {
                bestScore = score;
                target = &p; targetPt = pt; targetBone3D = b3; targetUsedGhost = usedGhost;
            }
        }
        if (target) {
            s_lockedActor = target->actor;
            s_lockFrames = 0;
            // Subtle per-target bone scatter (±3.5 cm) to avoid pixel-identical lock signatures
            s_scatterX = ((float)(arc4random_uniform(701)) / 100.0f) - 3.5f;
            s_scatterY = ((float)(arc4random_uniform(701)) / 100.0f) - 3.5f;
            s_scatterZ = ((float)(arc4random_uniform(501)) / 100.0f) - 2.5f;
        }
    }

    if (!target) return out;

    // Auto close-range vs long-range blend:
    // Close range (<=45m & not zoomed): lrAlpha = 0.0 (100% original close-range feel)
    // Long range (>45m or 3x/4x/6x/8x scope): smoothly enters precision long-range ballistic & anti-overshoot mode
    float lrAlpha = 0.0f;
    if (ca.longRangeAssist) {
        if (target->distanceMeters > 45.0f) {
            lrAlpha = (target->distanceMeters - 45.0f) / 55.0f;
        }
        if (pov.FOV < 32.0f && target->distanceMeters > 30.0f) {
            float scopeAlpha = (32.0f - pov.FOV) / 18.0f;
            if (scopeAlpha > lrAlpha) lrAlpha = scopeAlpha;
        }
        if (lrAlpha > 1.0f) lrAlpha = 1.0f;
    }
    // Scale lead toward full 1.0x ballistic flight time at long range (snipers/DMRs get exact 1.0x lead)
    float leadMult = ca.predScale;
    if (lrAlpha > 0.0f && leadMult < 1.0f) {
        leadMult = leadMult + (1.0f - leadMult) * lrAlpha;
    }
    FVector myVel = GetActorVelocityRobust(localPawn);
    const bool btSynced = targetUsedGhost || Backtrack::ShouldSuppressAimbotLead(target->actor);
    if (btSynced) leadMult = 0.0f;
    FVector predWorld = SolveBallisticIntercept(pov.Location, myVel, targetBone3D, target->velocity, wb, leadMult, lrAlpha);
    // Attenuate random scatter at long range and zero it while Backtrack is locked on a rewound ghost pose
    float scatterScale = (ca.humanize && !btSynced) ? (1.0f - 0.85f * lrAlpha) : 0.0f;
    predWorld.X += s_scatterX * scatterScale;
    predWorld.Y += s_scatterY * scatterScale;
    predWorld.Z += s_scatterZ * scatterScale;
    FVector2D predScreen = targetPt;
    WorldToScreen(predWorld, pov, screenW, screenH, predScreen);
    out.hasTarget = true;
    out.targetScreen = predScreen;

    if (!trigOk) {
        s_lockFrames = 0;
        return out;
    }

    s_lockFrames++;
    s_phase += 0.23f;

    constexpr float RAD2DEG = 180.0f / 3.14159265358979323846f;
    float dx = predWorld.X - pov.Location.X;
    float dy = predWorld.Y - pov.Location.Y;
    float dz = predWorld.Z - pov.Location.Z;
    float horiz = std::hypotf(dx, dy);
    float targetYaw = std::atan2f(dy, dx) * RAD2DEG;
    float targetPitch = std::atan2f(dz, horiz) * RAD2DEG;
    float dYaw = WrapAngle180(targetYaw - pov.Rotation.Yaw);
    float dPitch = WrapAngle180(targetPitch - pov.Rotation.Pitch);

    float smooth = (ca.smooth < 1.2f) ? 1.2f : ca.smooth;
    float pxPerDeg = basePxPerDeg * (ca.autoCalib ? s_scopeGain[curBucket] : 1.0f);

    float errX = predScreen.X - cx;
    float errY = predScreen.Y - cy;
    float errMag = std::hypotf(errX, errY);
    // Shrink deadzone at long range or while Backtrack holds a rewound hitbox
    float effDeadzone = (lrAlpha > 0.0f) ? (ca.deadzone * (1.0f - 0.82f * lrAlpha)) : ca.deadzone;
    if (btSynced) effDeadzone *= 0.45f;
    if (errMag > effDeadzone) {
        // Ease-out near target + initial acquisition ramp on new lock (skip slow ramp when catching BT rewind snap)
        float ramp = (errMag < 16.0f) ? (0.60f + 0.40f * (errMag / 16.0f)) : 1.0f;
        if (ca.humanize && !btSynced && s_lockFrames <= 4) {
            ramp *= (0.45f + 0.14f * static_cast<float>(s_lockFrames));
        }
        float speedJitter = (ca.humanize && !btSynced) ? (0.94f + (static_cast<float>(arc4random_uniform(121)) / 1000.0f)) : 1.0f;
        // At long range / scoped zoom, damp micro-jitter gently without making tracking sluggish
        float effSmooth = smooth;
        if (lrAlpha > 0.0f) {
            float minLrSmooth = (pov.FOV < 22.0f) ? 4.2f : 3.2f;
            if (effSmooth < minLrSmooth) {
                effSmooth = smooth + (minLrSmooth - smooth) * lrAlpha;
            }
            if (errMag < 8.0f) {
                ramp *= (0.65f + 0.35f * (errMag / 8.0f));
            }
        }
        if (btSynced) {
            effSmooth = fminf(effSmooth, (lrAlpha > 0.3f) ? 4.8f : 4.0f);
        }
        float sx = (dYaw * pxPerDeg / effSmooth) * ca.xSpeed * ramp * speedJitter;
        float sy = (-dPitch * pxPerDeg / effSmooth) * ca.ySpeed * ramp * speedJitter;

        // Hard anti-overshoot clamp at long range: never step past 75% of remaining pixel error on either axis
        if (lrAlpha > 0.0f) {
            float maxAxisX = std::fabsf(errX) * 0.75f + 0.40f;
            float maxAxisY = std::fabsf(errY) * 0.75f + 0.40f;
            if (std::fabsf(sx) > maxAxisX) sx = (sx > 0.0f ? maxAxisX : -maxAxisX);
            if (std::fabsf(sy) > maxAxisY) sy = (sy > 0.0f ? maxAxisY : -maxAxisY);
        }

        // Subtle perpendicular arc drift (suppressed when synced to Backtrack ghost or at long range)
        if (ca.humanize && !btSynced && lrAlpha < 0.8f) {
            float m = std::hypotf(sx, sy);
            if (m > 0.8f) {
                float curve = std::sinf(s_phase) * 0.22f * (1.0f - lrAlpha);
                sx += (-sy / m) * curve;
                sy += ( sx / m) * curve;
            }
        }
        if (isFiring && ca.recoilPull > 0.0f) {
            sy += ca.recoilPull * (isADS ? 0.55f : 0.40f);
        }
        float effMaxStep = (lrAlpha > 0.0f) ? fminf(ca.maxStepPx, 12.0f + (ca.maxStepPx - 12.0f) * (1.0f - 0.45f * lrAlpha)) : ca.maxStepPx;
        if (btSynced) effMaxStep = fmaxf(effMaxStep, 22.0f);
        float mag = std::hypotf(sx, sy);
        if (mag > effMaxStep && mag > 0.001f) {
            float k = effMaxStep / mag;
            sx *= k; sy *= k;
        }
        out.dx = sx;
        out.dy = sy;
        s_prevInjDx = sx;
        s_hadPrevInj = true;
    } else if (isFiring && ca.recoilPull > 0.0f) {
        out.dy = ca.recoilPull * (isADS ? 0.55f : 0.40f);
    }
    return out;
}

static void ClassifyTriggerWeapon(int32_t wid, const Config::TriggerbotConfig& tr,
                                  bool& outShotgun, bool& outFastTap) {
    outShotgun = false;
    outFastTap = false;
    if (wid <= 0) return;

    const int cat = wid / 1000;
    if (cat == 104 || wid == 106006) { // Shotguns (S686, S1897, S12K, DBS, M1014, NS2000, Sawed-off)
        outShotgun = tr.shotgun;
        return;
    }
    if (!tr.fastTap) return;

    // Manual-tap DMRs & semi-auto rifles (exclude bolt-action SRs: AWM/M24/Kar98k/Mosin/AMR/Win94/DSR)
    switch (wid) {
        case 103005: // SKS
        case 103006: // VSS
        case 103007: // Mini14
        case 103008: // Mk14
        case 103009: // SLR
        case 103010: // QBU
        case 103100: // Mk12
        case 103103: // M1 Garand
            outFastTap = true;
            return;
        case 103001: case 103002: case 103003: case 103004:
        case 103011: case 103012: case 103102:
            return;
        case 101002: // M16A4
        case 101009: // Mk47 Mutant
            outFastTap = tr.includeBurstAR;
            return;
        case 106001: case 106002: case 106003: case 106005: case 106010: // Semi-auto pistols
            outFastTap = tr.includePistols;
            return;
        default:
            if (cat == 103) outFastTap = true;
            return;
    }
}

static float DistPointToSegmentSq(float px, float py, float ax, float ay, float bx, float by) {
    float abx = bx - ax, aby = by - ay;
    float lenSq = abx * abx + aby * aby;
    if (lenSq < 1e-4f) {
        float dx = px - ax, dy = py - ay;
        return dx * dx + dy * dy;
    }
    float t = ((px - ax) * abx + (py - ay) * aby) / lenSq;
    if (t < 0.0f) t = 0.0f;
    else if (t > 1.0f) t = 1.0f;
    float cx = ax + abx * t;
    float cy = ay + aby * t;
    float dx = px - cx, dy = py - cy;
    return dx * dx + dy * dy;
}

static bool IsTargetOnCrosshair(const UE4::PlayerSnapshot& p, float cx, float cy,
                                  float tolerancePx, bool checkVisible) {
    static const int kHitBones[] = {
        UE4::B_HEAD, UE4::B_NECK, UE4::B_CHEST, UE4::B_PELVIS,
        UE4::B_R_UPPERARM, UE4::B_L_UPPERARM, UE4::B_R_THIGH, UE4::B_L_THIGH
    };
    const float bodyHeight = std::fabsf(p.screenFeet.Y - p.screenHead.Y);
    const float adaptivePad = fminf(42.0f, fmaxf(tolerancePx, bodyHeight * 0.20f + tolerancePx * 0.55f));
    const float maxBoneSq = adaptivePad * adaptivePad;

    if (p.bonesValid) {
        for (int b : kHitBones) {
            if (!p.bonesScreenOk[b]) continue;
            if (checkVisible && !p.boneVisible[b]) continue;
            float dx = p.screenBones[b].X - cx;
            float dy = p.screenBones[b].Y - cy;
            if ((dx * dx + dy * dy) <= maxBoneSq) return true;
        }
        // Check neck-to-pelvis spine capsule when either endpoint is visible
        if (p.bonesScreenOk[UE4::B_NECK] && p.bonesScreenOk[UE4::B_PELVIS] &&
            (!checkVisible || p.boneVisible[UE4::B_NECK] || p.boneVisible[UE4::B_CHEST] || p.boneVisible[UE4::B_PELVIS])) {
            const float torsoLen = std::hypotf(p.screenBones[UE4::B_PELVIS].X - p.screenBones[UE4::B_NECK].X,
                                               p.screenBones[UE4::B_PELVIS].Y - p.screenBones[UE4::B_NECK].Y);
            const float torsoR = fminf(48.0f, fmaxf(tolerancePx, torsoLen * 0.34f + tolerancePx * 0.5f));
            if (DistPointToSegmentSq(cx, cy,
                                     p.screenBones[UE4::B_NECK].X, p.screenBones[UE4::B_NECK].Y,
                                     p.screenBones[UE4::B_PELVIS].X, p.screenBones[UE4::B_PELVIS].Y) <= (torsoR * torsoR)) {
                return true;
            }
        }
        return false;
    }

    if (checkVisible && !p.isVisible) return false;
    return DistPointToSegmentSq(cx, cy, p.screenHead.X, p.screenHead.Y,
                                p.screenFeet.X, p.screenFeet.Y) <= maxBoneSq;
}

static bool IsGhostOnCrosshair(const UE4::PlayerSnapshot& p,
                               const FMinimalViewInfo& pov, float screenW, float screenH,
                               float cx, float cy, float tolerancePx, bool checkVisible)
{
    Backtrack::GhostPose gp;
    if (!Backtrack::GetGhostPose(p.actor, gp)) return false;
    if (checkVisible && !p.isVisible && !gp.wasVisible) return false;

    const float r = tolerancePx + 4.0f;
    const float rSq = r * r;
    const FVector* gWorld[4] = { &gp.head, &gp.neck, &gp.chest, &gp.pelvis };
    FVector2D gScreen[4]{};
    bool gOk[4]{};
    for (int i = 0; i < 4; ++i) {
        gOk[i] = WorldToScreen(*gWorld[i], pov, screenW, screenH, gScreen[i]);
        if (gOk[i]) {
            float dx = gScreen[i].X - cx;
            float dy = gScreen[i].Y - cy;
            if ((dx * dx + dy * dy) <= rSq) return true;
        }
    }
    const int segA[3] = { 0, 1, 2 };
    const int segB[3] = { 1, 2, 3 };
    for (int s = 0; s < 3; ++s) {
        int a = segA[s], b = segB[s];
        if (gOk[a] && gOk[b] &&
            DistPointToSegmentSq(cx, cy, gScreen[a].X, gScreen[a].Y, gScreen[b].X, gScreen[b].Y) <= rSq) {
            return true;
        }
    }
    return false;
}

TriggerDecision UpdateTriggerbot(uintptr_t localPawn,
    const FMinimalViewInfo& pov,
    const std::vector<UE4::PlayerSnapshot>& players,
    float screenW, float screenH, bool hasScreenTouch)
{
    TriggerDecision out;
    const auto& tr = Config::Get().trigger;
    if (!tr.enabled || !UE4Names::IsLiveUObject(localPawn)) return out;
    if ((Mem::Read<uint8_t>(localPawn + Offsets::Char_bDead) & 1u) != 0 ||
        Mem::Read<float>(localPawn + Offsets::Char_Health) <= 0.0f ||
        Mem::Read<float>(localPawn + Offsets::Char_HealthKnock) > 0.01f) {
        return out;
    }

    uintptr_t wMgr = Mem::Read<uintptr_t>(localPawn + Offsets::Char_WeaponMgr);
    uintptr_t currWpn = Mem::IsValidPtr(wMgr) ? Mem::Read<uintptr_t>(wMgr + Offsets::WeaponMgr_CurrWeapon) : 0;
    if (!UE4Names::IsLiveUObject(currWpn)) return out;

    int32_t wid = UE4Names::GetWeaponID(currWpn);
    bool isShotgun = false, isFastTap = false;
    ClassifyTriggerWeapon(wid, tr, isShotgun, isFastTap);
    if (!isShotgun && !isFastTap) return out;

    out.armed = true;
    out.isShotgun = isShotgun;
    out.isFastTap = isFastTap;
    float cps = (tr.tapCps < 4.0f) ? 4.0f : (tr.tapCps > 20.0f ? 20.0f : tr.tapCps);
    float sgMs = (tr.shotgunDelayMs < 80.0f) ? 80.0f : (tr.shotgunDelayMs > 500.0f ? 500.0f : tr.shotgunDelayMs);
    out.intervalMs = isShotgun ? sgMs : (1000.0f / cps);

    // Pause while reloading or magazine is empty
    uintptr_t shootEnt = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_ShootEntity);
    if (!Mem::IsValidPtr(shootEnt)) shootEnt = Mem::Read<uintptr_t>(currWpn + Offsets::Weapon_ShootEntityAlt);
    if (Mem::IsValidPtr(shootEnt) && (Mem::Read<uint8_t>(shootEnt + 0xD51) & 1u) != 0) {
        return out;
    }
    int32_t clip = Mem::Read<int32_t>(currWpn + 0x1038);
    int32_t maxClip = Mem::Read<int32_t>(currWpn + 0x1050);
    if (maxClip > 0 && maxClip <= 999 && clip <= 0) return out;

    bool isADS = ((Mem::Read<uint8_t>(localPawn + 0x5D4) & 1u) != 0) ||
                 ((Mem::Read<uint8_t>(localPawn + 0x114C) & 1u) != 0);
    if (!isADS) {
        static uintptr_t fnAds = 0;
        if (!fnAds || !UE4Names::IsLiveUFunction(fnAds)) fnAds = UE4Names::GetCachedFunction("Function ShadowTrackerExtra.STExtraPlayerCharacter.GetIsGunADS");
        if (fnAds) {
            uint8_t adsRet = 0;
            UE4Names::ProcessEvent(localPawn, fnAds, &adsRet);
            isADS = (adsRet & 1u) != 0;
        }
    }

    const bool condOk = (tr.condition == 0) ||
                        (tr.condition == 1 && isADS) ||
                        (tr.condition == 2 && hasScreenTouch);

    if (isFastTap && (tr.fastTapMode == 1 || tr.fastTapMode == 2) && isADS) {
        out.wantTap = true;
        return out;
    }
    if (!condOk) return out;
    if (isFastTap && tr.fastTapMode == 1) return out; // ADS-only fast tap requires ADS above

    const float maxDist = isShotgun ? fminf(tr.maxDistance, 55.0f) : tr.maxDistance;
    const float cx = screenW * 0.5f;
    const float cy = screenH * 0.5f;
    for (const auto& p : players) {
        if (!p.onScreen || p.isTeammate) continue;
        if (tr.ignoreBots && p.isBot) continue;
        if (tr.ignoreKnock && p.isKnocked) continue;
        if (p.distanceMeters > maxDist) continue;
        if (IsTargetOnCrosshair(p, cx, cy, tr.tolerancePx, tr.checkVisible) ||
            IsGhostOnCrosshair(p, pov, screenW, screenH, cx, cy, tr.tolerancePx, tr.checkVisible)) {
            out.wantTap = true;
            return out;
        }
    }
    return out;
}

} // namespace Features