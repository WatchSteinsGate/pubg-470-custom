#pragma once
#include <cstdint>

// PUBG Mobile 4.7.0 (vn.vng.pubgmobile.1 / 21730) - ARM64 iOS
// Extracted from ShadowTrackerExtra & PxExtObjc

namespace Offsets {
    // =========================================================
    // 1. ShadowTrackerExtra Static RVAs (add ASLR slide)
    // =========================================================
    constexpr uintptr_t ImageBase          = 0x100000000;
    constexpr uintptr_t GUObjectArray      = 0x0AAac2E8; // RVA from ImageBase (0x10aaac2e8)
    constexpr uintptr_t GetGNames          = 0x05231F04; // RVA from ImageBase (0x105231f04) -> TNameEntryArray*
    constexpr uintptr_t GNamesSingleton    = 0x0A85EE60; // RVA used by GetGNames (0x10a85ee60)

    // =========================================================
    // 2. UObject / UWorld / ULevel / NetDriver
    // =========================================================
    constexpr uintptr_t UObject_ProcessEvent_VIdx = 0x260 / 8; // vtable[76]
    constexpr uintptr_t UFunction_FuncFlags  = 0x70;
    constexpr uintptr_t UStruct_SuperStruct  = 0x30;
    constexpr uintptr_t UObject_ClassPrivate = 0x10;
    constexpr uintptr_t UWorldProxy_World    = 0x78;  // UWorld* inside UWorldProxy (found via GUObjectArray +0x810 -> +0x78)
    constexpr uintptr_t UWorld_PersistentLevel = 0x30;
    constexpr uintptr_t UWorld_NetDriver     = 0x38;
    constexpr uintptr_t UWorld_GameState     = 0x428;

    constexpr uintptr_t UNetDriver_ServerConnection = 0x78;
    constexpr uintptr_t UNetConnection_PlayerController = 0x30;

    // ULevel encrypted actor list (see 0x273a2cc in PxExtObjc)
    // Two modes:
    //   1) Scatter table at [encObj + 0x0] (+0x80 offsets for 8 bytes)
    //   2) Direct encrypted uint64 at [encObj + 0x8]: each byte transformed by (b - 4) & 0xFF
    constexpr uintptr_t ULevel_ActorArray_A  = 0xA0;
    constexpr uintptr_t ULevel_ActorArray_B  = 0x448;

    // =========================================================
    // 3. APlayerController / APlayerCameraManager
    // =========================================================
    constexpr uintptr_t PC_PlayerCameraManager = 0x548;
    constexpr uintptr_t PC_TeamOrID           = 0x920; // [PC + 0x920]
    constexpr uintptr_t PC_LobbyWeaponMgr     = 0x3080; // ULobbyWeaponManagerComponent*

    constexpr uintptr_t CamMgr_POV_Location   = 0x530; // FVector (x, y, z)
    constexpr uintptr_t CamMgr_POV_Rotation   = 0x548; // FRotator (pitch, yaw, roll)
    constexpr uintptr_t CamMgr_POV_FOV        = 0x554; // float

    // =========================================================
    // 4. AActor / STExtraBaseCharacter / Mesh / Movement
    // =========================================================
    constexpr uintptr_t Actor_bHiddenFlags    = 0xE8;  // uint16 bitfield (bit 0)
    constexpr uintptr_t Actor_RootComponent   = 0x208; // USceneComponent*
    constexpr uintptr_t Character_Mesh        = 0x510; // USkeletalMeshComponent*

    constexpr uintptr_t Char_TeamID           = 0x990; // int32
    constexpr uintptr_t Char_TeamID2          = 0x9A8; // int32
    constexpr uintptr_t Char_bIsBot_0         = 0xA50; // uint8
    constexpr uintptr_t Char_bIsBot_1         = 0xA51; // uint8
    constexpr uintptr_t Char_bIsBot_2         = 0xA69; // uint8

    constexpr uintptr_t Char_Health           = 0xE70; // float
    constexpr uintptr_t Char_HealthMax        = 0xE74; // float
    constexpr uintptr_t Char_bDead            = 0xE8C; // uint8 (bit 0)
    constexpr uintptr_t Char_MovementComp     = 0xEC0; // UCharacterMovementComponent*
    constexpr uintptr_t CharMove_Velocity     = 0x110; // FVector

    constexpr uintptr_t Char_MoveSpeedComp    = 0x1898; // speed/jump/gravity floats (+0x230, +0x258, +0x2a4, +0x398)
    constexpr uintptr_t Char_bIsFiring        = 0x18B0; // uint8
    constexpr uintptr_t Char_PlayerName       = 0x960;  // FString (verified 0x277d084 in PxExtObjc)
    constexpr uintptr_t Char_HealthKnock      = 0x1CB0; // float
    constexpr uintptr_t Char_AvatarComp2      = 0x30E0; // UCharacterAvatarComponent2*
    constexpr uintptr_t Char_BackpackComp     = 0xCD0;  // UBackpackComponent*

    // =========================================================
    // 5. Camera / iPad View / Weapon / Items / Vehicles / Skins
    // =========================================================
    constexpr uintptr_t Char_ThirdPersonCam   = 0x1DF8; // UCameraComponent*
    constexpr uintptr_t CameraComp_FOV        = 0x39C;  // float (iPad View!)

    constexpr uintptr_t Char_WeaponMgr        = 0x2768; // UWeaponManagerComponent*
    constexpr uintptr_t WeaponMgr_CurrWeapon  = 0x5E8;  // ASTExtraShootWeapon*

    constexpr uintptr_t Weapon_ShootEntity    = 0xFB0;  // UShootWeaponEntity* (alt: 0x13B8)
    constexpr uintptr_t Weapon_ShootEntityAlt = 0x13B8; // UShootWeaponEntity*
    constexpr uintptr_t Weapon_AttrComp       = 0x13C0; // weapon attribute/recoil subobject
    constexpr uintptr_t Weapon_ItemID         = 0x604;  // fallback int32 item/define ID

    constexpr uintptr_t ShootEntity_BulletEnt = 0x398;  // UShootWeaponBulletEntity*
    constexpr uintptr_t Bullet_FireSpeed      = 0x570;  // float
    constexpr uintptr_t Bullet_Ammo           = 0x658;  // int32
    constexpr uintptr_t ShootEntity_Crosshair = 0xD28;  // 2x float (8 bytes)

    // UShootWeaponEntity recoil / spread multiplier fields (floats). Layout matches the
    // 0xB90..0xC83 accessory block zeroed by smallCrosshair (PxExtObjc "Tam Cong" range).
    // Zeroing them removes the attachment/modifier recoil & spread scaling (same approach
    // as the classic ShootWeaponEntity Accessories*Factor no-recoil write).
    constexpr uintptr_t ShootEnt_AccVRecoil        = 0xBC8; // AccessoriesVRecoilFactor
    constexpr uintptr_t ShootEnt_AccRecovery       = 0xBCC; // AccessoriesRecoveryFactor
    constexpr uintptr_t ShootEnt_AccHRecoil        = 0xBD0; // AccessoriesHRecoilFactor
    constexpr uintptr_t ShootEnt_AccDeviation      = 0xBF0; // AccessoriesDeviationFactor
    constexpr uintptr_t ShootEnt_GameDeviation     = 0xC2C; // GameDeviationFactor
    constexpr uintptr_t ShootEnt_GameDevAccuracy   = 0xC30; // GameDeviationAccuracy
    constexpr uintptr_t ShootEnt_ShotGunCenterPerc = 0xC34; // ShotGunCenterPerc
    constexpr uintptr_t ShootEnt_ShotGunVSpread    = 0xC38; // ShotGunVerticalSpread
    constexpr uintptr_t ShootEnt_ShotGunHSpread    = 0xC3C; // ShotGunHorizontalSpread
    constexpr uintptr_t ShootEnt_VehDevAngle       = 0xC4C; // VehicleWeaponDeviationAngle

    constexpr uintptr_t Grenade_ItemID        = 0x67C;  // STExtraGrenadeBase define ID (602001..602004)
    constexpr float     Grenade_GravityZ      = 980.0f; // UE cm/s^2 fallback for trajectory preview

    constexpr uintptr_t PickUp_ItemID         = 0x758;  // PickUpWrapperActor item ID
    constexpr uintptr_t PickUp_ItemIDAlt      = 0x5FC;  // fallback item ID
    constexpr uintptr_t TombBox_Type          = 0x641;  // 7=LootBox, 1=Airdrop, 0=TombBox
    constexpr uintptr_t TombBox_Instigator    = 0x5F8;  // APawn* / killer character
    constexpr uintptr_t TombBox_WeaponID      = 0x604;  // weapon define ID
    constexpr uintptr_t TombBox_AvatarComp    = 0x718;  // box avatar component
    constexpr uintptr_t TombBox_AvatarVIdx    = 0xBF;   // ChangeItemAvatar vtable index (0x5f8)
    // =========================================================
    // 5b. Safe zone / CircleMgrComponent + AirDropBoxActor
    // =========================================================
    // CircleMgrComponent hangs off UWorld::GameStateBase at +0x1A08
    // (STExtraGameStateBase::GetCircleStateInfo -> GameState->GetWorld()+0x420 -> +0x1A08).
    constexpr uintptr_t GameState_CircleMgrComp   = 0x1A08; // UCircleMgrComponent*
    constexpr uintptr_t CircleMgr_Configs         = 0x270;  // TArray data (phase configs, stride 0xC0)
    constexpr uintptr_t CircleMgr_ConfigCount     = 0x278;  // int32
    constexpr uintptr_t CircleMgr_PhaseStride     = 0xC0;
    constexpr uintptr_t CircleMgr_PhaseExtraTime  = 0x38;   // float added to phase countdown
    constexpr uintptr_t CircleMgr_InnerCircle     = 0x2B8;  // FVector (x, y, radius cm)
    constexpr uintptr_t CircleMgr_BlueCircle      = 0x2FC;  // FVector (x, y, radius cm) current blue zone
    constexpr uintptr_t CircleMgr_WhiteCircle     = 0x308;  // FVector (x, y, radius cm) next safe zone
    constexpr uintptr_t CircleMgr_CircleIndex     = 0x314;  // int32 (-1 = no active circle)
    constexpr uintptr_t CircleMgr_PhaseBaseTime   = 0x344;  // float world time base
    constexpr uintptr_t CircleMgr_PhaseLeft       = 0x348;  // float phase duration (s)
    constexpr uintptr_t CircleMgr_PhaseStateFlag  = 0x34C;  // uint8 (1 = special/final phase timer)
    constexpr uintptr_t CircleMgr_PhaseCountdown  = 0x370;  // int32 total (s) for special phase
    constexpr uintptr_t CircleMgr_PhaseRatio      = 0x378;  // float elapsed ratio for special phase
    constexpr uintptr_t UWorld_TimeSeconds        = 0xCC8;  // float UWorld::TimeSeconds

    // AirDropBoxActor (STExtraAirDrop)
    constexpr uintptr_t AirDrop_bIsHitTheGround   = 0x570;  // uint8
    constexpr uintptr_t AirDrop_bIsShowingSmoke   = 0x58C;  // uint8
    constexpr uintptr_t AirDrop_AirDropBoxId      = 0x5B0;  // int32
    constexpr uintptr_t AirDrop_bIsSuperAirdrop   = 0x5C4;  // uint8
    constexpr uintptr_t AirDrop_bUseFestival      = 0x5D8;  // uint8
    constexpr uintptr_t AirDrop_DropType          = 0x721;  // uint8 EAirDropType (0 None,1 Normal,2 Super,3 Vehicle,4 Zombie,5 ModExclusive)

    constexpr uintptr_t Vehicle_SubComp       = 0xBE8;  // non-null vehicle state comp
    constexpr uintptr_t Vehicle_Type          = 0x70D;  // uint8 (1..51)
    constexpr uintptr_t LobbyVeh_SkinComp     = 0x570;  // ULobbyVehicle skin component
    constexpr uintptr_t CharMove_VehAvatar    = 0x1528; // UVehicleAvatarComponent*

    constexpr uintptr_t AvatarComp2_SlotsData = 0x440;  // TArray data ptr (stride 0x3C)
    constexpr uintptr_t AvatarComp2_SlotsCnt  = 0x448;  // int32 count
    constexpr uintptr_t AvatarComp2_SlotStride = 0x3C;
    constexpr uintptr_t LobbyWpnMgr_Data      = 0x3F0;  // TArray data ptr (stride 0x50)
    constexpr uintptr_t LobbyWpnMgr_Cnt       = 0x3F8;
    constexpr uintptr_t LobbyWpnMgr_Stride    = 0x50;

    // =========================================================
    // 5c. UPlayerAntiCheatManager detail-data block (PC+0x2528)
    //     Counters are direct fields of the manager; field offsets taken
    //     from the class property descriptors.
    // =========================================================
    constexpr uintptr_t PC_AntiCheatManager = 0x2528; // UPlayerAntiCheatManager*

    // =========================================================
    // 6. anogs.framework Antiban / Scanner Offsets (14 Safe)
    // =========================================================
    namespace Anogs {
        constexpr uintptr_t black_module_macho   = 0x1ACC0;
        constexpr uintptr_t bmc                  = 0x1A5B0;
        constexpr uintptr_t scan_engine_objvm    = 0x93AE0;
        constexpr uintptr_t crack_scaner_objvm   = 0x6D2E0;
        constexpr uintptr_t jailbroken_check     = 0xC1C30;
        constexpr uintptr_t sysctl_P_TRACED      = 0x3D20C;
        constexpr uintptr_t debugger_report      = 0x105824;
        constexpr uintptr_t shell_report         = 0x105C1C;
        constexpr uintptr_t DoRiskFileTCJTask    = 0x880A0;
        constexpr uintptr_t sc_protect           = 0x7F804;
        constexpr uintptr_t ts2_mod              = 0x826E0;
        constexpr uintptr_t ts2_iih              = 0x8288C;
        constexpr uintptr_t enable_ios_aac       = 0x83A70;
        constexpr uintptr_t dyld_enum_180f54     = 0x180F54;
    }
}
