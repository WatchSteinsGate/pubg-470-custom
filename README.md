# PUBG Mobile 4.7.0 (vn.vng.pubgmobile.1 / 21730) SDK & Offsets

Extracted from `ShadowTrackerExtra`, `PxExtObjc`, and `anogs` inside `peb5629_patched.ipa`.

## Folder Contents
- `offsets.h` — C++ header with all static RVAs, UE4 struct/component offsets, ESP/iPadView/Crosshair/Aimbot offsets, and the 14 safe `anogs` scanner offsets.
- `bins/` — Extracted ARM64 Mach-O binaries (`ShadowTrackerExtra`, `anogs`, `PxExtObjc`) for offline analysis/disassembly.

## Key Chains (Quick Reference)
- **GWorld**: Resolve via `GUObjectArray` (`ShadowTrackerExtra + 0x0AAAC2E8`) -> `UWorldProxy + 0x78` (or `UWorldProxy` at `[Obj + 0x810] + 0x78`).
- **LocalPlayerController**: `UWorld -> +0x38 (NetDriver) -> +0x78 (ServerConnection) -> +0x30 (PlayerController)`.
- **Camera (for ESP & Input-Aimbot W2S)**: `PlayerController + 0x548 (PlayerCameraManager)` -> `+0x530 Location`, `+0x548 Rotation`, `+0x554 FOV`.
- **Actors**: `UWorld + 0x30 (PersistentLevel)` -> encrypted actor array at `+0xA0 / +0x448`.
- **Enemy Check & Info**: `RootComponent (+0x208)`, `Mesh (+0x510)`, `TeamID (+0x990)`, `bIsBot (+0xA50/+0xA51/+0xA69)`, `Health (+0xE70)`, `HealthMax (+0xE74)`, `bDead (+0xE8C)`, `Velocity (+0xEC0 -> +0x110)`, `PlayerName (+0x1C98)`.
- **Bones**: `GetBonePos` (`ProcessEvent` vtable index `76` / `0x260`) with `"Head"`, `"neck_01"`, `"spine_02"`, `"pelvis"`, etc.
- **iPad View**: `LocalPawn + 0x1DF8 (ThirdPersonCam) -> +0x39C (FOV float)`.
- **Small Crosshair**: `LocalPawn + 0x2768 (WeaponMgr) -> +0x5E8 (CurrWeapon) -> +0x13B8 (ShootEntity) -> +0xD28` (write `{100.0f, 1.0f}`).
