import os, struct, zipfile

SRC_IPA = r"C:\Users\lenovo\Downloads\ios-cheats\peb5629_patched.ipa"
OUT_IPA = r"C:\Users\lenovo\Downloads\ios-cheats\peb5629_custom.ipa"
DYLIB_PATH = r"C:\Users\lenovo\Downloads\pubg_470_sdk\CustomCheat.dylib"

ST_ENTRY = "Payload/ShadowTrackerExtra.app/ShadowTrackerExtra"
ANOGS_ENTRY = "Payload/ShadowTrackerExtra.app/Frameworks/anogs.framework/anogs"
CUSTOM_DYLIB_ENTRY = "Payload/ShadowTrackerExtra.app/Frameworks/CoreAudioKitSupport.dylib"

# Strip Zolo frameworks from IPA (keep anogs.framework intact with its __HOOK_TEXT / __HOOK_DATA sections)
STRIP_PREFIXES = (
    "Payload/ShadowTrackerExtra.app/Frameworks/PxExtObjc.framework/",
    "Payload/ShadowTrackerExtra.app/Frameworks/Service15we.framework/",
    "Payload/ShadowTrackerExtra.app/Frameworks/Support7ha.framework/",
    "Payload/ShadowTrackerExtra.app/Frameworks/Utility8z53.framework/",
    "Payload/ShadowTrackerExtra.app/Frameworks/Utilityyrq.framework/",
)

def patch_shadowtracker_dylib_loads(data: bytes) -> bytes:
    buf = bytearray(data)
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IIIIIIII", buf, 0)
    assert magic == 0xFEEDFACF, "Not 64-bit Mach-O"

    # Replace @rpath/PxExtObjc.framework/PxExtObjc -> @executable_path/Frameworks/CustomCheat.dylib (same or shorter? check lengths!)
    # "@rpath/PxExtObjc.framework/PxExtObjc" is 36 bytes
    # "@executable_path/Frameworks/CustomCheat.dylib" is 45 bytes -> longer!
    # Instead, "@rpath/CustomCheat.dylib" is 24 bytes (<= 36 bytes)! Since @rpath includes @executable_path/Frameworks, @rpath/CustomCheat.dylib fits in-place!
    # And for the 4 Zolo dylibs (Utilityyrq, Support7ha, Utility8z53, Service15we), change LC_LOAD_DYLIB (0xC) to LC_LOAD_WEAK_DYLIB (0x80000018) so dyld ignores their absence!
    off = 32
    replaced_px = False
    weakened = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmd in (0x0C, 0x18, 0x80000018):
            str_off = struct.unpack_from("<I", buf, off + 8)[0]
            raw_name = bytes(buf[off + str_off:off + cmdsize]).split(b"\x00", 1)[0]
            name = raw_name.decode("latin1")
            if "PxExtObjc" in name:
                new_name = b"@rpath/CoreAudioKitSupport.dylib"
                assert len(new_name) <= len(raw_name), "New dylib path too long"
                buf[off + str_off:off + str_off + len(raw_name)] = new_name.ljust(len(raw_name), b"\x00")
                replaced_px = True
            elif any(x in name for x in ("Utilityyrq", "Support7ha", "Utility8z53", "Service15we")):
                struct.pack_into("<I", buf, off, 0x80000018)  # LC_LOAD_WEAK_DYLIB
                weakened += 1
        off += cmdsize
    assert replaced_px, "Did not find PxExtObjc LC_LOAD_DYLIB"
    print(f"[ShadowTrackerExtra] replaced PxExtObjc -> @rpath/CoreAudioKitSupport.dylib, weakened {weakened} Zolo dylibs")
    return bytes(buf)

def patch_anogs_scanners_static(data: bytes) -> bytes:
    """
    Statically patch remaining anogs report-time scanners in __TEXT BEFORE IPA signing
    (zero runtime vm_write -> zero CODESIGNING SIGKILL on jailed iOS).
    Patches verified prologue RVAs with ARM64 `mov x0, #0; ret` (0xD2800000, 0xD65F03C0):
      - 0x1ACC0: black_module_macho (Mach-O module integrity check)
      - 0x1A5B0: bmc (binary module check)
      - 0x6D2E4: crack_scaner_objvm (true prologue after previous function)
      - 0x826E4: ts2_mod (true prologue)
      - 0x82890: ts2_iih (import/GOT inline-hook scanner true prologue)
      - 0x880A4: DoRiskFileTCJTask (true prologue)
      - 0x93AE0: scan_engine_objvm
      - 0x83A70: enable_ios_aac (UIApplication sendEvent: touch monitor)
      - 0xC1C30: jailbroken_check
      - 0x3D20C: sysctl_P_TRACED
      - 0x105C1C: shell_report
      - 0x180F54: dyld_enum_180f54 (dyld image enumeration)
    """
    buf = bytearray(data)
    ret_zero = struct.pack("<II", 0xD2800000, 0xD65F03C0)
    rvas = (
        0x1ACC0, 0x1A5B0, 0x6D2E4, 0x826E4, 0x82890, 0x880A4,
        0x93AE0, 0x83A70, 0xC1C30, 0x3D20C, 0x105C1C, 0x180F54,
    )
    for rva in rvas:
        buf[rva:rva + 8] = ret_zero
    print(f"[anogs] statically patched {len(rvas)} report-time scanner prologues pre-sign")
    return bytes(buf)

def build_custom_ipa():
    assert os.path.exists(DYLIB_PATH), f"Missing {DYLIB_PATH}"
    if os.path.exists(OUT_IPA):
        os.remove(OUT_IPA)

    with open(DYLIB_PATH, "rb") as f:
        custom_dylib_bytes = f.read()

    with zipfile.ZipFile(SRC_IPA, "r") as zin, zipfile.ZipFile(OUT_IPA, "w") as zout:
        for item in zin.infolist():
            if item.filename.startswith(STRIP_PREFIXES):
                continue
            data = zin.read(item.filename)
            if item.filename == ST_ENTRY:
                data = patch_shadowtracker_dylib_loads(data)
            elif item.filename == ANOGS_ENTRY:
                data = patch_anogs_scanners_static(data)
                print(f"[anogs] kept Zolo __HOOK_DATA + applied static pre-sign scanner patches ({len(data)} bytes)")
            zout.writestr(item, data, compress_type=item.compress_type)

        # Add CustomCheat.dylib
        zinfo = zipfile.ZipInfo(CUSTOM_DYLIB_ENTRY)
        zinfo.external_attr = 0o755 << 16
        zout.writestr(zinfo, custom_dylib_bytes, compress_type=zipfile.ZIP_DEFLATED)
        print(f"[CustomCheat.dylib] bundled ({len(custom_dylib_bytes)} bytes)")

    print(f"Wrote {OUT_IPA}")

if __name__ == "__main__":
    build_custom_ipa()
