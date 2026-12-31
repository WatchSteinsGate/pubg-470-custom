import os, struct, sys, zipfile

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

def build_custom_ipa(out_ipa=OUT_IPA, markers=()):
    assert os.path.exists(DYLIB_PATH), f"Missing {DYLIB_PATH}"
    if os.path.exists(out_ipa):
        os.remove(out_ipa)

    with open(DYLIB_PATH, "rb") as f:
        custom_dylib_bytes = f.read()

    with zipfile.ZipFile(SRC_IPA, "r") as zin, zipfile.ZipFile(out_ipa, "w") as zout:
        for item in zin.infolist():
            if item.filename.startswith(STRIP_PREFIXES):
                continue
            data = zin.read(item.filename)
            if item.filename == ST_ENTRY:
                data = patch_shadowtracker_dylib_loads(data)
            elif item.filename == ANOGS_ENTRY:
                # Keep Zolo's pre-signed anogs binary 100% intact (all 112 __HOOK_DATA slots + original __TEXT CRC)
                print(f"[anogs] kept Zolo pre-signed binary intact ({len(data)} bytes)")
            zout.writestr(item, data, compress_type=item.compress_type)

        # Add CustomCheat.dylib
        zinfo = zipfile.ZipInfo(CUSTOM_DYLIB_ENTRY)
        zinfo.external_attr = 0o755 << 16
        zout.writestr(zinfo, custom_dylib_bytes, compress_type=zipfile.ZIP_DEFLATED)
        print(f"[CustomCheat.dylib] bundled ({len(custom_dylib_bytes)} bytes)")

        # Marker files at the .app bundle root toggle dylib layers at load time.
        for marker in markers:
            minfo = zipfile.ZipInfo(f"Payload/ShadowTrackerExtra.app/{marker}")
            minfo.external_attr = 0o644 << 16
            zout.writestr(minfo, b"")
            print(f"[marker] {marker}")

    print(f"Wrote {out_ipa}")

if __name__ == "__main__":
    args = sys.argv[1:]
    out = OUT_IPA
    markers = []
    i = 0
    while i < len(args):
        if args[i] == "--out" and i + 1 < len(args):
            out = args[i + 1]
            i += 2
        elif args[i] == "--marker" and i + 1 < len(args):
            markers.append(args[i + 1])
            i += 2
        else:
            i += 1
    build_custom_ipa(out, markers)
