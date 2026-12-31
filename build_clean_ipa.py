import os, struct, sys, zipfile

SRC_IPA = r"C:\Users\lenovo\Downloads\ios-cheats\peb5629_patched.ipa"
OUT_IPA = r"C:\Users\lenovo\Downloads\ios-cheats\peb5629_nocheat.ipa"
ST_ENTRY = "Payload/ShadowTrackerExtra.app/ShadowTrackerExtra"

STRIP_PREFIXES = (
    "Payload/ShadowTrackerExtra.app/Frameworks/PxExtObjc.framework/",
    "Payload/ShadowTrackerExtra.app/Frameworks/Service15we.framework/",
    "Payload/ShadowTrackerExtra.app/Frameworks/Support7ha.framework/",
    "Payload/ShadowTrackerExtra.app/Frameworks/Utility8z53.framework/",
    "Payload/ShadowTrackerExtra.app/Frameworks/Utilityyrq.framework/",
)
ZOLO_NAMES = ("PxExtObjc", "Utilityyrq", "Support7ha", "Utility8z53", "Service15we")


def weaken_zolo_loads(data: bytes) -> bytes:
    buf = bytearray(data)
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IIIIIIII", buf, 0)
    assert magic == 0xFEEDFACF
    off = 32
    weakened = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmd in (0x0C, 0x18, 0x80000018):
            str_off = struct.unpack_from("<I", buf, off + 8)[0]
            raw_name = bytes(buf[off + str_off:off + cmdsize]).split(b"\x00", 1)[0].decode("latin1")
            if any(z in raw_name for z in ZOLO_NAMES):
                struct.pack_into("<I", buf, off, 0x80000018)
                weakened += 1
                print(f"[weaken] {raw_name}")
        off += cmdsize
    assert weakened == 5, f"expected 5 Zolo loads, weakened {weakened}"
    return bytes(buf)


def build():
    if os.path.exists(OUT_IPA):
        os.remove(OUT_IPA)
    with zipfile.ZipFile(SRC_IPA, "r") as zin, zipfile.ZipFile(OUT_IPA, "w") as zout:
        for item in zin.infolist():
            if item.filename.startswith(STRIP_PREFIXES):
                continue
            data = zin.read(item.filename)
            if item.filename == ST_ENTRY:
                data = weaken_zolo_loads(data)
            zout.writestr(item, data, compress_type=item.compress_type)
    print(f"Wrote {OUT_IPA}")


if __name__ == "__main__":
    build()
