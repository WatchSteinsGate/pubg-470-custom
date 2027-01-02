import os, plistlib, struct, sys, zipfile

STOCK_IPA = r"C:\Users\lenovo\Downloads\vn.vng.pubgmobile_v4.7.0_und3fined.ipa"
DYLIB_PATH = r"C:\Users\lenovo\Downloads\pubg_470_sdk\CustomCheat.dylib"
APP = "Payload/ShadowTrackerExtra.app"
ST_ENTRY = f"{APP}/ShadowTrackerExtra"
INFO_ENTRY = f"{APP}/Info.plist"
CUSTOM_DYLIB_ENTRY = f"{APP}/Frameworks/CoreAudioKitSupport.dylib"
DYLIB_INSTALL_NAME = "@executable_path/Frameworks/CoreAudioKitSupport.dylib"


def add_load_dylib(data: bytes, name: str) -> bytes:
    buf = bytearray(data)
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IIIIIIII", buf, 0)
    assert magic == 0xFEEDFACF, "Not 64-bit Mach-O"
    raw = name.encode() + b"\x00"
    cmdsize = (24 + len(raw) + 7) & ~7
    cmd = struct.pack("<IIIIII", 0x0C, cmdsize, 24, 2, 0x10000, 0x10000) + raw + b"\x00" * (cmdsize - 24 - len(raw))
    off = 32 + sizeofcmds
    # Insert BEFORE anogs.framework so CoreAudioKitSupport's constructor runs first.
    o = 32
    first_sec = None
    insert_off = None
    for _ in range(ncmds):
        c, cs = struct.unpack_from("<II", buf, o)
        if c == 0x19:
            nsects = struct.unpack_from("<I", buf, o + 64)[0]
            so = o + 72
            for _ in range(nsects):
                soff = struct.unpack_from("<I", buf, so + 48)[0]
                if soff > 0 and (first_sec is None or soff < first_sec):
                    first_sec = soff
                so += 80
        elif insert_off is None and c in (0x0C, 0x18, 0x80000018):
            noff = struct.unpack_from("<I", buf, o + 8)[0]
            dylib_nm = bytes(buf[o + noff:o + cs]).split(b"\x00", 1)[0].decode(errors="ignore")
            if "anogs" in dylib_nm:
                insert_off = o
        o += cs
    assert first_sec is None or off + cmdsize <= first_sec, f"no room: {hex(off + cmdsize)} > {hex(first_sec or 0)}"
    if insert_off is None:
        insert_off = off
    if insert_off < off:
        buf[insert_off + cmdsize:off + cmdsize] = buf[insert_off:off]
    buf[insert_off:insert_off + cmdsize] = cmd
    struct.pack_into("<II", buf, 16, ncmds + 1, sizeofcmds + cmdsize)
    print(f"[ST] inserted LC_LOAD_DYLIB {name} ({cmdsize} bytes at 0x{insert_off:x}); ncmds {ncmds}->{ncmds+1} sizeofcmds {sizeofcmds}->{sizeofcmds+cmdsize}")
    return bytes(buf)


def build(out_ipa, bundle_id=None, markers=()):
    assert os.path.exists(DYLIB_PATH), f"Missing {DYLIB_PATH}"
    dylib = open(DYLIB_PATH, "rb").read()
    if os.path.exists(out_ipa):
        os.remove(out_ipa)
    with zipfile.ZipFile(STOCK_IPA, "r") as zin, zipfile.ZipFile(out_ipa, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == ST_ENTRY:
                data = add_load_dylib(data, DYLIB_INSTALL_NAME)
            elif item.filename == INFO_ENTRY and bundle_id:
                pl = plistlib.loads(data)
                pl["CFBundleIdentifier"] = bundle_id
                data = plistlib.dumps(pl)
                print(f"[Info.plist] CFBundleIdentifier -> {bundle_id}")
            zout.writestr(item, data, compress_type=item.compress_type)
        zi = zipfile.ZipInfo(CUSTOM_DYLIB_ENTRY)
        zi.external_attr = 0o755 << 16
        zout.writestr(zi, dylib, compress_type=zipfile.ZIP_DEFLATED)
        print(f"[CustomCheat.dylib] bundled ({len(dylib)} bytes)")
        for m in markers:
            mi = zipfile.ZipInfo(f"{APP}/{m}")
            mi.external_attr = 0o644 << 16
            zout.writestr(mi, b"")
            print(f"[marker] {m}")
    print(f"Wrote {out_ipa}")


if __name__ == "__main__":
    args = sys.argv[1:]
    out = None; bundle = None; markers = []
    i = 0
    while i < len(args):
        if args[i] == "--out": out = args[i + 1]; i += 2
        elif args[i] == "--bundle-id": bundle = args[i + 1]; i += 2
        elif args[i] == "--marker": markers.append(args[i + 1]); i += 2
        else: i += 1
    assert out, "--out required"
    build(out, bundle, markers)
