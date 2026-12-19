#!/usr/bin/env python3
"""把裸 dylib 注入未签名 IPA 的 CodaIOS 主程序。

做法：
  1. dylib 放进 Payload/<App>.app/Frameworks/
  2. 在主程序 Mach-O 头部（__TEXT 之前的空闲区）追加一条 LC_LOAD_DYLIB，
     路径 @executable_path/Frameworks/<dylib 文件名>
  3. 更新 mach_header_64 的 ncmds / sizeofcmds
不移动任何已有段，不改 __TEXT 内容；签名需在之后由 SideKite/iLoader 重新完成。
"""
import struct
import sys
import zipfile

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD


def pad8(n):
    return (n + 7) & ~7


def patch_executable(exe: bytes, dylib_basename: str):
    assert exe[:4] == b"\xcf\xfa\xed\xfe", "主程序不是 thin arm64 Mach-O"
    ncmds, sizeofcmds = struct.unpack_from("<II", exe, 16)
    magic = struct.unpack_from("<I", exe, 0)[0]
    assert magic == MH_MAGIC_64
    # 找 __TEXT 里最早有文件数据的 section，确认命令区之后的空闲够用
    off = 32
    min_off = None
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", exe, off)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", exe, off + 64)[0]
            for i in range(nsects):
                so = off + 72 + i * 80
                sec_off = struct.unpack_from("<I", exe, so + 48)[0]
                if sec_off > 0 and (min_off is None or sec_off < min_off):
                    min_off = sec_off
        off += sz
    assert off == 32 + sizeofcmds, "load command 区长度与头部字段不一致"
    assert min_off is not None

    path = ("@executable_path/Frameworks/" + dylib_basename).encode() + b"\0"
    cmdsize = pad8(24 + len(path))
    # 若文件里已经有同名 LC_LOAD_DYLIB 就不重复加
    off2 = 32
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", exe, off2)
        if cmd == LC_LOAD_DYLIB and exe[off2 + 24:off2 + sz].split(b"\0")[0] == path.rstrip(b"\0"):
            return exe, False
        off2 += sz

    end = 32 + sizeofcmds
    assert end + cmdsize <= min_off, (
        f"头部空闲不足：需要 {cmdsize}，只有 {min_off - end}"
    )

    lc = struct.pack(
        "<IIIIII",
        LC_LOAD_DYLIB,
        cmdsize,
        24,            # name 相对本条命令的偏移
        0,             # timestamp
        0x10000,       # current_version 1.0.0
        0x10000,       # compatibility_version 1.0.0
    ) + path + b"\0" * (cmdsize - 24 - len(path))

    out = bytearray(exe)
    out[end:end + cmdsize] = lc
    struct.pack_into("<II", out, 16, ncmds + 1, sizeofcmds + cmdsize)
    return bytes(out), True


def main():
    ipa_in, dylib, ipa_out = sys.argv[1], sys.argv[2], sys.argv[3]
    dylib_bytes = open(dylib, "rb").read()
    dylib_name = dylib.replace("\\", "/").rsplit("/", 1)[-1]

    zin = zipfile.ZipFile(ipa_in)
    names = zin.namelist()
    # 找主 app 的 Info.plist 与可执行文件
    plists = [n for n in names if n.count("/") == 2 and n.endswith(".app/Info.plist")]
    assert len(plists) == 1, plists
    app = plists[0].rsplit("Info.plist", 1)[0]
    import plistlib
    info = plistlib.loads(zin.read(plists[0]))
    exe_name = info["CFBundleExecutable"]
    exe_path = app + exe_name
    exe = zin.read(exe_path)

    new_exe, added = patch_executable(exe, dylib_name)
    print(f"app={app} exe={exe_name} added_load_cmd={added} size {len(exe)} -> {len(new_exe)}")

    fw_prefix = app + "Frameworks/"
    with zipfile.ZipFile(ipa_out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zout:
        for n in names:
            if n.endswith("/"):
                continue  # 目录条目由 zip 自动处理
            if n == exe_path:
                zi = zipfile.ZipInfo(n, date_time=zin.getinfo(n).date_time)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zout.writestr(zi, new_exe)
            elif n == fw_prefix + dylib_name:
                continue  # 用新文件替换
            else:
                zi = zipfile.ZipInfo(n, date_time=zin.getinfo(n).date_time)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = zin.getinfo(n).external_attr
                zout.writestr(zi, zin.read(n))
        zi = zipfile.ZipInfo(fw_prefix + dylib_name)
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o100755 << 16
        zout.writestr(zi, dylib_bytes)
    zin.close()


if __name__ == "__main__":
    main()
