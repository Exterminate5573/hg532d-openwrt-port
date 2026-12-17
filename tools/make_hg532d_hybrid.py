#!/usr/bin/env python3
"""
Build a CFE-bootable Huawei HG532d OpenWrt image.

The stock HG532d CFE expects a legacy 0x200-byte flash tag at 0x10000 with
a raw CRC32 stored little-endian at 0x1fc. The CFE web uploader, however,
expects a Broadcom "v6" 0x100-byte tag (headerCRC at 0xec, imageCRC at 0xd8).
This tool creates a hybrid image satisfying both, with the OpenWrt kernel
loaded from flash 0x11000 and the squashfs rootfs from flash 0x228000.

Inputs come from an OpenWrt build of this target:
  - the generated ...-squashfs-cfe.bin (for the kernel blob)
  - the generated root.squashfs (build_dir/.../linux-bmips_bcm6318/root.squashfs)

Modes:
  direct  - output tag includes final dualImage/headerCRC; write the image
             straight to flash (recommended, used by flash_hg532d.py)
  cfe     - output tag is pre-flash; the CFE web flasher rewrites dualImage
             at 0x8a (incrementing it) and headerCRC at 0xec. --dual-image
             must match the value the flasher will write.
"""

import argparse
import os
import struct
import zlib

FLASH_TAG_OFFSET = 0x10000
KERNEL_FLASH_OFFSET = 0x11000
ROOTFS_FLASH_OFFSET = 0x228000
CONFIG_FLASH_OFFSET = 0x3F5000

# Legacy 0x200-byte tag bytes 0xf0..0xff (stock layout; 0xf8 and 0xfc = 0x40)
LEGACY_TAIL_F0 = bytes.fromhex(
    "00000000000000000000004000000040"
)

# Legacy 0x200-byte tag bytes 0x100..0x1fb (stock layout table).
# Offsets 0x110/0x114 are updated dynamically for our kernel/rootfs layout.
LEGACY_TABLE_100 = bytes.fromhex(
    "00000004000000440000000000000044000003c00000040400000bd000000fd40000000000000fd40000000000000fd40000000000000fd40000000000000fd40000000000000fd40000000000000fd40000000000000fd40000000c00000fe00000000000000fe00000000000000fe00000000400000fe40000000400000fe80000000c00000ff40000000000000ff40000000400000ff80000000000000ff80000000000000ff80000000000000ff80000000400000ffc0000000000000ffc00000004000010000000000000001000000010000000000000000000000000000000000000000000000000000000000000000000d887e2221e563fbf"
)


def raw_crc32(data: bytes) -> int:
    """Broadcom/CFE raw CRC32: init 0xffffffff, no final XOR."""
    return (~zlib.crc32(data)) & 0xFFFFFFFF


def padded_len(n: int) -> int:
    return (n + 0xFFF) & ~0xFFF


def u32be(v: int) -> bytes:
    return struct.pack(">I", v)


def build(cfe_bin_path: str, rootfs_path: str, dual_image: int, mode: str) -> bytes:
    cfe = open(cfe_bin_path, "rb").read()
    rootfs = open(rootfs_path, "rb").read()

    def cfe_str(off: int, n: int) -> str:
        return cfe[off:off + n].split(b"\0", 1)[0].decode("ascii")

    if cfe[:4] != b"6\x00\x00\x00":
        raise ValueError("input does not look like an OpenWrt CFE image")
    kernel_len = int(cfe_str(128, 10))
    kernel_blob = cfe[0x100:0x100 + kernel_len]
    if len(kernel_blob) != kernel_len:
        raise ValueError("failed to extract kernel blob from CFE image")
    load, entry, lzma_len = struct.unpack(">III", kernel_blob[:12])
    if (load, entry) != (0x81000000, 0x81000000):
        raise ValueError(f"unexpected kernel load/entry addresses: {load:#x}/{entry:#x}")

    rootfs_pad = padded_len(len(rootfs))
    if KERNEL_FLASH_OFFSET + kernel_len > ROOTFS_FLASH_OFFSET:
        raise ValueError(
            f"kernel blob ({kernel_len:#x}) does not fit before rootfs offset "
            f"{ROOTFS_FLASH_OFFSET:#x}"
        )
    if ROOTFS_FLASH_OFFSET + rootfs_pad > CONFIG_FLASH_OFFSET:
        raise ValueError("rootfs does not fit before config partition")
    if rootfs[:4] != b"hsqs":
        raise ValueError("rootfs is not a little-endian squashfs image")

    file_size = (ROOTFS_FLASH_OFFSET - FLASH_TAG_OFFSET) + rootfs_pad
    payload_len = file_size - 0x100
    img = bytearray(b"\xff" * file_size)

    # ----- hybrid tag: v6 header (0x00..0xff) + legacy first half -----
    tag = bytearray(0x100)
    tag[0x00:0x04] = b"6\x00\x00\x00"                       # v6 tagVersion (strlen 1)
    tag[0x04:0x0c] = b"bcm9631\x00"                         # legacy magic
    tag[0x0c:0x1c] = b"96318_hg532d\x00\x00\x00\x00"        # legacy board id
    tag[0x1c:0x26] = b"\x00" * (0x26 - 0x1c)
    tag[0x26:0x2c] = b"6318\x00\x00"                        # v6 chip id
    tag[0x2c:0x30] = u32be(1)                               # legacy field
    tag[0x30:0x38] = b"\x00" * 8
    tag[0x38:0x3c] = u32be(2)                               # legacy system_type
    tag[0x3c:0x40] = u32be(rootfs_pad)                      # legacy rootfs length
    tag[0x40:0x44] = u32be(kernel_len)                      # legacy kernel length
    tag[0x44:0x48] = b"\x00" * 4

    # v6 cfeAddress/cfeLength = "0" (skip CFE flashing)
    tag[0x48:0x5e] = b"\x00" * (0x5e - 0x48)
    tag[0x48:0x4a] = b"0\x00"
    tag[0x54:0x56] = b"0\x00"
    fis = b"3217096960\x00\x00"                             # 0xBFC10100
    tag[0x5e:0x6a] = fis                                    # v6 flashImageStart
    frs = str(rootfs_pad).encode() + b"\x00"
    frs += b"\x00" * (10 - len(frs))
    kls = str(payload_len - rootfs_pad).encode() + b"\x00"
    kls += b"\x00" * (10 - len(kls))
    if len(frs) != 10 or len(kls) != 10:
        raise ValueError("v6 length fields overflow 10-byte strings")
    tag[0x6a:0x74] = frs                                     # v6 flashRootLength
    tag[0x74:0x80] = fis                                     # v6 kernelAddress
    tag[0x80:0x8a] = kls                                     # v6 kernelLength
    tag[0x8a:0x8c] = b"\x00\x00"                             # dualImage placeholder
    tag[0xf0:0x100] = LEGACY_TAIL_F0
    # v6 totalLength (0x3e..0x47) is intentionally unparseable: its first byte
    # is (rootfs_pad >> 8) & 0xff and must not be ASCII digit.
    c = (rootfs_pad >> 8) & 0xFF
    if 0x30 <= c <= 0x39:
        raise ValueError(f"rootfs length makes tag[0x3e] a digit ({c:#x})")
    # imageCRC for zero parsed payload bytes
    tag[0xd8:0xdc] = u32be(raw_crc32(b""))
    # initial v6 headerCRC (validates the pre-flash image)
    tag[0xec:0xf0] = u32be(raw_crc32(tag[:0xec]))

    # ----- legacy tag second half (file 0x100..0x1fb) -----
    tail = bytearray(LEGACY_TABLE_100)
    if len(tail) != 0xFC:
        raise AssertionError(f"legacy table must be 0xfc bytes, got {len(tail):#x}")
    tail[0x10:0x14] = u32be((ROOTFS_FLASH_OFFSET - KERNEL_FLASH_OFFSET) // 0x400)
    tail[0x14:0x18] = u32be(ROOTFS_FLASH_OFFSET // 0x400)
    img[0x100:0x1fc] = tail

    # ----- compute final tag after CFE flasher modifications -----
    final_tag = bytearray(tag)
    ds = str(dual_image).encode() + b"\x00"
    if len(ds) > 2:
        raise ValueError("dualImage value too large for 2-byte field")
    final_tag[0x8a:0x8a + len(ds)] = ds
    final_tag[0xec:0xf0] = u32be(raw_crc32(final_tag[:0xec]))
    if mode == "direct":
        img[0:0x100] = final_tag
    elif mode == "cfe":
        img[0:0x100] = tag
    else:
        raise ValueError(f"unknown mode: {mode}")
    legacy_crc = raw_crc32(bytes(final_tag) + bytes(img[0x100:0x1fc]))
    img[0x1fc:0x200] = struct.pack("<I", legacy_crc)

    # ----- kernel at file 0x1000 (flash 0x11000) -----
    kfile_off = KERNEL_FLASH_OFFSET - FLASH_TAG_OFFSET
    img[kfile_off:kfile_off + kernel_len] = kernel_blob

    # ----- rootfs at file 0x218000 (flash 0x228000) -----
    rfile_off = ROOTFS_FLASH_OFFSET - FLASH_TAG_OFFSET
    img[rfile_off:rfile_off + len(rootfs)] = rootfs

    print(f"kernel: {kernel_len:#x} bytes, lzma_len={lzma_len:#x}, load/entry={load:#x}")
    print(f"rootfs: {len(rootfs):#x} bytes, padded={rootfs_pad:#x}")
    print(f"tag: mode={mode}, dualImage={dual_image}, legacy_crc={legacy_crc:#010x}")
    print(f"image: {len(img)} bytes, ends at flash {FLASH_TAG_OFFSET + len(img):#x}")
    print(
        f"rootfs_data room: "
        f"{CONFIG_FLASH_OFFSET - (ROOTFS_FLASH_OFFSET + rootfs_pad):#x} bytes"
    )
    return bytes(img)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cfe-bin", required=True,
                    help="built openwrt-...-huawei_hg532d-squashfs-cfe.bin")
    ap.add_argument("--rootfs", required=True,
                    help="built root.squashfs (linux-bmips_bcm6318/root.squashfs)")
    ap.add_argument("-o", "--output", default="hg532d-openwrt.bin")
    ap.add_argument("--mode", choices=("direct", "cfe"), default="direct")
    ap.add_argument("--dual-image", type=int, default=5)
    args = ap.parse_args()

    img = build(args.cfe_bin, args.rootfs, args.dual_image, args.mode)
    with open(args.output, "wb") as f:
        f.write(img)
    print(f"wrote {len(img)} bytes to {args.output}")


if __name__ == "__main__":
    main()
