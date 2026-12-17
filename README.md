# OpenWrt for the Huawei HG532d (BCM6318)

Mainline OpenWrt support and an automated network flashing workflow for the
Huawei HG532d DSL router: Broadcom BCM6318 (BMIPS3300), 32 MB RAM, 4 MB SPI
NOR flash (Winbond W25Q32BVSIG) and a BCM43217 2.4 GHz Wi-Fi chip.

This repository contains the OpenWrt patches, a hybrid CFE image builder, a
one-command UPnP/RCE flashing script, and a detailed reverse-engineering
write-up.

> **Status:** tested on a real HG532d. OpenWrt boots, SSH works, Ethernet,
> LEDs and BCM43217 (b43/bcma) hardware are detected, and the JFFS2 overlay is
> persistent across reboots. See [Known limitations](#known-limitations).

---

## AI disclosure

This repository was produced with the assistance of an AI coding agent
(**DeepSeek V4.1 Flash** running in **OpenCode**) working alongside a human
operator. The AI assisted with reverse engineering analysis, OpenWrt patches,
device-tree definitions, image tooling, the flashing script, and the
documentation/write-up. All code and commands were reviewed, executed, and
verified on physical hardware by the human operator.

AI-generated content can contain mistakes. Review the code and keep a full
CH341A flash backup before flashing anything.

---

## Repository layout

```text
.
├── README.md
├── WRITEUP.md                         Full technical write-up
├── LICENSE
├── requirements.txt                   Python dependencies for flashing
├── configs/
│   └── hg532d.config                  Minimal OpenWrt build config fragment
├── patches/
│   ├── 0001-bmips-add-huawei-hg532d-support.patch
│   └── 0002-bmips-trim-default-packages-for-small-flash.patch
└── tools/
    ├── flash_hg532d.py                One-command UPnP RCE + flash tool
    ├── make_hg532d_hybrid.py          Builds the CFE-bootable hybrid image
    ├── mtdflash                       Prebuilt static MIPS big-endian flasher
    └── mtdflash.c                     Source for mtdflash
```

## Requirements

- A **stock** Huawei HG532d (not already running OpenWrt) at `192.168.1.1`
  reachable from your PC over Ethernet.
- Linux host with OpenWrt build dependencies to build the image; Python 3 and
  `requests` for flashing.
- A full 4 MB flash backup made with a CH341A/SOP8 clip (or equivalent) kept
  somewhere safe for recovery.
- PC on the same LAN subnet (`192.168.1.0/24`), directly connected to a LAN
  port of the HG532d.

## Quick start

### 1. Build OpenWrt

```sh
git clone https://git.openwrt.org/openwrt/openwrt.git
cd openwrt
git checkout 113edb8ac59ca19181894dcf1717fa5e76f7414e

git apply /path/to/patches/0001-bmips-add-huawei-hg532d-support.patch
git apply /path/to/patches/0002-bmips-trim-default-packages-for-small-flash.patch

# Select Target: Broadcom BMIPS -> BCM6318 -> Huawei HG532d.
# You can start from the provided fragment:
cp /path/to/configs/hg532d.config .config
make defconfig
make -j$(nproc)
```

The build produces:

- `bin/targets/bmips/bcm6318/openwrt-bmips-bcm6318-huawei_hg532d-squashfs-cfe.bin`
- `build_dir/target-mips_mips32_musl/linux-bmips_bcm6318/root.squashfs`

### 2. Build the flashable hybrid image

```sh
python3 /path/to/tools/make_hg532d_hybrid.py \
    --cfe-bin bin/targets/bmips/bcm6318/openwrt-bmips-bcm6318-huawei_hg532d-squashfs-cfe.bin \
    --rootfs build_dir/target-mips_mips32_musl/linux-bmips_bcm6318/root.squashfs \
    --output hg532d-openwrt.bin \
    --mode direct
```

This creates a 3,993,600-byte image with a valid legacy CFE tag at flash
`0x10000`, a valid v6 tag overlay, the kernel at flash `0x11000`, and the
rootfs at flash `0x228000`.

### 3. Flash in one command

With the stock HG532d reachable at `192.168.1.1` and connected to a LAN port:

```sh
pip install -r requirements.txt
python3 /path/to/tools/flash_hg532d.py \
    --image hg532d-openwrt.bin \
    --listen-ip 192.168.1.250
```

`--listen-ip` is the PC's IP that the router can reach. It can be omitted when
the PC has a single route to the router, but it is recommended on multi-homed
machines.

The script:

1. Exploits **CVE-2017-17215** (UPnP command injection) on TCP 37215 using
   Digest auth `dslf-config:admin`.
2. Downloads `mtdflash` and the padded OpenWrt image to `/tmp` on the router
   using Huawei's `/usr/bin/wget -g`.
3. Runs `mtdflash` on `/dev/mtd1` (the whole 4 MB flash MTD on stock) at
   offset `0x10000`, verifies the written bytes, and reboots on `FLASH_OK`.
4. Waits for SSH on the new OpenWrt LAN IP.

Use `--dry-run` to validate the image without touching the router.

### 4. Connect

After flashing and reboot, OpenWrt comes up at **`192.168.1.254`** (LAN bridge
`br-lan`, DHCP disabled):

```sh
ssh root@192.168.1.254
```

There is no password set on the fresh image. Set one after logging in.

> **First boot is slow:** the initial boot formats the JFFS2 `rootfs_data`
> partition and can take up to several minutes on this 333 MHz SoC. Later
> boots take roughly 1–1.5 minutes.

## Verified functionality

- Mainline OpenWrt 6.18.68 (`bmips/bcm6318`)
- Persistent JFFS2 overlay (`/dev/mtdblock4` mounted on `/overlay`)
- Real MAC from factory equipment data (`88:ce:fa:75:dd:3e`, Wi‑Fi `+6`)
- 4-port b53 switch (all four PHYs registered)
- LEDs (`green:power`, `green:wlan`, `green:wps`, `green:internet`, etc.)
- BCM43217 detected via `b43`/`bcma`, firmware present, 2.4 GHz radio available
- OpenWrt `cfe`, `config`, `equip` and `upgflag` data preserved

## Known limitations

- **Wi‑Fi is disabled by default** in `/etc/config/wireless`. Configure
  SSID/encryption before enabling it.
- **Hardware buttons** (WLAN/WPS/reset) do not work yet because
  `kmod-input-gpio-keys-polled` is not included in the image.
- **No LuCI / uhttpd**: the minimal image has no HTTP server or package
  manager, and the persistent overlay only has ~60 KB free. LuCI will not fit
  in 4 MB without significant package trimming.
- **Sysupgrade** for the legacy CFE layout is not implemented in the default
  OpenWrt platform scripts. Reflash via the same raw-flash approach or
  CH341A.
- **Boot delay:** initial JFFS2 formatting and dropbear setup make boot slow;
  the kernel runs at 333 MHz with SMP disabled.

## Recovery

The stock CFE, Huawei config blob, equipment data and upgrade flag are not
modified by this port. Keep the full 4 MB stock flash backup. Recovery options:

- If the image tag is invalid, stock CFE falls back to its web recovery page
  at `http://192.168.1.1/` (**micro_httpd**, not OpenWrt).
- For a hard brick, restore the 4 MB backup with a CH341A + SOP8 clip.

## License

MIT for this repository's tooling and documentation. The patches apply to
OpenWrt and retain OpenWrt's upstream licensing (GPL-2.0 and compatible
licenses). See [LICENSE](LICENSE) and [WRITEUP.md](WRITEUP.md).
