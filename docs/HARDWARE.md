# Hardware support

Bulwark uses the mainline Linux LTS kernel with all of its network drivers and
ships the full set of network, Wi-Fi and GPU firmware packages. If Linux
supports a device, Bulwark almost certainly does too.

## Processors / platforms

| Architecture | Typical hardware | Image |
|---|---|---|
| x86_64 | Any 64-bit Intel/AMD desktop, laptop, mini-PC (Protectli, Qotom, N100), server, VM | `bulwark-*-x86_64-usb.img` (UEFI + legacy BIOS) |
| aarch64 | Ampere/Graviton servers, ARM UEFI mini PCs, RK3588 boards with EDK2, Pi 4/5 with UEFI firmware | `bulwark-*-aarch64-usb.img` |
| aarch64 (Pi) | Raspberry Pi 3, 4, 5, CM4 | `bulwark-rpi-*-aarch64.img` |
| armv7 | Raspberry Pi 2/3 32-bit, BeagleBone, Allwinner, i.MX6 | `bulwark-rpi-*` / `bulwark-uboot-*` |
| riscv64 | StarFive VisionFive 2, SiFive, Milk-V (UEFI) | `bulwark-*-riscv64-usb.img` |

### About phones and tablets

Phone chips (Snapdragon, Dimensity, Exynos, Tensor) are ARM64, but most phones
have locked bootloaders and closed drivers, so a normal OS can't be installed.
Devices with mainline Linux support (some postmarketOS targets) can run the
aarch64 build. The better use for a phone is managing Bulwark: the GUI is
mobile-friendly.

## Network cards

Recognised and tuned (see `bulwark/hardware.py` for the full table):

- **Intel:** e1000/e1000e, igb (i210/i350), igc (i225/i226), ixgbe (X520/X540/X550), i40e (X710), ice (E810), VFs
- **Realtek:** RTL8111/8168/8125 (r8169), USB r8152
- **Broadcom:** tg3, bnx2/bnx2x, bnxt_en, Pi 4 genet
- **Mellanox/NVIDIA:** ConnectX-3 to ConnectX-7
- **Marvell/Aquantia:** AQtion 2.5/5/10G, Armada SoCs, Yukon
- **Also:** Chelsio, Solarflare/AMD, Netronome, QLogic, Emulex, Cisco VIC, Killer/Atheros, JMicron, VIA, Tehuti
- **ARM/RISC-V SoCs:** Rockchip, Amlogic, Allwinner, NXP i.MX/Layerscape, Qualcomm, MediaTek, TI, Renesas, Cadence/SiFive, StarFive
- **USB Ethernet:** ASIX, Realtek, Aquantia 5G, CDC-ECM/NCM
- **Virtual:** virtio, vmxnet3, Hyper-V, AWS ENA, Google gVNIC, Xen

NICs with no driver are listed in the GUI (Hardware tab) with their PCI ID.

Automatic tuning: LRO off (it breaks routing), RPS across all cores for
single-queue NICs, maximum ring buffers, conntrack table sized to RAM, and
fixes for known issues (e1000e hangs, r8169 TSO stalls, i225 EEE link drops).

## Wi-Fi (access point)

Any card with nl80211 AP mode: Intel AX2xx/BE200 (2.4 GHz AP only, an Intel
firmware limit), MediaTek MT7612/7915/7921, Qualcomm ath9k/ath10k/ath11k,
Realtek rtw88/rtw89, Broadcom on Raspberry Pi. MediaTek and Qualcomm make the best APs.

## RAM

Minimum 512 MB (1 GB+ recommended; live-USB mode keeps the OS in RAM, about
250 MB). With threat-intel feeds and a busy network, 2 GB+. Connection-table
size scales automatically.

## Motherboards

Any board that can boot from USB: UEFI (all modern PCs, ARM servers, RISC-V)
or legacy BIOS (x86 only). Board details come from SMBIOS/DMI on PCs and the
device tree on ARM/RISC-V, and are shown in the GUI.
