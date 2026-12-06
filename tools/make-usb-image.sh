#!/bin/sh
# Turn a Bulwark ISO into a writable USB disk image (.img).
#
# Why: an ISO written to a USB stick is read-only (ISO9660), so live mode
# couldn't save your settings. This image has one FAT32 partition with the same
# boot files, bootable by UEFI (x86_64, ARM64, RISC-V) and legacy BIOS (x86_64),
# and Bulwark saves its configuration back onto it.
# Runs as a normal user (no loop devices): uses mtools + syslinux --offset.
set -eu
[ -f /extra-ca.crt ] && cat /extra-ca.crt >> /etc/ssl/certs/ca-certificates.crt
ISO=$1
IMG=${ISO%.iso}-usb.img
command -v mformat >/dev/null || apk add --no-cache mtools dosfstools syslinux xorriso sfdisk >/dev/null
work=$(mktemp -d)
xorriso -osirrox on -indev "$ISO" -extract / "$work" >/dev/null 2>&1
chmod -R u+w "$work"
size_mb=$(( $(du -sm "$work" | cut -f1) + 768 ))   # boot files + room for settings and packages

dd if=/dev/zero of="$IMG" bs=1M count=0 seek="$size_mb" 2>/dev/null
echo 'label: dos
start=2048, type=c, bootable' | sfdisk -q "$IMG"
OFF=$((2048 * 512))
mformat -i "$IMG@@$OFF" -F -v BULWARK -T $(( (size_mb - 1) * 2048 )) -h 64 -s 32 ::
mcopy -i "$IMG@@$OFF" -s "$work"/* "$work"/.alpine-release ::/

if [ -d "$work/boot/syslinux" ] && [ -f /usr/share/syslinux/mbr.bin ]; then   # legacy BIOS
	mmove -i "$IMG@@$OFF" ::/boot/syslinux/isolinux.cfg ::/boot/syslinux/syslinux.cfg 2>/dev/null || true
	syslinux --offset "$OFF" --directory /boot/syslinux --install "$IMG"
	dd if=/usr/share/syslinux/mbr.bin of="$IMG" conv=notrunc bs=440 count=1 2>/dev/null
fi
rm -rf "$work"
echo "USB image: $IMG"
