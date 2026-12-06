#!/bin/sh
# Write a Bulwark USB image to a flash drive (Linux/macOS).
# Windows: use balenaEtcher or Rufus ("DD image" mode) with the .img file.
#   sudo ./tools/write-usb.sh out/bulwark-...-x86_64-usb.img
set -eu
IMG=${1:?usage: write-usb.sh IMAGE.img}
echo "Removable drives:"
if [ "$(uname)" = Darwin ]; then diskutil list external physical; else lsblk -dpo NAME,SIZE,MODEL,TRAN,RM | awk 'NR==1 || $NF==1'; fi
printf "Device to ERASE (e.g. /dev/sdb or /dev/disk4): "; read -r dev
case "$dev" in /dev/sd?|/dev/disk[0-9]*|/dev/mmcblk[0-9]|/dev/nvme[0-9]n[0-9]) ;; *) echo "refusing: $dev"; exit 1;; esac
if [ "$(uname)" != Darwin ] && [ "$(cat /sys/block/$(basename "$dev")/removable 2>/dev/null)" != 1 ]; then
	printf "%s is NOT marked removable. Type YES to continue anyway: " "$dev"; read -r y; [ "$y" = YES ] || exit 1
fi
printf "Everything on %s will be erased. Type the device name again: " "$dev"; read -r again
[ "$again" = "$dev" ] || { echo cancelled; exit 1; }
if [ "$(uname)" = Darwin ]; then diskutil unmountDisk "$dev"; dd if="$IMG" of="${dev%disk*}rdisk${dev##*disk}" bs=4m
else umount "$dev"* 2>/dev/null || true; dd if="$IMG" of="$dev" bs=4M conv=fsync status=progress; fi
sync && echo "Done. Plug the USB into the firewall machine and boot from it."
