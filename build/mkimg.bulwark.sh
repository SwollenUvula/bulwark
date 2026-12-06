# Alpine mkimage profile for Bulwark Firewall OS.
# Used by build.sh; see https://wiki.alpinelinux.org/wiki/How_to_make_a_custom_ISO_image_with_mkimage

bulwark_apks="bulwark nftables conntrack-tools ethtool iproute2 bridge dnsmasq hostapd iw wireless-regdb
	ppp-pppoe chrony openssh-server openssl python3 py3-setuptools pciutils usbutils lsblk
	dmidecode irqbalance tcpdump wireguard-tools kmod e2fsprogs dosfstools grub-efi
"

# All network/Wi-Fi firmware for the widest NIC support. (linux-firmware pulls in everything.)
bulwark_fw="linux-firmware-bnx2 linux-firmware-bnx2x linux-firmware-cxgb4 linux-firmware-intel
	linux-firmware-mellanox linux-firmware-netronome linux-firmware-qed linux-firmware-ql2xxx
	linux-firmware-rtl_nic linux-firmware-rtlwifi linux-firmware-rtw88 linux-firmware-rtw89
	linux-firmware-ath10k linux-firmware-ath11k linux-firmware-ath9k_htc linux-firmware-mediatek
	linux-firmware-mrvl linux-firmware-brcm linux-firmware-cypress linux-firmware-iwlwifi
	linux-firmware-atusb linux-firmware-amd linux-firmware-amdgpu linux-firmware-nvidia
	linux-firmware-i915 linux-firmware-qcom"

profile_bulwark() {
	profile_standard
	title="Bulwark Firewall OS"
	desc="Adaptive open-source firewall/router. Boots and runs from USB."
	profile_abbrev="bulwark"
	arch="x86_64 aarch64 riscv64"
	image_ext="iso"
	output_format="iso"
	kernel_flavors="lts"
	kernel_cmdline="console=tty0 console=ttyS0,115200"
	apks="$apks $bulwark_apks $bulwark_fw"
	apkovl="genapkovl-bulwark.sh"
	hostname="bulwark"
}

# Raspberry Pi 2/3/4/5 (armv7 + aarch64): FAT image, writable, so live-USB saving works out of the box.
profile_bulwark_rpi() {
	profile_rpi
	title="Bulwark Firewall OS (Raspberry Pi)"
	desc="Bulwark for Raspberry Pi boards."
	profile_abbrev="bulwark-rpi"
	arch="armv7 aarch64"
	apks="$apks $bulwark_apks linux-firmware-brcm linux-firmware-cypress linux-firmware-rtl_nic"
	apkovl="genapkovl-bulwark.sh"
	hostname="bulwark"
}

# Generic 32-bit ARM boards (u-boot + device tree): Allwinner, Rockchip, i.MX, BeagleBone...
profile_bulwark_uboot() {
	profile_uboot
	title="Bulwark Firewall OS (ARM boards)"
	profile_abbrev="bulwark-uboot"
	arch="armv7 aarch64"
	apks="$apks $bulwark_apks"
	apkovl="genapkovl-bulwark.sh"
	hostname="bulwark"
}
