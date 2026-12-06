# Building images

Requirements: Docker or Podman. For non-x86 targets on an x86 host, enable
QEMU emulation once:

```bash
docker run --privileged --rm tonistiigi/binfmt --install all
```

Then:

```bash
./build/build.sh                         # x86_64: ISO + writable USB image
./build/build.sh aarch64                 # 64-bit ARM (UEFI)
./build/build.sh riscv64                 # RISC-V (UEFI)
./build/build.sh aarch64 bulwark_rpi     # Raspberry Pi 3/4/5
./build/build.sh armv7 bulwark_rpi       # Raspberry Pi 2/3 32-bit
./build/build.sh armv7 bulwark_uboot     # other 32-bit ARM boards
```

Output goes to `out/`. Set `ALPINE=v3.xx` to pick the Alpine release. Behind a
proxy, set `HTTPS_PROXY` and `EXTRA_CA=/path/to/ca.crt`.

What the build does (`build/inside.sh`):
1. Packages the Bulwark daemon as an Alpine APK (`packaging/alpine/APKBUILD`).
2. Runs Alpine's `mkimage.sh` with `build/mkimg.bulwark.sh`: kernel, firmware,
   router packages, and an overlay (`build/genapkovl-bulwark.sh`) that enables
   the services and installs the default config.
3. `tools/make-usb-image.sh` converts the ISO into a FAT32 USB image (UEFI +
   BIOS) that live mode can save settings to.

Test in a VM:

```bash
qemu-system-x86_64 -m 1024 -enable-kvm -drive file=out/bulwark-*-x86_64-usb.img,format=raw \
  -nic user,model=virtio -nic socket,listen=:5555,model=virtio
```
