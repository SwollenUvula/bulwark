#!/bin/sh
# Runs inside an Alpine container: packages Bulwark, then runs mkimage.
set -eux
[ -f /extra-ca.crt ] && cat /extra-ca.crt >> /etc/ssl/certs/ca-certificates.crt
apk add --no-cache alpine-sdk alpine-conf apk-tools busybox fakeroot git xorriso squashfs-tools \
	mtools dosfstools grub-efi syslinux sudo
[ "$ARCH" = x86_64 ] && apk add --no-cache grub-bios
adduser -D build && addgroup build abuild
echo "build ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/build

su build -c '
set -eux
cd ~
abuild-keygen -a -i -n
cp -r /src/packaging/alpine bulwark-pkg
tar -C /src -czf bulwark-pkg/bulwark-src.tar.gz --exclude=./out --exclude=./.git --exclude=./.bulwark-state .
cd bulwark-pkg && abuild checksum && abuild -r -P ~/packages && cd ~
git clone --depth=1 --branch "${ALPINE#v}-stable" https://gitlab.alpinelinux.org/alpine/aports.git 2>/dev/null \
	|| git clone --depth=1 https://gitlab.alpinelinux.org/alpine/aports.git
cp /src/build/mkimg.bulwark.sh /src/build/genapkovl-bulwark.sh aports/scripts/
cp -r /src/build/overlay aports/scripts/overlay
cd aports/scripts
sh mkimage.sh --tag "$(date +%Y.%m.%d)" --outdir /out --arch "$ARCH" --profile "$PROFILE" \
	--repository ~/packages/build \
	--repository "https://dl-cdn.alpinelinux.org/alpine/$ALPINE/main" \
	--repository "https://dl-cdn.alpinelinux.org/alpine/$ALPINE/community"
'
