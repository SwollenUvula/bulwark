#!/bin/sh
# Build Bulwark images. Needs Docker or Podman; foreign architectures need
# qemu-user-static binfmt (e.g. `docker run --privileged --rm tonistiigi/binfmt --install all`).
#
#   ./build/build.sh                    x86_64 USB image + ISO
#   ./build/build.sh aarch64            64-bit ARM (UEFI servers, mini PCs, Ampere, RK3588 w/ EDK2)
#   ./build/build.sh riscv64            RISC-V (UEFI boards)
#   ./build/build.sh aarch64 bulwark_rpi  Raspberry Pi 3/4/5 (64-bit)
#   ./build/build.sh armv7 bulwark_rpi    Raspberry Pi 2/3 (32-bit)
#   ./build/build.sh armv7 bulwark_uboot  other 32-bit ARM boards
set -eu
ARCH=${1:-x86_64}
PROFILE=${2:-bulwark}
ALPINE=${ALPINE:-v3.22}
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/out"
mkdir -p "$OUT"

case "$ARCH" in
	x86_64) PLAT=linux/amd64 ;; aarch64) PLAT=linux/arm64 ;;
	armv7) PLAT=linux/arm/v7 ;; riscv64) PLAT=linux/riscv64 ;;
	*) echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac
TAG=$(echo "$ALPINE" | tr -d v)
[ "$ARCH" = riscv64 ] && [ "$TAG" != edge ] || true

echo ">> building $PROFILE for $ARCH on Alpine $ALPINE"
# Optional: build behind a proxy / custom CA (EXTRA_CA=/path/ca.crt, HTTPS_PROXY=...).
NET=""; CA=""
[ -n "${HTTPS_PROXY:-}" ] && NET="--network host -e HTTPS_PROXY=$HTTPS_PROXY -e https_proxy=$HTTPS_PROXY"
[ -n "${EXTRA_CA:-}" ] && CA="-v $EXTRA_CA:/extra-ca.crt:ro"
# shellcheck disable=SC2086
"$ENGINE" run --rm --platform "$PLAT" $NET $CA \
	-v "$ROOT":/src:ro -v "$OUT":/out \
	-e ARCH="$ARCH" -e PROFILE="$PROFILE" -e ALPINE="$ALPINE" \
	"docker.io/library/alpine:$TAG" /bin/sh /src/build/inside.sh

if [ "$PROFILE" = bulwark ]; then
	iso=$(ls -t "$OUT"/bulwark-*-"$ARCH".iso | head -n1)
	# shellcheck disable=SC2086
	"$ENGINE" run --rm --platform "$PLAT" $NET $CA -v "$ROOT":/src:ro -v "$OUT":/out \
		"docker.io/library/alpine:$TAG" /bin/sh /src/tools/make-usb-image.sh "/out/$(basename "$iso")"
fi
echo ">> done:"; ls -lh "$OUT"
