#!/bin/sh
# Install Bulwark on top of a normal Alpine Linux installation (setup-alpine, "sys" mode).
#   git clone <repo> bulwark && sh bulwark/tools/install-on-alpine.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -f /etc/alpine-release ] || { echo "this script is for Alpine Linux"; exit 1; }
SRC=$(cd "$(dirname "$0")/.." && pwd)

echo ">> enabling the community package repository"
sed -i -E 's|^#\s*(http.*/community)$|\1|' /etc/apk/repositories
apk update

echo ">> installing router packages"
apk add python3 nftables conntrack-tools ethtool iproute2 bridge dnsmasq hostapd iw \
	wireless-regdb ppp-pppoe openssl lsblk irqbalance pciutils chrony

echo ">> installing Bulwark"
rm -rf /usr/lib/bulwark && mkdir -p /usr/lib/bulwark
cp -r "$SRC/bulwark" /usr/lib/bulwark/
for cmd in bulwarkd:daemon bulwarkctl:cli; do
	name=${cmd%%:*}; mod=${cmd##*:}
	printf '#!/bin/sh\nPYTHONPATH=/usr/lib/bulwark exec python3 -m bulwark.%s "$@"\n' "$mod" > /usr/bin/$name
	chmod 755 /usr/bin/$name
done
install -m 755 "$SRC/tools/bulwark-install" /usr/sbin/bulwark-install

O="$SRC/build/overlay/etc"
install -m 755 "$O/init.d/bulwarkd" /etc/init.d/bulwarkd
install -m 644 "$O/sysctl.d/90-bulwark.conf" /etc/sysctl.d/90-bulwark.conf
install -m 644 "$O/modules-load.d/bulwark.conf" /etc/modules-load.d/bulwark.conf
mkdir -p /etc/bulwark /etc/dnsmasq.d
[ -f /etc/bulwark/bulwark.toml ] || install -m 600 "$O/bulwark/bulwark.toml" /etc/bulwark/bulwark.toml
grep -q '^conf-dir=/etc/dnsmasq.d' /etc/dnsmasq.conf 2>/dev/null || echo 'conf-dir=/etc/dnsmasq.d/,*.conf' >> /etc/dnsmasq.conf

echo ">> loading kernel modules and settings"
for m in $(cat /etc/modules-load.d/bulwark.conf); do modprobe "$m" 2>/dev/null || true; done
sysctl -q -p /etc/sysctl.d/90-bulwark.conf || true

echo ">> enabling services"
for s in bulwarkd dnsmasq irqbalance chronyd; do rc-update add "$s" default >/dev/null 2>&1 || true; done

echo ">> checking Bulwark"
PYTHONPATH=/usr/lib/bulwark python3 -c "import bulwark.daemon" && bulwarkctl hw

cat <<MSG

Bulwark is installed. Reboot to start it:   reboot

After rebooting, the screen shows a web address and a setup code.
  1. Keep the internet cable in the port it's in now (that becomes the WAN port).
  2. Plug a laptop into another network port on this machine.
  3. Open https://192.168.1.1 on the laptop and enter the setup code.
If the code scrolled away:  cat /run/bulwark/setup-code
MSG
