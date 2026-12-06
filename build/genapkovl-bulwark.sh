#!/bin/sh -e
# Builds the overlay (initial /etc) baked into the image: enables services,
# installs Bulwark's default config. Called by mkimage with the hostname as $1.
HOSTNAME="${1:-bulwark}"
here="$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp"/etc/runlevels/sysinit "$tmp"/etc/runlevels/boot "$tmp"/etc/runlevels/default \
	"$tmp"/etc/runlevels/shutdown "$tmp"/etc/apk
cp -a "$here"/overlay/. "$tmp"/
echo "$HOSTNAME" > "$tmp"/etc/hostname
printf '%s\n' alpine-base bulwark > "$tmp"/etc/apk/world

rc_add() { mkdir -p "$tmp/etc/runlevels/$2"; ln -sf "/etc/init.d/$1" "$tmp/etc/runlevels/$2/$1"; }
for s in devfs dmesg mdev hwdrivers; do rc_add $s sysinit; done
for s in modules sysctl hostname bootmisc syslog hwclock urandom; do rc_add $s boot; done
for s in bulwarkd networking dnsmasq chronyd sshd irqbalance local; do rc_add $s default; done
for s in mount-ro killprocs savecache; do rc_add $s shutdown; done

tar -c -C "$tmp" etc | gzip -9n > "$HOSTNAME.apkovl.tar.gz"
