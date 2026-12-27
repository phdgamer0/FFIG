#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Yazdan Samari
#
# scripts/chroot-build.sh TARGET IMAGE: builds and tests ffig on another
# distribution, in a plain chroot. Needs root on a Linux machine that can be
# thrown away, such as a CI runner. IMAGE is a path on images.linuxcontainers.org
# (distribution/release), whose root file systems are used without any container
# software. frontend/dist has to be built already.
#
# Leaves dist/ffig-TARGET-x86_64.tar.gz.
set -euo pipefail
cd "$(dirname "$0")/.."
target=$1
image=$2
root=/srv/ffig-$target
site=https://images.linuxcontainers.org

curl="curl -fsSL --retry 5 --retry-all-errors"
path=$($curl $site/meta/1.0/index-system | awk -F';' -v i="$image" '$1"/"$2==i && $3=="amd64" && $4=="default" {print $6}')
[ -n "$path" ] || { echo "no image for $image" >&2; exit 1; }
echo "Using $site$path"
$curl -o rootfs.tar.xz "$site${path}rootfs.tar.xz"
$curl "$site${path}SHA256SUMS" | grep ' rootfs.tar.xz$' | sha256sum -c -
mkdir -p "$root"
tar -xJf rootfs.tar.xz -C "$root" --numeric-owner --exclude='./dev/*'
rm rootfs.tar.xz

for dir in dev dev/pts dev/shm proc sys; do
    mkdir -p "$root/$dir"
    mount --bind "/$dir" "$root/$dir"
done
trap 'for d in proc sys dev/shm dev/pts dev; do umount -l "$root/$d" || true; done' EXIT
rm -f "$root/etc/resolv.conf"
cp -L /etc/resolv.conf "$root/etc/resolv.conf"
mkdir -p "$root/src"
cp -a core frontend scripts tests benchmarks LICENSE README.md SECURITY.md "$root/src/"

chroot "$root" /usr/bin/env -i HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    LANG=C.UTF-8 TARGET="$target" bash /src/scripts/chroot-inside.sh
mkdir -p dist
cp "$root/src/dist/ffig-$target-x86_64.tar.gz" dist/
