#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Yazdan Samari
#
# scripts/package.sh TARGET: packs build/ffig and the release build of ffigui
# into dist/ffig-TARGET-x86_64.tar.gz. TARGET is the distribution they were
# built on, one of those in scripts/needs.
set -eu
cd "$(dirname "$0")/.."
target=${1:?usage: scripts/package.sh TARGET}
app=${CARGO_TARGET_DIR:-frontend/src-tauri/target}/release/ffigui

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/ffig
install -Dm755 build/ffig "$root/files/bin/ffig"
install -Dm755 "$app" "$root/files/bin/ffigui"
install -Dm644 scripts/ffigui.desktop "$root/files/share/applications/ffigui.desktop"
for size in 32x32 128x128; do
    install -Dm644 "frontend/src-tauri/icons/$size.png" \
        "$root/files/share/icons/hicolor/$size/apps/ffigui.png"
done
for doc in LICENSE README.md SECURITY.md; do
    install -Dm644 "$doc" "$root/files/share/doc/ffig/$doc"
    install -m644 "$doc" "$root/$doc"
done
mkdir -p "$root/files/share/ffig" dist
echo "$target" > "$root/files/share/ffig/target"
install -m755 scripts/install.sh "$root/install.sh"
build/ffig --version | cut -d' ' -f2 > "$root/VERSION"
sed -n "s/^${target%%-*}: //p" scripts/needs > "$root/NEEDS"
[ -s "$root/NEEDS" ] || { echo "$target is not in scripts/needs" >&2; exit 1; }
tar -C "$work" --owner=0 --group=0 --numeric-owner -czf "dist/ffig-$target-x86_64.tar.gz" ffig
ls -l "dist/ffig-$target-x86_64.tar.gz"
