#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Yazdan Samari
#
# Installs ffig and ffigui from an unpacked release:
#
#     ./install.sh                  for you, in ~/.local
#     sudo ./install.sh             for everyone, in /usr/local
#     PREFIX=/opt/ffig ./install.sh somewhere else
#
# "ffig --update" runs it again for a new version, "ffig --uninstall" undoes it.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
if [ -z "${PREFIX:-}" ]; then
    if [ "$(id -u)" = 0 ]; then PREFIX=/usr/local; else PREFIX=$HOME/.local; fi
fi
case $PREFIX in
    /*) ;;
    *) echo "PREFIX has to start with /" >&2; exit 1 ;;
esac

list=share/ffig/manifest
old=
if [ -f "$PREFIX/$list" ]; then old=$(cat "$PREFIX/$list"); fi

# Every file is put in place with a rename, so a program that is running keeps
# its old version and no half-written file is ever left behind.
put() { # relative path, mode; the content comes from stdin
    mkdir -p "$PREFIX/$(dirname "$1")"
    tmp="$PREFIX/$1.new$$"
    trap 'rm -f "$tmp"' EXIT
    cat > "$tmp"
    chmod "$2" "$tmp"
    mv -f "$tmp" "$PREFIX/$1"
    trap - EXIT
}

files=$(cd "$here/files" && find . -type f | sed 's|^\./||' | sort)
new="$files
$list"
# The list of both versions first: if this is interrupted, uninstalling still
# finds everything.
printf '%s\n%s\n' "$new" "$old" | grep . | sort -u | put "$list" 644

echo "$files" | while IFS= read -r file; do
    mode=644
    case $file in bin/*) mode=755 ;; esac
    case $file in
        *.desktop)
            path=$(printf '%s' "$PREFIX" | sed 's/[\\&|]/\\&/g')
            sed "s|@PREFIX@|$path|" "$here/files/$file" | put "$file" "$mode" ;;
        *) put "$file" "$mode" < "$here/files/$file" ;;
    esac
done

# What only the old version had.
echo "$old" | while IFS= read -r file; do
    case $file in ''|/*|*..*) continue ;; esac
    echo "$new" | grep -qxF -- "$file" || rm -f "$PREFIX/$file"
done
echo "$new" | put "$list" 644

if command -v gtk-update-icon-cache > /dev/null 2>&1 && [ -f "$PREFIX/share/icons/hicolor/index.theme" ]; then
    gtk-update-icon-cache -qtf "$PREFIX/share/icons/hicolor" 2> /dev/null || true
fi

[ -z "${FFIG_QUIET:-}" ] || exit 0
echo "Installed ffig $(cat "$here/VERSION") in $PREFIX"
if ldd "$PREFIX/bin/ffig" "$PREFIX/bin/ffigui" 2> /dev/null | grep -q 'not found'; then
    echo "Some libraries are missing. Install them with:"
    echo "    $(cat "$here/NEEDS")"
fi
case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *) echo "$PREFIX/bin is not in your PATH, so add it or start ffig with its full path." ;;
esac
