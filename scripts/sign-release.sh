#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Yazdan Samari
#
# SIGNING_KEY=... scripts/sign-release.sh VERSION DIR: writes latest.txt and its
# signature for the archives in DIR. Refuses if they are of another version or
# the key does not belong to the public key in core/src/update.cpp.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$1
dir=$2

for file in "$dir"/ffig-*.tar.gz; do
    inside=$(tar -xOzf "$file" ffig/VERSION)
    [ "$inside" = "$version" ] || { echo "$file is version $inside, not $version" >&2; exit 1; }
done
{
    echo "ffig $version"
    (cd "$dir" && sha256sum ffig-*.tar.gz)
} > "$dir/latest.txt"

key=$(mktemp)
trap 'rm -f "$key"' EXIT
printf '%s\n' "$SIGNING_KEY" > "$key"
public=$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n')
grep -q "\"$public\"" core/src/update.cpp || { echo "This is not the key ffig checks for" >&2; exit 1; }
openssl pkeyutl -sign -rawin -inkey "$key" -in "$dir/latest.txt" -out "$dir/latest.txt.sig"
cat "$dir/latest.txt"
