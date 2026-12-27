#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Yazdan Samari
#
# The part of chroot-build.sh that runs on the distribution itself.
set -euo pipefail
cd /src

echo "::group::Install packages"
. /etc/os-release
case $ID in
    debian | ubuntu | kali)
        export DEBIAN_FRONTEND=noninteractive
        # Nothing may start services in here.
        printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d
        if [ "$ID" = ubuntu ]; then sed -i 's/^Components: .*/Components: main universe/; s/ main$/ main universe/' /etc/apt/sources.list /etc/apt/sources.list.d/* 2> /dev/null || true; fi
        apt-get -o Acquire::Retries=5 update -q
        apt-get -o Acquire::Retries=5 install -qy --no-install-recommends \
            cmake make g++ git ca-certificates curl pkg-config python3 nginx-light openssl xvfb xauth \
            libboost-dev libssl-dev libnghttp2-dev libwebkit2gtk-4.1-dev \
            || apt-get -o Acquire::Retries=5 install -qy --no-install-recommends \
            cmake make g++ git ca-certificates curl pkg-config python3 nginx openssl xvfb xauth \
            libboost-dev libssl-dev libnghttp2-dev libwebkit2gtk-4.1-dev
        ;;
    fedora)
        dnf -qy --setopt=install_weak_deps=False install cmake make gcc-c++ git curl pkgconf python3 nginx openssl \
            xorg-x11-server-Xvfb xorg-x11-xauth boost-devel openssl-devel libnghttp2-devel webkit2gtk4.1-devel \
            findutils diffutils which tar gzip
        ;;
    opensuse*)
        zypper -n --gpg-auto-import-keys refresh
        zypper -n install --no-recommends --force-resolution cmake make gcc-c++ git curl pkgconf python3 nginx openssl \
            xorg-x11-server-Xvfb xvfb-run xauth libboost_headers-devel libopenssl-devel libnghttp2-devel \
            'pkgconfig(webkit2gtk-4.1)' findutils diffutils which tar gzip
        ;;
    arch)
        sed -i 's/^CheckSpace/#&/' /etc/pacman.conf
        pacman-key --init
        pacman-key --populate archlinux
        pacman -Syu --noconfirm --needed cmake make gcc git curl pkgconf python nginx openssl which \
            xorg-server-xvfb xorg-xauth boost libnghttp2 webkit2gtk-4.1
        ;;
    *) echo "Unknown distribution $ID" >&2; exit 1 ;;
esac
curl -fsSL --retry 5 https://sh.rustup.rs | sh -s -- -qy --profile minimal --default-toolchain stable
echo "::endgroup::"

echo "::group::Build"
cmake -S core -B core/build -DCMAKE_BUILD_TYPE=Release
cmake --build core/build --parallel "$(nproc)"
# What "tauri build" does, without needing Node here.
~/.cargo/bin/cargo build --release --locked --features tauri/custom-protocol \
    --manifest-path frontend/src-tauri/Cargo.toml
scripts/package.sh "$TARGET"
echo "::endgroup::"

# From here on as an ordinary user, like everybody else.
useradd -m tester
chown -R tester /src/tests
as_tester() { su tester -s /bin/bash -c "cd /src && export LANG=C.UTF-8 PATH=$PATH && $1"; }

if ldd build/ffig frontend/src-tauri/target/release/ffigui | grep 'not found'; then exit 1; fi
# The packages the installer tells people to install came in with the ones for
# building. If one did not, it has another name here.
needs=$(sed -n "s/^${TARGET%%-*}: .* \(install\|--needed\) //p" scripts/needs)
echo "Needs: $needs"
case $ID in
    debian | ubuntu | kali) dpkg -s $needs > /dev/null ;;
    fedora | opensuse*) rpm -q --whatprovides $needs ;;
    arch) pacman -Q $needs ;;
esac

as_tester 'FFIG_REQUIRE_NGINX=1 python3 tests/test_engine.py'
# The default is 8 bits a pixel on openSUSE, and the webview draws nothing then.
as_tester "xvfb-run -a -s '-screen 0 1280x1024x24' python3 tests/test_install.py dist/ffig-$TARGET-x86_64.tar.gz --app"
