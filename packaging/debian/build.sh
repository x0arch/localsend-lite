#!/bin/bash
set -eu
root=$(mktemp -d)
trap 'rm -r "$root"' EXIT
make install PREFIX=/usr DESTDIR="$root"
install -Dm644 LICENSE "$root/usr/share/doc/localsend-lite/copyright"
bash packaging/install-service.sh "$root"
mkdir "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<CONTROL
Package: localsend-lite
Version: $(cat VERSION)
Architecture: amd64
Maintainer: x0arch <x0arch@users.noreply.github.com>
Depends: libc6 (>= 2.39), libssl3t64
Suggests: wl-clipboard, xclip, libnotify-bin
Description: Unofficial terminal client for the LocalSend protocol
CONTROL
dpkg-deb --root-owner-group --build "$root" "$1/localsend-lite-amd64.deb"
