#!/bin/sh
# Builds the full version as a .deb (all features). Usage: ./build-deb.sh
set -e
cd "$(dirname "$0")"
VER=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' app.py)
ID=io.github.ashenbgy.TrafficScope
D=$(mktemp -d)/trafficscope_${VER}_all
trap 'rm -rf "$(dirname "$D")"' EXIT

install -Dm644 app.py engine.py service.py tray.py -t "$D/usr/lib/trafficscope"
install -Dm755 fw.py -t "$D/usr/lib/trafficscope"
install -Dm644 data/$ID.desktop -t "$D/usr/share/applications"
install -Dm644 data/$ID.metainfo.xml -t "$D/usr/share/metainfo"
install -Dm644 data/icons/hicolor/scalable/apps/$ID.svg -t "$D/usr/share/icons/hicolor/scalable/apps"
install -Dm644 LICENSE "$D/usr/share/doc/trafficscope/copyright"
mkdir -p -m755 "$D/usr/bin" "$D/DEBIAN"
printf '#!/bin/sh\nexec python3 /usr/lib/trafficscope/app.py "$@"\n' > "$D/usr/bin/trafficscope"
chmod 755 "$D/usr/bin/trafficscope"

cat > "$D/DEBIAN/control" <<CTRL
Package: trafficscope
Version: $VER
Architecture: all
Maintainer: ashenbgy
Section: net
Priority: optional
Homepage: https://github.com/ashenbgy/traffic-scope
Depends: python3 (>= 3.10), python3-gi, gir1.2-gtk-4.0 (>= 4.14), gir1.2-adw-1 (>= 1.5), iproute2, nftables, pkexec
Recommends: ieee-data
Description: See which apps use your network
 Live download and upload speed per app, grouped by Snap, Flatpak, systemd
 service and container, with each app's connections named in plain words.
 Traffic history per app, a switch to block any app from the internet, alerts
 for new devices on your network and unusual uploads, and a top-bar speed indicator.
CTRL

dpkg-deb --root-owner-group --build "$D" .
