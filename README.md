# TrafficScope

See which apps use your network on Ubuntu. Live download and upload speed per app, grouped by
Snap, Flatpak, systemd service and container, with each connection named in plain words
("Google", "GitHub") instead of a bare IP. Reads only socket counters from `ss`: no root,
no packet capture, never the contents of your traffic.

Developed by **ashenbgy**. MIT licensed.

[![Get it from the Snap Store](https://snapcraft.io/static/images/badges/en/snap-store-black.svg)](https://snapcraft.io/trafficscope)
or download the full version (.deb, can also block apps from the internet) from [Releases](https://github.com/ashenbgy/traffic-scope/releases).

After installing the snap, switch on its two permissions (the app shows how), or run:

```bash
sudo snap connect trafficscope:network-observe
sudo snap connect trafficscope:system-observe
```

## Run from source

Needs Ubuntu 24.04 or newer (GTK 4.14 and libadwaita 1.5):

```bash
sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1
python3 app.py
```

Check the engine with `python3 engine.py` and the firewall helper with `python3 fw.py --test`.

## Timeline and metered networks

- Click the graph (or use ←/→ on it) to see which apps talked to which servers at that moment; Esc closes it.
- On a metered connection (phone hotspot, mobile data), TrafficScope tells you after every 100 MB and
  names the app that used the most. The background service counts it, so it works with the window closed.

## Limits in 0.2

- QUIC (YouTube, much of Chrome) is estimated: `ss` has no byte counters for UDP, so traffic your network
  card moved that TCP doesn't explain is shared between the apps with open QUIC connections. A VPN or
  another user's downloads can end up counted there too.
- Traffic to this computer itself (localhost) is ignored.
- Without root you only see your own processes; system services such as `apt` show up only when run with `sudo`.
- **Scan Network** pings every address on your network (up to /22). Only run it on networks you're
  allowed to scan. Phones with private Wi-Fi addresses change MAC and may show up as new again.
- Upload-spike alerts need 30 active minutes of history per app before they start.
- Blocking (`.deb` only) lasts while TrafficScope runs (also in the background) and covers the app's whole cgroup:
  blocking a terminal-launched tool blocks everything in that terminal.

## Two versions

| | Snap Store | `.deb` (GitHub Releases) |
|---|---|---|
| Live speed, connections, history graphs, first-connection alerts | ✅ | ✅ |
| Devices on your network, new-device and upload-spike alerts | ✅ | ✅ |
| Block an app from the internet | ❌ sandbox | ✅ (nftables via `pkexec`) |
| Top-bar icon with live speed, runs in the background | ✅ | ✅ |

## Top bar and background

TrafficScope is two processes. A small background service (`service.py`, no GTK, about 15 MB)
owns the top-bar icon, records history, sends alerts and holds blocks. The window (`app.py`) only
shows things: it starts when you open it and exits completely when you close it, so the ~90 MB
of GTK is only used while you look. The top-bar icon shows live ↓/↑ speed; its menu opens the
window or quits. Turn this off with **Run in Background** in the main menu; **Start at Login** starts it hidden.
Uses the standard tray protocol (StatusNotifierItem), shown by Ubuntu's AppIndicator extension,
which is on by default.

| Shortcut | Action |
|---|---|
| Ctrl+W | Close the window (keeps running in the background) |
| Ctrl+Q | Quit |
| Ctrl+? | Keyboard shortcuts |

History is kept 30 days in `~/.local/share/trafficscope/history.db`. Blocked apps are in
`~/.config/trafficscope/blocked.json`.

## Snap

```bash
snapcraft
sudo snap install --dangerous trafficscope_0.1.0_amd64.snap
sudo snap connect trafficscope:network-observe
sudo snap connect trafficscope:system-observe
```

`network-observe` and `system-observe` aren't auto-connected. Until they are switched on, the
window shows a banner with a **How to Allow** button (Settings → Apps → TrafficScope, or the two
`snap connect` commands). This keeps the snap free of manual store review: no auto-connect request
and no `dbus` slots. The window and service find each other through lock files in
`$XDG_RUNTIME_DIR` and talk with signals.

## Files

| Path | What it is |
|---|---|
| `app.py` | The interface (GTK 4 + libadwaita) |
| `engine.py` | Reads `ss`, groups sockets into apps, names remote hosts, keeps history |
| `service.py` | Background service: history, alerts, blocks, top-bar icon (no GTK) |
| `tray.py` | Top-bar icon and its menu, over D-Bus |
| `fw.py` | Root helper that turns blocked apps into nftables rules (`.deb` only) |
| `data/` | Desktop entry, AppStream metadata and app icon |
| `snap/snapcraft.yaml` | Snap package recipe |
| `build-deb.sh` | Builds the full version as a `.deb` |
