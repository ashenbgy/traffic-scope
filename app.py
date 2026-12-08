#!/usr/bin/env python3
"""TrafficScope: see which apps use your network on Ubuntu. Run: python3 app.py"""
import os, sys

if "--background" in sys.argv:  # top-bar service only: never loads GTK, stays small
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import service
    sys.exit(service.main())

# VS Code (snap) terminals leak snap paths that crash GTK 4. Restart once with the normal desktop env.
if not os.environ.get("TS_ENV_FIXED") and os.environ.get("SNAP_NAME") != "trafficscope" and any("/snap/" in os.environ.get(k, "") for k in ("GTK_PATH", "GSETTINGS_SCHEMA_DIR", "GTK_EXE_PREFIX")):
    env = {k: v for k, v in os.environ.items() if k not in (
        "GSETTINGS_SCHEMA_DIR", "GTK_PATH", "GTK_EXE_PREFIX", "GIO_MODULE_DIR", "GTK_IM_MODULE_FILE",
        "GDK_PIXBUF_MODULE_FILE", "GDK_PIXBUF_MODULEDIR", "LOCPATH")}
    env["XDG_DATA_DIRS"] = env.get("XDG_DATA_DIRS_VSCODE_SNAP_ORIG") or "/usr/share/ubuntu:/usr/share/gnome:/usr/local/share:/usr/share"
    env["XDG_CONFIG_DIRS"] = env.get("XDG_CONFIG_DIRS_VSCODE_SNAP_ORIG") or "/etc/xdg/xdg-ubuntu:/etc/xdg"
    env["TS_ENV_FIXED"] = "1"
    os.execve(sys.executable, [sys.executable, *sys.argv], env)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import signal
import engine as E

if not E.claim("window"):  # already open: bring it to the front instead of opening a second one
    E.signal("window", signal.SIGUSR1)
    sys.exit(0)

import json, math, subprocess, threading, time
import gi
gi.require_version("Gtk", "4.0"); gi.require_version("Adw", "1"); gi.require_version("Graphene", "1.0"); gi.require_version("Gsk", "4.0")
from gi.repository import Adw, Gdk, Gio, GLib, Graphene, Gsk, Gtk

from service import Notifier

VERSION = "0.2.1"
APP_ID = "io.github.ashenbgy.TrafficScope"
EVERY = 2  # seconds between samples
DEVICES = os.path.join(E.CONFIG_DIR, "devices.json")
SETTINGS = os.path.join(E.CONFIG_DIR, "settings.json")
AUTOSTART = os.path.join(GLib.get_user_config_dir(), "autostart", APP_ID + ".desktop")

CSS = b"""
.stat { padding: 14px 18px; }
.stat .value { font-size: 1.6em; font-weight: 800; font-feature-settings: "tnum"; }
.dot { min-width: 10px; min-height: 10px; border-radius: 99px; }
.dot.down { background: #3584e4; }
.dot.up { background: #ff7800; }
"""

load_json, save_json = E.load_json, E.save_json

def midnight():
    t = time.localtime()
    return time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1))

# name, start time, bar width in seconds
PERIODS = [("Last hour", lambda: time.time() - 3600, 60),
           ("Today", midnight, 3600),
           ("Last 7 days", lambda: midnight() - 6 * 86400, 86400),
           ("Last 30 days", lambda: midnight() - 29 * 86400, 86400)]

DOWN, UP = Gdk.RGBA(), Gdk.RGBA()
DOWN.parse("#3584e4"); UP.parse("#ff7800")

def nice_top(v):
    """Rounds up to 1, 2 or 5 x 10^n so gridlines land on round numbers."""
    if v <= 0:
        return 1000
    p = 10 ** math.floor(math.log10(v))
    return next(m * p for m in (1, 2, 5, 10) if m * p >= v)

def faded(color, alpha):
    c = color.copy(); c.alpha = alpha
    return c

def curve(builder, pts):
    """Smooth line through pts. Control points share the end points' heights, so it never dips below zero."""
    builder.move_to(*pts[0])
    for (ax, ay), (bx, by) in zip(pts, pts[1:]):
        mx = (ax + bx) / 2
        builder.cubic_to(mx, ay, mx, by, bx, by)

class Graph(Gtk.Widget):
    """Download (blue, filled) and upload (orange) curves with gridlines. Hover shows the exact values."""
    LEFT, TOP, BOTTOM = 68, 10, 10

    def __init__(self, caption, on_pick):
        super().__init__(height_request=190, hexpand=True, has_tooltip=True, focusable=True)
        self.series, self.caption, self.step, self.hover, self.picked = [], caption, 60, None, None
        self.on_pick = on_pick  # called with a series row, or None when cleared
        motion = Gtk.EventControllerMotion()
        motion.connect("motion", lambda _c, x, _y: self.set_hover(x))
        motion.connect("leave", lambda _c: self.set_hover(None))
        self.add_controller(motion)
        click = Gtk.GestureClick()
        click.connect("released", lambda _g, _n, x, _y: (self.grab_focus(), self.pick(self.index_at(x))))
        self.add_controller(click)
        keys = Gtk.EventControllerKey()  # timeline by keyboard too: Left/Right step through time, Escape clears
        keys.connect("key-pressed", self.on_key)
        self.add_controller(keys)
        self.connect("query-tooltip", self.tooltip)

    def pick(self, i):
        self.picked = i
        self.on_pick(self.series[i] if i is not None else None)
        self.queue_draw()

    def on_key(self, _c, keyval, _code, _state):
        n = len(self.series)
        if keyval == Gdk.KEY_Escape and self.picked is not None:
            self.pick(None)
        elif keyval in (Gdk.KEY_Left, Gdk.KEY_Right) and n:
            i = n - 1 if self.picked is None else self.picked + (1 if keyval == Gdk.KEY_Right else -1)
            self.pick(min(max(i, 0), n - 1))
        else:
            return False
        return True

    def show(self, series, step):
        self.series, self.step = series, step
        if self.hover is not None and self.hover >= len(series):
            self.hover = None  # period switched to fewer points
        if self.picked is not None and self.picked >= len(series):
            self.picked = None
        down, up = sum(r[2] for r in series), sum(r[1] for r in series)
        self.caption.set_label(f"↓ {E.human(down)} downloaded   ·   ↑ {E.human(up)} uploaded")
        self.update_property([Gtk.AccessibleProperty.LABEL], [f"Traffic graph: {E.human(down)} downloaded, {E.human(up)} uploaded"])
        self.queue_draw()

    def index_at(self, x):
        n = len(self.series)
        if n < 2 or x is None or x < self.LEFT:
            return None
        return min(n - 1, round((x - self.LEFT) / (self.get_width() - self.LEFT) * (n - 1)))

    def set_hover(self, x):
        i = self.index_at(x)
        if i != self.hover:
            self.hover = i
            self.queue_draw()

    def tooltip(self, _w, x, _y, _keyboard, tip):
        i = self.index_at(x)
        if i is None:
            return False
        t, up, down = self.series[i]
        when = time.strftime("%H:%M" if self.step < 86400 else "%a %d %b", time.localtime(t))
        per = {60: "that minute", 3600: "that hour"}.get(self.step, "that day")
        tip.set_text(f"{when}\n↓ {E.human(down)}   ↑ {E.human(up)}   in {per}")
        return True

    def text(self, snap, label, x, y, color):
        layout = self.create_pango_layout(label)
        snap.save()
        snap.translate(Graphene.Point().init(x, y))
        snap.append_layout(layout, color)
        snap.restore()
        return layout.get_pixel_size()

    def do_snapshot(self, snap):
        w, h = self.get_width(), self.get_height()
        fg = self.get_color()
        top = nice_top(max((max(u, d) for _, u, d in self.series), default=0))
        x0, pw, ph = self.LEFT, w - self.LEFT, h - self.TOP - self.BOTTOM
        y_of = lambda v: self.TOP + ph * (1 - v / top)

        for k in range(3):  # gridlines at 0, half and top
            y = y_of(top * k / 2)
            snap.append_color(faded(fg, 0.10), Graphene.Rect().init(x0, y, pw, 1))
            self.text(snap, E.human(top * k / 2), 0, y - 9, faded(fg, 0.55))

        n = len(self.series)
        if n < 2 or not any(u or d for _, u, d in self.series):
            tw, th = self.create_pango_layout("No traffic in this period yet").get_pixel_size()
            self.text(snap, "No traffic in this period yet", x0 + (pw - tw) / 2, self.TOP + (ph - th) / 2, faded(fg, 0.55))
            return

        xs = [x0 + pw * i / (n - 1) for i in range(n)]
        bottom = y_of(0)
        for idx, color in ((2, DOWN), (1, UP)):
            pts = [(xs[i], y_of(r[idx])) for i, r in enumerate(self.series)]
            area = Gsk.PathBuilder.new()
            curve(area, pts)
            area.line_to(xs[-1], bottom); area.line_to(xs[0], bottom); area.close()
            snap.append_fill(area.to_path(), Gsk.FillRule.WINDING, faded(color, 0.25 if idx == 2 else 0.15))
            line = Gsk.PathBuilder.new()
            curve(line, pts)
            snap.append_stroke(line.to_path(), Gsk.Stroke.new(2), color)

        if self.picked is not None:  # the moment the timeline below shows
            snap.append_color(faded(fg, 0.8), Graphene.Rect().init(xs[self.picked] - 1, self.TOP, 2, ph))
        if self.hover is not None:
            x = xs[self.hover]
            snap.append_color(faded(fg, 0.35), Graphene.Rect().init(x, self.TOP, 1, ph))
            _, up, down = self.series[self.hover]
            for v, color in ((down, DOWN), (up, UP)):
                dot = Gsk.PathBuilder.new()
                dot.add_circle(Graphene.Point().init(x, y_of(v)), 4)
                snap.append_fill(dot.to_path(), Gsk.FillRule.WINDING, color)

_icons = {}

def app_icon(name):
    """Icon of the installed app that best matches a process/app name, or a generic one."""
    if name not in _icons:
        key = name.split(" (")[0]
        _icons[name] = "application-x-executable-symbolic"
        if "(system service)" in name:
            _icons[name] = "emblem-system-symbolic"
        elif name.startswith("Container"):
            _icons[name] = "package-x-generic-symbolic"
        else:
            for group in Gio.DesktopAppInfo.search(key)[:1]:
                info = Gio.DesktopAppInfo.new(group[0])
                icon = info.get_icon() if info else None
                if icon and Gtk.IconTheme.get_for_display(Gdk.Display.get_default()).has_gicon(icon):
                    _icons[name] = icon  # only icons that exist: a desktop file can name one that isn't installed
    return _icons[name]

def icon_widget(icon):
    img = Gtk.Image(pixel_size=32)
    img.set_from_gicon(icon) if isinstance(icon, Gio.Icon) else img.set_from_icon_name(icon)
    return img

DEVICE_ICONS = {"Router": "network-wireless-symbolic", "Phone": "phone-symbolic", "Tablet": "tablet-symbolic",
                "TV": "video-display-symbolic", "Camera": "camera-web-symbolic", "Printer": "printer-symbolic",
                "Smart speaker": "audio-speakers-symbolic", "Network device": "network-wired-symbolic"}

class Window(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="TrafficScope", default_width=760, default_height=720)
        # The service records history, sends alerts and applies blocks. The window reads history and
        # samples live speed itself (Monitor without history: nothing written twice).
        self.history = E.History(E.HISTORY_DB)
        self.monitor, self.rows, self.peer_rows = E.Monitor(), {}, {}
        self.firewall = E.Firewall.available()
        self.blocked = set(load_json(E.BLOCKED, []))
        self.graph_app = None  # None = all apps

        self.period = Gtk.DropDown.new_from_strings([p[0] for p in PERIODS])
        self.period.connect("notify::selected", lambda *_: self.refresh())
        tiles = Gtk.Box(spacing=12, homogeneous=True, margin_top=12)
        self.down_tile, self.up_tile = self.stat_tile(tiles, "down", "Download"), self.stat_tile(tiles, "up", "Upload")
        self.graph_title = Gtk.Label(xalign=0, css_classes=["heading"])
        self.graph_caption = Gtk.Label(xalign=0, css_classes=["dim-label", "caption"])
        self.graph = Graph(self.graph_caption, self.show_moment)
        # Timeline: click the graph (or Left/Right) to see who talked to whom at that moment.
        self.moment_title = Gtk.Label(xalign=0, hexpand=True, css_classes=["heading"])
        close = Gtk.Button(icon_name="window-close-symbolic", css_classes=["flat", "circular"], tooltip_text="Close timeline")
        close.connect("clicked", lambda _b: self.graph.pick(None))
        head = Gtk.Box(spacing=6)
        head.append(self.moment_title); head.append(close)
        self.moment_list = Gtk.ListBox(css_classes=["boxed-list"], selection_mode=Gtk.SelectionMode.NONE)
        self.moment = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, visible=False)
        self.moment.append(head); self.moment.append(self.moment_list)
        self.list = Gtk.ListBox(css_classes=["boxed-list"], selection_mode=Gtk.SelectionMode.NONE)
        self.list.set_sort_func(lambda a, b: self.speed(b) - self.speed(a) or self.used(b) - self.used(a))
        self.list.set_placeholder(Adw.StatusPage(icon_name="network-idle-symbolic", title="Listening…",
                                                 description="Apps show up here as they use the network."))
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.graph_start = Gtk.Label(xalign=0, hexpand=True, css_classes=["dim-label", "caption"])
        times = Gtk.Box()
        times.append(self.graph_start); times.append(Gtk.Label(label="now", css_classes=["dim-label", "caption"]))
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, css_classes=["card"])
        hint = Gtk.Label(xalign=0, css_classes=["dim-label", "caption"],
                         label="Click the graph to see what was connecting at that moment")
        for w in (self.graph_title, self.graph, times, self.graph_caption, hint, self.moment):
            w.set_margin_start(16); w.set_margin_end(16)
            card.append(w)
        self.graph_title.set_margin_top(14); self.moment.set_margin_bottom(14)
        self.moment.connect("notify::visible", lambda m, _p: hint.set_margin_bottom(0 if m.get_visible() else 14))
        hint.set_margin_bottom(14)
        for w in (tiles, card, self.list):
            box.append(w)
        if self.firewall:
            box.append(Gtk.Label(wrap=True, css_classes=["dim-label", "caption"],
                                 label="Blocks apply while TrafficScope is running, also in the background, and cover the app's whole group."))
        clamp = Adw.Clamp(child=box, margin_start=12, margin_end=12, margin_bottom=12)

        stack = Adw.ViewStack()
        stack.add_titled_with_icon(Gtk.ScrolledWindow(child=clamp, vexpand=True), "apps", "Apps", "network-transmit-receive-symbolic")
        stack.add_titled_with_icon(self.devices_page(), "devices", "Devices", "network-wired-symbolic")
        stack.connect("notify::visible-child-name", lambda st, _p: self.period.set_visible(st.get_visible_child_name() == "apps"))
        bar = Adw.HeaderBar(title_widget=Adw.ViewSwitcher(stack=stack, policy=Adw.ViewSwitcherPolicy.WIDE))
        bar.pack_start(self.period)
        menu = Gio.Menu()
        section = Gio.Menu()
        section.append("Run in Background", "app.background")
        section.append("Start at Login", "app.autostart")
        menu.append_section(None, section)
        section = Gio.Menu()
        section.append("Keyboard Shortcuts", "app.shortcuts")
        section.append("About TrafficScope", "app.about")
        section.append("Quit", "app.quit")
        menu.append_section(None, section)
        bar.pack_end(Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu, primary=True, tooltip_text="Main Menu"))
        view = Adw.ToolbarView(content=stack)
        view.add_top_bar(bar)
        # Snap Store installs start with the two observe permissions off (asking the store to switch them
        # on needs a manual review). Say so plainly instead of showing an empty list.
        self.banner = Adw.Banner(title="TrafficScope needs two permissions to see which apps use the network",
                                 button_label="How to Allow")
        self.banner.connect("button-clicked", lambda _b: self.explain_permissions())
        view.add_top_bar(self.banner)
        self.set_content(view)

        self.monitor.sample(EVERY)
        self.refresh()
        self.check_permissions()
        GLib.timeout_add_seconds(EVERY, self.tick)
        GLib.timeout_add_seconds(5, self.check_permissions)

    def check_permissions(self):
        missing = E.missing_permissions()
        self.banner.set_revealed(bool(missing))
        return bool(missing)  # keep checking until both are on; they take effect without a restart

    def explain_permissions(self):
        commands = "\n".join(f"sudo snap connect trafficscope:{p}" for p in E.PERMISSIONS)
        dialog = Adw.AlertDialog(
            heading="Allow Network Monitoring",
            body="TrafficScope reads which app owns each connection and how much data it moved. "
                 "It never reads what is inside your traffic.\n\n"
                 "Open Settings → Apps → TrafficScope and turn on the network and system observation "
                 f"permissions, or run these two commands in a terminal:\n\n{commands}")
        dialog.add_response("copy", "Copy Commands")
        dialog.add_response("close", "Close")
        dialog.set_default_response("close")
        dialog.connect("response", lambda _d, r: r == "copy" and self.get_clipboard().set(commands))
        dialog.present(self)

    def stat_tile(self, parent, kind, title):
        tile = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, css_classes=["card", "stat"])
        head = Gtk.Box(spacing=8)
        head.append(Gtk.Box(css_classes=["dot", kind], valign=Gtk.Align.CENTER))
        head.append(Gtk.Label(label=title, css_classes=["dim-label", "caption-heading"]))
        value = Gtk.Label(label="0 B/s", xalign=0, css_classes=["value"])
        tile.append(head); tile.append(value)
        parent.append(tile)
        return value

    def speed(self, row):
        a = self.monitor.apps.get(row.app)
        return int(a["rate_up"] + a["rate_down"]) if a else 0

    def used(self, row):
        return sum(self.totals.get(row.app, (0, 0)))

    def set_blocked(self, name, block):
        (self.blocked.add if block else self.blocked.discard)(name)
        save_json(E.BLOCKED, sorted(self.blocked))  # the service picks it up within 2 s
        self.sync_switch(name)

    def sync_switch(self, name):
        if self.firewall and name in self.rows:
            self.rows[name].switch.set_active(name not in self.blocked)

    def row_for(self, name):
        row = self.rows.get(name)
        if row is None:
            row = self.rows[name] = Adw.ExpanderRow(title=GLib.markup_escape_text(name))
            row.app = name
            row.add_prefix(icon_widget(app_icon(name)))
            chart = Gtk.Button(icon_name="utilities-system-monitor-symbolic", valign=Gtk.Align.CENTER,
                               tooltip_text=f"Show {name} in the graph", css_classes=["flat"])
            chart.connect("clicked", lambda _b: self.show_in_graph(name))
            row.add_suffix(chart)
            if self.firewall:
                row.switch = Gtk.Switch(active=name not in self.blocked, valign=Gtk.Align.CENTER,
                                        tooltip_text=f"Allow {name} to use the internet")
                row.switch.connect("notify::active", lambda sw, _p: sw.get_active() == (name in self.blocked)
                                   and self.set_blocked(name, not sw.get_active()))
                row.add_suffix(row.switch)
            self.list.append(row)
        return row

    def show_moment(self, row):
        """Timeline: the busiest connections in one bar of the graph."""
        self.moment.set_visible(row is not None)
        if row is None:
            return
        start, step = row[0], self.graph.step
        when = time.strftime("%a %d %b" if step >= 86400 else "%H:%M", time.localtime(start))
        span = {60: "", 3600: f" – {time.strftime('%H:%M', time.localtime(start + step))}"}.get(step, "")
        self.moment_title.set_label(f"{when}{span}: what was connecting")
        self.moment_list.remove_all()
        rows = [r for r in self.history.at(start, step) if not self.graph_app or r[0] == self.graph_app]
        for app_name, ip, up, down in rows:
            name = E.name_of(ip)
            r = Adw.ActionRow(title=GLib.markup_escape_text(f"{app_name}  →  {name}"),
                              subtitle=(f"{ip}   ·   " if name != ip else "") + f"↓ {E.human(down)}   ↑ {E.human(up)}")
            r.add_prefix(icon_widget(app_icon(app_name)))
            self.moment_list.append(r)
        if not rows:
            self.moment_list.append(Adw.ActionRow(title="Nothing was connecting then"))

    def show_in_graph(self, name):
        self.graph_app = None if self.graph_app == name else name
        self.refresh()

    # ---- Devices page ----

    def devices_page(self):
        # Alerts start after the first full sweep; before that, every device would count as new.
        saved = load_json(DEVICES, {})
        self.known_macs, self.swept_once = set(saved.get("macs", [])), saved.get("swept", False)
        self.dev_list = Gtk.ListBox(css_classes=["boxed-list"], selection_mode=Gtk.SelectionMode.NONE)
        self.dev_status = Gtk.Label(wrap=True, css_classes=["dim-label"],
                                    label="Showing devices this computer has talked to. Scan to find the rest.")
        self.scan_button = Gtk.Button(label="Scan Network", css_classes=["pill", "suggested-action"], halign=Gtk.Align.CENTER)
        self.scan_button.connect("clicked", lambda _b: self.scan(sweep=True))
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=12)
        for w in (self.scan_button, self.dev_status, self.dev_list):
            box.append(w)
        self.scan(sweep=False)
        GLib.timeout_add_seconds(300, lambda: self.scan(sweep=False) or True)  # quiet refresh, no sweep
        return Gtk.ScrolledWindow(child=Adw.Clamp(child=box, margin_start=12, margin_end=12, margin_bottom=12), vexpand=True)

    def scan(self, sweep):
        self.scan_button.set_sensitive(False)
        def work():
            devices = E.scan_lan(sweep=sweep)
            GLib.idle_add(self.show_devices, devices, sweep)
        threading.Thread(target=work, daemon=True).start()

    def show_devices(self, devices, swept):
        self.scan_button.set_sensitive(True)
        self.dev_list.remove_all()
        for d in devices:
            new = self.swept_once and d["mac"] not in self.known_macs
            vendor = "HP" if d["vendor"].startswith("Hewlett") else d["vendor"].split(" ")[0].strip(",") if d["vendor"] else ""
            vendor = vendor.title() if vendor.isupper() and len(vendor) > 3 else vendor  # REALTEK -> Realtek
            title = d["name"] if d["name"] and d["name"] != "_gateway" else " ".join(x for x in (vendor, d["kind"]) if x)
            row = Adw.ActionRow(title=GLib.markup_escape_text(title), subtitle=GLib.markup_escape_text(
                "   ·   ".join(x for x in (d["ip"], d["mac"], d["vendor"]) if x)))
            row.add_prefix(icon_widget(DEVICE_ICONS.get(d["kind"], "computer-symbolic")))
            if new:
                row.add_suffix(Gtk.Label(label="New", css_classes=["accent", "heading"]))
                self.get_application().notes.send("New device on your network",
                                                  f"{title} ({d['ip']}, {d['vendor'] or d['mac']})")
            self.dev_list.append(row)
        self.known_macs |= {d["mac"] for d in devices}
        self.swept_once |= swept
        save_json(DEVICES, {"macs": sorted(self.known_macs), "swept": self.swept_once})
        self.dev_status.set_label(f"{len(devices)} devices" + ("" if swept else " this computer has talked to. Scan to find the rest."))
        return False

    def refresh(self):
        """Period-dependent parts: graph and totals."""
        _, since, step = PERIODS[self.period.get_selected()]
        since = since()
        self.totals = self.history.totals(since)
        self.graph.show(self.history.series(since, step, self.graph_app), step)
        self.graph_title.set_label(self.graph_app or "All apps")
        self.graph_start.set_label(time.strftime("%H:%M" if step < 86400 else "%a %d %b", time.localtime(since)))
        label = PERIODS[self.period.get_selected()][0].lower()
        for name in set(self.totals) | set(self.monitor.apps):
            row = self.row_for(name)
            a = self.monitor.apps.get(name, {"rate_up": 0, "rate_down": 0})
            up, down = self.totals.get(name, (0, 0))
            row.set_subtitle(f"↓ {E.human(a['rate_down'])}/s   ↑ {E.human(a['rate_up'])}/s   ·   "
                             f"{E.human(up + down)} {label}" + ("   ·   blocked" if name in self.blocked else ""))
        self.list.invalidate_sort()

    def tick(self):
        self.monitor.sample(EVERY)
        blocked = set(load_json(E.BLOCKED, []))
        if blocked != self.blocked:  # blocked from a notification while the window is open
            changed, self.blocked = blocked ^ self.blocked, blocked
            for name in changed:
                self.sync_switch(name)
        up = down = 0
        for name, a in self.monitor.apps.items():
            up += a["rate_up"]; down += a["rate_down"]
            row = self.row_for(name)
            for ip, (pu, pd) in a["peers"].items():
                if not pu + pd:
                    continue  # open but idle connection: noise
                pr = self.peer_rows.get((name, ip))
                if pr is None:
                    pr = self.peer_rows[(name, ip)] = Adw.ActionRow()
                    row.add_row(pr)
                pr.set_title(GLib.markup_escape_text(E.name_of(ip)))
                pr.set_subtitle(f"{ip}   ·   ↓ {E.human(pd)}   ↑ {E.human(pu)} this session")
        self.down_tile.set_label(f"{E.human(down)}/s")
        self.up_tile.set_label(f"{E.human(up)}/s")
        self.refresh()
        return True

SHORTCUTS = """<interface><object class="GtkShortcutsWindow" id="w"><property name="modal">1</property>
<child><object class="GtkShortcutsSection"><child><object class="GtkShortcutsGroup"><property name="title">General</property>
<child><object class="GtkShortcutsShortcut"><property name="title">Close window (keeps running in the top bar)</property><property name="accelerator">&lt;Ctrl&gt;w</property></object></child>
<child><object class="GtkShortcutsShortcut"><property name="title">Quit, also from the top bar</property><property name="accelerator">&lt;Ctrl&gt;q</property></object></child>
<child><object class="GtkShortcutsShortcut"><property name="title">Keyboard shortcuts</property><property name="accelerator">&lt;Ctrl&gt;question</property></object></child>
</object></child></object></child></object></interface>"""

class App(Adw.Application):
    def __init__(self):
        # NON_UNIQUE: no D-Bus name, so the snap needs no "dbus" slot (manual store review). The lock in
        # engine.claim keeps it to one window instead.
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.win = None
        self.settings = {"background": True, **load_json(SETTINGS, {})}

    def do_startup(self):
        Adw.Application.do_startup(self)
        css = Gtk.CssProvider(); css.load_from_data(CSS, -1)
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        # The app icon (About dialog) when run from source or the snap; the .deb installs it system-wide.
        theme = Gtk.IconTheme.get_for_display(Gdk.Display.get_default())
        for d in (os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "icons"),
                  os.path.join(os.environ.get("SNAP", ""), "usr", "share", "icons") if E.IN_SNAP else ""):
            if d and os.path.isdir(d):
                theme.add_search_path(d)
        for name, handler in (("quit", lambda *_: self.quit_all()), ("about", lambda *_: self.about()),
                              ("shortcuts", lambda *_: self.shortcuts())):
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", handler)
            self.add_action(action)
        for name, state, handler in (("background", self.settings["background"], self.set_background),
                                     ("autostart", os.path.exists(AUTOSTART), self.set_autostart)):
            action = Gio.SimpleAction.new_stateful(name, None, GLib.Variant.new_boolean(state))
            action.connect("change-state", handler)
            self.add_action(action)
        self.set_accels_for_action("app.quit", ["<Ctrl>q"])
        self.set_accels_for_action("app.shortcuts", ["<Ctrl>question"])
        self.set_accels_for_action("window.close", ["<Ctrl>w"])
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGUSR1, lambda: self.activate() or GLib.SOURCE_CONTINUE)
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, lambda: self.quit() or GLib.SOURCE_REMOVE)
        self.notes = Notifier(Gio.bus_get_sync(Gio.BusType.SESSION), lambda *_: self.activate())
        self.start_service()

    def do_activate(self):
        if self.win is None:
            self.win = Window(self)
            self.win.connect("close-request", self.on_close)
        self.win.present()

    def start_service(self):
        """The service records history and owns the top-bar icon; the window only shows things."""
        if not E.running("service"):
            subprocess.Popen([sys.executable, os.path.abspath(__file__), "--background"], start_new_session=True)

    def on_close(self, _win):
        if not self.settings["background"]:
            self.stop_service()
        return False  # the window process ends; the service stays in the top bar

    def stop_service(self):
        E.signal("service", signal.SIGTERM)

    def quit_all(self):
        self.stop_service()
        self.quit()

    def set_background(self, action, value):
        action.set_state(value)
        self.settings["background"] = value.get_boolean()
        save_json(SETTINGS, self.settings)

    def set_autostart(self, action, value):
        action.set_state(value)
        if value.get_boolean():
            os.makedirs(os.path.dirname(AUTOSTART), exist_ok=True)
            with open(AUTOSTART, "w") as f:
                f.write(f"[Desktop Entry]\nType=Application\nName=TrafficScope\nIcon={APP_ID}\n"
                        "Exec=trafficscope --background\nX-GNOME-Autostart-enabled=true\n")
        elif os.path.exists(AUTOSTART):
            os.remove(AUTOSTART)

    def about(self):
        Adw.AboutDialog(application_name="TrafficScope", application_icon=APP_ID, developer_name="ashenbgy",
                        version=VERSION, website="https://github.com/ashenbgy/traffic-scope",
                        issue_url="https://github.com/ashenbgy/traffic-scope/issues", license_type=Gtk.License.MIT_X11,
                        comments="See which apps use your network. Reads connection counters only, never your traffic."
                        ).present(self.win)

    def shortcuts(self):
        w = Gtk.Builder.new_from_string(SHORTCUTS, -1).get_object("w")
        w.set_transient_for(self.win)
        w.present()

def main():
    return App().run(sys.argv)

if __name__ == "__main__":
    sys.exit(main())
