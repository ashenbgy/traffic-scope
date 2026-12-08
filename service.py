"""TrafficScope background service: top-bar icon, history, alerts and blocks. No GTK, so it stays small
(about 15 MB). The window (app.py) is a separate process: started from the icon, gone when closed."""
import os, signal, subprocess, sys, time, traceback
from gi.repository import Gio, GLib

import engine as E
from tray import Tray

APP_ID = "io.github.ashenbgy.TrafficScope"
APP_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py")
EVERY = 2
METERED_STEP = 100_000_000  # alert every 100 MB on a metered connection

class Notifier:
    """Desktop notifications with an optional Block button, straight over D-Bus (no GTK)."""
    def __init__(self, bus, on_action):
        self.bus, self.on_action, self.pending = bus, on_action, {}  # notification id -> app name
        bus.signal_subscribe(None, "org.freedesktop.Notifications", "ActionInvoked", "/org/freedesktop/Notifications",
                             None, Gio.DBusSignalFlags.NONE, self.invoked)

    def send(self, title, body, app=None):
        actions = ["default", "Open TrafficScope"] + (["block", "Block"] if app else [])
        def sent(bus, result):
            try:
                self.pending[bus.call_finish(result)[0]] = app
            except GLib.Error:
                pass  # no notification server
        self.bus.call("org.freedesktop.Notifications", "/org/freedesktop/Notifications", "org.freedesktop.Notifications",
                      "Notify", GLib.Variant("(susssasa{sv}i)", ("TrafficScope", 0, APP_ID, title, body, actions,
                                                                  {"desktop-entry": GLib.Variant("s", APP_ID)}, -1)),
                      GLib.VariantType("(u)"), Gio.DBusCallFlags.NONE, -1, None, sent)

    def invoked(self, _bus, _sender, _path, _iface, _signal, params):
        nid, key = params.unpack()
        if nid in self.pending:
            self.on_action(key, self.pending.pop(nid))

class Service(Gio.Application):
    def __init__(self):
        # NON_UNIQUE: no D-Bus name (see engine.claim). main() already made sure we're the only service.
        super().__init__(application_id=APP_ID + ".Service", flags=Gio.ApplicationFlags.NON_UNIQUE)

    def do_startup(self):
        Gio.Application.do_startup(self)
        self.hold()  # no windows: stay until quit
        bus = Gio.bus_get_sync(Gio.BusType.SESSION)  # NON_UNIQUE apps get no connection from GApplication
        self.history = E.History(E.HISTORY_DB)
        self.monitor = E.Monitor(self.history)
        self.known, self.alerted, self.seeded = set(self.history.totals(0)), {}, False
        self.firewall = E.Firewall() if E.Firewall.available() else None
        self.blocked, self.blocked_stamp = set(), None
        self.notes = Notifier(bus, self.on_note)
        # Metered connection (phone hotspot, or marked metered in Settings): count what it costs.
        # ponytail: in the snap this depends on the network-monitor portal; if it can't tell, metered stays False.
        self.net = Gio.NetworkMonitor.get_default()
        self.metered_used, self.metered_alerted = 0, 0
        self.net.connect("notify::network-metered", lambda *_: self.on_metered())
        for sig in (signal.SIGTERM, signal.SIGINT):  # the window's Quit sends SIGTERM
            GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, lambda: self.quit() or GLib.SOURCE_REMOVE)
        try:
            self.tray = Tray(self.open_window, self.quit_all)
        except GLib.Error:
            self.tray = None
        self.monitor.sample(EVERY)
        GLib.timeout_add_seconds(EVERY, self.tick)

    def do_activate(self):
        pass

    def open_window(self):
        subprocess.Popen([sys.executable, APP_PY], start_new_session=True)  # an open window just comes to the front

    def quit_all(self):
        E.signal("window", signal.SIGTERM)
        self.quit()

    def on_note(self, key, app):
        if key == "block" and app:
            self.blocked = set(E.load_json(E.BLOCKED, [])) | {app}
            E.save_json(E.BLOCKED, sorted(self.blocked))
        else:
            self.open_window()

    def reload_blocked(self):
        """The window edits blocked.json; pick up changes."""
        try:
            stamp = os.stat(E.BLOCKED).st_mtime_ns
        except OSError:
            stamp = None
        if stamp != self.blocked_stamp:
            self.blocked_stamp, self.blocked = stamp, set(E.load_json(E.BLOCKED, []))

    def tick(self):
        # An exception in a GLib timer callback cancels the timer for good: recording would silently
        # stop while the icon stays up. Log it and keep going.
        try:
            self.step()
        except Exception:
            traceback.print_exc()
        return True

    def step(self):
        self.monitor.sample(EVERY)
        if self.firewall:
            self.reload_blocked()
            self.firewall.apply(self.blocked)  # also catches restarted apps, which get new cgroups
        down = up = 0
        for name, a in self.monitor.apps.items():
            down += a["rate_down"]; up += a["rate_up"]

            if name not in self.known:
                self.known.add(name)
                if self.seeded:  # apps already online at start: no alert
                    self.notes.send(f"{name} connected to the internet", "First time TrafficScope has seen it online.",
                                    name if self.firewall else None)
            if a["rate_up"]:
                self.check_spike(name)
        self.seeded = True
        if self.net.get_network_metered():
            self.count_metered((down + up) * EVERY)
        if self.tray:
            top = max(self.monitor.apps.items(), key=lambda kv: kv[1]["rate_up"] + kv[1]["rate_down"], default=None)
            busiest = f"\nBusiest: {top[0]}" if top and top[1]["rate_up"] + top[1]["rate_down"] else ""
            speed = f"↓ {E.human(down)}/s ↑ {E.human(up)}/s"
            metered = f"\nMetered connection: {E.human(self.metered_used)} used" if self.net.get_network_metered() else ""
            self.tray.set_label(speed, speed + busiest + metered)

    def on_metered(self):
        if self.net.get_network_metered():
            self.metered_used = self.metered_alerted = 0
            self.notes.send("Metered connection", "TrafficScope will tell you every 100 MB used, and which app used most. "
                                                  "Updates and cloud sync can add up fast here.")

    def count_metered(self, moved):
        self.metered_used += moved
        if self.metered_used - self.metered_alerted >= METERED_STEP:
            self.metered_alerted = self.metered_used // METERED_STEP * METERED_STEP
            since = time.time() - 3600
            top = max(self.history.totals(since).items(), key=lambda kv: sum(kv[1]), default=None)
            self.notes.send(f"{E.human(self.metered_alerted)} used on this metered connection",
                            f"Most in the last hour: {top[0]} ({E.human(sum(top[1]))})." if top else "",
                            top[0] if top and self.firewall else None)

    def check_spike(self, name):
        """Alerts once an hour per app when it uploads far more than usual in a minute."""
        now = time.time()
        up = sum(r[1] for r in self.history.series(now - 60, 60, name)[-1:])
        if now - self.alerted.get(name, 0) > 3600 and E.is_spike(self.history, name, up):
            self.alerted[name] = now
            self.notes.send(f"{name} is uploading a lot",
                            f"{E.human(up)} in the last minute, far more than it usually sends. Check that you expected this.",
                            name if self.firewall else None)

def main():
    if not E.claim("service"):
        return 0  # already running
    return Service().run([sys.argv[0]])
