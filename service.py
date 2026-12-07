"""TrafficScope background service: top-bar icon, history, alerts and blocks. No GTK, so it stays small
(about 15 MB). The window (app.py) is a separate process: started from the icon, gone when closed."""
import os, subprocess, sys, time, traceback
from gi.repository import Gio, GLib

import engine as E
from tray import Tray

APP_ID = "io.github.ashenbgy.TrafficScope"
SERVICE_ID = APP_ID + ".Service"
APP_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py")
EVERY = 2

def activate_action(bus, app_id, action):
    """Runs app.<action> in another GApplication over D-Bus. Does nothing if it isn't running."""
    bus.call(app_id, "/" + app_id.replace(".", "/"), "org.gtk.Actions", "Activate",
             GLib.Variant("(sava{sv})", (action, [], {})), None, Gio.DBusCallFlags.NONE, -1, None, None)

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
        super().__init__(application_id=SERVICE_ID)

    def do_startup(self):
        Gio.Application.do_startup(self)
        self.hold()  # no windows: stay until quit
        bus = self.get_dbus_connection()
        self.history = E.History(E.HISTORY_DB)
        self.monitor = E.Monitor(self.history)
        self.known, self.alerted, self.seeded = set(self.history.totals(0)), {}, False
        self.firewall = E.Firewall() if E.Firewall.available() else None
        self.blocked, self.blocked_stamp = set(), None
        self.notes = Notifier(bus, self.on_note)
        quit_action = Gio.SimpleAction.new("quit", None)
        quit_action.connect("activate", lambda *_: self.quit())
        self.add_action(quit_action)
        try:
            self.tray = Tray(self.open_window, self.quit_all)
        except GLib.Error:
            self.tray = None
        self.monitor.sample(EVERY)
        GLib.timeout_add_seconds(EVERY, self.tick)

    def do_activate(self):
        pass  # started twice: the first one keeps running

    def open_window(self):
        subprocess.Popen([sys.executable, APP_PY], start_new_session=True)  # an open window just comes to the front

    def quit_all(self):
        activate_action(self.get_dbus_connection(), APP_ID, "quit")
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
        if self.tray:
            top = max(self.monitor.apps.items(), key=lambda kv: kv[1]["rate_up"] + kv[1]["rate_down"], default=None)
            busiest = f"\nBusiest: {top[0]}" if top and top[1]["rate_up"] + top[1]["rate_down"] else ""
            speed = f"↓ {E.human(down)}/s ↑ {E.human(up)}/s"
            self.tray.set_label(speed, speed + busiest)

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
    return Service().run([sys.argv[0]])
