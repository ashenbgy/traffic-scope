"""Top-bar icon with live speed, as a StatusNotifierItem over D-Bus. Ubuntu's AppIndicator extension (on by
default) shows these; GTK 4 has no tray API and libappindicator is GTK 3 only, so this talks D-Bus directly."""
import os
from gi.repository import Gio, GLib

XML = """<node><interface name="org.kde.StatusNotifierItem">
  <property name="Category" type="s" access="read"/>
  <property name="Id" type="s" access="read"/>
  <property name="Title" type="s" access="read"/>
  <property name="Status" type="s" access="read"/>
  <property name="IconName" type="s" access="read"/>
  <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
  <property name="ItemIsMenu" type="b" access="read"/>
  <property name="Menu" type="o" access="read"/>
  <property name="XAyatanaLabel" type="s" access="read"/>
  <property name="XAyatanaLabelGuide" type="s" access="read"/>
  <method name="Activate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
  <method name="SecondaryActivate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
  <method name="ContextMenu"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
  <method name="Scroll"><arg name="delta" type="i" direction="in"/><arg name="orientation" type="s" direction="in"/></method>
  <signal name="NewTitle"/>
  <signal name="NewIcon"/>
  <signal name="NewToolTip"/>
  <signal name="NewStatus"><arg name="status" type="s"/></signal>
  <signal name="XAyatanaNewLabel"><arg name="label" type="s"/><arg name="guide" type="s"/></signal>
</interface>
<interface name="com.canonical.dbusmenu">
  <property name="Version" type="u" access="read"/>
  <property name="Status" type="s" access="read"/>
  <method name="GetLayout"><arg type="i" direction="in"/><arg type="i" direction="in"/><arg type="as" direction="in"/>
    <arg type="u" direction="out"/><arg type="(ia{sv}av)" direction="out"/></method>
  <method name="GetGroupProperties"><arg type="ai" direction="in"/><arg type="as" direction="in"/><arg type="a(ia{sv})" direction="out"/></method>
  <method name="Event"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="u" direction="in"/></method>
  <method name="AboutToShow"><arg type="i" direction="in"/><arg type="b" direction="out"/></method>
  <signal name="LayoutUpdated"><arg type="u"/><arg type="i"/></signal>
</interface></node>"""
PATH, MENU = "/StatusNotifierItem", "/MenuBar"
OPEN, QUIT = 3, 4
WATCHER = "org.kde.StatusNotifierWatcher"

class Tray:
    """Tray(on_open, on_quit). set_label(text, tooltip) to update. Silently does nothing if no tray host is running."""
    def __init__(self, on_open, on_quit):
        self.on_open, self.on_quit, self.label, self.tip, self.revision = on_open, on_quit, "", "TrafficScope", 1
        self.bus = Gio.bus_get_sync(Gio.BusType.SESSION)
        self.name = f"org.kde.StatusNotifierItem-{os.getpid()}-1"
        node = Gio.DBusNodeInfo.new_for_xml(XML)
        self.bus.register_object(PATH, node.interfaces[0], self.call, self.get, None)
        self.bus.register_object(MENU, node.interfaces[1], self.menu_call, self.menu_get, None)
        self.owned = False
        # The watcher checks our name, so register only once we own it, and again whenever the shell restarts.
        Gio.bus_own_name_on_connection(self.bus, self.name, Gio.BusNameOwnerFlags.NONE, self.acquired, None)
        Gio.bus_watch_name_on_connection(self.bus, WATCHER, Gio.BusNameWatcherFlags.NONE, self.register, None)

    def acquired(self, *_):
        self.owned = True
        self.register()

    def register(self, *_):
        if not self.owned:
            return
        self.bus.call(WATCHER, "/StatusNotifierWatcher", WATCHER, "RegisterStatusNotifierItem",
                      GLib.Variant("(s)", (self.name,)), None, Gio.DBusCallFlags.NONE, -1, None, None)

    def call(self, _bus, _sender, _path, _iface, method, _params, invocation):
        if method in ("Activate", "SecondaryActivate"):
            GLib.idle_add(self.on_open)
        invocation.return_value(None)

    # ---- the menu (com.canonical.dbusmenu) ----

    def items(self):
        return {1: {"label": GLib.Variant("s", self.tip.split("\n")[0] or "TrafficScope"), "enabled": GLib.Variant("b", False)},
                2: {"type": GLib.Variant("s", "separator")},
                OPEN: {"label": GLib.Variant("s", "Open TrafficScope")},
                QUIT: {"label": GLib.Variant("s", "Quit")}}

    def menu_call(self, _bus, _sender, _path, _iface, method, params, invocation):
        if method == "GetLayout":
            children = [GLib.Variant("(ia{sv}av)", (i, props, [])) for i, props in self.items().items()]
            root = (0, {"children-display": GLib.Variant("s", "submenu")}, children)
            invocation.return_value(GLib.Variant("(u(ia{sv}av))", (self.revision, root)))
        elif method == "GetGroupProperties":
            items = self.items()
            invocation.return_value(GLib.Variant("(a(ia{sv}))", ([(i, items[i]) for i in params[0] if i in items],)))
        elif method == "Event":
            item, event = params[0], params[1]
            if event == "clicked" and item in (OPEN, QUIT):
                GLib.idle_add(self.on_open if item == OPEN else self.on_quit)
            invocation.return_value(None)
        elif method == "AboutToShow":
            invocation.return_value(GLib.Variant("(b)", (False,)))
        else:
            invocation.return_value(None)

    def menu_get(self, _bus, _sender, _path, _iface, prop):
        return {"Version": GLib.Variant("u", 3), "Status": GLib.Variant("s", "normal")}.get(prop)

    def get(self, _bus, _sender, _path, _iface, prop):
        return {
            "Category": GLib.Variant("s", "ApplicationStatus"),
            "Id": GLib.Variant("s", "trafficscope"),
            "Title": GLib.Variant("s", "TrafficScope"),
            "Status": GLib.Variant("s", "Active"),
            "IconName": GLib.Variant("s", "network-transmit-receive-symbolic"),
            "ToolTip": GLib.Variant("(sa(iiay)ss)", ("", [], "TrafficScope", self.tip)),
            "ItemIsMenu": GLib.Variant("b", False),
            "Menu": GLib.Variant("o", MENU),
            "XAyatanaLabel": GLib.Variant("s", self.label),
            "XAyatanaLabelGuide": GLib.Variant("s", "↓ 000.0 KB/s ↑ 000.0 KB/s"),
        }.get(prop)

    def set_label(self, label, tip):
        if label == self.label:
            return
        self.label, self.tip = label, tip
        # PropertiesChanged, not XAyatanaNewLabel: the snap's unity7 AppArmor rules only allow the former.
        self.bus.emit_signal(None, PATH, "org.freedesktop.DBus.Properties", "PropertiesChanged",
                             GLib.Variant("(sa{sv}as)", ("org.kde.StatusNotifierItem",
                                                         {"XAyatanaLabel": GLib.Variant("s", label)}, [])))
        self.bus.emit_signal(None, PATH, "org.kde.StatusNotifierItem", "NewToolTip", None)
        self.revision += 1  # menu's first line shows the speed too
        self.bus.emit_signal(None, MENU, "com.canonical.dbusmenu", "LayoutUpdated", GLib.Variant("(ui)", (self.revision, 0)))
