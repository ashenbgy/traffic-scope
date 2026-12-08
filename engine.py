"""TrafficScope engine: per-app network usage from `ss` (no root, no packet capture). Self-check: python3 engine.py"""
import fcntl, ipaddress, json, os, re, shutil, socket, sqlite3, subprocess, sys, threading, time

# TCP sockets have byte counters in `ss`; UDP sockets (QUIC: YouTube, Chrome) don't. Their share is
# estimated from the network cards' totals, see Monitor.sample.
SS = ["ss", "-tinpH", "state", "established"]
SS_QUIC = ["ss", "-uanpH", "state", "established"]

def read_ss(cmd=SS):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:  # e.g. a permission the sandbox doesn't grant yet: say why instead of silently showing 0
        print("ss failed:", r.stderr.strip()[:300], file=sys.stderr)
    return r.stdout

def is_local(ip):
    """Loopback traffic never leaves the computer: not internet use."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_loopback or bool(getattr(a, "ipv4_mapped", None) and a.ipv4_mapped.is_loopback)

def quic_apps(text):
    """{pid: peer_ip} for UDP sockets connected to port 443, i.e. QUIC."""
    out = {}
    for line in text.splitlines():
        m = re.search(r"\S+:\d+\s+(\S+):443\s+users:\(\(\"[^\"]*\",pid=(\d+)", line)
        if m:
            out[int(m[2])] = m[1].strip("[]")
    return out

VIRTUAL = re.compile(r"^(lo|docker|br-|veth|virbr|tun|tap|wg|tailscale|lxdbr|vnet|zt)")

def card_totals(text=None):
    """(received, sent) bytes over the real network cards. Virtual links would count the same bytes twice."""
    if text is None:
        with open("/proc/net/dev") as f:
            text = f.read()
    down = up = 0
    for line in text.splitlines()[2:]:
        name, _, rest = line.partition(":")
        if rest and not VIRTUAL.match(name.strip()):
            f = rest.split()
            down += int(f[0]); up += int(f[8])
    return down, up

HEADERS = 1.06  # TCP/IP headers the cards count but `ss` byte counters don't (about 6%)

def parse_ss(text):
    """Yields (socket_key, pid, peer_ip, sent, received) for sockets whose process we can see."""
    lines = text.splitlines()
    for head, info in zip(lines[::2], lines[1::2]):
        m = re.search(r"(\S+)\s+(\S+)\s+users:\(\(\"[^\"]*\",pid=(\d+)", head)
        if not m:
            continue
        local, peer, pid = m.groups()
        if is_local(peer.rsplit(":", 1)[0].strip("[]")):
            continue
        sent = re.search(r"bytes_sent:(\d+)", info)
        recv = re.search(r"bytes_received:(\d+)", info)
        yield (local, peer), int(pid), peer.rsplit(":", 1)[0].strip("[]"), int(sent[1]) if sent else 0, int(recv[1]) if recv else 0

def app_of_cgroup(cgroup, comm):
    """Turns a process's cgroup into a readable app name: Snap, Flatpak, systemd service, container, desktop app."""
    if m := re.search(r"snap\.([\w-]+)\.", cgroup):
        return f"{m[1]} (Snap)"
    if m := re.search(r"app-flatpak-([\w.-]+?)-\d+\.scope", cgroup):
        return f"{m[1].split('.')[-1]} (Flatpak)"
    if m := re.search(r"(?:docker|libpod)-([0-9a-f]{12})", cgroup):
        return f"Container {m[1]}"
    if m := re.search(r"system\.slice/(?:[^/]*/)*([\w@.-]+)\.service", cgroup):
        return f"{m[1]} (system service)"
    return comm

def cgroups_by_app():
    """{app: {cgroup path relative to /sys/fs/cgroup}} for every running process, network or not."""
    out = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/comm") as f:
                comm = f.read().strip()
            with open(f"/proc/{pid}/cgroup") as f:
                cg = f.read()
        except OSError:
            continue
        path = cg.strip().split("::", 1)[-1].lstrip("/")
        if path:
            out.setdefault(app_of_cgroup(cg, comm), set()).add(path)
    return out

IN_SNAP = os.environ.get("SNAP_NAME") == "trafficscope"  # not just $SNAP: VS Code's snap terminal sets that too

class Firewall:
    """Talks to fw.py running as root (one password prompt per session). Blocks last while the app is open."""
    HELPER = "/usr/lib/trafficscope/fw.py"

    def __init__(self):
        self.proc, self.sent = None, None

    @staticmethod
    def available():
        return not IN_SNAP and os.path.exists(Firewall.HELPER) and bool(shutil.which("pkexec"))

    def apply(self, blocked_apps):
        """Blocks the cgroups of these apps. Call often: an app restart gets a new cgroup."""
        groups = cgroups_by_app()
        paths = sorted(p for a in blocked_apps for p in groups.get(a, ()))
        if paths == self.sent or (not paths and self.proc is None):
            return
        if self.proc is None or self.proc.poll() is not None:
            self.proc = subprocess.Popen(["pkexec", self.HELPER], stdin=subprocess.PIPE, text=True)
        try:
            self.proc.stdin.write(json.dumps(paths) + "\n"); self.proc.stdin.flush()
            self.sent = paths
        except (BrokenPipeError, OSError):
            self.proc = self.sent = None  # password dialog cancelled; tries again next time

def app_of_pid(pid):
    try:
        with open(f"/proc/{pid}/comm") as f:
            comm = f.read().strip()
        with open(f"/proc/{pid}/cgroup") as f:
            return app_of_cgroup(f.read(), comm)
    except OSError:
        return "Unknown"

# Hostname endings -> who owns them. Covers what most traffic hits; the rest shows the raw hostname.
OWNERS = {
    "1e100.net": "Google", "google.com": "Google", "googleusercontent.com": "Google", "googlevideo.com": "Google (YouTube video)",
    "amazonaws.com": "Amazon AWS", "cloudfront.net": "Amazon CloudFront", "akamaitechnologies.com": "Akamai CDN",
    "akamaiedge.net": "Akamai CDN", "fastly.net": "Fastly CDN", "cloudflare.com": "Cloudflare", "github.com": "GitHub",
    "githubusercontent.com": "GitHub", "canonical.com": "Canonical (Ubuntu)", "ubuntu.com": "Ubuntu",
    "snapcraft.io": "Snap Store", "microsoft.com": "Microsoft", "azure.com": "Microsoft Azure", "msedge.net": "Microsoft",
    "facebook.com": "Meta", "fbcdn.net": "Meta", "anthropic.com": "Anthropic", "mozilla.org": "Mozilla", "mozilla.com": "Mozilla",
}

def owner_of(host):
    for suffix, owner in OWNERS.items():
        if host == suffix or host.endswith("." + suffix):
            return owner
    return host

_names, _lock = {}, threading.Lock()

def name_of(ip):
    """Friendly name for an IP. Reverse DNS runs in the background; until it answers, the IP is shown."""
    with _lock:
        if ip in _names:
            return _names[ip]
        _names[ip] = ip
    def look():
        try:
            name = owner_of(socket.gethostbyaddr(ip)[0].lower())
        except OSError:
            name = ip
        with _lock:
            _names[ip] = name
    threading.Thread(target=look, daemon=True).start()
    return ip

# Shared by the window (app.py) and the background service (service.py). Same rules as GLib's user dirs.
DATA_DIR = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "trafficscope")
CONFIG_DIR = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "trafficscope")
HISTORY_DB = os.path.join(DATA_DIR, "history.db")
BLOCKED = os.path.join(CONFIG_DIR, "blocked.json")

def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default

def save_json(path, value):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(value, f)
    os.replace(tmp, path)  # the other process never reads a half-written file

# ---- One window, one service ----
# Lock files instead of D-Bus names: a strict snap may only own D-Bus names it declares as slots, and
# those need a manual store review. In the snap $XDG_RUNTIME_DIR is private to it; signals between a
# snap's own processes are always allowed.

RUN_DIR = os.environ.get("XDG_RUNTIME_DIR") or f"/tmp/trafficscope-{os.getuid()}"
_claims = []

def _pidfile(role):
    os.makedirs(RUN_DIR, mode=0o700, exist_ok=True)
    return os.path.join(RUN_DIR, f"trafficscope-{role}.pid")

def claim(role):
    """Become the one running `role` ("window" or "service") until this process exits. False if taken."""
    f = open(_pidfile(role), "a+")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return False
    f.seek(0); f.truncate(); f.write(str(os.getpid())); f.flush()
    _claims.append(f)  # keep it open: the kernel drops the lock when the process ends, even on a crash
    return True

def running(role):
    """PID of the process holding `role`, or None."""
    try:
        f = open(_pidfile(role))
    except OSError:
        return None
    with f:
        try:
            fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return None  # nobody holds it: a leftover file
        except OSError:
            text = f.read().strip()
            return int(text) if text.isdigit() else None

def signal(role, sig):
    pid = running(role)
    if pid:
        try:
            os.kill(pid, sig)
        except OSError:
            pass

PERMISSIONS = ("network-observe", "system-observe")

def missing_permissions():
    """Snap only: permissions the user still has to switch on. Always [] outside the snap."""
    if not IN_SNAP:
        return []
    return [p for p in PERMISSIONS
            if subprocess.run(["snapctl", "is-connected", p], capture_output=True).returncode != 0]

KEEP_DAYS = 30

class History:
    """Per-app bytes per minute in SQLite. path=":memory:" for tests."""
    def __init__(self, path):
        if path != ":memory:":
            os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS usage (minute INTEGER, app TEXT, up INTEGER, down INTEGER, PRIMARY KEY (minute, app))")
        # Who each app talked to, per minute: what the timeline replays.
        self.db.execute("CREATE TABLE IF NOT EXISTS peers (minute INTEGER, app TEXT, ip TEXT, up INTEGER, down INTEGER, "
                        "PRIMARY KEY (minute, app, ip))")
        old = (time.time() - KEEP_DAYS * 86400) // 60
        for table in ("usage", "peers"):
            self.db.execute(f"DELETE FROM {table} WHERE minute < ?", (old,))
        self.db.commit()

    def add(self, when, app, up, down, ip=None):
        minute = int(when // 60)
        self.db.execute("INSERT INTO usage VALUES (?, ?, ?, ?) ON CONFLICT (minute, app) DO UPDATE "
                        "SET up = up + excluded.up, down = down + excluded.down", (minute, app, up, down))
        if ip:
            self.db.execute("INSERT INTO peers VALUES (?, ?, ?, ?, ?) ON CONFLICT (minute, app, ip) DO UPDATE "
                            "SET up = up + excluded.up, down = down + excluded.down", (minute, app, ip, up, down))

    def at(self, start, seconds, limit=8):
        """[(app, ip, up, down)] busiest connections between start and start+seconds."""
        return self.db.execute(
            "SELECT app, ip, SUM(up), SUM(down) FROM peers WHERE minute >= ? AND minute < ? GROUP BY app, ip "
            "ORDER BY SUM(up) + SUM(down) DESC LIMIT ?", (int(start // 60), int((start + seconds) // 60), limit)).fetchall()

    def commit(self):
        self.db.commit()

    def series(self, since, step, app=None):
        """[(bucket_start, up, down)] from `since` to now in `step`-second buckets, empty buckets included."""
        # Buckets count from `since` (local midnight for days and hours), not from 1970: in UTC+5:30,
        # epoch-aligned hours would run 09:30-10:30 and days would split at 05:30.
        start, now = int(since) // 60 * 60, int(time.time())
        rows = dict(((b, (u, d)) for b, u, d in self.db.execute(
            "SELECT (minute * 60 - ?) / ? * ? + ? AS b, SUM(up), SUM(down) FROM usage WHERE minute >= ? AND (? IS NULL OR app = ?) GROUP BY b",
            (start, step, step, start, start // 60, app, app))))
        return [(b, *rows.get(b, (0, 0))) for b in range(start, now + 1, step)]

    def totals(self, since):
        """{app: (up, down)} since a time."""
        return {a: (u, d) for a, u, d in self.db.execute(
            "SELECT app, SUM(up), SUM(down) FROM usage WHERE minute >= ? GROUP BY app", (since // 60,))}

class Monitor:
    """Call sample() every few seconds. Keeps per-app and per-app-per-peer totals for this session."""
    def __init__(self, history=None):
        self.last = None      # socket_key -> (sent, received)
        self.last_cards = None
        self.apps = {}        # app -> {"up", "down", "rate_up", "rate_down", "peers": {ip: [up, down]}}
        self.history = history

    def sample(self, seconds, text=None, quic_text=None, cards=None):
        """text/quic_text/cards: `ss` outputs and card totals, for tests. Read live when None."""
        seen, moved = {}, {}  # moved: (app, ip) -> [up, down] since the last sample
        for key, pid, ip, sent, recv in parse_ss(read_ss() if text is None else text):
            seen[key] = (sent, recv)
            if self.last is not None:  # the first sample is only the baseline
                ps, pr = self.last.get(key, (0, 0))
                m = moved.setdefault((app_of_pid(pid), ip), [0, 0])
                m[0] += max(sent - ps, 0); m[1] += max(recv - pr, 0)
        cards = card_totals() if cards is None else cards
        if self.last is not None and self.last_cards:
            self.add_quic(moved, cards, read_ss(SS_QUIC) if quic_text is None else quic_text)
        now, rates = time.time(), {}
        for (name, ip), (up, down) in moved.items():
            app = self.apps.setdefault(name, {"up": 0, "down": 0, "peers": {}})
            app["up"] += up; app["down"] += down
            peer = app["peers"].setdefault(ip, [0, 0])
            peer[0] += up; peer[1] += down
            r = rates.setdefault(name, [0, 0]); r[0] += up; r[1] += down
            if self.history and (up or down):
                self.history.add(now, name, up, down, ip)
        for name, app in self.apps.items():
            up, down = rates.get(name, (0, 0))
            app["rate_up"], app["rate_down"] = up / seconds, down / seconds
        if self.history:
            self.history.commit()
        self.last, self.last_cards = seen, cards

    def add_quic(self, moved, cards, quic_text):
        """Gives the traffic TCP doesn't explain to the apps with QUIC connections open.
        ponytail: split evenly when several apps use QUIC at once; per-socket counts need eBPF."""
        users = {}
        for pid, ip in quic_apps(quic_text).items():
            users.setdefault(app_of_pid(pid), ip)
        if not users:
            return  # the rest is headers, DNS and the like: not worth a row
        tcp_up = sum(m[0] for m in moved.values()); tcp_down = sum(m[1] for m in moved.values())
        down = max(cards[0] - self.last_cards[0] - tcp_down * HEADERS, 0)
        up = max(cards[1] - self.last_cards[1] - tcp_up * HEADERS, 0)
        for name, ip in users.items():
            m = moved.setdefault((name, ip), [0, 0])
            m[0] += int(up / len(users)); m[1] += int(down / len(users))

# ---- Upload spikes ----

SPIKE_MIN = 5_000_000   # bytes in one minute before a spike is worth an alert
SPIKE_TIMES = 10        # ... and this many times the app's usual minute

def usual_upload(history, app):
    """Average upload per active minute over the kept history, or None if the app is new."""
    n, total = history.db.execute("SELECT COUNT(*), SUM(up) FROM usage WHERE app = ?", (app,)).fetchone()
    return total / n if n >= 30 else None  # under 30 active minutes nothing is "usual" yet

def is_spike(history, app, up_last_minute):
    usual = usual_upload(history, app)
    return usual is not None and up_last_minute >= SPIKE_MIN and up_last_minute >= SPIKE_TIMES * max(usual, 1)

# ---- Devices on the local network ----

def ip_json(*args):
    r = subprocess.run(["ip", "-j", *args], capture_output=True, text=True)
    try:
        return json.loads(r.stdout or "[]")
    except ValueError:
        return []

def local_network():
    """(gateway, network) of the default route, e.g. ("192.168.1.1", IPv4Network("192.168.1.0/24"))."""
    for route in ip_json("-4", "route", "show", "default"):
        for addr in ip_json("-4", "addr", "show", "dev", route["dev"]):
            for a in addr.get("addr_info", []):
                return route.get("gateway"), ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False)
    return None, None

def _vendors():
    out = {}
    try:
        with open((os.environ["SNAP"] if IN_SNAP else "") + "/usr/share/ieee-data/oui.csv", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split(",", 3)
                if len(parts) > 2 and len(parts[1]) == 6:
                    out[parts[1].upper()] = parts[2].strip('"')
    except OSError:
        pass  # ieee-data not installed: no vendor names
    return out

VENDORS = None

def kind_of(mac, name, vendor, is_gateway):
    """Best guess at what a device is."""
    if is_gateway:
        return "Router"
    text = f"{name} {vendor}".lower()
    for words, kind in ((("iphone", "android", "galaxy", "pixel", "phone"), "Phone"), (("ipad", "tab"), "Tablet"),
                        (("tv", "roku", "chromecast", "firestick", "bravia"), "TV"), (("cam", "hikvision", "dahua", "ring"), "Camera"),
                        (("printer", "epson", "brother", "canon"), "Printer"), (("raspberry",), "Raspberry Pi"),
                        (("echo", "nest", "sonos", "homepod"), "Smart speaker"), (("tp-link", "netgear", "ubiquiti", "mikrotik"), "Network device")):
        if any(w in text for w in words):
            return kind
    if int(mac[1], 16) & 2:
        return "Phone or laptop (private address)"  # randomized MAC: what phones and laptops use on Wi-Fi
    return "Device"

def scan_lan(sweep=True, wait=2.0):
    """Lists devices on the local network. sweep=True first wakes every address (no root: the kernel's ARP
    lookups do the work), otherwise only devices this computer already talked to show up.
    Returns [{"ip", "mac", "name", "vendor", "kind"}]."""
    global VENDORS
    if VENDORS is None:
        VENDORS = _vendors()
    gateway, net = local_network()
    if sweep and net and net.num_addresses <= 1024:  # ponytail: bigger networks aren't swept
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for host in net.hosts():
                try:
                    s.sendto(b"", (str(host), 9))  # port 9 = discard; we only want the ARP lookup it causes
                except OSError:
                    pass
        time.sleep(wait)
    found = []
    for n in ip_json("-4", "neigh"):
        mac = n.get("lladdr")
        if not mac or "FAILED" in n.get("state", []) or (net and ipaddress.ip_address(n["dst"]) not in net):
            continue
        try:
            name = socket.gethostbyaddr(n["dst"])[0]
        except OSError:
            name = ""
        vendor = VENDORS.get(mac.replace(":", "")[:6].upper(), "")
        found.append({"ip": n["dst"], "mac": mac, "name": name, "vendor": vendor,
                      "kind": kind_of(mac, name, vendor, n["dst"] == gateway)})
    return sorted(found, key=lambda d: ipaddress.ip_address(d["ip"]))

def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} TB"

if __name__ == "__main__":
    a = "0 0 10.0.0.2:5000 142.250.1.1:443 users:((\"firefox\",pid=%d,fd=3))\n\t cubic bytes_sent:%d bytes_received:%d\n"
    pid = os.getpid()
    m = Monitor()
    m.sample(1, a % (pid, 100, 1000), "", (0, 0))
    assert m.apps == {}, "first sample must only set the baseline"
    m.sample(2, a % (pid, 300, 5000), "", (0, 0))
    app = next(iter(m.apps.values()))
    assert (app["up"], app["down"], app["rate_up"], app["rate_down"]) == (200, 4000, 100, 2000), app
    assert app["peers"] == {"142.250.1.1": [200, 4000]}
    assert app_of_cgroup("0::/user.slice/user@1000.service/app.slice/snap.firefox.firefox-1a.scope", "firefox") == "firefox (Snap)"
    assert app_of_cgroup("0::/user.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.Thunderbird-123.scope", "x") == "Thunderbird (Flatpak)"
    assert app_of_cgroup("0::/system.slice/snapd.service", "snapd") == "snapd (system service)"
    assert app_of_cgroup("0::/system.slice/docker-0123456789abcdef.scope", "node") == "Container 0123456789ab"
    assert app_of_cgroup("0::/user.slice/user@1000.service/app.slice/app-gnome-x-1.scope", "chrome") == "chrome"
    assert owner_of("lhr25s34-in-f14.1e100.net") == "Google" and owner_of("example.org") == "example.org"
    h = History(":memory:")
    m = Monitor(h)
    for sent, recv in ((0, 0), (10, 20), (15, 50)):
        m.sample(1, a % (pid, sent, recv), "", (0, 0))
    assert list(h.totals(0).values()) == [(15, 50)], h.totals(0)
    s = h.series(time.time() - 3600, 600)
    assert len(s) in (6, 7) and sum(r[2] for r in s) == 50 and s[-1][2] == 50, s
    h.add(time.time() - 7200, "old", 1, 1)
    assert sum(r[2] for r in h.series(time.time() - 3600, 600)) == 50, "old rows must stay out of the window"
    day = (int(time.time()) - 5 * 3600) // 86400 * 86400 - 19800  # a midnight in UTC+5:30, not on a UTC hour
    h.add(day + 3600 + 60, "tz", 0, 7)
    assert (day + 3600, 0, 7) in h.series(day, 3600, "tz"), "hours must start at the given midnight"
    h2 = History(":memory:")
    for i in range(40):
        h2.add(i * 60, "sync", 100_000, 0)
    assert not is_spike(h2, "sync", 900_000) and is_spike(h2, "sync", 6_000_000) and not is_spike(h2, "new", 9e9)
    assert kind_of("aa:bb:cc:00:00:01", "", "", True) == "Router"
    assert kind_of("3a:bb:cc:00:00:01", "", "", False).startswith("Phone or laptop")
    assert kind_of("00:bb:cc:00:00:01", "Living-Room-TV", "", False) == "TV"
    assert kind_of("00:bb:cc:00:00:01", "", "", False) == "Device"
    import signal as _sig
    RUN_DIR = os.path.join("/tmp", f"ts-test-{os.getpid()}")
    assert running("x") is None and claim("x") and running("x") == os.getpid()
    child = subprocess.run([sys.executable, "-c", f"import engine; engine.RUN_DIR={RUN_DIR!r}; print(engine.claim('x'), engine.running('x'))"],
                           capture_output=True, text=True, cwd=os.path.dirname(os.path.abspath(__file__)))
    assert child.stdout.split() == ["False", str(os.getpid())], child.stdout + child.stderr
    shutil.rmtree(RUN_DIR)
    # localhost is not internet traffic
    lo = "0 0 127.0.0.1:5000 127.0.0.1:6000 users:((\"x\",pid=%d,fd=3))\n\t bytes_sent:9 bytes_received:9\n" % pid
    assert list(parse_ss(lo)) == [] and is_local("::ffff:127.0.0.1") and not is_local("8.8.8.8")
    # QUIC: what the cards moved beyond TCP (+6% headers) goes to the app with a UDP socket on :443
    q = "0 0 10.0.0.2:40000 142.250.1.9:443 users:((\"chrome\",pid=%d,fd=9))\n" % pid
    assert quic_apps(q) == {pid: "142.250.1.9"}
    m = Monitor(History(":memory:"))
    m.sample(1, a % (pid, 0, 0), q, (0, 0))
    m.sample(1, a % (pid, 100, 1000), q, (1_001_060, 106))
    tcp_and_quic = m.apps[app_of_pid(pid)]["peers"]
    assert tcp_and_quic["142.250.1.1"] == [100, 1000] and tcp_and_quic["142.250.1.9"] == [0, 1_000_000], tcp_and_quic
    assert m.history.at(time.time() - 60, 120)[0][1] == "142.250.1.9"
    m2 = Monitor(); m2.sample(1, a % (pid, 0, 0), "", (0, 0)); m2.sample(1, a % (pid, 100, 1000), "", (9_000_000, 0))
    assert "142.250.1.9" not in m2.apps[app_of_pid(pid)]["peers"], "no QUIC socket: no guessed traffic"
    dev = "h1\nh2\n  lo: 999 0 0 0 0 0 0 0 999 0\n enp3s0: 10 0 0 0 0 0 0 0 20 0\ndocker0: 5 0 0 0 0 0 0 0 5 0\n"
    assert card_totals(dev) == (10, 20)
    assert human(999) == "999 B" and human(1500) == "1.5 KB"
    print("engine ok")
