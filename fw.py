#!/usr/bin/env python3
"""TrafficScope firewall helper, runs as root via pkexec. Each stdin line is a JSON list of cgroup paths
(relative to /sys/fs/cgroup) whose outgoing traffic is dropped. Rules go when stdin closes. Self-check: fw.py --test"""
import json, os, re, subprocess, sys

SAFE = re.compile(r"[\w@.:-]+(/[\w@.:-]+)*")  # ponytail: skips systemd-escaped names (\x2d); quote them if needed

def ruleset(paths):
    rules = "".join(f'    socket cgroupv2 level {p.count("/") + 1} "{p}" drop\n' for p in paths)
    # add+delete+create in one transaction: replaces the table atomically, works whether it exists or not
    return ("add table inet trafficscope\ndelete table inet trafficscope\n"
            "table inet trafficscope {\n  chain out {\n    type filter hook output priority 0; policy accept;\n"
            f"{rules}  }}\n}}\n")

def valid(paths, root="/sys/fs/cgroup"):
    return [p for p in paths if isinstance(p, str) and SAFE.fullmatch(p) and ".." not in p and os.path.isdir(f"{root}/{p}")]

def nft(text):
    r = subprocess.run(["nft", "-f", "-"], input=text, text=True, capture_output=True)
    if r.returncode:
        print("trafficscope-fw:", r.stderr.strip(), file=sys.stderr)

if __name__ == "__main__" and sys.argv[1:] == ["--test"]:
    assert valid(["user.slice", 'x" drop; flush ruleset; "', "../etc", 5, "nope/missing"]) == ["user.slice"]
    assert 'level 2 "system.slice/snapd.service" drop' in ruleset(["system.slice/snapd.service"])
    print("fw ok")
elif __name__ == "__main__":
    try:
        for line in sys.stdin:
            try:
                nft(ruleset(valid(json.loads(line))))
            except ValueError:
                pass
    finally:
        nft("add table inet trafficscope\ndelete table inet trafficscope\n")
