"""One nft transaction per IP snapshot and one shared TBF for marked responses."""
import json
import math
import re
import secrets
import subprocess
from pathlib import Path

TABLE = "inet bot_throttle"
OWNER = Path("/run/bot-throttle/network.json")
ROOT = "b070:"
BOT = ROOT + "2"


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, stdout=subprocess.PIPE,
                          check=True, timeout=10).stdout


def table_exists():
    return "table " + TABLE in run("nft", "list", "tables").splitlines()


def queues(dev):
    return json.loads(run("tc", "-j", "qdisc", "show", "dev", dev))


def default_interface():
    routes = json.loads(run("ip", "-j", "-4", "route", "show", "default"))
    # Multiple routes or multipath require an explicit choice: one qdisc cannot
    # safely cover traffic that may leave through several interfaces.
    if len(routes) != 1 or not routes[0].get("dev") or routes[0].get("nexthops"):
        raise ValueError("cannot determine a unique default interface; set interface explicitly")
    return routes[0]["dev"]


def reset():
    # Keep the receipt on failure so a subsequent reset can retry cleanup.
    if not OWNER.exists():
        return
    receipt = json.loads(OWNER.read_text())
    dev = receipt["device"]
    if table_exists():
        # A newly created table under the same name must never be deleted.
        run("nft", "list", "chain", *TABLE.split(), receipt["token"])
        run("nft", "delete", "table", *TABLE.split())
    if receipt["tc"] and any(q.get("root") and q["handle"] == ROOT and q["kind"] == "prio"
                             for q in queues(dev)):
        run("tc", "qdisc", "del", "dev", dev, "root", "handle", ROOT)
    OWNER.unlink()


class Network:
    def __init__(self, config):
        self.dev = config.get("interface", "").strip() or default_interface()
        self.ports = ", ".join(str(int(p)) for p in config["ports"].split(","))
        self.mark = int(config["mark"], 0)
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", self.dev):
            raise ValueError("invalid interface")
        if not all(1 <= int(p) <= 65535 for p in self.ports.split(",")):
            raise ValueError("invalid TCP port")
        if not 0 < self.mark < 2**32 or self.mark & (self.mark - 1):
            raise ValueError("mark must be one bit")
        self.shape = config["mode"] in ("adaptive", "static")
        self.qdisc = config.get("qdisc", "fq_codel").strip()
        if self.qdisc not in ("fq", "fq_codel"):
            raise ValueError("qdisc must be fq or fq_codel")
        self.reserved = config.getboolean("mark_reserved")
        self.previous = {}
        self.token = "rx_" + secrets.token_hex(8)

    def rules(self):
        # Match the current set on each reply, including keep-alive connections.
        # OR preserves bits assigned by other services. No persistent conntrack mark.
        tag = f"meta mark set meta mark | {hex(self.mark)}" if self.shape else ""
        return f"""create table {TABLE}
add set {TABLE} bot_ips {{ type ipv4_addr; flags timeout; }}
add counter {TABLE} incoming
add counter {TABLE} outgoing
add chain {TABLE} {self.token} {{ type filter hook input priority 10; policy accept; }}
add chain {TABLE} tx {{ type filter hook postrouting priority 110; policy accept; }}
add rule {TABLE} {self.token} iifname "{self.dev}" ip saddr @bot_ips tcp dport {{ {self.ports} }} counter name incoming
add rule {TABLE} tx oifname "{self.dev}" ip daddr @bot_ips tcp sport {{ {self.ports} }} counter name outgoing {tag}
"""

    def check(self):
        if OWNER.exists() or table_exists():
            raise RuntimeError("network already in use, inspect before reset")
        if not Path("/sys/class/net", self.dev).is_dir():
            raise ValueError("interface not found")
        run("nft", "-c", "-f", "-", data=self.rules())
        if self.shape:
            if not self.reserved:
                raise ValueError("reserve mark bit before enabling tc")
            current = queues(self.dev)
            if len(current) != 1 or current[0].get("handle") != "0:" or (
                    current[0]["kind"] != self.qdisc or not current[0].get("root")):
                raise RuntimeError(f"expected only default {self.qdisc} 0: root")

    def record(self, tc):
        tmp = OWNER.with_suffix(".tmp")
        tmp.write_text(json.dumps(dict(device=self.dev, token=self.token, tc=tc)))
        tmp.replace(OWNER)

    def start(self, rate):
        self.check()
        self.record(False)
        run("nft", "-f", "-", data=self.rules())
        if not self.shape:
            return
        # All 16 ordinary priorities go to band one. Only the masked fw filter
        # selects band two, irrespective of the packet's other mark bits.
        run("tc", "qdisc", "add", "dev", self.dev, "root", "handle", ROOT,
            "prio", "bands", "2", "priomap", *(["0"] * 16))
        self.record(True)
        run("tc", "qdisc", "replace", "dev", self.dev, "parent", ROOT + "1",
            "handle", "b071:", self.qdisc)
        self.rate(rate, "replace")
        bit = hex(self.mark)
        run("tc", "filter", "add", "dev", self.dev, "parent", ROOT, "protocol",
            "ip", "pref", "1", "handle", f"{bit}/{bit}", "fw", "classid", BOT)

    def rate(self, rate, action="change"):
        run("tc", "qdisc", action, "dev", self.dev, "parent", BOT, "handle",
            "b072:", "tbf", "rate", f"{rate}kbit", "burst", "32kb", "latency", "300ms")

    def sync(self, expires, now):
        if self.previous == expires:
            return
        # Atomic replacement also refreshes existing elements on older nft versions.
        batch = [f"flush set {TABLE} bot_ips"]
        items = [f"{ip} timeout {math.ceil(end-now)}s" for ip, end in expires.items() if end > now]
        if items:
            batch.append(f"add element {TABLE} bot_ips {{ " + ", ".join(items) + " }")
        run("nft", "-f", "-", data="\n".join(batch) + "\n")
        self.previous = expires.copy()

    def counters(self):
        results = json.loads(run("nft", "-j", "list", "table", *TABLE.split()))
        return {obj["counter"]["name"]: obj["counter"]["bytes"]
                for obj in results["nftables"] if "counter" in obj}
