"""Follow nginx combined logs. Only the peer IPv4 and advertised UA are trusted as inputs."""
import os
import re
from datetime import datetime
from functools import lru_cache
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

HEADER = re.compile(rb"^(\S+) .*?\[([^]]+)\]")
MAX_LINE = 65536


@lru_cache(maxsize=256)
def timestamp(raw):
    return datetime.strptime(raw.decode("ascii"), "%d/%b/%Y:%H:%M:%S %z").timestamp()


def entries(path):
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield line


class Log:
    def __init__(self, path):
        self.path = Path(path)
        self.stream = self.path.open("rb")
        self.skipping = False

    def seek_recent(self, cutoff):
        # Walk backwards in blocks until we cross the requested time boundary.
        # Keep the entire boundary block to allow slightly out-of-order writes.
        pos = self.stream.seek(0, os.SEEK_END)
        while pos:
            pos = max(0, pos - 262144)
            self.stream.seek(pos)
            self.stream.readline(MAX_LINE)
            match = HEADER.match(self.stream.readline(MAX_LINE))
            if match:
                try:
                    if timestamp(match[2]) < cutoff - 60:
                        break
                except ValueError:
                    pass
        self.stream.seek(pos)
        if pos:
            self.stream.readline(MAX_LINE)

    def lines(self):
        # Bound each pass so continuous writes cannot starve the CPU controller.
        for _ in range(25000):
            pos = self.stream.tell()
            line = self.stream.readline(MAX_LINE)
            if not line:
                break
            if not line.endswith(b"\n"):
                if len(line) == MAX_LINE:
                    self.skipping = True
                    continue
                self.stream.seek(pos)
                break
            if self.skipping:
                self.skipping = False
                continue
            yield line
        else:
            return

        # Drain the previous inode before following rename + create.
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return
        if not os.path.samestat(stat, os.fstat(self.stream.fileno())):
            old = self.stream
            self.stream = self.path.open("rb")
            old.close()
            self.skipping = False
        elif stat.st_size < self.stream.tell():
            self.stream.seek(0)
            self.skipping = False


class Detector:
    def __init__(self, config, directory):
        self.logs = [Log(path.strip()) for path in config["logs"].splitlines() if path.strip()]
        self.patterns = [re.compile(p.encode(), re.I) for p in entries(directory / "bots.txt")]
        self.allowed = [IPv4Network(s) for s in entries(directory / "whitelist.txt")]
        self.scope = IPv4Network(config["scope"] or "0.0.0.0/0")
        if not self.logs or not self.patterns:
            raise ValueError("logs and bot patterns must be nonempty")
        self.ttl = config.getint("ttl_hours") * 3600
        self.lookback = config.getint("initial_minutes") * 60
        self.expires = {}
        self.invalid = 0

    def eligible(self, ip):
        return (ip in self.scope and ip.is_global and not ip.is_multicast
                and not any(ip in net for net in self.allowed))

    def resume(self, saved, started):
        for key, end in saved.items():
            ip = IPv4Address(key)
            if self.eligible(ip) and end > started:
                self.expires[str(ip)] = min(end, started + self.ttl)
        for log in self.logs:
            log.seek_recent(started - min(self.lookback, self.ttl))

    def poll(self, now, started):
        hits = 0
        cutoff = max(started - self.lookback, now - self.ttl)
        for log in self.logs:
            for line in log.lines():
                fields = line.split(b'"', 6)
                match = HEADER.match(fields[0])
                if not match or len(fields) < 7:
                    self.invalid += 1
                    continue
                if not any(pattern.search(fields[5]) for pattern in self.patterns):
                    continue
                try:
                    ip = IPv4Address(match[1].decode("ascii"))
                    stamp = timestamp(match[2])
                except ValueError:
                    self.invalid += 1
                    continue
                if cutoff <= stamp <= now + 5 and self.eligible(ip):
                    key = str(ip)
                    self.expires[key] = max(self.expires.get(key, 0), stamp + self.ttl)
                    hits += stamp >= started
        self.expires = {ip: end for ip, end in self.expires.items() if end > now}
        return hits
