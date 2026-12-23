#!/usr/bin/python3
"""Standalone bot bandwidth experiment for a directly exposed nginx host."""
import argparse
import configparser
import fcntl
import json
import signal
import subprocess
import time
from threading import Event
from pathlib import Path

from detector import Detector
from network import Network, reset

CONFIG = Path("/etc/bot-throttle")
RUNTIME = Path("/run/bot-throttle")
STATE = Path("/var/lib/bot-throttle/state.json")
STATUS = RUNTIME / "status.json"


def save(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2))
    temporary.replace(path)


def cpu():
    with open("/proc/stat") as source:
        # Guest time is already included in user/nice. Treat iowait as pressure.
        values = list(map(int, source.readline().split()[1:9]))
    return sum(values), values[3], values[4]


class Controller:
    def __init__(self, config):
        self.low = config.getint("min_kbit")
        self.high = config.getint("max_kbit")
        self.target = config.getint("cpu_target")
        self.green = config.getint("cpu_recovery")
        self.wait = config.getint("recovery_seconds")
        self.step = config.getint("recovery_percent")
        if not (0 < self.low <= self.high and 0 <= self.green < self.target < 95
                and 0 < self.step <= 100):
            raise ValueError("invalid limits or CPU thresholds")
        self.rate = self.high
        self.since = None

    def update(self, load, now):
        if load < self.green:
            if self.since is None:
                self.since = now
            elif now - self.since >= self.wait:
                self.rate = min(self.high, self.rate + max(1, self.rate * self.step // 100))
                self.since = now
            return
        self.since = None
        # 95% always overrides relative thresholds. Between green and target, hold.
        if load >= 95:
            self.rate = self.low
        elif load >= self.target:
            level = min(2, int((load - self.target) // 10))
            self.rate = max(self.low, self.rate * (80, 60, 30)[level] // 100)


def serve(config, detector, control, net, stopping):
    started = time.time()
    detector.resume(json.loads(STATE.read_text()) if STATE.exists() else {}, started)
    detector.poll(started, started)
    save(STATE, detector.expires)
    if net:
        net.start(control.rate)
        net.sync(detector.expires, time.time())
    previous = cpu()
    last_report = time.monotonic()
    hits = 0
    before = {}
    metrics = {}
    while not stopping.wait(config.getint("interval_seconds")):
        hits += detector.poll(time.time(), started)
        if net:
            net.sync(detector.expires, time.time())
        now = time.monotonic()
        current = cpu()
        total, idle, wait = (a - b for a, b in zip(current, previous))
        previous = current
        if total <= 0:
            continue
        load = 100 * (total - idle) / total
        old = control.rate
        if config["mode"] != "static":
            control.update(load, now)
        if old != control.rate:
            if net and net.shape:
                net.rate(control.rate)
            print(f"load={load:.1f}% kbit={old}->{control.rate}", flush=True)

        elapsed = now - last_report
        info = dict(mode=config["mode"], timestamp=int(time.time()), ips=len(detector.expires),
                    cpu_pressure=round(load, 1), iowait=round(100 * wait / total, 1),
                    kbit=control.rate, invalid_lines=detector.invalid)
        if elapsed >= config.getint("stats_seconds"):
            metrics["bot_rps"] = round(hits / elapsed, 2)
            if net:
                counters = net.counters()
                for key, value in counters.items():
                    metrics[key + "_kbit_s"] = round((value - before.get(key, 0)) * 8 / elapsed / 1000, 2)
                before = counters
            print(json.dumps({**info, **metrics}), flush=True)
            save(STATE, detector.expires)
            last_report, hits = now, 0
        save(STATUS, {**info, **metrics})
    save(STATE, detector.expires)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["run", "check", "reset", "status", "ips", "stats", "reload"])
    command = parser.parse_args().command
    if command in ("reload", "stats"):
        subprocess.run(["systemctl", "restart", "bot-throttle"] if command == "reload" else
                       ["journalctl", "-u", "bot-throttle", "-n", "30", "--no-pager"], check=True)
        return
    if command in ("status", "ips"):
        print((STATUS if command == "status" else STATE).read_text())
        return

    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    with (RUNTIME / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if command == "reset":
            reset()
            STATUS.unlink(missing_ok=True)
            return
        ini = configparser.ConfigParser(interpolation=None)
        ini.read(CONFIG / "config.ini")
        config = ini["bot-throttle"]
        if config["mode"] not in ("monitor", "measure", "static", "adaptive"):
            raise ValueError("unknown mode")
        for key in ("interval_seconds", "stats_seconds", "recovery_seconds", "initial_minutes", "ttl_hours"):
            if config.getint(key) <= 0:
                raise ValueError(key)
        detector = Detector(config, CONFIG)
        control = Controller(config)
        net = Network(config) if config["mode"] != "monitor" else None
        if command == "check":
            if net:
                net.check()
                print("Interface:", net.dev)
            print("Configuration OK:", config["mode"])
            return

        # Finish the current network transaction before handling a service stop.
        stopping = Event()
        signal.signal(signal.SIGTERM, lambda *_: stopping.set())
        signal.signal(signal.SIGINT, lambda *_: stopping.set())
        try:
            serve(config, detector, control, net, stopping)
        finally:
            STATUS.unlink(missing_ok=True)
            if net:
                reset()


if __name__ == "__main__":
    main()
