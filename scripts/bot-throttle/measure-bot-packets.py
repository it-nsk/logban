#!/usr/bin/env python3
"""Compare inbound TCP packet counts with completed Nginx requests by bot IP."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import re
import subprocess
import time

PACKET = re.compile(r"^(\d+\.\d+) IP6? (\S+) > .*?: (?:Flags \[[^]]*\], .*?)?length (\d+)")
LOG = re.compile(rb'^([^ ]+) .*?\[([^]]+)\] "[^"]*" \d{3} \S+ "[^"]*" "([^"]*)"')


def address(endpoint):
    return str(ipaddress.ip_address(endpoint.rsplit(".", 1)[0]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--duration", type=int, default=60)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--user-agent", default="YandexBot/3.0")
    args = parser.parse_args()
    if args.duration < 1 or not 1 <= args.port <= 65535:
        parser.error("Duration and port must be positive and port must be at most 65535")

    # Read only appended log records, including rotated files kept open by Nginx.
    with open(args.log, "rb") as logfile:
        logfile.seek(0, 2)
        start = time.time()
        capture = subprocess.run(
            ["timeout", "-s", "INT", str(args.duration), "tcpdump", "-i", args.interface,
             "-nn", "-l", "-tt", "-s", "96", "tcp", "dst", "port", str(args.port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
        )
        end = time.time()
        if capture.returncode not in (0, 124):
            raise SystemExit(capture.stderr.strip() or "tcpdump failed")
        requests = Counter()
        for line in logfile:
            match = LOG.match(line)
            if not match or args.user_agent.casefold() not in match[3].decode(errors="replace").casefold():
                continue
            try:
                stamp = datetime.strptime(match[2].decode(), "%d/%b/%Y:%H:%M:%S %z").timestamp()
                ip = str(ipaddress.ip_address(match[1].decode()))
            except ValueError:
                continue
            if int(start) <= stamp < end:
                requests[ip] += 1

    packets = Counter()
    payload_packets = Counter()
    payload_bytes = Counter()
    for line in capture.stdout.splitlines():
        match = PACKET.match(line)
        if not match:
            continue
        try:
            ip = address(match[2])
        except ValueError:
            continue
        if ip in requests:
            packets[ip] += 1
            size = int(match[3])
            if size:
                payload_packets[ip] += 1
                payload_bytes[ip] += size

    request_count = sum(requests.values())
    packet_count = sum(packets.values())
    print(f"UTC {datetime.fromtimestamp(start, timezone.utc).isoformat()} — "
          f"{datetime.fromtimestamp(end, timezone.utc).isoformat()}")
    print(f"User-Agent содержит {args.user_agent!r}")
    print(f"IP {len(requests)}, запросы {request_count}, входящие TCP-пакеты {packet_count}, "
          f"из них с данными {sum(payload_packets.values())}, TCP-данные {sum(payload_bytes.values())} байт")
    if request_count:
        print(f"Пакетов на запрос {packet_count / request_count:.2f}, "
              f"пакетов с данными на запрос {sum(payload_packets.values()) / request_count:.2f}")
    print("\nIP                         Запросы  Пакеты  С данными  Байты TCP")
    for ip, count in requests.most_common():
        print(f"{ip:26} {count:7} {packets[ip]:7} {payload_packets[ip]:10} {payload_bytes[ip]:10}")
    print("\n" + capture.stderr.strip())
    print("Access log фиксирует время завершения запроса, захват — время пакета.")
    print("Пакеты относятся ко всему трафику найденных IP на порт, включая другие User-Agent.")


if __name__ == "__main__":
    main()
