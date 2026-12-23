#!/usr/bin/env python3
"""Rank IPs or User-Agents by their maximum request count in sliding Nginx log windows."""

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import gzip
import math
import re
from statistics import mean
import sys

ACCESS_LINE = re.compile(
    rb'^([^ ]+) .*?\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}) ([+-]\d{4})\]'
)
WINDOWS = (1, 5, 10, 60)
BOT_USER_AGENT = re.compile(
    rb"\b[a-z0-9_-]*(?:bot|crawler|spider)(?=[/;\s)-]|$)"
    rb"|\b(?:facebookexternalhit|slurp|semrush|perplexity-user|googleother)\b",
    re.IGNORECASE,
)


def parse_iso(value):
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if stamp.utcoffset() is None or stamp.microsecond:
        raise argparse.ArgumentTypeError("Use an explicit UTC offset and whole seconds")
    return stamp


def read_requests(path, start, end, group_by):
    groups = defaultdict(list)
    agents_by_ip = defaultdict(list)
    parsed_times = {}
    first = last = None
    skipped = 0
    open_log = gzip.open if str(path).endswith(".gz") else open
    source = nullcontext(sys.stdin.buffer) if path == "-" else open_log(path, "rb")
    with source as stream:
        for line in stream:
            match = ACCESS_LINE.match(line)
            if not match:
                skipped += 1
                continue
            ip, date, offset = match.groups()
            key = (date, offset)
            if key not in parsed_times:
                parsed_times[key] = int(
                    datetime.strptime(b" ".join(key).decode(), "%d/%b/%Y:%H:%M:%S %z").timestamp()
                )
            stamp = parsed_times[key]
            first = stamp if first is None else min(first, stamp)
            last = stamp if last is None else max(last, stamp)
            if start <= stamp < end:
                # Combined and extended combined logs put the UA after the referrer.
                fields = line.split(b'"', 6)
                user_agent = fields[5] if len(fields) >= 7 else b"-"
                # Classify the advertised UA only. Browser-like strings can
                # come from automated clients, so the IP mode keeps all traffic.
                if group_by == "user-agent" and not BOT_USER_AGENT.search(user_agent):
                    continue
                key = ip if group_by == "ip" else user_agent
                groups[key].append(stamp)
                if group_by == "ip":
                    agents_by_ip[key].append((stamp, user_agent))
    for stamps in groups.values():
        stamps.sort()
    for events in agents_by_ip.values():
        events.sort()
    return groups, agents_by_ip, first, last, skipped


def maximum_window(stamps, width, start):
    left = best_count = 0
    best_start = start
    for right, stamp in enumerate(stamps):
        # Logs have second precision. A width-second window ending at this
        # second includes it and excludes the second exactly width seconds back.
        while stamps[left] <= stamp - width:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count = count
            best_start = max(start, stamp - width + 1)
    return best_count, best_start


def summarize(rows):
    counts = sorted(row[0] for row in rows)
    # Nearest-rank quantiles and the lowest floor(90%) of active IPs.
    percentiles = [counts[math.ceil(len(counts) * p / 100) - 1] for p in (50, 90, 95, 99)]
    lower = counts[:max(1, len(counts) * 90 // 100)]
    return (*percentiles, mean(lower), mean(counts), counts.count(1))


def fmt(stamp, include_date=False):
    pattern = "%Y-%m-%d %H:%M:%S" if include_date else "%H:%M:%S"
    return datetime.fromtimestamp(stamp, timezone.utc).strftime(pattern)


def positive_int(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("Use a positive integer")
    return number


def window_minutes(value):
    return [positive_int(part) for part in value.split(",")]


def user_agent_summary(events, begin, end):
    first = bisect_left(events, (begin,))
    last = bisect_left(events, (end,))
    counts = Counter(agent for _, agent in events[first:last])
    agent, count = counts.most_common(1)[0]
    extra = f", ещё UA: {len(counts) - 1}" if len(counts) > 1 else ""
    return f"{table_value(agent)} ({count}{extra})"


def table_value(value):
    label = value.decode(errors="replace").replace("&", "&amp;").replace("|", "&#124;")
    return label.replace("<", "&lt;").replace(">", "&gt;") or "—"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", help="Nginx access log, plain, gzip, or - for stdin")
    parser.add_argument("--start", required=True, type=parse_iso)
    parser.add_argument("--end", required=True, type=parse_iso)
    parser.add_argument("--windows", nargs="+", type=window_minutes, metavar="MIN",
                        help="Window sizes in minutes, separated by spaces or commas (default: 1 5 10 60)")
    parser.add_argument("--window-seconds", nargs="+", type=positive_int, metavar="SEC",
                        help="Window sizes in seconds (replaces minute windows)")
    parser.add_argument("--top", type=positive_int, default=10, help="Groups per window (default: 10)")
    parser.add_argument("--group-by", choices=("ip", "user-agent"), default="ip",
                        help="Group by IP or by exact bot User-Agent (default: ip)")
    parser.add_argument("--peak-start", type=parse_iso)
    parser.add_argument("--peak-end", type=parse_iso)
    args = parser.parse_args()
    start, end = int(args.start.timestamp()), int(args.end.timestamp())
    if end <= start:
        parser.error("--end must be later than --start")
    if (args.peak_start is None) != (args.peak_end is None):
        parser.error("Provide --peak-start and --peak-end together")
    peak_counts = None
    if args.peak_start is not None:
        peak_start, peak_end = int(args.peak_start.timestamp()), int(args.peak_end.timestamp())
        if not start <= peak_start < peak_end <= end:
            parser.error("The peak interval must be inside the analysis period")
    windows = ([(seconds, f"{seconds} с") for seconds in dict.fromkeys(args.window_seconds)]
               if args.window_seconds else
               [(minute * 60, f"{minute} мин") for minute in dict.fromkeys(
                   minute for group in (args.windows or [WINDOWS]) for minute in group)])
    group_title = "IP" if args.group_by == "ip" else "User-Agent"
    groups, agents_by_ip, first, last, skipped = read_requests(args.log, start, end, args.group_by)
    if not groups:
        parser.error("No matching requests in the requested period")
    print(f"# Частота запросов по {group_title}\n")
    print(f"Период анализа {args.start.isoformat()} — {args.end.isoformat()}.")
    if args.peak_start is not None:
        peak_counts = {
            ip: bisect_left(stamps, peak_end) - bisect_left(stamps, peak_start)
            for ip, stamps in groups.items()
        }
        print(f"Пик {args.peak_start.isoformat()} — {args.peak_end.isoformat()}.")
    print("Правая граница каждого интервала исключена. В таблицах время UTC.")
    print(f"Границы записей в файле {fmt(first, True)}–{fmt(last, True)} UTC. "
          f"Строк без распознанного формата {skipped}.")
    if args.group_by == "user-agent":
        print("Учтены только User-Agent с признаками ботов и краулеров.")
    print(f"Учтено {sum(map(len, groups.values())):,} запросов, {len(groups):,} {group_title}.")
    print(f"Средний RPS за период: {sum(map(len, groups.values())) / (end - start):.3f}.")
    if peak_counts is not None:
        print(f"На пике {sum(peak_counts.values()):,} запросов, "
              f"{sum(count > 0 for count in peak_counts.values()):,} {group_title}.")
    if windows and max(width for width, _ in windows) > end - start:
        print(r"\* Номинальное окно длиннее периода. Использованы весь период и его фактическая длительность.")
    show_date = start // 86400 != end // 86400
    summaries = []
    for window, name in windows:
        width = min(window, end - start)
        shortened = r"\*" if width < window else ""
        label = f"{name}{shortened}"
        rows = [(*maximum_window(stamps, width, start), ip) for ip, stamps in groups.items()]
        rows.sort(key=lambda row: (-row[0], row[1], row[2]))
        summaries.append((label, len(rows), summarize(rows)))
        print(f"\n## Окно {label}\n")
        peak_header = " За пик |" if peak_counts is not None else ""
        peak_rule = "---:|" if peak_counts is not None else ""
        agent_header = " Ведущий User-Agent (запросов) |" if args.group_by == "ip" else ""
        agent_rule = "---|" if args.group_by == "ip" else ""
        print(f"| № | {group_title} | Максимум | RPS в окне | Средний RPS за период | От UTC | До UTC |{agent_header}{peak_header}")
        print(f"|---:|---|---:|---:|---:|---|---|{agent_rule}{peak_rule}")
        for rank, (count, begin, ip) in enumerate(rows[:args.top], 1):
            finish = begin + width
            agent_cell = ""
            if args.group_by == "ip":
                agent_cell = f" {user_agent_summary(agents_by_ip[ip], begin, finish)} |"
            peak_cell = f" {peak_counts[ip]} |" if peak_counts is not None else ""
            print(f"| {rank} | {table_value(ip)} | {count} | {count / width:.3f} | {len(groups[ip]) / (end - start):.3f} | "
                  f"{fmt(begin, show_date)} | {fmt(finish, show_date)}{shortened} |{agent_cell}{peak_cell}")
    if peak_counts is not None:
        peak_rows = [(count,) for count in peak_counts.values() if count]
        if peak_rows:
            summaries.append(("Пик, фиксированный интервал", len(peak_rows), summarize(peak_rows)))
    print(f"\n## Распределение максимумов по активным {group_title}\n")
    print(f"| Окно | P50 | P90 | P95 | P99 | Среднее нижних 90% | Среднее | {group_title} с 1 запросом |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for label, population, (p50, p90, p95, p99, low_mean, overall, single) in summaries:
        print(f"| {label} | {p50} | {p90} | {p95} | {p99} | {low_mean:.2f} | "
              f"{overall:.2f} | {single:,} ({single / population:.1%}) |")


if __name__ == "__main__":
    main()
