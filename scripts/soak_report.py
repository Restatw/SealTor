#!/usr/bin/env python3
"""Summarize a soak-test CSV (crates/cli/examples/soak.rs).

    python3 scripts/soak_report.py soak.csv [--hours 24]

Prints delivery rate, latency percentiles (ping = Alice→Bob, pong = Bob→Alice)
and memory growth, overall and per day.
"""
import csv
import sys
from collections import defaultdict
from datetime import datetime, timezone


def pct(values, p):
    if not values:
        return "-"
    values = sorted(values)
    return f"{values[min(len(values) - 1, int(len(values) * p))] / 1000:.1f}s"


def summarize(label, rows):
    done = [r for r in rows if r["ping_ms"] and r["pong_ms"]]
    ping = [int(r["ping_ms"]) for r in rows if r["ping_ms"]]
    pong = [int(r["pong_ms"]) for r in rows if r["pong_ms"]]
    rss = [int(r["rss_kib"]) for r in rows if r["rss_kib"]]
    rate = 100 * len(done) / len(rows) if rows else 0
    print(
        f"{label:<12} rounds {len(rows):>5}  complete {rate:5.1f}%  "
        f"ping p50 {pct(ping, .5):>6} p95 {pct(ping, .95):>6}  "
        f"pong p50 {pct(pong, .5):>6} p95 {pct(pong, .95):>6}  "
        f"rss {rss[0] // 1024 if rss else 0}→{rss[-1] // 1024 if rss else 0} MiB"
    )


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    rows = list(csv.DictReader(open(sys.argv[1])))
    if not rows:
        sys.exit("no rounds yet")
    by_day = defaultdict(list)
    for r in rows:
        day = datetime.fromtimestamp(int(r["unix_ms"]) / 1000, timezone.utc).strftime("%Y-%m-%d")
        by_day[day].append(r)
    for day in sorted(by_day):
        summarize(day, by_day[day])
    summarize("total", rows)


if __name__ == "__main__":
    main()
