#!/usr/bin/env python3
"""Summarises a probe.py result around an event.

usage: analyze.py RESULT.json [--event EPOCH_SECONDS] [--watch ADDRESS ...]

--event is when the test's action happened (from a gateway's `njp now` or
`njp log`); times are reported relative to it. --watch names public
addresses (a gateway's) whose last new flow after the event is reported:
how long the load balancer kept sending new flows to a removed target.
"""
import argparse
import json
from collections import Counter


def ms(ns):
    return round(ns / 1e6, 1)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("result")
    p.add_argument("--event", type=float)
    p.add_argument("--watch", nargs="*", default=[])
    a = p.parse_args()
    d = json.load(open(a.result))
    ev = int(a.event * 1e9) if a.event else d["start_ns"]
    rel = lambda t: ms(t - ev)  # noqa: E731
    host = lambda v: v.split(":")[0] if v else None  # noqa: E731

    print(f"run {ms(d['end_ns'] - d['start_ns']) / 1000:.0f} s, tick {ms(d['interval_ns'])} ms, "
          f"event at +{rel(ev) * -1 / 1000 if a.event else 0:.1f} s from start")

    # Long flows.
    longs = d["long"]
    if longs:
        hit = [f for f in longs if f["outages"]]
        print(f"\nlong flows: {len(longs)}, with any loss: {len(hit)}, "
              f"packets lost: {sum(f['lost'] for f in longs)} of {sum(f['sent'] for f in longs)}")
        starts = Counter(host(f["vias"][0][2]) if f["vias"] else None for f in longs)
        print("  first carried by: " + ", ".join(f"{k} {v}" for k, v in starts.items()))
        for f in longs:
            moved = [f"{host(v)} at {rel(t)} ms" for _, t, v in f["vias"][1:]]
            outs = [f"{rel(s)}..{rel(e)} ms ({n} pkts)" for s, e, n in f["outages"]]
            if outs or moved:
                print(f"  flow {f['flow']:>3}: outages {outs or '-'}; moved {moved or '-'}")
        worst = max((e - s for f in longs for s, e, _ in f["outages"]), default=0)
        print(f"  longest outage: {ms(worst + d['interval_ns'])} ms (span of lost sends + one tick)")

    # New flows.
    new = d["new"]
    if new:
        failed = [x for x in new if x[1] is None]
        print(f"\nnew flows: {len(new)}, failed: {len(failed)}")
        windows, cur = [], None
        for x in new:
            if x[1] is None:
                if cur is None:
                    cur = [x[0], x[0], 0]
                cur[1] = x[0]
                cur[2] += 1
            elif cur is not None:
                windows.append(cur)
                cur = None
        if cur is not None:
            windows.append(cur)
        if failed:
            print(f"  failures from {rel(failed[0][0])} to {rel(failed[-1][0])} ms, in {len(windows)} runs; "
                  f"longest run {max(n for _, _, n in windows)} attempts")
            row, k = [], -1
            while ev + k * 5_000_000_000 < d["end_ns"]:
                lo, hi = ev + k * 5_000_000_000, ev + (k + 1) * 5_000_000_000
                xs = [x for x in new if lo <= x[0] < hi]
                if xs:
                    row.append(f"{k * 5:+d}s {sum(1 for x in xs if x[1] is None)}/{len(xs)}")
                k += 1
            print("  failed per 5 s: " + ", ".join(row))
        before = Counter(host(x[2]) for x in new if x[0] < ev and x[2])
        after = Counter(host(x[2]) for x in new if x[0] >= ev and x[2])
        print("  landed before event: " + ", ".join(f"{k} {v}" for k, v in before.items()))
        print("  landed after event:  " + ", ".join(f"{k} {v}" for k, v in after.items()))
        for w in a.watch:
            last = [x[0] for x in new if x[0] >= ev and host(x[2]) == w]
            print(f"  last new flow on {w} after event: "
                  + (f"{rel(max(last))} ms ({len(last)} flows)" if last else "none"))
            # Share of new flows landing on it, in 5 s buckets from the event.
            row, k = [], -1
            while ev + k * 5_000_000_000 < d["end_ns"]:
                lo, hi = ev + k * 5_000_000_000, ev + (k + 1) * 5_000_000_000
                xs = [x for x in new if lo <= x[0] < hi and x[2]]
                if xs:
                    row.append(f"{k * 5:+d}s {sum(1 for x in xs if host(x[2]) == w)}/{len(xs)}")
                k += 1
            print(f"  on {w} per 5 s: " + ", ".join(row))
        rtt = sorted(x[1] - x[0] for x in new if x[1])
        if rtt:
            print(f"  new-flow RTT ms: p50 {ms(rtt[len(rtt) // 2])}, p99 {ms(rtt[int(len(rtt) * .99)])}, "
                  f"max {ms(rtt[-1])}")


if __name__ == "__main__":
    main()
