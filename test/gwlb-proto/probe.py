#!/usr/bin/env python3
"""Measures reachability through the gateway under test, every few milliseconds.

Long flows: N UDP sockets, each a fixed 5-tuple, each sends one packet per
tick for the whole run. They show how long an established flow goes dark and
which gateway carries it before and after (the echo server appends the
public address and port it saw).

New flows: one fresh socket per tick, one packet, one second to answer. Each
gets a 5-tuple never used before in the run: source ports count up through
10000-29999 and the destination port moves on through 9001-9099 each time
they wrap. (Ephemeral ports would repeat within the load balancer's 120 s UDP
idle timeout, and a repeated 5-tuple is an existing flow, stuck to its
target.) They show when new connections fail and
which gateway they land on.

Prints one JSON document: per long flow its outages and gateway changes, and
every new-flow attempt. Times are CLOCK_REALTIME nanoseconds, comparable with
the gateways' `njp` log on hosts synced to Amazon Time Sync.
"""
import argparse
import json
import selectors
import socket
import struct
import time

MAGIC = b"NJP1"
HDR = struct.Struct("!4sIQQ")  # magic, flow, seq, send_ns
PAD = 64
NEW_FLOW = 0xFFFFFFFF
NEW_TIMEOUT_NS = 1_000_000_000


def now():
    return time.time_ns()


def packet(flow, seq, send_ns):
    b = HDR.pack(MAGIC, flow, seq, send_ns)
    return b + b"\0" * (PAD - len(b))


def via_of(data):
    if len(data) < PAD + 6:
        return None
    ip = socket.inet_ntoa(data[PAD:PAD + 4])
    (port,) = struct.unpack("!H", data[PAD + 4:PAD + 6])
    return f"{ip}:{port}"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--target", required=True)
    p.add_argument("--port", type=int, default=9000)
    p.add_argument("--flows", type=int, default=32)
    p.add_argument("--new", action="store_true", help="also open one new flow per tick")
    p.add_argument("--interval-ms", type=float, default=10.0)
    p.add_argument("--duration", type=float, default=60.0)
    a = p.parse_args()

    interval = int(a.interval_ms * 1_000_000)
    sel = selectors.DefaultSelector()
    dest = (a.target, a.port)

    long_socks = []
    sent = []        # per flow: send_ns by seq
    got = []         # per flow: bytearray, 1 if echoed
    vias = []        # per flow: [(seq, via)] at each change
    for f in range(a.flows):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setblocking(False)
        s.connect(dest)
        sel.register(s, selectors.EVENT_READ, ("long", f))
        long_socks.append(s)
        sent.append([])
        got.append(bytearray())
        vias.append([])

    attempts = []    # [send_ns, recv_ns or None, via or None]
    pending = {}     # socket -> attempt index

    start = now()
    end = start + int(a.duration * 1e9)
    tick = start
    seq = 0
    while True:
        t = now()
        if t >= end and not pending:
            break
        timeout = max(0, tick - t) / 1e9 if t < end else 0.05
        for key, _ in sel.select(timeout):
            kind, ref = key.data
            s = key.fileobj
            try:
                data = s.recv(2048)
            except (BlockingIOError, ConnectionRefusedError):
                continue
            r = now()
            if len(data) < HDR.size or data[:4] != MAGIC:
                continue
            _, flow, sq, _ = HDR.unpack(data[:HDR.size])
            v = via_of(data)
            if kind == "long":
                if sq < len(got[flow]) and not got[flow][sq]:
                    got[flow][sq] = 1
                    if not vias[flow] or vias[flow][-1][1] != v:
                        vias[flow].append((sq, v))
            else:
                i = pending.pop(s, None)
                if i is not None:
                    attempts[i][1] = r
                    attempts[i][2] = v
                sel.unregister(s)
                s.close()
        t = now()
        # Expire new flows that never got an answer.
        for s, i in list(pending.items()):
            if t - attempts[i][0] > NEW_TIMEOUT_NS:
                del pending[s]
                sel.unregister(s)
                s.close()
        if t >= tick and t < end:
            for f, s in enumerate(long_socks):
                ts = now()
                sent[f].append(ts)
                got[f].append(0)
                try:
                    s.send(packet(f, seq, ts))
                except OSError:
                    pass
            if a.new:
                n = len(attempts)
                # Below Linux's ephemeral range (32768-60999), which the
                # long flows' sockets draw from.
                sport = 10000 + n % 20000
                dport = a.port + 1 + (n // 20000) % 99
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("0.0.0.0", sport))
                s.setblocking(False)
                s.connect((a.target, dport))
                ts = now()
                attempts.append([ts, None, None])
                pending[s] = len(attempts) - 1
                sel.register(s, selectors.EVENT_READ, ("new", len(attempts) - 1))
                try:
                    s.send(packet(NEW_FLOW, 0, ts))
                except OSError:
                    pass
            seq += 1
            tick += interval
            # Never try to catch up a burst after a stall: skip missed ticks.
            if now() > tick + interval:
                tick = now()

    flows = []
    for f in range(a.flows):
        outages, run = [], None
        for sq, ok in enumerate(got[f]):
            if not ok:
                if run is None:
                    run = [sent[f][sq], sent[f][sq], 0]
                run[1] = sent[f][sq]
                run[2] += 1
            elif run is not None:
                outages.append(run)
                run = None
        if run is not None:
            outages.append(run)
        flows.append({
            "flow": f,
            "sent": len(got[f]),
            "lost": len(got[f]) - sum(got[f]),
            "outages": outages,
            "vias": [[sq, sent[f][sq], v] for sq, v in vias[f]],
        })
    print(json.dumps({
        "start_ns": start,
        "end_ns": end,
        "interval_ns": interval,
        "long": flows,
        "new": attempts,
    }, separators=(",", ":")))


if __name__ == "__main__":
    main()
