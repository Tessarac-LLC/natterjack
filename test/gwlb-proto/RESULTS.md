# Gateway Load Balancer prototype: measured results

Measured 2026-12-12 in us-east-2, in one zone. The stack had:

- **One** Gateway Load Balancer (GWLB) with **one** endpoint;
- three **EC2 instances**, "gateway a, b, c" below (c7i.large, Amazon Linux
  2023). They are not Natterjack, and not Kubernetes: each ran AWS's gwlbtun
  (commit `fe06d56`) with kernel NAT ("two-arm" mode). a and b were the GWLB's
  targets; c was the standby;
- one client instance, and one "outside" host in another VPC.

The numbers describe AWS's behaviour around gateway instances. In Natterjack,
each such gateway is a Kubernetes node running the agent pod.

**Probe.** `probe.py` on the client sent UDP every 10 ms:

- 32 long flows, each on a fixed 5-tuple;
- one new flow per tick, each on a 5-tuple never used before in the run.

The outside host echoed each packet back with the public address it came
from, so every packet shows which gateway carried it. A new flow failed if no
answer came within 1 s.

**Timing.** Event times come from the gateway that acted: `njp now`, on a
clock synced by Amazon Time Sync. A "dead" gateway is an nftables drop of
everything in and out (`njp blackhole`). Its control: the client could ping
the gateway before and after, but not during.

Reproduce: `terraform apply` in this directory, then `source measure.sh` and
run its tests (listed at its top).

## 1. Return path (two-arm NAT)

| Replies return | Long-flow packets lost | New flows failed | RTT p50 / p99 |
| --- | --- | --- | --- |
| Directly to the client, bypassing the GWLB | 122 of 64,000, all in the first 80 ms | 5 of 2,000 | 1.3 / 1.8 ms |
| Back through the GWLB (re-encapsulated with its options) | 0 of 64,000 | 0 of 2,000 | 1.6 / 2.0 ms |

Both work. Returning through the GWLB is clean and costs about 0.3 ms.

## 2. Deregistration cutover (`DeregisterTargets`, delay 0, `no_rebalance`)

| Run | Last new flow on the removed target |
| --- | --- |
| 1 | 15.5 s |
| 2 | 18.6 s |
| 3 | 18.2 s |
| 4 (5-minute run) | 14.6 s, none after it through 305 s |

For the first 10 to 15 s, the removed target's share of new flows didn't
change (250 of 500 every 5 s). Then it fell to 0 within one 5 s bucket.
Established flows on the removed, still-alive target were unaffected.

AWS's "stops routing traffic to a target as soon as it is deregistered" is not
what we measured. "It can take a few minutes" overstates it, at least in one
zone with one endpoint.

A first version of the probe reported a tail lasting more than 5 minutes. It
reused ephemeral source ports, and a reused 5-tuple is an existing GWLB flow
(UDP idle timeout 120 s), stuck to its old target. That tail was the probe's
artifact; unique 5-tuples removed it.

## 3. Health-check failover (5 s interval, unhealthy after 2), nothing else done

| Run | Last new-flow failure after the gateway died | Established flows on the dead gateway |
| --- | --- | --- |
| 1 | 18.6 s | dark for the whole 60 s |
| 2 | 22.0 s | dark for the whole 60 s |

With `no_rebalance` (the default), the GWLB keeps sending existing flows to
the dead target.

## 4. `rebalance` on unhealthy

| | Measured |
| --- | --- |
| Last new-flow failure | 19.0 s |
| Established flows moved to a live target | first 22.5 s, median 46.8 s, last 47.2 s |

## 5 and 6. Floating target address

The target was registered as a secondary private address, 10.50.0.101, with
the floating public IP associated to it. When the gateway died, the standby
took the address (`AssignPrivateIpAddresses --allow-reassignment`).

**Sequential**: move the private address, take it locally and switch NAT,
then re-associate the public IP.

| Run | Move private address | Local switch | Re-associate public IP | Last new-flow failure |
| --- | --- | --- | --- | --- |
| 1 | 1.39 s | 0.06 s | 2.17 s | +6.0 s |
| 2 | 1.02 s | 0.09 s | 2.20 s | +6.5 s |
| 3 | 1.09 s | 0.10 s | 2.11 s | about +6 s, plus 2 isolated failures at +10 and +23 s |

The public IP does **not** follow a reassigned private address: it stays on the
old interface until it is re-associated. Established flows resumed through the
standby with the same public address and port, with no state sync, because the
kernel's NAT kept the source port.

**Private address only**: the standby translated to its own public IP.

| Run | API call | Long flows resumed through the standby | New flows |
| --- | --- | --- | --- |
| 1 | 1.02 s | 1.37 to 2.32 s (median 1.73 s) | last failure +5.8 s |
| 2 | 1.00 s | 1.25 to 3.14 s (median 2.07 s) | last failure +5.8 s |
| 3 | 1.00 s | 1.65 to 2.90 s (median 2.30 s) | last failure +6.2 s |

Most new flows recover 1.1 to 2 s after the call starts. Then 10 to 20% of
new flows keep failing for about 4.5 s more: the new address mapping reaches
the load balancer's nodes unevenly.

## 7. Direct mode: `ReplaceRoute` to the standby's interface

| Run | API call | Last new-flow failure | Long flows resumed |
| --- | --- | --- | --- |
| 1 | 0.70 s | +1.02 s | all 32 at +1.03 s |
| 2 | 0.66 s | +0.80 s | all 32 at +0.81 s |
| 3 | 0.70 s | +1.00 s | all 32 at +1.01 s |

Every flow moves at once. There is no tail.

## 8. Throughput and latency

| Path | 1 stream | 8 streams | Ping avg |
| --- | --- | --- | --- |
| Through the one GWLB, to two target instances (a and b, gwlbtun) | 3.03 Gbit/s | 5.57 Gbit/s | 1.31 ms |
| Direct to one instance (a) | 4.79 Gbit/s | 4.79 Gbit/s | 0.98 ms |

Each test ran 10 s, from one client, with iperf3 TCP.

- Direct stops at one instance's internet limit: 5 Gbps for instances with
  fewer than 32 vCPUs (AWS's EC2 bandwidth docs).
- Through the GWLB, the 8 streams spread over the two instances and passed
  that limit.
- These are **bursts**. A c7i.large's sustained baseline is 0.781 Gbps (EC2
  API), so these figures are not sustained capacity.
- The single-stream gap is gwlbtun's user-space path, which Natterjack's eBPF
  termination replaces.

## Found along the way

- **Amazon Linux 2023 reverse-path filter race.** systemd applies
  `net.ipv4.conf.*.rp_filter = 2` to every new interface asynchronously. It
  overwrote the hook's 0 on one of two gateways, which then forwarded nothing:
  `TcpExtIPReversePathFilter` was 7,842 and `IpForwDatagrams` was 0. Fix: a
  later `sysctl.d` file with the same glob (`gateway.sh`).
- **`nft` isn't in `iptables-nft`.** Install `nftables` explicitly.
