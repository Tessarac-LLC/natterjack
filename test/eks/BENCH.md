# Throughput bench: results

`hack/eks-bench.sh` against `test/eks` applied with `TF_VAR_bench=true`.
The question: can Natterjack's gateways carry what an AWS NAT gateway can,
up to 100 Gbps?

## Setup (2026-12-12, us-east-2)

- Two gateway nodes and one source node, c7gn.16xlarge (64 vCPUs, 200 Gbps),
  all in one zone, in an EKS cluster with Natterjack installed.
- Two receivers of the same type outside the VPC, running iperf3 servers on
  ports 5201 to 5232. They are reached only through the slots' Elastic IPs.
- Pods on the source node, steered through the zone's two gateways, sent to
  the receivers' public addresses.
- Throughput is what the gateways' slots sent, read from their interface
  counters over a 62-second window inside each run. What iperf3 received is
  listed beside it.

## Results

| Test | Clients × streams | Through the gateways | iperf3 received | Gateway 1 | Gateway 2 |
| --- | --- | --- | --- | --- | --- |
| One TCP flow | 1 × 1 | 4.93 Gbps | 4.78 Gbps | 0 | 4.93 Gbps |
| Full load, run 1 | 32 × 8 | 179.95 Gbps | 175.56 Gbps | 80.86 Gbps | 99.09 Gbps |
| Full load, run 2 | 32 × 8 | 179.69 Gbps | 175.69 Gbps | 80.79 Gbps | 98.90 Gbps |
| Full load, run 3 | 32 × 8 | 180.41 Gbps | 175.38 Gbps | 81.09 Gbps | 99.32 Gbps |

## What it shows

- **One gateway node reached 99.3 Gbps.** AWS limits an instance's traffic
  through an internet gateway to half its bandwidth when it has more than 32
  vCPUs: 100 Gbps for a c7gn.16xlarge. The gateway ran at that ceiling, which
  is consistent with the instance being the limit. The run did not record
  the ENA driver's allowance counters (`ethtool -S`, `bw_out_allowance_exceeded`),
  which would show it directly, nor TCP retransmissions, which the
  interface counter includes. The window is timed in whole seconds around
  two `kubectl exec` reads, so each figure is within about 2% either way.
- **Two gateway nodes carried about 180 Gbps together,** steady to within
  0.5% across three runs.
- **One TCP flow tops out at 4.93 Gbps.** AWS limits single-flow traffic to
  5 Gbps between instances outside one cluster placement group (ENA Express
  and placement groups raise it within a zone). Each GENEVE packet stream
  between the source node and a gateway carries the flow, so the tunnel hop
  is held to it too. A NAT gateway's connections are held to the same.
- **An encrypted pool is held to 5 Gbps per node and gateway pair.**
  WireGuard carries all of a node's traffic to and from one gateway as a
  single UDP flow (the gateway's fixed port and one stable port on the
  node), which the same AWS limit caps in each direction, whatever the
  number of connections inside. GENEVE pools are not affected. Not
  measured in this run, which used GENEVE.
- **The two gateways were uneven,** about 81 against 99 Gbps. A likely
  cause, not proven by this run: the agent dealt its 64 hash buckets to
  gateways by plain rendezvous hashing, which gave this pair a fixed 28 and
  36 buckets. If the busier gateway was held at its 100 Gbps ceiling and
  flows ran at similar rates, the pair would stop near
  100 / (36/64) ≈ 178 Gbps, close to the measurement. Two things the run
  did not record keep this a hypothesis: how many of the 256 flows each
  gateway carried (random within each gateway's buckets, about ±8 flows),
  and whether another shared limit near 180 Gbps, such as the single source
  node, held the pair instead; that would also split 56:44 by bucket share.
  Since this run the agent deals the buckets evenly. With 32 each, the
  busier gateway still expects about 134 of 256 flows, so a pair is
  expected near 190 Gbps, not 200. Not measured yet; the next run records
  per-gateway flow counts, the ENA allowance counters and the source
  node's CPU.
- **The two throughput columns cover different windows.** iperf3's figure
  averages each client's whole run, slow start included; the gateways'
  figure is a 62-second window inside it.

## Not measured here

- Failover under this load.
- Packets per second with small packets. iperf3 sends full-size segments.
- Any instance type but c7gn.16xlarge.
