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
  vCPUs: 100 Gbps for a c7gn.16xlarge. The gateway ran at that ceiling, so
  the instance limited it, not Natterjack.
- **Two gateway nodes carried about 180 Gbps together,** steady to within
  0.5% across three runs.
- **One TCP flow tops out at 4.93 Gbps.** AWS caps a single flow through an
  internet gateway at 5 Gbps whatever the instance. A NAT gateway's
  connections leave through an internet gateway too.
- **The two gateways were uneven,** about 81 against 99 Gbps. New flows are
  spread across gateways by hash, and 256 flows do not split evenly. A pool
  sized for a target rate needs headroom for this, or one more gateway.

## Not measured here

- Failover under this load.
- Packets per second with small packets. iperf3 sends full-size segments.
- Any instance type but c7gn.16xlarge.
