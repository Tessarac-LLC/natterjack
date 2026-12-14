---
title: Cost compared with a NAT gateway
linkTitle: Cost
weight: 18
description: What a managed NAT gateway charges, what Natterjack's slots charge, and what neither changes.
---

Prices are AWS on-demand list prices for US East (N. Virginia) and US East
(Ohio), read from the AWS Price List API on 15 November 2026. NAT gateways
cost more elsewhere ($0.052 in Frankfurt, $0.062 in Tokyo); check [Amazon VPC pricing](https://aws.amazon.com/vpc/pricing/)
for yours.

The [calculator](../calculator/) works this out for your own zones,
traffic and compliance needs.

## What each charges

| | Managed NAT gateway | Natterjack |
| --- | --- | --- |
| Per zone, per hour | $0.045 for the gateway, plus $0.005 for its public IPv4 address | $0.005 for each slot's public IPv4 address (two slots per zone by default) |
| Per GB that leaves through it | $0.045 processing | none |
| Data transfer out to the internet | AWS's usual rates | the same rates |
| Compute | included | the gateway runs on nodes you already pay for |

Data transfer out to the internet costs the same with either, so the tables
below leave it out. Neither moves traffic between zones: each zone's traffic
leaves through its own zone's gateway.

## Three zones, a month (730 hours)

| Leaving the VPC per month | NAT gateways | Natterjack (2 slots per zone) | Saved |
| --- | ---: | ---: | ---: |
| 1 TB | $154.50 | $21.90 | $132.60 |
| 10 TB | $559.50 | $21.90 | $537.60 |
| 100 TB | $4,609.50 | $21.90 | $4,587.60 |
| 1 PB | $45,109.50 | $21.90 | $45,087.60 |

NAT gateways: 3 × ($0.045 + $0.005) × 730 hours, plus $0.045 for each GB
(1 TB is counted as 1,000 GB). Natterjack: 6 addresses × $0.005 × 730 hours.

### Your own addresses (BYOIP)

AWS does not charge its hourly public IPv4 fee for addresses you bring to AWS
with BYOIP ([VPC pricing](https://aws.amazon.com/vpc/pricing/)), so the
slots' $21.90 a month goes to nothing when their Elastic IPs come from your
own pool. The Terraform module's `eip_public_ipv4_pool` (or the
CloudFormation slot stack's `PublicIpv4Pool`) allocates them from an EC2
BYOIP pool; `eip_ipam_pool_id` (`IpamPoolId`) from an Amazon VPC IPAM pool.
Amazon-provided contiguous blocks in an IPAM pool cost $0.008 per address per
hour, every address in the block from the moment it is provisioned; AWS's
pricing page does not say how it bills a BYOIP address allocated through
IPAM, so confirm that with AWS. IPAM's Advanced Tier, if you use it rather
than the Free Tier, adds $0.00027 per active address per hour. Setting the
Terraform variable on an existing install replaces the slots' Elastic IPs,
so their public addresses change, and releases each one before allocating
its replacement: first confirm the pool has a free address for every slot.
To keep addresses others allow-list, adopt them with
`slot_eip_allocation_ids` instead. In CloudFormation the pool applies when
the slot stack is created.

## The Gateway Load Balancer

Route mode `gatewayLoadBalancer`, which you choose only when routed (non-pod)
traffic needs more than one gateway, puts a Gateway Load Balancer between the
route tables and the gateways (see [Installing](../install/#the-route-mode)).
AWS charges for the load balancer and for its endpoints; the default route
mode, `direct`, has none of these charges. Prices for US East (N. Virginia), read from the AWS price list
behind [Elastic Load Balancing pricing](https://aws.amazon.com/elasticloadbalancing/pricing/)
and [AWS PrivateLink pricing](https://aws.amazon.com/privatelink/pricing/)
on 12 December 2026:

| | Price |
| --- | --- |
| Gateway Load Balancer, per zone, per hour | $0.0125 |
| Gateway Load Balancer capacity unit (GLCU), per hour | $0.004 |
| Gateway Load Balancer endpoint, per zone, per hour | $0.01 |
| Gateway Load Balancer endpoint, per GB processed | $0.0035 |

AWS bills GLCUs on the largest of three measures, each hour: 1 GB
processed, 600 new flows a second, or 60,000 active flows. For bulk traffic
the GB measure is the largest, so each GB costs about $0.004 + $0.0035 =
$0.0075, a sixth of a NAT gateway's $0.045. Many short flows can cost more
GLCUs than their bytes.

Only traffic that follows the route tables pays this: nodes before their
agent runs, and anything no policy selects. Traffic a policy steers goes
from the node straight to its gateway, in either mode, and pays nothing per
GB.

Three zones, a month (730 hours), if all of it follows the route tables:

| Leaving the VPC per month | NAT gateways | Natterjack, `gatewayLoadBalancer` | Saved |
| --- | ---: | ---: | ---: |
| 1 TB | $154.50 | $78.68 | $75.82 |
| 10 TB | $559.50 | $146.18 | $413.32 |
| 100 TB | $4,609.50 | $821.18 | $3,788.32 |
| 1 PB | $45,109.50 | $7,571.18 | $37,538.32 |

Natterjack here: the slots' $21.90, the load balancer's 3 × $0.0125 × 730 =
$27.38, the endpoints' 3 × $0.01 × 730 = $21.90, and $0.0075 for each GB.
In `direct` mode none of this applies, and the first table holds.

## What Natterjack costs that the table does not show

- **Node capacity.** A gateway forwards in the kernel, but the packets still
  use the gateway node's CPU and its network allowance, and slot ENIs use
  interface slots on the node. [Sizing](../sizing/) shows how much a
  gateway can carry on each instance size.
- **VPC endpoints for a cluster built without a NAT gateway.** Such a
  cluster needs interface endpoints so that nodes can join and pull images
  before any gateway runs (see
  [Installing](../install/#a-new-cluster-with-no-nat-gateway)). An interface
  endpoint costs $0.01 per zone per hour and $0.01 per GB; the six the
  install guide lists cost $131.40 a month across three zones. The S3
  gateway endpoint is free. A cluster that installs Natterjack before
  removing its NAT gateway needs none of them in `direct` mode. In
  `gatewayLoadBalancer` mode keep an `elasticloadbalancing` endpoint
  ($21.90 a month across three zones) once the NAT gateway is gone: after
  a restart the controller reads the target group before any gateway
  serves.
- **Operating it.** Natterjack is software you run and upgrade. A managed
  NAT gateway is not.
- **State sync, when a pool turns it on.** Nothing per hour: the egress
  address is a free private address and the Elastic IP is the slot's own.
  The gateways' sync traffic stays in their zone, over private addresses,
  about 57 KB/s per peer for 100,000 open connections. See
  [State sync](../state-sync/#cost).

## Data between zones

AWS charges $0.01 per GB for data between Availability Zones, on each side
(AWS price list, us-east-1, regional data transfer), so a GB that crosses
zones costs $0.02. Natterjack keeps its traffic inside each zone wherever it
can:

- **Steered traffic** goes to a gateway in the source node's zone. It
  crosses zones only while that zone has no serving gateway; the pool's
  `CrossZoneEgress` condition says when, and [Sizing](../sizing/) shows how
  many gateways a zone needs so that it rarely happens.
- **Routed traffic** stays in its zone. A route table's route moves to a
  slot in another zone only while its own zone has no serving slot, and
  comes back when one serves. In `gatewayLoadBalancer` mode each zone's
  route tables point at that zone's own endpoint, the module turns the load
  balancer's cross-zone load balancing off, and a stopped gateway's target
  address moves only to another gateway of the same zone, so routed flows
  never leave their zone. The cost of that: a zone with no serving gateway
  left has no routed egress until one serves (see
  [Concepts](../concepts/)), where Direct mode would move its routes to
  another zone.
- **Probes.** Every node probes every gateway, so that a source can leave a
  failed gateway within a second. A probe is 40 bytes, 76 on the wire in a
  GENEVE tunnel over IPv4 (more over WireGuard or IPv6). While a node's
  flows stay in its zone, it probes gateways in other zones at most once a
  second: about 0.4 GB a month, both ways, for each pair of a node and a
  gateway in different zones, under one cent. At the default 100 ms it would
  be ten times that: about $32 a month across a 100-node cluster in three
  zones with two gateways in each. When the node's flows leave its zone
  (its zone has no serving gateway), the other zones' gateways carry them
  and are probed at the pool's full rate.
- **The controller's metrics Service** prefers endpoints in the caller's
  zone (`trafficDistribution: PreferSameZone`).

Your own pods' traffic to Services in other zones is outside Natterjack;
`trafficDistribution: PreferSameZone` on those Services keeps it in the
zone where an endpoint is there.

## When a NAT gateway is still cheaper

Without traffic, three NAT gateways cost $109.50 a month and Natterjack's
slots $21.90. If a new cluster needs the interface endpoints above only for
Natterjack, their $131.40 outweighs that difference until the cluster sends
about 1 TB a month through the NAT gateways' processing charge.
