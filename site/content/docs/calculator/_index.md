---
title: Sizing and compliance calculator
linkTitle: Calculator
weight: 16
description: Whether Natterjack fits your environment, how to set it up, what it saves against your NAT gateways, and the risks to weigh first.
---

Answer the questions below with your own figures. The calculator recommends
a setup, or recommends keeping the NAT gateway. It shows:

- the cost against your NAT gateways;
- the gateway nodes you need;
- the risk factors and the compliance guidance for the frameworks you
  select.

It runs entirely in your browser: nothing you enter is sent anywhere.

Prices come from the AWS Price List API, and instance bandwidth from the EC2
API (`hack/calculator-data.py` regenerates both). Compliance guidance quotes
the public text of each framework, with sources. Failover figures are
Natterjack's own measurements.

{{< calculator >}}

## Where the numbers come from

- **Traffic.** The NAT gateway's CloudWatch metrics (`AWS/NATGateway`):
  - `BytesInFromSource` and `BytesInFromDestination`, summed over 30
    days, give the gigabytes it processes;
  - the largest one-minute sum gives the peak.

  Without a peak, the calculator assumes three times the month's average.
- **Capacity of one gateway node.** Its instance's sustained bandwidth to the
  internet (see [Sizing](../sizing/)):
  - under 32 vCPUs, the lower of its baseline and 5 Gbps;
  - above 32 vCPUs, half its baseline;
  - at exactly 32 vCPUs, which AWS's page doesn't cover, the lower of the
    two.

  Burst bandwidth is not counted.
- **Gateway nodes.** Each zone gets enough nodes for its share of the peak,
  plus one spare in production, and never fewer than two in production.
  Dedicated nodes use the instance type that makes the zone cheapest.
- **Route mode.** Steered traffic from Kubernetes pods never uses a route
  table. Routed traffic from everything else in the subnet can enter in two
  ways:
  - **direct mode** (the default): through one gateway node per zone, with
    about 1 s failover and no extra charges;
  - **Gateway Load Balancer mode:** spread over all of the zone's gateway
    nodes, with up to about 6 s failover and the load balancer's charges.

  The calculator picks the Gateway Load Balancer only when routed traffic
  outgrows one node.
- **5 Gbps per connection.** AWS holds a single connection to 5 Gbps
  between instances outside one cluster placement group, through a NAT
  gateway as through Natterjack. Totals above that come from many
  connections.
- **Up to 100 Gbps per zone.** That matches a NAT gateway's maximum and a
  Gateway Load Balancer endpoint's per-zone limit. Natterjack reaches it
  with gateway nodes sized for it (one c7gn.16xlarge measured 99.3 Gbps);
  a NAT gateway reaches it with no instances to size. Above that, both
  products need the traffic split across more zones or gateways.
