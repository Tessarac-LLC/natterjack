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
  - less than 32 vCPUs, the lower of its baseline and 5 Gbps;
  - more than 32 vCPUs, half its baseline;
  - at exactly 32 vCPUs, which AWS's page doesn't cover, the lower of the
    two.

  Burst bandwidth is not counted. AWS lists exceptions held to their
  baseline instead
  ([EC2 network bandwidth](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-network-bandwidth.html));
  none of them is among the calculator's instance types.
- **Gateway nodes.** Each zone gets enough nodes for its share of the peak,
  plus one spare in production, and never fewer than two in production.
  Dedicated nodes use the instance type that makes the zone cheapest.
- **Route mode.** Steered traffic from Kubernetes pods never uses a route
  table. Routed traffic from everything else in the subnet can enter in two
  ways:
  - **direct mode** (the default): through one gateway node per zone, with
    no extra charges; when that gateway stops, new flows work about 3 s
    later at the default probe settings (about 1 s after the route change);
  - **Gateway Load Balancer mode:** spread over all of the zone's gateway
    nodes, with the load balancer's charges; when a gateway stops, its
    target address moves after the same detection, and most new flows work
    1 to 2 s after the move, a few up to about 6 s after it.

  In direct mode the gateway the route names carries all of the zone's
  routed traffic plus its share of the pods' traffic, which is spread
  over the zone's gateways. The calculator picks the Gateway Load Balancer
  only when that sum outgrows one node, counting the pods' share over the
  nodes left with the spare down.
- **5 Gbps per connection.** AWS limits an instance's single flow to
  5 Gbps outside one cluster placement group. AWS states it for instances,
  not for the NAT gateway; since the sending instance is held to it
  whatever its next hop, a connection through a NAT gateway is held to it
  as well (an inference), as one through Natterjack is (measured: 4.93
  Gbps). Totals above that come from many connections.
- **Up to 100 Gbps per zone.** That matches a NAT gateway's maximum and a
  Gateway Load Balancer endpoint's per-zone limit. Natterjack reaches it
  with gateway nodes sized for it (one c7gn.16xlarge measured 99.3 Gbps);
  a NAT gateway reaches it with no instances to size. Above that, both
  products need the traffic split across more zones or gateways.
